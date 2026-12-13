"""KOSMOS Gunpla lighting kit — PC-direct BLE control (no phone).

Requires: bleak, pycryptodome
  pip install bleak pycryptodome

Usage (phone Bluetooth OFF / app disconnected so the kit advertises as H1001):
  python kosmos_direct.py on
  python kosmos_direct.py off
  python kosmos_direct.py status
  python kosmos_direct.py pair   # handshake only, print session key
  python kosmos_direct.py yushe 1        # preset mode 1  (datapoint 104 = 21)
  python kosmos_direct.py yushe 4        # preset mode 4  (datapoint 104 = 24)
  python kosmos_direct.py yushe 41       # panel "preset off" row (power off + 104 = 41)
  python kosmos_direct.py yushe 42       # panel "preset on"  row (power on  + 104 = 42)

Protocol notes:
  login_key   = MD5(localKey[:6])
  session_key = MD5(localKey[:6] || device_srand[6])
  Frames: varint(pkt=0) || varint(enc_len) || (ver<<4) || flag || IV || AES-128-CBC(ct)
  Inner:  >IIHH seq, resp, code, len  || data || CRC16-Modbus || zero-pad to 16
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import secrets
import struct
import sys
from pathlib import Path

from Crypto.Cipher import AES

try:
    from bleak import BleakClient, BleakScanner
except ImportError:
    print("install bleak: pip install bleak", file=sys.stderr)
    raise

HERE = Path(__file__).resolve().parent
KEYS_PATHS = [
    HERE / "kosmos_keys.json",
    HERE.parent / "bundle" / "kosmos_keys.json",
    Path("/workspace/kosmos/bundle/kosmos_keys.json"),
]

ADDR = "DC:23:51:54:90:CF"
WR = "00000001-0000-1001-8001-00805f9b07d0"
NR = "00000002-0000-1001-8001-00805f9b07d0"
NAME_HINT = "H1001"

# codes
CODE_DEVICE_INFO = 0x0000
CODE_PAIR = 0x0001
CODE_DEVICE_STATUS = 0x0003
CODE_DPS_V4 = 0x0027
CODE_TIME_REQ = 0x8011


def load_keys() -> dict:
    for p in KEYS_PATHS:
        if p.is_file():
            return json.loads(p.read_text(encoding="utf-8"))
    # fallback: hard-coded from status doc
    return {
        "mac": ADDR,
        "uuid": "uuid4d1d51ffddfb",
        "devId": "eb8aa84mzmzlizsm",
        "localKey": ">0)axt+`?cM[j5d<",
        "productId": "okwiepku",
    }


def crc16_modbus(data: bytes) -> int:
    crc = 0xFFFF
    for byte in data:
        crc ^= byte & 255
        for _ in range(8):
            tmp = crc & 1
            crc >>= 1
            if tmp:
                crc ^= 0xA001
    return crc


def pack_int(value: int) -> bytes:
    out = bytearray()
    while True:
        curr = value & 0x7F
        value >>= 7
        if value:
            curr |= 0x80
        out.append(curr)
        if not value:
            break
    return bytes(out)


def unpack_int(data: bytes, start: int) -> tuple[int, int]:
    result = 0
    offset = 0
    while offset < 5:
        b = data[start + offset]
        result |= (b & 0x7F) << (offset * 7)
        offset += 1
        if (b & 0x80) == 0:
            break
    return result, start + offset


class KosmosClient:
    def __init__(self, keys: dict):
        self.addr = keys.get("mac") or ADDR
        self.uuid = keys["uuid"].encode()
        self.devid = keys["devId"].encode()
        lk = keys["localKey"]
        self.local_key6 = (lk.encode("latin1") if isinstance(lk, str) else lk)[:6]
        self.login_key = hashlib.md5(self.local_key6).digest()
        self.session_key: bytes | None = None
        self.protocol_version = 2
        self.seq = 1
        self._buf = bytearray()
        self._waiters: list[asyncio.Future] = []
        self._client: BleakClient | None = None

    def _build_inner(self, code: int, data: bytes, response_to: int = 0) -> bytes:
        seq = self.seq
        self.seq += 1
        raw = bytearray()
        raw += struct.pack(">IIHH", seq, response_to, code, len(data))
        raw += data
        raw += struct.pack(">H", crc16_modbus(raw))
        while len(raw) % 16:
            raw.append(0)
        return bytes(raw)

    def _encrypt_frame(self, code: int, data: bytes, response_to: int = 0) -> bytes:
        if code == CODE_DEVICE_INFO:
            key = self.login_key
            flag = 0x04
        else:
            if not self.session_key:
                raise RuntimeError("session_key not set")
            key = self.session_key
            flag = 0x05
        iv = secrets.token_bytes(16)
        inner = self._build_inner(code, data, response_to)
        ct = AES.new(key, AES.MODE_CBC, iv).encrypt(inner)
        encrypted = bytes([flag]) + iv + ct
        packet = bytearray()
        packet += pack_int(0)
        packet += pack_int(len(encrypted))
        packet.append(self.protocol_version << 4)
        packet += encrypted
        return bytes(packet)

    def _on_notify(self, _handle, data: bytearray):
        self._buf.extend(data)
        # try parse one complete first-fragment frame from buffer
        try:
            pkt_num, pos = unpack_int(self._buf, 0)
            if pkt_num != 0:
                return
            length, pos = unpack_int(self._buf, pos)
            need = pos + 1 + length  # ver byte + encrypted
            if len(self._buf) < need:
                return
            frame = bytes(self._buf[:need])
            del self._buf[:need]
            parsed = self._decrypt_frame(frame)
            if parsed is not None:
                for w in list(self._waiters):
                    if not w.done():
                        w.set_result(parsed)
        except Exception:
            pass

    def _decrypt_frame(self, p: bytes) -> dict | None:
        pkt_num, pos = unpack_int(p, 0)
        if pkt_num != 0:
            return None
        length, pos = unpack_int(p, pos)
        ver = p[pos] >> 4
        pos += 1
        enc = p[pos : pos + length]
        if len(enc) < 17:
            return None
        flag, iv, ct = enc[0], enc[1:17], enc[17:]
        ct = ct[: len(ct) - len(ct) % 16]
        key = self.login_key if flag == 0x04 else self.session_key
        if key is None:
            return None
        pt = AES.new(key, AES.MODE_CBC, iv).decrypt(ct)
        seq, resp, code, ln = struct.unpack(">IIHH", pt[:12])
        body = pt[12 : 12 + ln]
        return {"ver": ver, "flag": flag, "seq": seq, "resp": resp, "code": code, "body": body, "pt": pt}

    async def _send(self, code: int, data: bytes, wait: bool = True, timeout: float = 5.0) -> dict | None:
        assert self._client
        frame = self._encrypt_frame(code, data)
        fut: asyncio.Future | None = None
        if wait:
            fut = asyncio.get_event_loop().create_future()
            self._waiters.append(fut)
        await self._client.write_gatt_char(WR, frame, response=True)
        if not wait:
            return None
        try:
            return await asyncio.wait_for(fut, timeout)
        finally:
            if fut in self._waiters:
                self._waiters.remove(fut)

    def _pairing_body(self) -> bytes:
        # Match official app: uuid(16) + localKey[:6] + devId(16) + pad to 46 with trailing 0x01
        body = bytearray()
        body += self.uuid
        body += self.local_key6
        body += self.devid
        while len(body) < 45:
            body.append(0)
        body.append(0x01)
        return bytes(body)

    async def connect_and_pair(self) -> bytes:
        dev = await BleakScanner.find_device_by_address(self.addr, timeout=15.0)
        if dev is None:
            # try by name
            found = await BleakScanner.discover(timeout=10.0)
            for d in found:
                if (d.name or "") == NAME_HINT or (d.address or "").upper() == self.addr.upper():
                    dev = d
                    break
        if dev is None:
            raise SystemExit(
                "kit not advertising — turn phone Bluetooth OFF (or disconnect the app) so H1001 appears"
            )
        print(f"found {dev.address} {dev.name}")
        self._client = BleakClient(dev, timeout=25.0)
        await self._client.connect()
        await self._client.start_notify(NR, self._on_notify)

        # 1) DEVICE_INFO with login_key. Official app sends 2-byte data 00f3; empty also OK on many devices.
        # Use the captured constant for max compatibility with this kit.
        info = await self._send(CODE_DEVICE_INFO, bytes.fromhex("00f3"), wait=True, timeout=8.0)
        if not info or info["code"] != CODE_DEVICE_INFO:
            # retry empty
            info = await self._send(CODE_DEVICE_INFO, b"", wait=True, timeout=8.0)
        if not info or len(info["body"]) < 12:
            raise RuntimeError(f"DEVICE_INFO failed: {info}")
        srand = info["body"][6:12]
        self.session_key = hashlib.md5(self.local_key6 + srand).digest()
        if info["body"][2] in (2, 3, 4):
            self.protocol_version = info["body"][2]
        print(f"srand={srand.hex()} session_key={self.session_key.hex()} proto={self.protocol_version}")

        # 2) PAIR
        pair = await self._send(CODE_PAIR, self._pairing_body(), wait=True, timeout=8.0)
        print(f"pair response code={pair and pair['code']} body={pair and pair['body'][:8].hex() if pair and pair['body'] else None}")

        # 3) DEVICE_STATUS
        try:
            await self._send(CODE_DEVICE_STATUS, b"", wait=True, timeout=5.0)
        except asyncio.TimeoutError:
            print("status: no reply (ok on some firmwares)")
        return self.session_key

    async def set_power(self, on: bool) -> None:
        await self.set_dp(1, 1, bytes([1 if on else 0]))

    async def set_dp(self, dpid: int, dtype: int, value: bytes) -> dict:
        """FUN_SENDER_DPS_V4: sn(4) + counter(1) + dpid(1) + type(1) + len(2 BE) + value."""
        data = struct.pack(">IBBBH", 0, 1, dpid, dtype, len(value)) + value
        if dpid == 1:
            assert data == bytes.fromhex("000000000101010001" + value.hex())
        resp = await self._send(CODE_DPS_V4, data, wait=True, timeout=5.0)
        print(f"dp {dpid} type {dtype} value {value.hex()} -> {resp and hex(resp['code'])}")
        return resp

    async def set_yushe(self, scene: int) -> None:
        """Preset mode: datapoint 104, type value (2), 4-byte big-endian scene id.

        21..24 are preset 1..4 in the panel. 41/42 are the panel's preset off/on rows
        (the panel also writes power = scene - 41 alongside, done here too).
        """
        if not 21 <= scene <= 42:
            raise SystemExit(f"scene id {scene} out of range (21..24 presets, 41/42 off/on)")
        if scene in (41, 42):
            await self.set_power(scene == 42)
        await self.set_dp(104, 2, struct.pack(">I", scene))
        label = {21: "preset 1", 22: "preset 2", 23: "preset 3", 24: "preset 4",
                 41: "preset off", 42: "preset on"}.get(scene, f"scene {scene}")
        print(f"yushe -> {label}")

    async def close(self):
        if self._client and self._client.is_connected:
            await self._client.disconnect()


async def amain(cmd: str, value: str | None = None):
    keys = load_keys()
    c = KosmosClient(keys)
    try:
        await c.connect_and_pair()
        if cmd == "pair":
            return
        if cmd == "on":
            await c.set_power(True)
        elif cmd == "off":
            await c.set_power(False)
        elif cmd in ("yushe", "preset"):
            if not value:
                raise SystemExit("usage: kosmos_direct.py yushe <1-4 | 21-24 | 41 | 42>[,<scene>...]")
            for token in value.split(","):
                v = int(token.strip())
                scene = 20 + v if 1 <= v <= 4 else v
                await c.set_yushe(scene)
                await asyncio.sleep(0.4)
        elif cmd == "status":
            pass
        else:
            print("unknown command", cmd)
        await asyncio.sleep(1.0)
    finally:
        await c.close()


def main():
    ap = argparse.ArgumentParser(description="KOSMOS PC-direct BLE control")
    ap.add_argument("cmd", choices=["on", "off", "status", "pair", "yushe", "preset"])
    ap.add_argument("value", nargs="?",
                    help="for yushe/preset: 1-4 (or raw scene id 21-24, 41, 42); "
                         "comma-separated list sends several in order, e.g. 42,24")
    args = ap.parse_args()
    asyncio.run(amain(args.cmd, args.value))


if __name__ == "__main__":
    main()
