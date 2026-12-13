# Gundam-lightkit-with-PC
Extend the controlabily of the lightkit 

## Compatibility

This script only works with the KOSMOS H1001 Strike Freedom kit. Other kits are not supported.

The credentials in `kosmos_keys.json` (`localKey`, `devId`, `uuid`) are specific to that one
device, so the script cannot be pointed at a different light kit.

## Prerequisites

- A PC with a **Bluetooth Low Energy** adapter (desktops without Bluetooth will not work at all).
- **Windows 10 or 11** with the built-in Bluetooth stack (the script uses `bleak` on top of it).
- **Python 3.10 or newer**.
## Prerequisites

- A PC with **Bluetooth Low Energy** (a desktop without Bluetooth will not work).
- **Windows 10 or 11**, and **Python 3.10 or newer**.
- Install two packages:

  ```
  pip install bleak pycryptodome
  ```

- `kosmos_keys.json` has to sit next to `kosmos_direct.py`.

## How to use

Just run the script with a command:

```
python kosmos_direct.py on
python kosmos_direct.py off
python kosmos_direct.py yushe 4
python kosmos_direct.py yushe 42,24
```

`yushe 1` to `yushe 4` are the four presets on the panel, `yushe 41` is preset off and
`yushe 42` is preset on. You can put several in one go with a comma, so `42,24` turns the
kit on and then jumps to preset 4.

One thing to remember: the kit only talks to one device at a time. If your phone is still
connected to it, turn the phone's Bluetooth off first, otherwise the script cannot find it.

