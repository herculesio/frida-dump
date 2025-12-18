# frida-dump
Dump module sections with Frida and rebuild a patched `.so`

## Requirements
- Python 3.9+
- `adb` in PATH
- `pip install frida lief`
- Frida server/gadget running on the device
- Target app running in the foreground (the script attaches to the frontmost app)

## Usage

Dump sections and rebuild (default):
```bash
python dump.py libfoo.so
```

Dump sections only:
```bash
python dump.py libfoo.so --no-rebuild
```

## Output
- `./sections/` contains one file per dumped section
- `./libfoo.so.rebuilt.so` is the rebuilt library (Android only)

## IDA
- `ida_script.py` is an example script showing how to manually import dumped sections into an IDA database.

## Notes
- Rebuild = patching section contents into the extracted on-disk `.so` (meant for static analysis, not guaranteed runnable).
- This project is a work in progress. It comes with no guarantees (correctness, completeness, or usability) and may break depending on the target app, OS version, or Frida/LIEF versions. Use at your own risk.

## Resources
- [frida_dump](https://github.com/lasting-yang/frida_dump)
- [LIEF](https://github.com/lief-project/LIEF)
- [FRIDA](https://github.com/frida)