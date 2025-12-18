import sys
import frida
import os
import subprocess
import zipfile
import tempfile
import shutil
import lief
import argparse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

def detect_os(script: frida.core.Script) -> str:
    plat = script.exports_sync.platform()
    if plat == "linux":
        return "android"
    elif plat == "darwin":
        return "ios"
    else:
        raise Exception("Unsupported platform", plat)

def pull_so_from_module_path(module_path: str, output_path: str):
    if "!" not in module_path:
        # The .so is not in an .apk
        subprocess.check_call(["adb", "pull", module_path, output_path])
        return

    # Pull .apk, extract .so
    apk_path, so_rel_path = module_path.split("!", 1)
    so_rel_path = so_rel_path.lstrip("/")

    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    tmpdir = tempfile.mkdtemp()
    try:
        local_apk = os.path.join(tmpdir, "base.apk")
        subprocess.check_call(["adb", "pull", apk_path, local_apk])

        with zipfile.ZipFile(local_apk, "r") as z:
            with z.open(so_rel_path) as src, open(output_path, "wb") as dst:
                dst.write(src.read())
    finally:
        shutil.rmtree(tmpdir)

def dump_sections(script: frida.core.Script, module_name: str, out_dir: str):
    if os.path.exists(out_dir):
        shutil.rmtree(out_dir)
    os.makedirs(out_dir)

    sections = script.exports_sync.getmodulesections(module_name)

    for i, section in enumerate(sections):
        name = section.get("name", "")
        addr = section.get("address")
        size = section.get("size")

        if not name or addr == "0x0" or size == 0:
            print("[-] skipping section", section)
            continue

        path = os.path.join(out_dir, name)

        data = script.exports_sync.dumpsection(addr, size)
        if not data:
            continue

        with open(path, "wb") as f:
            f.write(data)

        print(f"[+] dumped section {name} -> {path} ({len(data)} bytes)")

def rebuild_module(module_path: str, output_path: str, sections_dir: str):
    elf = lief.parse(module_path)
    if elf is None:
        raise RuntimeError("Failed to parse ELF")

    elf_sections = {s.name: s for s in elf.sections}

    for fname in os.listdir(sections_dir):
        path = os.path.join(sections_dir, fname)
        if not os.path.isfile(path):
            continue

        name = fname

        if name not in elf_sections:
            print(f"[!] section not found in ELF: {name}")
            continue

        sec = elf_sections[name]
        with open(path, "rb") as f:
            sec.content = list(f.read())

        print(f"[+] replaced section {name} ({sec.size} bytes)")

    elf.write(output_path)
    print(f"[+] rebuilt ELF written to {output_path}")

def parse_args():
    p = argparse.ArgumentParser(description="Dump module sections via Frida and optionally rebuild ELF using LIEF")
    p.add_argument("module", help="Module name, e.g. libart.so")
    p.add_argument("--no-rebuild", action="store_true", help="Only dump sections; do not pull/rebuild the ELF")
    p.add_argument("--sections-dir", default=os.path.join(BASE_DIR, "sections"), help="Output directory for dumped sections")
    return p.parse_args()

if __name__ == "__main__":
    args = parse_args()

    module_name = args.module
    should_rebuild_module = not args.no_rebuild
    sections_dir = os.path.abspath(args.sections_dir)

    device: frida.core.Device = frida.get_usb_device()
    pid = device.get_frontmost_application().pid
    session: frida.core.Session = device.attach(pid)
    script = session.create_script(open(os.path.join(BASE_DIR, "agent.js"), "r", encoding="utf-8").read())
    script.load()

    device_platform = detect_os(script)

    module_info = script.exports_sync.findmodulebyname(module_name)
    if module_info is None:
        raise Exception("Module not found " + module_name)

    print(f"[+] found module {module_info['name']} @{module_info['base']}, in memory size {module_info['size']}")

    dump_sections(script, module_name, sections_dir)

    if should_rebuild_module:
        if device_platform == "android":
            pulled_so_path = os.path.join(BASE_DIR, module_name)
            rebuilt_so_path = os.path.join(BASE_DIR, module_name + ".rebuilt.so")

            pull_so_from_module_path(module_info["path"], pulled_so_path)
            rebuild_module(pulled_so_path, rebuilt_so_path, sections_dir)
        else:
            print("[!] rebuilding module is only available on android")

    print("[+] completed")