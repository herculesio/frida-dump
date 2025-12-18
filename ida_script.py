import os
import ida_segment
import ida_bytes

SECTIONS_DIRECTORY = r"C:\PATH\TO\SECTIONS"

def import_section(section_name: str):
    seg = ida_segment.get_segm_by_name(section_name)
    if not seg:
        print(f"[-] segment not found in IDA: {section_name}")
        return

    fpath = os.path.join(SECTIONS_DIRECTORY, section_name)

    if not os.path.isfile(fpath):
        print(f"[-] section file not found: {fpath}")
        return

    data = open(fpath, "rb").read()
    seg_size = seg.end_ea - seg.start_ea
    n = min(len(data), seg_size)

    ida_bytes.patch_bytes(seg.start_ea, data[:n])    
    print(f"[+] imported {n} bytes into {section_name} @ {hex(seg.start_ea)}")


# Example: import_section(".text")