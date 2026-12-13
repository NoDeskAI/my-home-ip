#!/usr/bin/env python3
"""
Generate multi-resolution Windows AppIcon.ico and amd64 COFF .syso resource objects
(containing RT_ICON, RT_GROUP_ICON, RT_VERSION VS_VERSION_INFO, and High-DPI RT_MANIFEST)
without requiring mingw windres on macOS/Linux build hosts.
"""

import argparse
import os
import struct


def build_manifest_xml(version_4: str) -> bytes:
    xml = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="{version_4}" processorArchitecture="amd64" name="MyHomeIP.Desktop" type="win32"/>
  <description>MyHomeIP Residential Proxy &amp; Split-Tunnel Router</description>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2,PerMonitor</dpiAwareness>
    </windowsSettings>
  </application>
</assembly>
"""
    return xml.encode("utf-8")


def align4(buf: bytearray) -> None:
    rem = len(buf) % 4
    if rem:
        buf.extend(b"\x00" * (4 - rem))


def align8(buf: bytearray) -> None:
    rem = len(buf) % 8
    if rem:
        buf.extend(b"\x00" * (8 - rem))


def build_vs_node(
    key: str,
    value: bytes,
    w_value_len: int,
    w_type: int,
    children: list[bytes],
) -> bytes:
    buf = bytearray()
    buf.extend(struct.pack("<HHH", 0, w_value_len, w_type))
    buf.extend((key + "\x00").encode("utf-16-le"))
    align4(buf)
    if value:
        buf.extend(value)
    for child in children:
        align4(buf)
        buf.extend(child)
    struct.pack_into("<H", buf, 0, len(buf))
    return bytes(buf)


def build_version_info(
    version_str: str,
    file_desc: str,
    internal_name: str,
    original_filename: str,
) -> bytes:
    parts = [int(x) for x in version_str.strip().lstrip("v").split(".")[:3]]
    while len(parts) < 3:
        parts.append(0)
    maj, min_v, pat = parts[0], parts[1], parts[2]
    ver4 = f"{maj}.{min_v}.{pat}.0"

    fixed_info = struct.pack(
        "<13I",
        0xFEEF04BD,  # dwSignature
        0x00010000,  # dwStrucVersion
        (maj << 16) | (min_v & 0xFFFF),  # dwFileVersionMS
        (pat << 16) | 0,  # dwFileVersionLS
        (maj << 16) | (min_v & 0xFFFF),  # dwProductVersionMS
        (pat << 16) | 0,  # dwProductVersionLS
        0x0000003F,  # dwFileFlagsMask
        0x00000000,  # dwFileFlags
        0x00040004,  # dwFileOS = VOS_NT_WINDOWS32
        0x00000001,  # dwFileType = VFT_APP
        0x00000000,  # dwFileSubtype
        0x00000000,  # dwFileDateMS
        0x00000000,  # dwFileDateLS
    )

    kv_pairs = [
        ("CompanyName", "MyHomeIP Project"),
        ("FileDescription", file_desc),
        ("FileVersion", ver4),
        ("InternalName", internal_name),
        ("LegalCopyright", "Copyright (c) 2026 MyHomeIP Project"),
        ("OriginalFilename", original_filename),
        ("ProductName", "MyHomeIP Desktop"),
        ("ProductVersion", ver4),
    ]
    str_nodes: list[bytes] = []
    for k, v in kv_pairs:
        val_utf16 = (v + "\x00").encode("utf-16-le")
        str_nodes.append(build_vs_node(k, val_utf16, len(v) + 1, 1, []))

    str_table = build_vs_node("040904B0", b"", 0, 1, str_nodes)
    str_file_info = build_vs_node("StringFileInfo", b"", 0, 1, [str_table])

    trans_val = struct.pack("<HH", 0x0409, 0x04B0)
    var_node = build_vs_node("Translation", trans_val, len(trans_val), 0, [])
    var_file_info = build_vs_node("VarFileInfo", b"", 0, 1, [var_node])

    return build_vs_node(
        "VS_VERSION_INFO",
        fixed_info,
        len(fixed_info),
        0,
        [str_file_info, var_file_info],
    )


def build_ico(frames: list[tuple[int, bytes]]) -> bytes:
    out = bytearray()
    out.extend(struct.pack("<HHH", 0, 1, len(frames)))
    data_offset = 6 + 16 * len(frames)
    for px, png in frames:
        w = 0 if px >= 256 else px
        h = 0 if px >= 256 else px
        out.extend(struct.pack("<BBBBHHII", w, h, 0, 0, 1, 32, len(png), data_offset))
        data_offset += len(png)
    for _, png in frames:
        out.extend(png)
    return bytes(out)


def build_grp_icon_dir(frames: list[tuple[int, bytes]]) -> bytes:
    out = bytearray()
    out.extend(struct.pack("<HHH", 0, 1, len(frames)))
    for idx, (px, png) in enumerate(frames, start=1):
        w = 0 if px >= 256 else px
        h = 0 if px >= 256 else px
        out.extend(struct.pack("<BBBBHHIH", w, h, 0, 0, 1, 32, len(png), idx))
    return bytes(out)


def build_coff_syso(resources: list[tuple[int, int, int, bytes]]) -> bytes:
    resources = sorted(resources, key=lambda x: (x[0], x[1], x[2]))

    by_type: dict[int, dict[int, list[tuple[int, bytes]]]] = {}
    for tid, nid, lid, payload in resources:
        by_type.setdefault(tid, {}).setdefault(nid, []).append((lid, payload))

    dir_buf = bytearray()

    def alloc_dir(num_entries: int) -> int:
        off = len(dir_buf)
        dir_buf.extend(struct.pack("<IIHHHH", 0, 0, 0, 0, 0, num_entries))
        dir_buf.extend(b"\x00" * (8 * num_entries))
        return off

    def set_dir_entry(dir_off: int, idx: int, ident: int, target_off: int, is_subdir: bool) -> None:
        pos = dir_off + 16 + idx * 8
        off_val = (target_off | 0x80000000) if is_subdir else target_off
        struct.pack_into("<II", dir_buf, pos, ident, off_val)

    root_off = alloc_dir(len(by_type))
    type_fixups: list[tuple[int, int, dict[int, list[tuple[int, bytes]]]]] = []
    for t_idx, (tid, names_map) in enumerate(by_type.items()):
        t_dir_off = alloc_dir(len(names_map))
        set_dir_entry(root_off, t_idx, tid, t_dir_off, True)
        type_fixups.append((t_dir_off, tid, names_map))

    lang_leaves: list[tuple[int, int, int, bytes]] = []
    for t_dir_off, _, names_map in type_fixups:
        for n_idx, (nid, langs) in enumerate(names_map.items()):
            n_dir_off = alloc_dir(len(langs))
            set_dir_entry(t_dir_off, n_idx, nid, n_dir_off, True)
            for l_idx, (lid, payload) in enumerate(langs):
                lang_leaves.append((n_dir_off, l_idx, lid, payload))

    align8(dir_buf)
    data_entries_start = len(dir_buf)
    dir_buf.extend(b"\x00" * (16 * len(lang_leaves)))

    relocs: list[int] = []
    for leaf_idx, (n_dir_off, l_idx, lid, payload) in enumerate(lang_leaves):
        align8(dir_buf)
        payload_off = len(dir_buf)
        dir_buf.extend(payload)

        entry_off = data_entries_start + leaf_idx * 16
        set_dir_entry(n_dir_off, l_idx, lid, entry_off, False)
        struct.pack_into("<IIII", dir_buf, entry_off, payload_off, len(payload), 0, 0)
        relocs.append(entry_off)

    align8(dir_buf)
    rsrc_data = bytes(dir_buf)

    IMAGE_FILE_MACHINE_AMD64 = 0x8664
    IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040
    IMAGE_SCN_MEM_READ = 0x40000000
    IMAGE_REL_AMD64_ADDR32NB = 0x0003
    IMAGE_SYM_CLASS_STATIC = 3

    raw_data_ptr = 20 + 40
    reloc_ptr = raw_data_ptr + len(rsrc_data)
    symtab_ptr = reloc_ptr + 10 * len(relocs)

    coff = bytearray()
    coff.extend(
        struct.pack(
            "<HHIIIHH",
            IMAGE_FILE_MACHINE_AMD64,
            1,
            0,
            symtab_ptr,
            1,
            0,
            0,
        )
    )
    coff.extend(
        struct.pack(
            "<8sIIIIIIHHI",
            b".rsrc\x00\x00\x00",
            0,
            0,
            len(rsrc_data),
            raw_data_ptr,
            reloc_ptr,
            0,
            len(relocs),
            0,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        )
    )
    coff.extend(rsrc_data)
    for r_vaddr in relocs:
        coff.extend(struct.pack("<IIH", r_vaddr, 0, IMAGE_REL_AMD64_ADDR32NB))

    coff.extend(
        struct.pack(
            "<8sIhHBB",
            b".rsrc\x00\x00\x00",
            0,
            1,
            0,
            IMAGE_SYM_CLASS_STATIC,
            0,
        )
    )
    coff.extend(struct.pack("<I", 4))
    return bytes(coff)


def write_target_syso(
    syso_path: str,
    base_items: list[tuple[int, int, int, bytes]],
    version_str: str,
    file_desc: str,
    internal_name: str,
    original_filename: str,
) -> None:
    RT_VERSION = 16
    LANG_EN_US = 0x0409
    ver_blob = build_version_info(version_str, file_desc, internal_name, original_filename)
    items = list(base_items) + [(RT_VERSION, 1, LANG_EN_US, ver_blob)]
    syso_bytes = build_coff_syso(items)
    os.makedirs(os.path.dirname(os.path.abspath(syso_path)), exist_ok=True)
    with open(syso_path, "wb") as f:
        f.write(syso_bytes)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--png-dir", required=True)
    parser.add_argument("--ico", required=True)
    parser.add_argument("--version", default="2.3.10")
    parser.add_argument("--tray-syso", default="")
    parser.add_argument("--daemon-syso", default="")
    parser.add_argument("--setup-syso", default="")
    parser.add_argument("--syso", action="append", default=[])
    args = parser.parse_args()

    parts = [int(x) for x in args.version.strip().lstrip("v").split(".")[:3]]
    while len(parts) < 3:
        parts.append(0)
    ver4 = f"{parts[0]}.{parts[1]}.{parts[2]}.0"

    sizes = [256, 64, 48, 32, 16]
    frames: list[tuple[int, bytes]] = []
    for px in sizes:
        p = os.path.join(args.png_dir, f"icon_{px}.png")
        with open(p, "rb") as f:
            frames.append((px, f.read()))

    ico_bytes = build_ico(frames)
    os.makedirs(os.path.dirname(os.path.abspath(args.ico)), exist_ok=True)
    with open(args.ico, "wb") as f:
        f.write(ico_bytes)

    RT_ICON = 3
    RT_GROUP_ICON = 14
    RT_MANIFEST = 24
    LANG_EN_US = 0x0409

    base_items: list[tuple[int, int, int, bytes]] = []
    for idx, (_, png) in enumerate(frames, start=1):
        base_items.append((RT_ICON, idx, LANG_EN_US, png))
    base_items.append((RT_GROUP_ICON, 1, LANG_EN_US, build_grp_icon_dir(frames)))
    base_items.append((RT_MANIFEST, 1, LANG_EN_US, build_manifest_xml(ver4)))

    if args.tray_syso:
        write_target_syso(
            args.tray_syso,
            base_items,
            args.version,
            "MyHomeIP Desktop UI & System Tray",
            "MyHomeIP",
            "MyHomeIP.exe",
        )
    if args.daemon_syso:
        write_target_syso(
            args.daemon_syso,
            base_items,
            args.version,
            "MyHomeIP Local Routing Service",
            "myhomeipd",
            "myhomeipd.exe",
        )
    if args.setup_syso:
        write_target_syso(
            args.setup_syso,
            base_items,
            args.version,
            "MyHomeIP Desktop Installer",
            "MyHomeIP-Setup",
            "MyHomeIP-Setup.exe",
        )
    for extra_path in args.syso:
        write_target_syso(
            extra_path,
            base_items,
            args.version,
            "MyHomeIP Desktop Application",
            "MyHomeIP",
            "MyHomeIP.exe",
        )


if __name__ == "__main__":
    main()
