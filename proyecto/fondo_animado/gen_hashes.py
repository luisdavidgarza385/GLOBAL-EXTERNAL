import sys
import os
import struct
import hashlib
import plistlib
import secrets


def extract_text_sha256(macho_bytes: bytes) -> bytes:
    magic, = struct.unpack_from("<I", macho_bytes, 0)
    if magic != 0xFEEDFACF:
        raise ValueError(f"Expected MH_MAGIC_64, got 0x{magic:x}")
    ncmds, = struct.unpack_from("<I", macho_bytes, 16)
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", macho_bytes, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            nsects, = struct.unpack_from("<I", macho_bytes, off + 64)
            sec_off = off + 72
            for _ in range(nsects):
                sectname = macho_bytes[sec_off : sec_off + 16].split(b"\x00", 1)[0]
                segname = macho_bytes[sec_off + 16 : sec_off + 32].split(b"\x00", 1)[0]
                _addr, size, fileoff = struct.unpack_from("<QQI", macho_bytes, sec_off + 32)
                if segname == b"__TEXT" and sectname == b"__text":
                    return hashlib.sha256(macho_bytes[fileoff : fileoff + size]).digest()
                sec_off += 80
        off += cmdsize
    raise RuntimeError("__TEXT,__text section not found")


def fmt_c_array(name: str, digest: bytes, mask: int) -> str:
    vals = ", ".join(f"0x{(b ^ mask):02x}" for b in digest)
    return f"static const uint8_t {name}[32] = {{ {vals} }};"


def main():
    app_dir = sys.argv[1]
    out_header = sys.argv[2]

    with open(os.path.join(app_dir, "SHLic.dylib"), "rb") as f:
        shlic_sha = extract_text_sha256(f.read())
    with open(os.path.join(app_dir, "LealAIM.dylib"), "rb") as f:
        leal_sha = extract_text_sha256(f.read())

    with open(os.path.join(app_dir, "Info.plist"), "rb") as f:
        plist = plistlib.load(f)

    owner = str(plist.get("SHKeyAuthOwnerID", ""))
    url = str(plist.get("SHKeyAuthURL", "")).lower()
    name = str(plist.get("CFBundleDisplayName", ""))
    wa = str(plist.get("SHWhatsApp", ""))
    dc = str(plist.get("SHDiscord", ""))
    combined = f"{owner}|{url}|{name}|{wa}|{dc}".encode("utf-8")
    plist_sha = hashlib.sha256(combined).digest()

    mask = secrets.randbelow(200) + 29
    lines = [
        "#pragma once",
        "#define SH_HAVE_GEN_HASHES 1",
        f"#define SH_XOR_MASK 0x{mask:02x}",
        fmt_c_array("SH_SHLIC_SHA_XOR", shlic_sha, mask),
        fmt_c_array("SH_LEAL_SHA_XOR", leal_sha, mask),
        fmt_c_array("SH_PLIST_SHA_XOR", plist_sha, mask),
        "",
    ]
    with open(out_header, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print(f"Generated {out_header} with mask=0x{mask:02x}")


if __name__ == "__main__":
    main()
