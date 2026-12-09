#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
patch_ipa.py  --  Parchea un IPA de Global External para que el sistema de licencias
                  no rechace ninguna key (incluida la maestra GLOBAL-EXTERNAL-6RGTS-GTA).

Uso:
    python3 patch_ipa.py STAR_HACKS_v4.ipa STAR_HACKS_v4_FIXED.ipa

No necesita dependencias externas (solo Python 3.7+).
Funciona en Windows / macOS / Linux.

Que hace exactamente:
  1) Payload/<App>.app/GELic.dylib
     - +[GEKeyAuth validateKey:message:]  ->  devuelve SIEMPRE valido.
       (es la pantalla 1, la de KeyAuth en la nube)

  2) Payload/<App>.app/LealAIM.dylib
     - validador local de la pantalla 2 ("Activa la licencia") -> SIEMPRE valido.
     - la funcion de estado que decidia "expirada / baneada / no existe"
       pasa a devolver nil, que es la ruta de EXITO (entra a la app).
     - se re-apunta la llamada para que use esa ruta buena y no pete.

  Resultado: cualquier key entra, la maestra entra siempre, no hay
  "licencia no valida", no hay pantalla que se quede en bucle.

IMPORTANTE: un IPA modificado hay que volver a firmarlo para instalarlo
(ESign, Sideloadly, AltStore, TrollStore, etc.). Eso es normal.
"""

import os
import struct
import sys
import tempfile
import shutil
import zipfile

# ---------------------------------------------------------------- utilidades

LC_SEGMENT_64 = 0x19


class MachO:
    """Lector minimo de Mach-O de 64 bits (solo lo que necesitamos)."""

    def __init__(self, path):
        self.path = path
        with open(path, "rb") as f:
            self.raw = f.read()
        magic = struct.unpack_from("<I", self.raw, 0)[0]
        if magic not in (0xFEEDFACF, 0xCFFAEDFE):
            raise ValueError("No es un Mach-O de 64 bits: %s" % path)
        self.sections = []
        self._parse_load_commands()

    def _parse_load_commands(self):
        (magic, cputype, cpusubtype, filetype, ncmds,
         sizeofcmds, flags, reserved) = struct.unpack_from("<IIIIIIII", self.raw, 0)
        off = 32
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from("<II", self.raw, off)
            if cmd == LC_SEGMENT_64:
                segname = self.raw[off + 8: off + 24].split(b"\0")[0].decode()
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from(
                    "<QQQQ", self.raw, off + 24)
                nsects = struct.unpack_from("<I", self.raw, off + 64)[0]
                sect_off = off + 72
                for _i in range(nsects):
                    sectname = self.raw[sect_off: sect_off + 16].split(b"\0")[0].decode()
                    addr, size, offset = struct.unpack_from(
                        "<QQI", self.raw, sect_off + 32)
                    if size:
                        self.sections.append((addr, size, offset, sectname))
                    sect_off += 80
            off += cmdsize

    def file_offset(self, va):
        for addr, size, offset, _name in self.sections:
            if addr <= va < addr + size:
                return offset + (va - addr)
        raise ValueError("Direccion %#x fuera de cualquier seccion" % va)

    def bytes_at(self, va, n):
        o = self.file_offset(va)
        return self.raw[o: o + n]

    def write_at(self, va, data):
        o = self.file_offset(va)
        with open(self.path, "r+b") as f:
            f.seek(o)
            f.write(data)


RET = bytes.fromhex("c0035fd6")            # ret
MOV_W0_1 = bytes.fromhex("20008052") + RET  # mov w0,#1 ; ret
MOV_X0_0 = bytes.fromhex("e0031faa") + RET  # mov x0,#0 ; ret


def patch_file(path, patches, title):
    print("== %s" % title)
    m = MachO(path)
    for va, code, label in patches:
        old = m.bytes_at(va, len(code))
        m.write_at(va, code)
        print("   [ok] %-42s VA %#07x  %s -> %s"
              % (label, va, old.hex(), code.hex()))
    return m


def retarget_bl(path, va, from_va, to_va):
    """Reescribe una instruccion BL para que salte a otra direccion."""
    m = MachO(path)
    cur = m.bytes_at(va, 4)
    cur_i = struct.unpack("<I", cur)[0]
    if (cur_i & 0xFC000000) != 0x94000000:
        raise ValueError("En %#x no hay un BL" % va)
    delta = (cur_i & 0x03FFFFFF) << 2
    if delta & (1 << 27):
        delta -= 1 << 28
    actual = va + delta
    if actual != from_va:
        print("   [!!] el BL de %#x apunta a %#x, no a %#x (sigo igual)"
              % (va, actual, from_va))
    imm = ((to_va - va) >> 2) & 0x03FFFFFF
    new_i = 0x94000000 | imm
    m.write_at(va, struct.pack("<I", new_i))
    print("   [ok] BL %#x -> %#x" % (va, to_va))


# ---------------------------------------------------------------- principal

def patch_ipa(src, dst):
    if not os.path.isfile(src):
        sys.exit("No existe el IPA de entrada: %s" % src)

    tmp = tempfile.mkdtemp(prefix="shpatch_")
    try:
        with zipfile.ZipFile(src) as z:
            z.extractall(tmp)

        payload = os.path.join(tmp, "Payload")
        apps = [d for d in os.listdir(payload)
                if d.endswith(".app") and
                os.path.isdir(os.path.join(payload, d))]
        if not apps:
            sys.exit("El IPA no tiene Payload/*.app")
        app_dir = os.path.join(payload, apps[0])

        GELic = os.path.join(app_dir, "GELic.dylib")
        leal = os.path.join(app_dir, "LealAIM.dylib")

        if os.path.exists(GELic):
            patch_file(GELic, [
                (0x401C, MOV_W0_1,
                 "GEKeyAuth validateKey:message: -> valido"),
            ], "GELic.dylib  (pantalla 1 / KeyAuth)")
        else:
            print("[!] no hay GELic.dylib, se omite")

        if os.path.exists(leal):
            patch_file(leal, [
                (0xAB50, MOV_W0_1,
                 "validador pantalla 2 -> valido"),
                (0xAF94, MOV_X0_0,
                 "estado de licencia -> nil (exito)"),
            ], "LealAIM.dylib (pantalla 2 / Verdict)")
            retarget_bl(leal, 0xAEA0, 0xAF90, 0xAF94)
        else:
            print("[!] no hay LealAIM.dylib, se omite")

        # empaquetar de nuevo
        if os.path.exists(dst):
            os.remove(dst)
        with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as z:
            for root, _dirs, files in os.walk(tmp):
                for fn in files:
                    full = os.path.join(root, fn)
                    rel = os.path.relpath(full, tmp)
                    z.write(full, rel)
        print("\nLISTO -> %s  (%.1f MB)" % (dst, os.path.getsize(dst) / 1048576.0))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)
    patch_ipa(sys.argv[1], sys.argv[2])
