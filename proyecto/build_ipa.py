#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
build_ipa.py — reempaqueta una carpeta Payload en un .ipa listo para firmar.

Sirve para el ciclo de trabajo normal cuando programas encima de la app:

  1. Descomprimes el IPA original          ->  Payload/3106.app/
  2. Cambias lo que quieras (dylibs, plists, imágenes, el binario...)
  3. Empaquetas con este script             ->  NUEVO.ipa
  4. Lo firmas con ESign / Sideloadly / AltStore

Uso:
    python3 build_ipa.py Payload/ salida.ipa
    python3 build_ipa.py Payload/ salida.ipa --dylib SHLic.dylib --dylib LealAIM.dylib

Con --dylib copia esos archivos dentro de <App>.app (útil para reemplazar por
una versión compilada tuya). Recuerda que en iOS sin jailbreak el binario
principal tiene que tener el LC_LOAD_DYLIB del dylib: ESign lo hace solo si
marcas la inyección, o con insert_dylib / Azule.
"""

import os
import sys
import zipfile


def main():
    args = sys.argv[1:]
    dylibs = []
    clean = []
    it = iter(args)
    for a in it:
        if a == "--dylib":
            val = next(it, None)
            if not val:
                sys.exit("Falta la ruta despues de --dylib")
            dylibs.append(val)
        else:
            clean.append(a)

    if len(clean) < 2:
        print(__doc__)
        sys.exit(1)

    payload, out = clean[0], clean[1]
    apps = []
    if os.path.isdir(os.path.join(payload, "Payload")):
        base = os.path.join(payload, "Payload")
    else:
        base = payload
    base = os.path.normpath(base)
    for d in os.listdir(base):
        if d.endswith(".app"):
            apps.append(os.path.join(base, d))
    if not apps:
        sys.exit("No encuentro ninguna *.app dentro de %s" % base)
    app = apps[0]
    print("App: %s" % app)

    for dy in dylibs:
        if not os.path.isfile(dy):
            sys.exit("No existe el dylib: %s" % dy)
        dst = os.path.join(app, os.path.basename(dy))
        with open(dy, "rb") as f, open(dst, "wb") as g:
            g.write(f.read())
        os.chmod(dst, 0o755)
        print("  [dylib] %s -> %s" % (os.path.basename(dy), dst))

    # el binario principal tiene que ser ejecutable
    plist = os.path.join(app, "Info.plist")
    exe = None
    try:
        import plistlib
        with open(plist, "rb") as f:
            exe = plistlib.load(f).get("CFBundleExecutable")
    except Exception:
        pass
    if exe:
        p = os.path.join(app, exe)
        if os.path.exists(p):
            os.chmod(p, 0o755)
            print("  [bin] %s (%.1f MB)" % (exe, os.path.getsize(p) / 1048576.0))

    if os.path.exists(out):
        os.remove(out)
    n = 0
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for root, _dirs, files in os.walk(base):
            for fn in files:
                full = os.path.join(root, fn)
                z.write(full, os.path.relpath(full, os.path.dirname(base)))
                n += 1
    print("\nLISTO -> %s  (%d archivos, %.1f MB)"
          % (out, n, os.path.getsize(out) / 1048576.0))
    print("Ahora fírmalo con tu certificado (ESign / Sideloadly / AltStore).")


if __name__ == "__main__":
    main()
