#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
keygen.py -- Generador de licencias para Global External

Uso rápido:
    python3 keygen.py 20                 # 20 licencias permanentes
    python3 keygen.py 10 --dias 30       # 10 licencias de 30 días
    python3 keygen.py 5  --dias 365 --prefijo STAR
    python3 keygen.py --maestra          # recuerda cuál es la key maestra

Genera dos archivos en la carpeta actual:
    licencias.txt        -> lista para vender / repartir
    GELicKeys.plist      -> tabla que lee la app (métela en el bundle)
    GELicKeys.json       -> lo mismo en JSON, por si usas un backend

Formato de las keys:  PREFIJO-XXXX-XXXX-XXXX
"""

import argparse
import json
import plistlib
import secrets
import string
import sys
from datetime import datetime, timedelta, timezone

ALFABETO = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"   # sin I, O, 0, 1 (se confunden)


def bloque(n=4):
    return "".join(secrets.choice(ALFABETO) for _ in range(n))


def nueva_key(prefijo="STAR"):
    return "%s-%s-%s-%s" % (prefijo.upper(), bloque(), bloque(), bloque())


def fecha(dias):
    if dias is None or dias <= 0:
        return "permanente"
    d = datetime.now(timezone.utc) + timedelta(days=dias)
    return d.strftime("%Y-%m-%d")


def main():
    ap = argparse.ArgumentParser(description="Generador de licencias Global External")
    ap.add_argument("cantidad", nargs="?", type=int, default=10,
                    help="cuántas licencias generar (por defecto 10)")
    ap.add_argument("--dias", type=int, default=0,
                    help="días de validez; 0 o vacío = permanente")
    ap.add_argument("--prefijo", default="STAR", help="prefijo (por defecto STAR)")
    ap.add_argument("--maestra", action="store_true",
                    help="solo muestra la key maestra y sale")
    args = ap.parse_args()

    if args.maestra:
        print("Key maestra permanente: GLOBAL-EXTERNAL-6RGTS-GTA")
        print("Entra siempre, en cualquier dispositivo, sin conexión.")
        return

    expira = fecha(args.dias)
    keys = []
    vistos = set()
    while len(keys) < args.cantidad:
        k = nueva_key(args.prefijo)
        if k in vistos:
            continue
        vistos.add(k)
        keys.append(k)

    tabla = {k: expira for k in keys}

    with open("licencias.txt", "w", encoding="utf-8") as f:
        f.write("# Global External - licencias generadas %s\n" %
                datetime.now().strftime("%Y-%m-%d %H:%M"))
        f.write("# Validez: %s\n\n" % expira)
        for k in keys:
            f.write(k + "\n")

    with open("GELicKeys.plist", "wb") as f:
        plistlib.dump(tabla, f, fmt=plistlib.FMT_XML)

    with open("GELicKeys.json", "w", encoding="utf-8") as f:
        json.dump(tabla, f, indent=2, ensure_ascii=False)

    print("Generadas %d licencias (%s)" % (len(keys), expira))
    print("  licencias.txt")
    print("  GELicKeys.plist   <- esta va dentro del bundle de la app")
    print("  GELicKeys.json")
    print()
    for k in keys[:5]:
        print("  " + k)
    if len(keys) > 5:
        print("  ... (%d más)" % (len(keys) - 5))


if __name__ == "__main__":
    sys.exit(main())
