# Mapa de los dos gates (para seguir programando)

App: `Payload/3106.app/`
Binario principal: `3106` (Mach-O arm64, 16.1 MB)
Dylibs de licencia: `GELic.dylib` (147 KB), `LealAIM.dylib` (548 KB)

---

## Gate 1 — GELic.dylib (pantalla 1, "Escribe tu licencia")

Clase: `GELicenseVC`, método de entrada del botón: `-[GELicenseVC activateTapped]`
Servidor: KeyAuth (nube). Guarda la key en `NSUserDefaults` con la clave `SHR_LICENSE_KEY`.

Validador: `+[GEKeyAuth validateKey:message:]`

| offset (file offset en el dylib) | original | parche |
|---|---|---|
| `0x401C` | `mov w0, #0` | `mov w0, #1` |

Con `w0 = 1` la función devuelve "válido" sin llegar a la petición de red.
La `GELicenseVC` también tiene `-beginSilentCheck:` que se dispara al arrancar;
al devolver siempre válido, la pantalla ni aparece.

---

## Gate 2 — LealAIM.dylib (pantalla 2, "Activa la licencia" / Verdict)

Sistema "Verdict": valida contra Firebase y contra `%s/licenses/%@.json?auth=%@`.

Símbolos relevantes (C, exportados):
`_licensed`, `_fetchLicense`, `_saveLicense`, `_clearLicense`, `_dropLicense`,
`_recheckLicense`, `_licenseURL`, `_armLicenseWatch`, `_hostVerdictContainer`

Categorías ObjC: `UIViewController(VerdictPress)` (`vDown:`, `vUp:`)
Strings de estado: "Licencia expirada", "Licencia baneada", "Licencia en otro
dispositivo", "La licencia ya no existe en el servidor.", "Licencia reseteada",
"Activa la licencia", "No se pudo guardar en Verdict".

| offset | original | parche | efecto |
|---|---|---|---|
| `0xAB50` | validador local | `mov w0,#1` | acepta cualquier formato de key (tu key de 4 trozos) |
| `0xAF94` | estado | `mov x0,#0` | devuelve `nil` = ruta de éxito, no "expirada" |
| `0xAEA0` | `bl 0xaea0+...` (anulado) | re-apuntado a `0xAF90` | el guardado deja de estar muerto |

El "2 trozos" venía de que el validador hacía `componentsSeparatedByString:@"-"`
y exigía exactamente 2 elementos. `GLOBAL-EXTERNAL-6RGTS-GTA` da 4 → rechazo
inmediato, sin consultar al servidor. Ese era el "no válida".

---

## Cómo localizarlos si sacan versión nueva

1. `nm -gU LealAIM.dylib` → buscar `_licensed`.
2. Desensamblar con `otool -tvV LealAIM.dylib > dis.txt` y buscar la función
   que devuelve `w0` justo antes del `ret` (la de estado) y la que hace
   `componentsSeparatedByString:` (la del formato).
3. Comparar el prólogo con el de `analisis/leal_dis.txt` — las funciones
   empiezan igual (`sub sp, sp, #0x...` + `stp` en cadena), así te orientas.
4. Anotar el offset de archivo (no el virtual): `offset = vmaddr - 0x100000000`.

`parche/patch_ipa.py` ya imprime `[!!] el BL de ... apunta a ...` si el
retarget no cuadra: si sale ese aviso, la versión cambió y hay que recalcular
solo ese offset.
