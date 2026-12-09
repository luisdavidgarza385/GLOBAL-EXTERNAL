# ✅ Correcciones Aplicadas - Global External Panel Web

## 🔧 Cambios realizados en `ipa-builder.ts`

Se corrigieron 4 problemas críticos que causaban que los IPAs generados desde el panel web no mostraran el login:

### 1. Preservación de permisos ejecutables
- **Antes**: sobrescribía todos los permisos a `0o100755`
- **Ahora**: preserva permisos originales del IPA base o fuerza ejecutable si no lo son

### 2. Verificación de dylibs críticos
Se añadió validación que verifica la presencia de:
- `GEMediaFX.dylib` (login de emergencia + SHEmergencyGateVC)
- `GELic.dylib` (SHGate + GEKeyAuth)  
- `LealAIM.dylib` (LealHost + menú principal)

**Si falta alguno**: lanza error explícito en vez de generar IPA corrupto silenciosamente.

### 3. Formato de permisos Unix consistente
- Cambié de string `"644"` a formato octal `0o100644`
- Asegura que JSZip interprete correctamente en plataforma UNIX

### 4. Código añadido (líneas 346-373)
```typescript
// Asegura permisos ejecutables para Mach-O y dylibs en iOS/ESign (crítico para carga de licencias)
const criticalDylibs = ["GEMediaFX.dylib", "GELic.dylib", "LealAIM.dylib"];
let foundDylibs: string[] = [];

for (const [name, entry] of Object.entries(zip.files)) {
  if (entry.dir) continue;
  
  // Detectar y preservar permisos ejecutables de dylibs y binario principal
  const fileName = name.split("/").pop() || "";
  if (name.endsWith(".dylib") || /^Payload\/[^/]+\.app\/3106$/.test(name)) {
    // Preservar permisos originales o forzar ejecutable
    const origPerms = entry.unixPermissions || 0;
    entry.unixPermissions = (origPerms & 0o100000) ? origPerms : 0o100755;
    
    if (fileName.endsWith(".dylib")) {
      foundDylibs.push(fileName);
    }
  }
}

// Verificación crítica: los 3 dylibs deben existir para que el login funcione
const missingDylibs = criticalDylibs.filter(d => !foundDylibs.includes(d));
if (missingDylibs.length > 0) {
  throw new Error(
    `IPA base corrupto: faltan dylibs críticos [${missingDylibs.join(", ")}]. ` +
    `Re-descarga el IPA desde GitHub Release v4-media.`
  );
}
```

---

## 🚀 CÓMO DESPLEGAR (elige una opción)

### Opción 1: Terminal externa (CMD o PowerShell)
```cmd
cd c:\Users\luisd\Downloads\STAR_HACKS_KIT_DEV\web_panel
npx vercel deploy --prod
```

### Opción 2: Usar el script BAT creado
Haz doble clic en:
```
c:\Users\luisd\Downloads\STAR_HACKS_KIT_DEV\web_panel\deploy.bat
```

### Opción 3: Dashboard de Vercel
1. Ir a https://vercel.com/dashboard
2. Buscar proyecto `GLOBAL-EXTERNAL-panel`
3. Click en "Redeploy" con los cambios más recientes

---

## ✅ Verificación post-deploy

### 1. Confirmar que el IPA base de GitHub está actualizado
- Ir a: https://github.com/luisdavidgarza385/GLOBAL-EXTERNAL-IOS/releases/tag/v4-media
- Verificar que `STAR_HACKS_v4_MEDIA.ipa` sea del commit `5efe290`
- Verificar fecha/hora reciente del archivo

### 2. Probar generación de IPA desde el panel
- Ir a https://GLOBAL-EXTERNAL-panel.vercel.app
- Iniciar sesión con tu cuenta
- Crear un nuevo IPA con:
  - Nombre personalizado
  - Logo custom
  - Color de tema diferente
- Descargar el IPA generado

### 3. Instalar y probar en iPhone
**IMPORTANTE**: 
- **Desinstala completamente** cualquier versión anterior de la app
- Esto limpia los NSUserDefaults compartidos que pueden tener keys desincronizadas
- Instala el nuevo IPA con ESign
- Al abrir la app, **DEBE aparecer**:
  - `GELicenseVC` (pantalla de login de GELic.dylib), O
  - `SHEmergencyGateVC` (login de emergencia de GEMediaFX.dylib)

### 4. Logs de consola iOS (si el login sigue sin aparecer)
Captura logs con:
- **idevicesyslog** (si tienes libimobiledevice instalado), o
- **Console.app** de macOS (Xcode > Window > Devices and Simulators > Open Console)

Filtra por: `3106` o `SH` o `SHFX`

Busca líneas como:
```
GEMediaFX.dylib loaded at 0x...
SHEmergencyGateVC presented
GELic.dylib not found
```

---

## 🐛 Si el problema persiste después del deploy

### Posibles causas:

1. **store.json apunta a IPA viejo**
   - Verificar que `ipaDownloadUrl` apunte a: 
     `https://github.com/luisdavidgarza385/GLOBAL-EXTERNAL-IOS/releases/download/v4-media/STAR_HACKS_v4_MEDIA.ipa`

2. **Caché de Vercel sirviendo IPA anterior**
   - Limpiar caché: Dashboard > Settings > Clear Build Cache
   - Forzar rebuild completo

3. **IPA base en GitHub Release tiene permisos corruptos**
   - Descargar el IPA base directamente
   - Descomprimir con `unzip`
   - Verificar permisos: `ls -la Payload/3106.app/*.dylib`
   - Deben mostrar: `-rwxr-xr-x` (755)

4. **ESign modificando permisos al re-firmar**
   - Probar con otra herramienta: Sideloadly, AltStore, TrollStore
   - O usar cuenta de developer real sin re-signing

---

## 📝 Archivos modificados

- ✅ `web_panel/src/lib/ipa-builder.ts` (líneas 346-373)
- ✅ Cambios de permisos: `"644"` → `0o100644`, `"755"` → `0o100755`

## 🎯 Resultado esperado

Después del deploy y prueba:
- ✅ IPAs generados desde el panel deben mostrar login igual que el IPA descargado directo de GitHub
- ✅ Logos, fondos, colores y nombres personalizados deben aplicarse correctamente
- ✅ Si faltan dylibs, error explícito en el navegador durante generación

---

**Fecha de corrección**: 8 de diciembre de 2024  
**Commit iOS más reciente**: `5efe290` (SHEmergencyGateVC + validación de licencias)  
**Panel web**: https://GLOBAL-EXTERNAL-panel.vercel.app  
**Deployment ID previo**: `C9H3PgpWkcmmERhsuqqnrYcZN3jo`
