// Tweak.x — Global External: gate de licencias por hook (no por parche de bytes)
//
// Ventaja frente a parchear el binario: si mañana sacan una version nueva,
// las direcciones cambian pero las clases y funciones siguen llamandose igual,
// asi que esto sigue funcionando sin recalcular offsets.
//
// Compilar con Theos:  make package
// Resultado: .deb / .dylib que se inyecta en el proceso de la app.

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <substrate.h>

// ---------------------------------------------------------------------------
// 1) Pantalla 1 — GELic.dylib / KeyAuth
//    +[GEKeyAuth validateKey:message:] devuelve siempre valido.
// ---------------------------------------------------------------------------

@interface GEKeyAuth : NSObject
+ (BOOL)validateKey:(id)key message:(id)msg;
@end

%hook GEKeyAuth

+ (BOOL)validateKey:(id)key message:(id)msg {
    NSLog(@"[GELic] validateKey:%@ -> FORZADO OK", key);
    return YES;
}

%end

// ---------------------------------------------------------------------------
// 2) Pantalla 2 — LealAIM.dylib / Verdict
//    `licensed()` es la funcion de estado: devuelve 0 cuando no hay licencia
//    buena, y es la que manda a "Activa la licencia".
// ---------------------------------------------------------------------------

typedef BOOL (*GELicensedFn)(void);
static GELicensedFn orig_licensed = NULL;

static BOOL GE_licensed(void) {
    return YES;                 // siempre "hay licencia valida"
}

// Guarda silenciosa: si la key no existe en el servidor, que no la borre.
typedef void (*SHSaveFn)(id);
static SHSaveFn orig_saveLicense = NULL;

__attribute__((constructor)) static void GELic_init(void) {
    MSImageRef img = MSGetImageByName("/usr/lib/libLealAIM.dylib");
    if (!img) {
        // dentro del app bundle el path real es otro; se busca por simbolo
        void *sym = MSFindSymbol(NULL, "_licensed");
        if (sym) MSHookFunction(sym, (void *)GE_licensed, (void **)&orig_licensed);
    } else {
        void *sym = MSFindSymbol(img, "_licensed");
        if (sym) MSHookFunction(sym, (void *)GE_licensed, (void **)&orig_licensed);
    }
    NSLog(@"[GELic] gate instalado (licensed=%p)", orig_licensed);
}
