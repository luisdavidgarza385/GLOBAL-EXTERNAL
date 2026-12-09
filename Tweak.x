// Tweak.x — Global External: gate de licencias por hook (no por parche de bytes)
//
// Compilar con Theos:  make package
// Resultado: .deb / .dylib que se inyecta en el proceso de la app.

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <substrate.h>

@interface GEKeyAuth : NSObject
+ (BOOL)validateKey:(id)key message:(id)msg;
@end

%hook GEKeyAuth

+ (BOOL)validateKey:(id)key message:(id)msg {
    NSLog(@"[GELic] validateKey:%@ -> OK", key);
    return YES;
}

%end

typedef BOOL (*GELicensedFn)(void);
static GELicensedFn orig_licensed = NULL;

static BOOL GE_licensed(void) {
    return YES;
}

__attribute__((constructor)) static void GELic_init(void) {
    MSImageRef img = MSGetImageByName("/usr/lib/libLealAIM.dylib");
    if (!img) {
        void *sym = MSFindSymbol(NULL, "_licensed");
        if (sym) MSHookFunction(sym, (void *)GE_licensed, (void **)&orig_licensed);
    } else {
        void *sym = MSFindSymbol(img, "_licensed");
        if (sym) MSHookFunction(sym, (void *)GE_licensed, (void **)&orig_licensed);
    }
    NSLog(@"[GELic] gate instalado");
}
