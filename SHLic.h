//
//  GELic.h
//  Global External - módulo de licencias unificado
//
//  Reemplaza el gate viejo (KeyAuth) y unifica el control de acceso.
//  Con esto: la key maestra entra siempre, las keys vencidas avisan
//  "Licencia expirada", y siempre se puede borrar la licencia y poner otra.
//

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

typedef NS_ENUM(NSInteger, GELicStatus) {
    GELicStatusNone = 0,      // no hay licencia guardada
    GELicStatusValid,         // licencia válida
    GELicStatusInvalid,       // la key no existe / no se reconoce
    GELicStatusExpired,       // la key existe pero ya venció
    GELicStatusBanned,        // la key está bloqueada
    GELicStatusOtherDevice,   // la key está atada a otro dispositivo
    GELicStatusOffline        // no hay servidor configurado y no está en la lista local
};

@interface GELicResult : NSObject
@property (nonatomic, assign) GELicStatus status;
@property (nonatomic, assign) BOOL valid;
@property (nonatomic, copy)   NSString *message;
@property (nonatomic, strong) NSDate   *expiresAt;
+ (instancetype)result:(GELicStatus)status message:(NSString *)message expires:(NSDate *)expires;
@end

@interface GELicConfig : NSObject
+ (instancetype)shared;
@property (nonatomic, copy, readonly) NSString *appName;
@property (nonatomic, copy, readonly) NSString *masterKey;   // key maestra permanente
@property (nonatomic, copy, readonly) NSString *serverURL;   // vacío = validación offline
@property (nonatomic, copy, readonly) NSString *discord;
@property (nonatomic, copy, readonly) NSString *whatsapp;
@property (nonatomic, copy, readonly) NSString *ownerID;
@end

@interface GELicStore : NSObject
+ (instancetype)shared;
@property (nonatomic, copy, readonly) NSString *hwid;
@property (nonatomic, copy, readonly) NSString *savedKey;
@property (nonatomic, strong, readonly) NSDate   *savedAt;
- (void)saveKey:(NSString *)key;
- (void)clearKey;
@end

@interface GELicValidator : NSObject
// Validación sincrónica (úsala en background).
+ (GELicResult *)validateKey:(NSString *)key;
// Valida la key guardada ahora mismo.
+ (GELicResult *)validateSavedKey;
@end

@interface GELicGate : NSObject
+ (instancetype)shared;
- (void)start;              // arranca el chequeo silencioso (llamarlo al iniciar la app)
- (void)present;            // muestra la pantalla de activación
- (void)dismiss;
- (BOOL)isLicensed;
@property (nonatomic, copy) void (^onSuccess)(void);
@end

// Atajo para el resto del código:
BOOL GELicIsActive(void);
