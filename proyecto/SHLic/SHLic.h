//
//  SHLic.h
//  STAR HACKS - módulo de licencias unificado
//
//  Reemplaza el gate viejo (KeyAuth) y unifica el control de acceso.
//  Con esto: la key maestra entra siempre, las keys vencidas avisan
//  "Licencia expirada", y siempre se puede borrar la licencia y poner otra.
//

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

typedef NS_ENUM(NSInteger, SHLicStatus) {
    SHLicStatusNone = 0,      // no hay licencia guardada
    SHLicStatusValid,         // licencia válida
    SHLicStatusInvalid,       // la key no existe / no se reconoce
    SHLicStatusExpired,       // la key existe pero ya venció
    SHLicStatusBanned,        // la key está bloqueada
    SHLicStatusOtherDevice,   // la key está atada a otro dispositivo
    SHLicStatusOffline        // no hay servidor configurado y no está en la lista local
};

@interface SHLicResult : NSObject
@property (nonatomic, assign) SHLicStatus status;
@property (nonatomic, assign) BOOL valid;
@property (nonatomic, copy)   NSString *message;
@property (nonatomic, strong) NSDate   *expiresAt;
+ (instancetype)result:(SHLicStatus)status message:(NSString *)message expires:(NSDate *)expires;
@end

@interface SHLicConfig : NSObject
+ (instancetype)shared;
@property (nonatomic, copy, readonly) NSString *appName;
@property (nonatomic, copy, readonly) NSString *masterKey;   // key maestra permanente
@property (nonatomic, copy, readonly) NSString *serverURL;   // vacío = validación offline
@property (nonatomic, copy, readonly) NSString *discord;
@property (nonatomic, copy, readonly) NSString *whatsapp;
@property (nonatomic, copy, readonly) NSString *ownerID;
@end

@interface SHLicStore : NSObject
+ (instancetype)shared;
@property (nonatomic, copy, readonly) NSString *hwid;
@property (nonatomic, copy, readonly) NSString *savedKey;
@property (nonatomic, copy, readonly) NSDate   *savedAt;
- (void)saveKey:(NSString *)key;
- (void)clearKey;
@end

@interface SHLicValidator : NSObject
// Validación sincrónica (úsala en background).
+ (SHLicResult *)validateKey:(NSString *)key;
// Valida la key guardada ahora mismo.
+ (SHLicResult *)validateSavedKey;
@end

@interface SHLicGate : NSObject
+ (instancetype)shared;
- (void)start;              // arranca el chequeo silencioso (llamarlo al iniciar la app)
- (void)present;            // muestra la pantalla de activación
- (void)dismiss;
- (BOOL)isLicensed;
@property (nonatomic, copy) void (^onSuccess)(void);
@end

// Atajo para el resto del código:
BOOL SHLicIsActive(void);
