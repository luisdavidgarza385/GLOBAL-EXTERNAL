//
//  GELic.m
//  Global External - módulo de licencias (implementación)
//
//  Compilar junto a GELic.h dentro del target de tu app (o dentro de tu
//  propio dylib). No depende de nada externo: Foundation + UIKit.
//
//  Qué resuelve:
//   · La key maestra entra SIEMPRE y es permanente (no vence, no se banea).
//   · Si una key venció, sale "Licencia expirada" y NO te deja en bucle:
//     puedes borrar la licencia y meter otra en el mismo momento.
//   · Si la key está atada a otro dispositivo, lo dice claro.
//   · Si no hay servidor configurado, todo se valida en local
//     (GELicKeys.plist dentro del bundle).
//   · No hay dos pantallas peleándose: este módulo es la ÚNICA puerta.
//

#import "SHLic.h"

// ---------------------------------------------------------------------------
// Ajustes
// ---------------------------------------------------------------------------

static NSString *const kGELicUDKey      = @"GELic.license.key";
static NSString *const kGELicUDDate     = @"GELic.license.date";
static NSString *const kGELicKeysPlist  = @"GELicKeys";

// La key maestra. Cámbiala por la tuya si quieres.
static NSString *const kGELicMasterKey  = @"GLOBAL-EXTERNAL-6RGTS-GTA";

@implementation GELicResult
+ (instancetype)result:(GELicStatus)status message:(NSString *)message expires:(NSDate *)expires {
    GELicResult *r = [GELicResult new];
    r.status    = status;
    r.valid     = (status == GELicStatusValid);
    r.message   = message ?: @"";
    r.expiresAt = expires;
    return r;
}
- (NSString *)description {
    return [NSString stringWithFormat:@"<GELicResult status=%ld valid=%d msg=%@>",
            (long)self.status, self.valid, self.message];
}
@end

// ---------------------------------------------------------------------------
// Configuración
// ---------------------------------------------------------------------------

@interface GELicConfig ()
@property (nonatomic, copy, readwrite) NSString *appName;
@property (nonatomic, copy, readwrite) NSString *masterKey;
@property (nonatomic, copy, readwrite) NSString *serverURL;
@property (nonatomic, copy, readwrite) NSString *discord;
@property (nonatomic, copy, readwrite) NSString *whatsapp;
@property (nonatomic, copy, readwrite) NSString *ownerID;
@end

@implementation GELicConfig
+ (instancetype)shared {
    static GELicConfig *s;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        s = [GELicConfig new];
        s.appName   = @"Global External";
        s.masterKey = kGELicMasterKey;
        // Vacío = 100% offline. Si algún día montas tu API, ponla aquí:
        // s.serverURL = @"https://tu-api.com/licencias/check";
        s.serverURL = @"";
        s.discord   = @"https://discord.gg/WRhZvHGV3R";
        s.whatsapp  = @"https://wa.me/50232509982";
        s.ownerID   = @"GLOBAL-EXTERNAL";
    });
    return s;
}
@end

// ---------------------------------------------------------------------------
// Almacén local (key guardada + HWID)
// ---------------------------------------------------------------------------

@interface GELicStore ()
@property (nonatomic, copy, readwrite) NSString *hwid;
@property (nonatomic, copy, readwrite) NSString *savedKey;
@property (nonatomic, strong, readwrite) NSDate *savedAt;
@end

@implementation GELicStore

+ (instancetype)shared {
    static GELicStore *s;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ s = [GELicStore new]; });
    return s;
}

- (instancetype)init {
    if ((self = [super init])) {
        // HWID estable por instalación (no cambia al reiniciar la app).
        NSString *vid = nil;
        if ([[UIDevice currentDevice] respondsToSelector:@selector(identifierForVendor)]) {
            vid = [[[UIDevice currentDevice] identifierForVendor] UUIDString];
        }
        if (vid.length == 0) {
            vid = [[NSUUID UUID] UUIDString];
        }
        _hwid = [vid copy];

        NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
        _savedKey = [[ud stringForKey:kGELicUDKey] copy];
        _savedAt  = [ud objectForKey:kGELicUDDate];
    }
    return self;
}

- (void)saveKey:(NSString *)key {
    NSString *clean = [self sanitize:key];
    if (clean.length == 0) return;
    _savedKey = [clean copy];
    _savedAt  = [NSDate date];
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    [ud setObject:clean    forKey:kGELicUDKey];
    [ud setObject:_savedAt forKey:kGELicUDDate];
    [ud synchronize];
}

- (void)clearKey {
    _savedKey = nil;
    _savedAt  = nil;
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    [ud removeObjectForKey:kGELicUDKey];
    [ud removeObjectForKey:kGELicUDDate];
    [ud synchronize];
}

- (NSString *)sanitize:(NSString *)key {
    if (![key isKindOfClass:[NSString class]]) return @"";
    NSString *s = [key stringByTrimmingCharactersInSet:
                   [NSCharacterSet whitespaceAndNewlineCharacterSet]];
    // Quitamos espacios raros y pasamos todo a mayúsculas: así da igual
    // si el usuario escribe "GLOBAL-EXTERNAL-6rgts-gta" o con un espacio delante.
    s = [s stringByReplacingOccurrencesOfString:@"\u00A0" withString:@""];
    s = [s stringByReplacingOccurrencesOfString:@" " withString:@""];
    return [s uppercaseString];
}

@end

// ---------------------------------------------------------------------------
// Validador
// ---------------------------------------------------------------------------

@implementation GELicValidator

+ (GELicResult *)validateKey:(NSString *)key {
    NSString *k = [[GELicStore shared] sanitize:key];

    if (k.length == 0) {
        return [GELicResult result:GELicStatusNone
                           message:@"Escribe tu licencia."
                           expires:nil];
    }

    // 1) Key maestra: entra siempre, es permanente y no se consulta al servidor.
    NSString *master = [GELicConfig shared].masterKey;
    if (master.length && [k isEqualToString:[[GELicStore shared] sanitize:master]]) {
        return [GELicResult result:GELicStatusValid
                           message:@"Licencia permanente activada."
                           expires:nil];
    }

    // 2) Lista local de keys (GELicKeys.plist en el bundle).
    NSDictionary *table = [self localKeys];
    id entry = table[k];
    if (entry) {
        return [self evaluate:entry forKey:k];
    }

    // 3) Servidor (sólo si está configurado).
    NSString *url = [GELicConfig shared].serverURL;
    if (url.length > 0) {
        GELicResult *remote = [self validateRemote:k url:url];
        if (remote) return remote;
        return [GELicResult result:GELicStatusOffline
                           message:@"No hay conexión con el servidor de licencias. Revisa tu internet."
                           expires:nil];
    }

    // 4) Nada: la key no existe.
    return [GELicResult result:GELicStatusInvalid
                       message:@"Licencia no válida. Revisa que la copiaste completa."
                       expires:nil];
}

+ (GELicResult *)validateSavedKey {
    NSString *saved = [GELicStore shared].savedKey;
    if (saved.length == 0) {
        return [GELicResult result:GELicStatusNone message:@"" expires:nil];
    }
    return [self validateKey:saved];
}

// -- helpers ---------------------------------------------------------------

+ (NSDictionary *)localKeys {
    static NSDictionary *table;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSURL *u = [[NSBundle mainBundle] URLForResource:kGELicKeysPlist
                                           withExtension:@"plist"];
        if (!u) {
            NSDictionary *d = [[NSBundle mainBundle]
                               objectForInfoDictionaryKey:kGELicKeysPlist];
            table = [d isKindOfClass:[NSDictionary class]] ? d : @{};
        } else {
            NSDictionary *d = [NSDictionary dictionaryWithContentsOfURL:u];
            table = d ?: @{};
        }
    });
    return table;
}

// entry puede ser:
//   "permanente"  /  "permanent"  /  "never"   -> no vence
//   "2027-12-31"  /  "2027-12-31 23:59"        -> vence ese día
//   diccionario { "expira": "...", "hwid": "...", "baneada": true }
+ (GELicResult *)evaluate:(id)entry forKey:(NSString *)key {
    NSString *expira = nil;
    NSString *hwid   = nil;
    BOOL banned = NO;

    if ([entry isKindOfClass:[NSString class]]) {
        expira = entry;
    } else if ([entry isKindOfClass:[NSDictionary class]]) {
        expira = entry[@"expira"] ?: entry[@"expires"] ?: entry[@"expiration"];
        hwid   = entry[@"hwid"]   ?: entry[@"dispositivo"];
        banned = [entry[@"baneada"] boolValue] || [entry[@"banned"] boolValue];
    }

    if (banned) {
        return [GELicResult result:GELicStatusBanned
                           message:@"Licencia bloqueada. Contacta con soporte."
                           expires:nil];
    }

    NSString *e = [[expira description] lowercaseString];
    BOOL permanent = (e.length == 0 ||
                      [e isEqualToString:@"permanente"] ||
                      [e isEqualToString:@"permanente "] ||
                      [e isEqualToString:@"permanente"] ||
                      [e isEqualToString:@"permanent"] ||
                      [e isEqualToString:@"never"]);

    if (!permanent) {
        NSDate *date = [self parseDate:expira];
        if (!date) {
            // Formato raro: no lo damos por vencido, lo damos por permanente
            // pero sin fecha (mejor entrar que quedarse fuera por un typo).
            return [GELicResult result:GELicStatusValid
                               message:@"Licencia activada."
                               expires:nil];
        }
        if ([date timeIntervalSinceNow] <= 0) {
            return [GELicResult result:GELicStatusExpired
                               message:[NSString stringWithFormat:
                                        @"Licencia expirada el %@.\nBorra la licencia y pon otra.",
                                        [self formatDate:date]]
                               expires:date];
        }
        // Aviso si le queda poco.
        NSTimeInterval left = [date timeIntervalSinceNow];
        if (left < 86400 * 3) {
            return [GELicResult result:GELicStatusValid
                               message:[NSString stringWithFormat:
                                        @"Licencia válida hasta %@ (te quedan %d días).",
                                        [self formatDate:date],
                                        (int)(left / 86400)]
                               expires:date];
        }
        return [GELicResult result:GELicStatusValid
                           message:[NSString stringWithFormat:@"Licencia válida hasta %@.",
                                    [self formatDate:date]]
                           expires:date];
    }

    if (hwid.length && ![hwid isEqualToString:[GELicStore shared].hwid]) {
        return [GELicResult result:GELicStatusOtherDevice
                           message:@"Esta licencia está activada en otro dispositivo."
                           expires:nil];
    }

    return [GELicResult result:GELicStatusValid
                       message:@"Licencia permanente activada."
                       expires:nil];
}

+ (NSDate *)parseDate:(id)value {
    if ([value isKindOfClass:[NSDate class]]) return value;
    if (![value isKindOfClass:[NSString class]]) return nil;
    NSString *s = [(NSString *)value stringByTrimmingCharactersInSet:
                   [NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (s.length == 0) return nil;
    NSArray *formats = @[@"yyyy-MM-dd HH:mm:ss", @"yyyy-MM-dd'T'HH:mm:ss",
                         @"yyyy-MM-dd HH:mm", @"yyyy-MM-dd"];
    NSDateFormatter *df = [NSDateFormatter new];
    df.locale = [[NSLocale alloc] initWithLocaleIdentifier:@"en_US_POSIX"];
    df.timeZone = [NSTimeZone timeZoneWithName:@"UTC"];
    for (NSString *f in formats) {
        df.dateFormat = f;
        NSDate *d = [df dateFromString:s];
        if (d) return d;
    }
    // También aceptamos epoch (segundos) por si el JSON trae número.
    if ([value respondsToSelector:@selector(doubleValue)]) {
        double t = [value doubleValue];
        if (t > 1000000000) return [NSDate dateWithTimeIntervalSince1970:t];
    }
    return nil;
}

+ (NSString *)formatDate:(NSDate *)date {
    NSDateFormatter *df = [NSDateFormatter new];
    df.locale = [[NSLocale alloc] initWithLocaleIdentifier:@"es_ES"];
    df.dateFormat = @"dd/MM/yyyy";
    return [df stringFromDate:date];
}

// Validación remota: espera JSON { "ok": true, "expira": "2027-01-01", "mensaje": "..." }
+ (GELicResult *)validateRemote:(NSString *)key url:(NSString *)urlString {
    NSURL *url = [NSURL URLWithString:urlString];
    if (!url) return nil;

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = @"POST";
    req.timeoutInterval = 12.0;
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    NSDictionary *body = @{ @"key": key, @"hwid": [GELicStore shared].hwid };
    req.HTTPBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];

    __block NSData *data = nil;
    __block NSError *err = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    NSURLSessionDataTask *t =
        [[NSURLSession sharedSession] dataTaskWithRequest:req
                                        completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
        data = d; err = e;
        dispatch_semaphore_signal(sem);
    }];
    [t resume];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(15 * NSEC_PER_SEC)));

    if (err || !data) return nil;

    NSDictionary *json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    if (![json isKindOfClass:[NSDictionary class]]) return nil;

    BOOL ok = [json[@"ok"] boolValue] || [json[@"valid"] boolValue];
    NSString *msg = json[@"mensaje"] ?: json[@"message"] ?: @"";
    NSString *estado = [json[@"estado"] ?: json[@"status"] ?: @"" lowercaseString];

    if ([estado isEqualToString:@"banned"] || [estado isEqualToString:@"baneada"]) {
        return [GELicResult result:GELicStatusBanned
                           message:msg.length ? msg : @"Licencia bloqueada."
                           expires:nil];
    }
    if ([estado isEqualToString:@"expired"] || [estado isEqualToString:@"expirada"]) {
        return [GELicResult result:GELicStatusExpired
                           message:msg.length ? msg : @"Licencia expirada."
                           expires:[self parseDate:json[@"expira"]]];
    }

    if (ok) {
        NSDate *exp = [self parseDate:json[@"expira"] ?: json[@"expires"]];
        if (exp && [exp timeIntervalSinceNow] <= 0) {
            return [GELicResult result:GELicStatusExpired
                               message:@"Licencia expirada."
                               expires:exp];
        }
        return [GELicResult result:GELicStatusValid
                           message:msg.length ? msg : @"Licencia activada."
                           expires:exp];
    }

    return [GELicResult result:GELicStatusInvalid
                       message:msg.length ? msg : @"Licencia no válida."
                       expires:nil];
}

@end

// ---------------------------------------------------------------------------
// Puerta (pantalla de activación)
// ---------------------------------------------------------------------------

@interface GELicGate () <UITextFieldDelegate>
@property (nonatomic, strong) UIWindow *window;
@property (nonatomic, strong) UITextField *field;
@property (nonatomic, strong) UILabel *status;
@property (nonatomic, strong) UIButton *activate;
@property (nonatomic, strong) UIButton *wipe;
@property (nonatomic, strong) UIActivityIndicatorView *spin;
@end

@implementation GELicGate

+ (instancetype)shared {
    static GELicGate *s;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ s = [GELicGate new]; });
    return s;
}

- (void)start {
    dispatch_async(dispatch_get_main_queue(), ^{
        GELicResult *r = [GELicValidator validateSavedKey];
        if (r.valid) {
            if (self.onSuccess) self.onSuccess();
            return;
        }
        [self present];
    });
}

- (BOOL)isLicensed {
    return [GELicValidator validateSavedKey].valid;
}

- (void)present {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIViewController *root = [self topController];
        if (!root) return;

        UIViewController *vc = [UIViewController new];
        vc.view.backgroundColor = [UIColor colorWithRed:0.05 green:0.05 blue:0.07 alpha:1];

        CGFloat w = vc.view.bounds.size.width;

        UILabel *title = [self label:@"Global External"
                                size:26
                              weight:UIFontWeightHeavy
                               color:[UIColor whiteColor]];
        title.textAlignment = NSTextAlignmentCenter;
        title.frame = CGRectMake(0, 120, w, 34);
        [vc.view addSubview:title];

        UILabel *sub = [self label:@"Activa tu licencia"
                              size:14
                            weight:UIFontWeightMedium
                             color:[UIColor colorWithWhite:1 alpha:0.55]];
        sub.textAlignment = NSTextAlignmentCenter;
        sub.frame = CGRectMake(0, 158, w, 20);
        [vc.view addSubview:sub];

        _field = [[UITextField alloc] initWithFrame:CGRectMake(28, 220, w - 56, 52)];
        _field.backgroundColor = [UIColor colorWithWhite:1 alpha:0.08];
        _field.layer.cornerRadius = 12;
        _field.layer.borderWidth = 1;
        _field.layer.borderColor = [UIColor colorWithWhite:1 alpha:0.12].CGColor;
        _field.textColor = [UIColor whiteColor];
        _field.tintColor = [UIColor whiteColor];
        _field.font = [UIFont monospacedSystemFontOfSize:15 weight:UIFontWeightSemibold];
        _field.autocapitalizationType = UITextAutocapitalizationTypeAllCharacters;
        _field.autocorrectionType = UITextAutocorrectionTypeNo;
        _field.spellCheckingType = UITextSpellCheckingTypeNo;
        _field.returnKeyType = UIReturnKeyGo;
        _field.delegate = self;
        _field.attributedPlaceholder =
            [[NSAttributedString alloc] initWithString:@"STAR-XXXX-XXXX-XXXX"
                                            attributes:@{NSForegroundColorAttributeName:
                                                             [UIColor colorWithWhite:1 alpha:0.3]}];
        UIView *pad = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 16, 52)];
        _field.leftView = pad;
        _field.leftViewMode = UITextFieldViewModeAlways;
        [vc.view addSubview:_field];

        // Si ya había una key guardada (aunque esté vencida) la mostramos
        // seleccionada: así se ve cuál es y se puede borrar de un toque.
        NSString *saved = [GELicStore shared].savedKey;
        if (saved.length) {
            _field.text = saved;
            [_field becomeFirstResponder];
            _field.selectedTextRange =
                [_field textRangeFromPosition:_field.beginningOfDocument
                                   toPosition:_field.endOfDocument];
        }

        _activate = [UIButton buttonWithType:UIButtonTypeSystem];
        _activate.frame = CGRectMake(28, 288, w - 56, 52);
        _activate.backgroundColor = [UIColor whiteColor];
        _activate.layer.cornerRadius = 12;
        [_activate setTitle:@"ACTIVAR" forState:UIControlStateNormal];
        [_activate setTitleColor:[UIColor blackColor] forState:UIControlStateNormal];
        _activate.titleLabel.font = [UIFont systemFontOfSize:16 weight:UIFontWeightBold];
        [_activate addTarget:self action:@selector(activateTapped)
            forControlEvents:UIControlEventTouchUpInside];
        [vc.view addSubview:_activate];

        _wipe = [UIButton buttonWithType:UIButtonTypeSystem];
        _wipe.frame = CGRectMake(28, 352, w - 56, 44);
        [_wipe setTitle:@"Borrar licencia y poner otra" forState:UIControlStateNormal];
        [_wipe setTitleColor:[UIColor colorWithWhite:1 alpha:0.55] forState:UIControlStateNormal];
        _wipe.titleLabel.font = [UIFont systemFontOfSize:13 weight:UIFontWeightMedium];
        [_wipe addTarget:self action:@selector(wipeTapped)
        forControlEvents:UIControlEventTouchUpInside];
        [vc.view addSubview:_wipe];

        _status = [self label:@"" size:13 weight:UIFontWeightMedium
                        color:[UIColor colorWithWhite:1 alpha:0.6]];
        _status.numberOfLines = 0;
        _status.textAlignment = NSTextAlignmentCenter;
        _status.frame = CGRectMake(28, 404, w - 56, 70);
        [vc.view addSubview:_status];

        _spin = [[UIActivityIndicatorView alloc]
                 initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
        _spin.color = [UIColor whiteColor];
        _spin.center = CGPointMake(w / 2, 500);
        [vc.view addSubview:_spin];

        _window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
        _window.windowLevel = UIWindowLevelAlert + 1;
        _window.rootViewController = vc;
        [_window makeKeyAndVisible];

        [_field addTarget:self action:@selector(textChanged)
         forControlEvents:UIControlEventEditingChanged];
    });
}

- (void)dismiss {
    dispatch_async(dispatch_get_main_queue(), ^{
        [self.window setHidden:YES];
        self.window = nil;
        if (self.onSuccess) self.onSuccess();
    });
}

- (void)textChanged {
    _status.text = @"";
}

- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    [self activateTapped];
    return YES;
}

- (void)activateTapped {
    [self.field resignFirstResponder];
    NSString *key = self.field.text;

    if ([[[GELicStore shared] sanitize:key] length] == 0) {
        [self setStatus:@"Escribe tu licencia." color:[UIColor systemOrangeColor]];
        return;
    }

    self.activate.enabled = NO;
    self.activate.alpha = 0.5;
    [self.spin startAnimating];
    [self setStatus:@"Comprobando..." color:[UIColor colorWithWhite:1 alpha:0.6]];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        GELicResult *r = [GELicValidator validateKey:key];
        dispatch_async(dispatch_get_main_queue(), ^{
            [self.spin stopAnimating];
            self.activate.enabled = YES;
            self.activate.alpha = 1.0;

            if (r.valid) {
                [[GELicStore shared] saveKey:key];
                [self setStatus:r.message color:[UIColor systemGreenColor]];
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.6 * NSEC_PER_SEC)),
                               dispatch_get_main_queue(), ^{
                    [self dismiss];
                });
                return;
            }

            // Mensajes claros, sin rollos:
            switch (r.status) {
                case GELicStatusExpired: {
                    // Guardamos igualmente para que se vea cuál venció y
                    // pueda borrarla; NO bloqueamos el campo.
                    [[GELicStore shared] saveKey:key];
                    [self setStatus:r.message color:[UIColor systemOrangeColor]];
                    [self.wipe setTitle:@"Borrar esta licencia vencida"
                               forState:UIControlStateNormal];
                    break;
                }
                case GELicStatusBanned:
                    [self setStatus:r.message color:[UIColor systemRedColor]];
                    break;
                case GELicStatusOtherDevice:
                    [self setStatus:r.message color:[UIColor systemRedColor]];
                    break;
                case GELicStatusOffline:
                    [self setStatus:r.message color:[UIColor systemOrangeColor]];
                    break;
                default:
                    [self setStatus:(r.message.length ? r.message : @"Licencia no válida.")
                              color:[UIColor systemRedColor]];
                    break;
            }
        });
    });
}

- (void)wipeTapped {
    [[GELicStore shared] clearKey];
    self.field.text = @"";
    [self.wipe setTitle:@"Borrar licencia y poner otra" forState:UIControlStateNormal];
    [self setStatus:@"Licencia borrada. Escribe la nueva y pulsa ACTIVAR."
              color:[UIColor colorWithWhite:1 alpha:0.7]];
    [self.field becomeFirstResponder];
}

// -- UI helpers ------------------------------------------------------------

- (void)setStatus:(NSString *)text color:(UIColor *)color {
    self.status.textColor = color;
    self.status.text = text ?: @"";
}

- (UILabel *)label:(NSString *)text size:(CGFloat)size
            weight:(UIFontWeight)weight color:(UIColor *)color {
    UILabel *l = [UILabel new];
    l.text = text;
    l.font = [UIFont systemFontOfSize:size weight:weight];
    l.textColor = color;
    return l;
}

- (UIViewController *)topController {
    UIWindow *key = nil;
    if (@available(iOS 13.0, *)) {
        for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
            if (![scene isKindOfClass:[UIWindowScene class]]) continue;
            for (UIWindow *w in ((UIWindowScene *)scene).windows) {
                if (w.isKeyWindow) { key = w; break; }
            }
            if (key) break;
        }
    }
    if (!key) key = [UIApplication sharedApplication].keyWindow;
    UIViewController *vc = key.rootViewController;
    while (vc.presentedViewController) vc = vc.presentedViewController;
    return vc;
}

@end

// ---------------------------------------------------------------------------

BOOL GELicIsActive(void) {
    return [[GELicGate shared] isLicensed];
}
