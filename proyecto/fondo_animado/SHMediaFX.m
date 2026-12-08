#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <ImageIO/ImageIO.h>
#import <AVFoundation/AVFoundation.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <sys/sysctl.h>
#import <stdlib.h>
#import <unistd.h>

#ifndef P_TRACED
#define P_TRACED 0x00000800
#endif

static const void *kSHIsBgImgKey    = &kSHIsBgImgKey;
static const void *kSHGifOverlayKey = &kSHGifOverlayKey;
static const void *kSHFeatureTagKey = &kSHFeatureTagKey;
static const NSInteger kSHLicGifTag      = 3106901;
static const NSInteger kSHAjustesCardTag = 3106902;

static NSString *const kSHAuthLogDefaultsKey     = @"SHFX_AUTH_LOG";
static NSString *const kSHKeyExpiryDefaultsKey   = @"SHFX_KEY_EXPIRY";
static NSString *const kSHKeySubDefaultsKey      = @"SHFX_KEY_SUB";
static NSString *const kSHKeyActAtDefaultsKey    = @"SHFX_KEY_ACT_AT";
static NSString *const kSHRemoteCfgDefaultsKey   = @"SHFX_REMOTE_CFG_CACHE";
static NSString *const kSHKeyMaxDevDefaultsKey   = @"SHFX_KEY_MAXDEV_COUNT";
static NSString *const kSHKeyUsedDevDefaultsKey  = @"SHFX_KEY_USEDDEV_COUNT";
static NSString *const kSHKeySourceDefaultsKey   = @"SHFX_KEY_SOURCE";
static NSString *const kSHPanelKeyCacheKey       = @"SHFX_PANEL_KEY_CACHE";
static NSString *const kSHDefaultPanelURL        = @"https://star-hacks-panel.vercel.app";

static BOOL gSHGateDismissed = NO;
static BOOL gSHGateShowing   = NO;
static BOOL gSHBootReady     = NO;
static __weak UIViewController *gSHLealHost = nil;
static __weak UIViewController *gSHLealVC   = nil;
static __weak UIViewController *gSHLicVC    = nil;
static __weak UIViewController *gSHLealSet  = nil;

static NSString *SHBackgroundMode(void);
static BOOL SHIsFeatureEnabled(NSString *featureId);
static void SHRefreshAllActiveUI(void);
static void SHApplyRemoteFeaturesToLealVC(UIViewController *vc);
static void SHInjectAjustesIntoVC(UIViewController *vc);

// ---------------------------------------------------------------------------
// ESign-Compatible Runtime Protections (no false positives on re-signing)
// ---------------------------------------------------------------------------

static BOOL SHIsDebuggerAttached(void) {
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid() };
    struct kinfo_proc info;
    memset(&info, 0, sizeof(info));
    size_t size = sizeof(info);
    if (sysctl(mib, 4, &info, &size, NULL, 0) == 0) {
        return ((info.kp_proc.p_flag & P_TRACED) != 0);
    }
    return NO;
}

static NSString *SHNormPath(NSString *p) {
    NSString *s = [[p stringByStandardizingPath] lowercaseString];
    if ([s hasPrefix:@"/private/"]) {
        s = [s substringFromIndex:8];
    }
    return s;
}

static BOOL SHHasForbiddenInjectionOrTamper(void) {
    uint32_t count = _dyld_image_count();
    const char *blocked[] = {
        "frida", "cycript", "flexdecrypt", "libflex", "revealserver",
        "sslkillswitch", "objection", "libcycript", "dumpdecrypted",
        "igamegod", "satella", "localiap", "clutch"
    };
    size_t blockedCount = sizeof(blocked) / sizeof(blocked[0]);

    for (uint32_t i = 0; i < count; i++) {
        const char *cname = _dyld_get_image_name(i);
        if (!cname) continue;
        NSString *lower = SHNormPath([NSString stringWithUTF8String:cname]);
        NSString *fname = [lower lastPathComponent];

        for (size_t b = 0; b < blockedCount; b++) {
            if (strstr([fname UTF8String], blocked[b]) != NULL) {
                return YES;
            }
        }
    }

    // Verify required assets exist inside the signed bundle (ESign-safe: allows display name edits)
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *resBase = [[NSBundle mainBundle] bundlePath];
    NSArray<NSString *> *required = @[@"SHLic.dylib", @"LealAIM.dylib", @"SHMediaFX.dylib", @"sh_bg.gif"];
    for (NSString *item in required) {
        if (![fm fileExistsAtPath:[resBase stringByAppendingPathComponent:item]]) {
            return YES;
        }
    }
    return NO;
}

static void SHRunSecurityCheck(void) {
    if (!gSHBootReady) return;
    if (SHIsDebuggerAttached() || SHHasForbiddenInjectionOrTamper()) {
        _exit(0);
    }
}

static void SHStartSecurityWatchdog(void) {
    static dispatch_source_t timer = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        dispatch_queue_t q = dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_LOW, 0);
        timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, q);
        if (timer) {
            dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(12.0 * NSEC_PER_SEC)),
                                      (uint64_t)(12.0 * NSEC_PER_SEC), (uint64_t)(2.0 * NSEC_PER_SEC));
            dispatch_source_set_event_handler(timer, ^{
                SHRunSecurityCheck();
            });
            dispatch_resume(timer);
        }
    });
}

// ---------------------------------------------------------------------------
// GIF Loader (ImageIO -> Frames array + animationImages for rock-solid playback)
// ---------------------------------------------------------------------------

static void SHGetGifFramesAndDuration(NSArray<UIImage *> **outFrames, double *outDuration) {
    static NSArray<UIImage *> *sFrames = nil;
    static double sDuration = 0.88;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSURL *url = [[NSBundle mainBundle] URLForResource:@"sh_bg" withExtension:@"gif"];
        if (!url) return;
        CGImageSourceRef src = CGImageSourceCreateWithURL((__bridge CFURLRef)url, NULL);
        if (!src) return;

        size_t count = CGImageSourceGetCount(src);
        NSMutableArray<UIImage *> *frames = [NSMutableArray arrayWithCapacity:count];
        double totalDuration = 0.0;

        for (size_t i = 0; i < count; i++) {
            CGImageRef cgImg = CGImageSourceCreateImageAtIndex(src, i, NULL);
            if (!cgImg) continue;
            [frames addObject:[UIImage imageWithCGImage:cgImg]];
            CGImageRelease(cgImg);

            double delay = 0.08;
            CFDictionaryRef props = CGImageSourceCopyPropertiesAtIndex(src, i, NULL);
            if (props) {
                CFDictionaryRef gifDict = (CFDictionaryRef)CFDictionaryGetValue(props, kCGImagePropertyGIFDictionary);
                if (gifDict) {
                    CFNumberRef numRef = (CFNumberRef)CFDictionaryGetValue(gifDict, kCGImagePropertyGIFUnclampedDelayTime);
                    NSNumber *num = (__bridge NSNumber *)numRef;
                    if (!num || num.doubleValue <= 0.01) {
                        numRef = (CFNumberRef)CFDictionaryGetValue(gifDict, kCGImagePropertyGIFDelayTime);
                        num = (__bridge NSNumber *)numRef;
                    }
                    if (num && num.doubleValue > 0.01) {
                        delay = num.doubleValue;
                    }
                }
                CFRelease(props);
            }
            totalDuration += delay;
        }
        CFRelease(src);

        if (frames.count > 0) {
            if (totalDuration <= 0.05) totalDuration = frames.count * 0.08;
            sFrames = [frames copy];
            sDuration = totalDuration;
        }
    });
    if (outFrames) *outFrames = sFrames;
    if (outDuration) *outDuration = sDuration;
}

static UIImageView *SHCreateGifView(CGRect frame) {
    UIImageView *iv = [[UIImageView alloc] initWithFrame:frame];
    iv.contentMode = UIViewContentModeScaleAspectFill;
    iv.clipsToBounds = YES;
    iv.userInteractionEnabled = NO;
    iv.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;

    NSArray<UIImage *> *frames = nil;
    double dur = 0.88;
    SHGetGifFramesAndDuration(&frames, &dur);
    if (frames.count > 0) {
        iv.image = frames.firstObject;
        iv.animationImages = frames;
        iv.animationDuration = dur;
        iv.animationRepeatCount = 0;
        [iv startAnimating];
    } else {
        iv.backgroundColor = [UIColor colorWithRed:0.05 green:0.01 blue:0.03 alpha:1.0];
    }
    return iv;
}

static void SHInstallBgGifInView(UIView *rootView, BOOL isLoginScreen) {
    if (!rootView) return;

    rootView.backgroundColor = [UIColor colorWithRed:0.035 green:0.035 blue:0.045 alpha:1.0];

    NSString *bgMode = SHBackgroundMode();
    BOOL gifAllowed = SHIsFeatureEnabled(@"Pink Love GIF") &&
                      (![bgMode isEqualToString:@"obsidian"] && ![bgMode isEqualToString:@"cyber_neon"]);

    // Push any original gradient layers behind the animated GIF and dim them so GIF pops
    for (CALayer *layer in [rootView.layer.sublayers copy]) {
        if ([layer isKindOfClass:[CAGradientLayer class]]) {
            layer.opacity = gifAllowed ? (isLoginScreen ? 0.14f : 0.18f) : 0.35f;
            layer.zPosition = -50.0f;
        }
    }

    UIView *scrollView = nil;
    for (UIView *sub in rootView.subviews) {
        if ([sub isKindOfClass:[UIScrollView class]]) {
            scrollView = sub;
            sub.backgroundColor = [UIColor clearColor];
            for (CALayer *l in sub.layer.sublayers) {
                if ([l isKindOfClass:[CAGradientLayer class]]) {
                    l.opacity = gifAllowed ? 0.12f : 0.30f;
                }
            }
        } else if (sub.tag != kSHLicGifTag) {
            for (CALayer *l in sub.layer.sublayers) {
                if ([l isKindOfClass:[CAGradientLayer class]]) {
                    l.opacity = gifAllowed ? 0.14f : 0.30f;
                }
            }
            if (isLoginScreen &&
                sub.bounds.size.width >= rootView.bounds.size.width * 0.85 &&
                sub.bounds.size.height >= rootView.bounds.size.height * 0.85) {
                sub.alpha = gifAllowed ? 0.15f : 0.45f;
            }
        }
    }

    UIImageView *existing = (UIImageView *)[rootView viewWithTag:kSHLicGifTag];
    if (!gifAllowed) {
        if (existing) {
            [existing stopAnimating];
            existing.hidden = YES;
        }
        return;
    }

    if (!existing) {
        existing = SHCreateGifView(rootView.bounds);
        existing.tag = kSHLicGifTag;
        existing.alpha = isLoginScreen ? 0.90f : 0.85f;
        existing.layer.zPosition = -5.0f;

        // Subtle dark scrim inside the GIF view itself so text stays legible
        UIView *scrim = [[UIView alloc] initWithFrame:existing.bounds];
        scrim.backgroundColor = [UIColor colorWithWhite:0.0 alpha:(isLoginScreen ? 0.24f : 0.34f)];
        scrim.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
        scrim.userInteractionEnabled = NO;
        [existing addSubview:scrim];

        if (scrollView) {
            [rootView insertSubview:existing belowSubview:scrollView];
        } else {
            [rootView insertSubview:existing atIndex:0];
        }
    }
    existing.hidden = NO;
    existing.frame = rootView.bounds;
    if (!existing.isAnimating && existing.animationImages.count > 0) {
        [existing startAnimating];
    }
}

// ---------------------------------------------------------------------------
// Auth / Login Log & License Metadata Helpers
// ---------------------------------------------------------------------------

static NSString *SHActiveLicenseKey(void) {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    NSString *k = [ud stringForKey:@"SHR_LICENSE_KEY"];
    if (k.length == 0) k = [ud stringForKey:@"SHLic.license.key"];
    if (k.length == 0) k = [ud stringForKey:@"verdict.license.key"];
    return k ?: @"";
}

static NSString *SHDeviceHWID(void) {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    NSString *h = [ud stringForKey:@"SHR_HWID"];
    if (h.length == 0 && [[UIDevice currentDevice] respondsToSelector:@selector(identifierForVendor)]) {
        h = [[[UIDevice currentDevice] identifierForVendor] UUIDString];
    }
    return h ?: @"Desconocido";
}

static NSString *SHMaskKey(NSString *k) {
    if (k.length <= 8) return k.length ? k : @"Sin licencia";
    return [NSString stringWithFormat:@"%@••••%@",
            [k substringToIndex:4],
            [k substringFromIndex:k.length - 4]];
}

static void SHRecordAuthEvent(NSString *status, NSString *keyUsed) {
    @synchronized([NSUserDefaults standardUserDefaults]) {
        NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
        NSArray *existing = [ud arrayForKey:kSHAuthLogDefaultsKey];
        NSMutableArray *list = existing ? [existing mutableCopy] : [NSMutableArray array];

        NSDateFormatter *df = [NSDateFormatter new];
        df.locale = [[NSLocale alloc] initWithLocaleIdentifier:@"en_US_POSIX"];
        df.dateFormat = @"dd/MM HH:mm";
        NSString *ts = [df stringFromDate:[NSDate date]];

        NSString *dev = [[UIDevice currentDevice] model] ?: @"iPhone";
        NSString *kStr = SHMaskKey(keyUsed.length ? keyUsed : SHActiveLicenseKey());
        NSString *entry = [NSString stringWithFormat:@"[%@] %@ · %@ · %@", ts, status, kStr, dev];

        // Avoid rapid duplicate log spam of identical event within the same minute
        if (list.count > 0 && [[list firstObject] isEqualToString:entry]) {
            return;
        }
        [list insertObject:entry atIndex:0];
        if (list.count > 6) {
            [list removeObjectsInRange:NSMakeRange(6, list.count - 6)];
        }
        [ud setObject:list forKey:kSHAuthLogDefaultsKey];
        if ([status isEqualToString:@"OK"] && ![ud objectForKey:kSHKeyActAtDefaultsKey]) {
            [ud setDouble:[[NSDate date] timeIntervalSince1970] forKey:kSHKeyActAtDefaultsKey];
        }
        [ud synchronize];
    }
}

static NSString *SHPanelBaseURL(void) {
    NSString *u = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"SHPanelURL"];
    if ([u isKindOfClass:[NSString class]] && [u hasPrefix:@"http"]) {
        while ([u hasSuffix:@"/"]) u = [u substringToIndex:u.length - 1];
        return u;
    }
    return kSHDefaultPanelURL;
}

static NSDictionary *SHBundledBuildConfig(void) {
    static NSDictionary *sBundled = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSURL *u = [[NSBundle mainBundle] URLForResource:@"SHBuildConfig" withExtension:@"json"];
        if (u) {
            NSData *d = [NSData dataWithContentsOfURL:u];
            if (d) {
                id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
                if ([obj isKindOfClass:[NSDictionary class]]) {
                    sBundled = (NSDictionary *)obj;
                }
            }
        }
        if (!sBundled) sBundled = @{};
    });
    return sBundled;
}

static NSString *SHBuildConfigID(void) {
    NSString *cid = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"SHConfigID"];
    if ([cid isKindOfClass:[NSString class]] && cid.length > 0) return cid;
    id b = SHBundledBuildConfig()[@"configId"];
    if ([b isKindOfClass:[NSString class]] && ((NSString *)b).length > 0 && ![b isEqualToString:@"global"]) {
        return (NSString *)b;
    }
    return nil;
}

static NSDictionary *SHLiveConfigDict(void) {
    NSDictionary *cached = [[NSUserDefaults standardUserDefaults] dictionaryForKey:kSHRemoteCfgDefaultsKey];
    if ([cached isKindOfClass:[NSDictionary class]] && cached.count > 0) {
        return cached;
    }
    NSDictionary *bundled = SHBundledBuildConfig();
    if (bundled.count > 0) return bundled;
    return @{};
}

static NSString *SHCfgString(NSString *cfgKey, NSString *plistKey, NSString *fallback) {
    NSDictionary *cfg = SHLiveConfigDict();
    id v = cfg[cfgKey];
    if ([v isKindOfClass:[NSString class]] && ((NSString *)v).length > 0) {
        return (NSString *)v;
    }
    if (plistKey.length > 0) {
        id pv = [[NSBundle mainBundle] objectForInfoDictionaryKey:plistKey];
        if ([pv isKindOfClass:[NSString class]] && ((NSString *)pv).length > 0) {
            return (NSString *)pv;
        }
    }
    return fallback;
}

static NSString *SHAppDisplayName(void) {
    return SHCfgString(@"appName", @"CFBundleDisplayName", @"STAR HACKS");
}

static NSString *SHDeveloperDisplayName(void) {
    return SHCfgString(@"developerName", @"SHDeveloper", @"STAR HACKS DEV");
}

static UIColor *SHColorFromHexString(NSString *hex, UIColor *fallback) {
    if (![hex isKindOfClass:[NSString class]] || hex.length < 6) return fallback;
    NSString *clean = [[hex stringByReplacingOccurrencesOfString:@"#" withString:@""]
                       stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (clean.length != 6) return fallback;
    unsigned int rgb = 0;
    NSScanner *sc = [NSScanner scannerWithString:clean];
    if (![sc scanHexInt:&rgb]) return fallback;
    CGFloat r = ((rgb >> 16) & 0xFF) / 255.0;
    CGFloat g = ((rgb >> 8) & 0xFF) / 255.0;
    CGFloat b = (rgb & 0xFF) / 255.0;
    return [UIColor colorWithRed:r green:g blue:b alpha:1.0];
}

static UIColor *SHLiveAccentColor(void) {
    NSString *hex = SHCfgString(@"accentColor", @"SHAccentColor", @"#FF3B8D");
    return SHColorFromHexString(hex, [UIColor colorWithRed:1.0 green:0.24 blue:0.42 alpha:1.0]);
}

static NSString *SHBackgroundMode(void) {
    return SHCfgString(@"backgroundMode", @"SHBgMode", @"pink_love_gif");
}

static NSString *SHContactType(void) {
    return SHCfgString(@"contactType", @"SHContactType", @"both");
}

static NSSet<NSString *> *SHEnabledFeaturesSetOrNil(void) {
    NSDictionary *cfg = SHLiveConfigDict();
    id feats = cfg[@"features"];
    if ([feats isKindOfClass:[NSArray class]]) {
        NSMutableSet *s = [NSMutableSet set];
        for (id item in (NSArray *)feats) {
            if ([item isKindOfClass:[NSString class]]) [s addObject:(NSString *)item];
        }
        return [s copy];
    }
    NSString *plistFeats = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"SHFeatures"];
    if ([plistFeats isKindOfClass:[NSString class]] && plistFeats.length > 0) {
        NSMutableSet *s = [NSMutableSet set];
        for (NSString *part in [plistFeats componentsSeparatedByString:@","]) {
            NSString *t = [part stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
            if (t.length > 0) [s addObject:t];
        }
        return [s copy];
    }
    return nil;
}

static BOOL SHIsFeatureEnabled(NSString *featureId) {
    NSSet<NSString *> *set = SHEnabledFeaturesSetOrNil();
    if (!set) return YES; // Antes de recibir lista remota, todo habilitado
    return [set containsObject:featureId];
}

static NSString *SHWhatsAppURLString(void) {
    return SHCfgString(@"whatsappUrl", @"SHWhatsApp", @"https://api.whatsapp.com/send?phone=%2B50232509982");
}

static NSString *SHDiscordURLString(void) {
    return SHCfgString(@"discordUrl", @"SHDiscord", @"https://discord.gg/WRhZvHGV3R");
}

static NSString *SHRemainingDaysText(void) {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    NSString *key = SHActiveLicenseKey();
    NSString *sharedKey = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"SHSharedKey"];
    if (key.length > 0 && sharedKey.length > 0 && [[key uppercaseString] isEqualToString:[sharedKey uppercaseString]]) {
        return @"Permanente (Master)";
    }

    double expiryEpoch = [ud doubleForKey:kSHKeyExpiryDefaultsKey];
    if (expiryEpoch > 1000000000.0) {
        NSTimeInterval left = expiryEpoch - [[NSDate date] timeIntervalSince1970];
        if (left <= 0) return @"Expirada";
        int days = (int)(left / 86400.0);
        if (days > 3650) return @"Permanente / Lifetime";
        int hrs = (int)(fmod(left, 86400.0) / 3600.0);
        return [NSString stringWithFormat:@"%d días, %dh", days, hrs];
    }

    NSString *src = [ud stringForKey:kSHKeySourceDefaultsKey];
    if (key.length > 0) {
        return [src isEqualToString:@"Panel"] ? @"Activa (Panel)" : @"Activa (KeyAuth)";
    }
    return @"Sin licencia";
}

static NSString *SHDevicesAllowanceText(void) {
    NSString *key = SHActiveLicenseKey();
    if (key.length == 0) return @"0 / 0";
    NSString *sharedKey = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"SHSharedKey"];
    if (sharedKey.length > 0 && [[key uppercaseString] isEqualToString:[sharedKey uppercaseString]]) {
        return @"1 conectado · Multi-dispositivo";
    }
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    NSInteger maxDev = [ud integerForKey:kSHKeyMaxDevDefaultsKey];
    NSInteger usedDev = [ud integerForKey:kSHKeyUsedDevDefaultsKey];
    if (maxDev > 0) {
        return [NSString stringWithFormat:@"%ld / %ld conectado (Panel HWID)",
                (long)MAX(usedDev, 1), (long)maxDev];
    }
    return @"1 / 1 conectado (HWID Lock)";
}

// ---------------------------------------------------------------------------
// Audio FX + BGM Manager
// ---------------------------------------------------------------------------

@interface SHAudioFX : NSObject
@property (nonatomic, strong) AVAudioPlayer *bgmPlayer;
@property (nonatomic, strong) AVAudioPlayer *sfxPlayer;
@property (nonatomic, assign) CFTimeInterval lastValidAt;
@property (nonatomic, assign) CFTimeInterval lastInvalidAt;
+ (instancetype)shared;
- (void)startBGM;
- (void)playValid;
- (void)playInvalid;
@end

@implementation SHAudioFX

+ (instancetype)shared {
    static SHAudioFX *s;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ s = [SHAudioFX new]; });
    return s;
}

- (void)configureSession {
    AVAudioSession *sess = [AVAudioSession sharedInstance];
    [sess setCategory:AVAudioSessionCategoryPlayback
          withOptions:AVAudioSessionCategoryOptionMixWithOthers
                error:nil];
    [sess setActive:YES error:nil];
}

- (void)startBGM {
    if (!SHIsFeatureEnabled(@"Audio FX")) {
        if (self.bgmPlayer && self.bgmPlayer.isPlaying) {
            [self.bgmPlayer pause];
        }
        return;
    }
    if (self.bgmPlayer) {
        if (!self.bgmPlayer.isPlaying) [self.bgmPlayer play];
        return;
    }
    NSURL *url = [[NSBundle mainBundle] URLForResource:@"sh_bgm" withExtension:@"mp3"];
    if (!url) return;
    [self configureSession];
    AVAudioPlayer *p = [[AVAudioPlayer alloc] initWithContentsOfURL:url error:nil];
    if (!p) return;
    p.numberOfLoops = -1;
    p.volume = 0.55f;
    [p prepareToPlay];
    [p play];
    self.bgmPlayer = p;
}

- (void)playSoundNamed:(NSString *)name {
    if (!SHIsFeatureEnabled(@"Audio FX")) return;
    NSURL *url = [[NSBundle mainBundle] URLForResource:name withExtension:@"wav"];
    if (!url) return;
    [self configureSession];
    AVAudioPlayer *p = [[AVAudioPlayer alloc] initWithContentsOfURL:url error:nil];
    if (!p) return;
    p.volume = 0.95f;
    [p prepareToPlay];
    [p play];
    self.sfxPlayer = p;
}

- (void)playValid {
    CFTimeInterval now = CFAbsoluteTimeGetCurrent();
    if (now - self.lastValidAt < 1.2) return;
    self.lastValidAt = now;
    [self playSoundNamed:@"sh_valid"];
}

- (void)playInvalid {
    CFTimeInterval now = CFAbsoluteTimeGetCurrent();
    if (now - self.lastInvalidAt < 0.6) return;
    self.lastInvalidAt = now;
    [self playSoundNamed:@"sh_invalid"];
}

@end

// ---------------------------------------------------------------------------
// Ajustes (LealSet) UI Card Builder & Action Handler
// ---------------------------------------------------------------------------

@interface SHAjustesActions : NSObject
@property (nonatomic, weak) UIViewController *hostVC;
+ (instancetype)shared;
- (void)tapWhatsApp;
- (void)tapDiscord;
- (void)tapCopyHWID;
- (void)tapResetLicense;
@end

@implementation SHAjustesActions

+ (instancetype)shared {
    static SHAjustesActions *s;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ s = [SHAjustesActions new]; });
    return s;
}

- (void)openURLString:(NSString *)str {
    NSURL *url = [NSURL URLWithString:str];
    if (url) {
        [[UIApplication sharedApplication] openURL:url options:@{} completionHandler:nil];
    }
}

- (void)tapWhatsApp {
    [self openURLString:SHWhatsAppURLString()];
}

- (void)tapDiscord {
    [self openURLString:SHDiscordURLString()];
}

- (void)tapCopyHWID {
    [UIPasteboard generalPasteboard].string = SHDeviceHWID();
    UIViewController *vc = self.hostVC;
    if (vc) {
        UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"HWID Copiado"
                                                                    message:SHDeviceHWID()
                                                             preferredStyle:UIAlertControllerStyleAlert];
        [ac addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
        [vc presentViewController:ac animated:YES completion:nil];
    }
}

- (void)tapResetLicense {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    [ud removeObjectForKey:@"SHR_LICENSE_KEY"];
    [ud removeObjectForKey:@"SHLic.license.key"];
    [ud removeObjectForKey:@"verdict.license.key"];
    [ud removeObjectForKey:kSHKeyExpiryDefaultsKey];
    [ud removeObjectForKey:kSHKeySubDefaultsKey];
    [ud removeObjectForKey:kSHKeyMaxDevDefaultsKey];
    [ud removeObjectForKey:kSHKeyUsedDevDefaultsKey];
    [ud removeObjectForKey:kSHKeySourceDefaultsKey];
    [ud removeObjectForKey:kSHPanelKeyCacheKey];
    [ud synchronize];
    SHRecordAuthEvent(@"LOGOUT", SHActiveLicenseKey());

    UIViewController *vc = self.hostVC;
    if (vc) {
        UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"Licencia cerrada"
                                                                    message:@"Se limpió la licencia guardada. Cierra y vuelve a abrir STAR HACKS para ingresar una nueva key."
                                                             preferredStyle:UIAlertControllerStyleAlert];
        [ac addAction:[UIAlertAction actionWithTitle:@"Cerrar App" style:UIAlertActionStyleDestructive handler:^(__unused UIAlertAction *a) {
            _exit(0);
        }]];
        [ac addAction:[UIAlertAction actionWithTitle:@"Luego" style:UIAlertActionStyleCancel handler:nil]];
        [vc presentViewController:ac animated:YES completion:nil];
    }
}

@end

static UIView *SHMakeKVRow(NSString *left, NSString *right, UIColor *rightColor) {
    UIView *row = [UIView new];
    row.translatesAutoresizingMaskIntoConstraints = NO;

    UILabel *l = [UILabel new];
    l.translatesAutoresizingMaskIntoConstraints = NO;
    l.text = left;
    l.font = [UIFont systemFontOfSize:12 weight:UIFontWeightMedium];
    l.textColor = [UIColor colorWithWhite:0.72 alpha:1.0];

    UILabel *r = [UILabel new];
    r.translatesAutoresizingMaskIntoConstraints = NO;
    r.text = right;
    r.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightSemibold];
    r.textColor = rightColor ?: [UIColor whiteColor];
    r.textAlignment = NSTextAlignmentRight;
    r.numberOfLines = 1;
    r.adjustsFontSizeToFitWidth = YES;
    r.minimumScaleFactor = 0.75;

    [row addSubview:l];
    [row addSubview:r];
    [NSLayoutConstraint activateConstraints:@[
        [row.heightAnchor constraintGreaterThanOrEqualToConstant:22],
        [l.leadingAnchor constraintEqualToAnchor:row.leadingAnchor],
        [l.centerYAnchor constraintEqualToAnchor:row.centerYAnchor],
        [r.trailingAnchor constraintEqualToAnchor:row.trailingAnchor],
        [r.centerYAnchor constraintEqualToAnchor:row.centerYAnchor],
        [r.leadingAnchor constraintGreaterThanOrEqualToAnchor:l.trailingAnchor constant:8],
    ]];
    return row;
}

static UIButton *SHMakePillButton(NSString *title, UIColor *accent, SEL action) {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    b.translatesAutoresizingMaskIntoConstraints = NO;
    [b setTitle:title forState:UIControlStateNormal];
    [b setTitleColor:accent forState:UIControlStateNormal];
    b.titleLabel.font = [UIFont systemFontOfSize:12.5 weight:UIFontWeightBold];
    b.backgroundColor = [accent colorWithAlphaComponent:0.14];
    b.layer.cornerRadius = 10.0;
    b.layer.borderWidth = 1.0;
    b.layer.borderColor = [accent colorWithAlphaComponent:0.55].CGColor;
    [b.heightAnchor constraintEqualToConstant:36].active = YES;
    [b addTarget:[SHAjustesActions shared] action:action forControlEvents:UIControlEventTouchUpInside];
    return b;
}

static UIView *SHBuildAjustesAuthCard(UIViewController *vc) {
    [SHAjustesActions shared].hostVC = vc;

    UIColor *accent = SHLiveAccentColor();
    UIView *card = [UIView new];
    card.tag = kSHAjustesCardTag;
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [UIColor colorWithRed:0.07 green:0.04 blue:0.08 alpha:0.86];
    card.layer.cornerRadius = 14.0;
    card.layer.borderWidth = 1.0;
    card.layer.borderColor = [accent colorWithAlphaComponent:0.50].CGColor;

    UIStackView *v = [UIStackView new];
    v.translatesAutoresizingMaskIntoConstraints = NO;
    v.axis = UILayoutConstraintAxisVertical;
    v.spacing = 8.0;
    [card addSubview:v];

    [NSLayoutConstraint activateConstraints:@[
        [v.topAnchor constraintEqualToAnchor:card.topAnchor constant:14],
        [v.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-14],
        [v.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:14],
        [v.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-14],
    ]];

    UILabel *hdr = [UILabel new];
    hdr.text = [NSString stringWithFormat:@"%@ · AUTH & LICENCIA", [SHAppDisplayName() uppercaseString]];
    hdr.font = [UIFont systemFontOfSize:11.5 weight:UIFontWeightHeavy];
    hdr.textColor = accent;
    [v addArrangedSubview:hdr];

    [v addArrangedSubview:SHMakeKVRow(@"Developer", SHDeveloperDisplayName(), [UIColor colorWithWhite:0.92 alpha:1.0])];

    NSString *key = SHActiveLicenseKey();
    BOOL active = (key.length > 0);
    [v addArrangedSubview:SHMakeKVRow(@"Estado", active ? @"ACTIVA" : @"SIN LICENCIA",
                                      active ? [UIColor colorWithRed:0.25 green:0.92 blue:0.52 alpha:1.0]
                                             : [UIColor colorWithRed:1.0 green:0.35 blue:0.35 alpha:1.0])];
    [v addArrangedSubview:SHMakeKVRow(@"Licencia", SHMaskKey(key), [UIColor whiteColor])];
    [v addArrangedSubview:SHMakeKVRow(@"Dispositivos", SHDevicesAllowanceText(),
                                      [UIColor colorWithRed:0.55 green:0.85 blue:1.0 alpha:1.0])];
    [v addArrangedSubview:SHMakeKVRow(@"Vigencia / Días", SHRemainingDaysText(),
                                      [UIColor colorWithRed:1.0 green:0.82 blue:0.38 alpha:1.0])];

    NSString *hwid = SHDeviceHWID();
    NSString *hwidShort = hwid.length > 12 ? [[hwid substringToIndex:12] stringByAppendingString:@"..."] : hwid;
    NSString *devLabel = [NSString stringWithFormat:@"%@ (iOS %@)",
                          [[UIDevice currentDevice] model] ?: @"iPhone",
                          [[UIDevice currentDevice] systemVersion] ?: @""];
    [v addArrangedSubview:SHMakeKVRow(@"Equipo", devLabel, [UIColor colorWithWhite:0.85 alpha:1.0])];
    [v addArrangedSubview:SHMakeKVRow(@"HWID", hwidShort, [UIColor colorWithWhite:0.68 alpha:1.0])];

    // Login Log box ("log en ajustes")
    UILabel *logTitle = [UILabel new];
    logTitle.text = @"LOG DE ACCESOS (LOCAL AUTH)";
    logTitle.font = [UIFont systemFontOfSize:10.5 weight:UIFontWeightBold];
    logTitle.textColor = [UIColor colorWithWhite:0.65 alpha:1.0];
    [v addArrangedSubview:logTitle];

    UIView *logBox = [UIView new];
    logBox.backgroundColor = [UIColor colorWithWhite:0.0 alpha:0.45];
    logBox.layer.cornerRadius = 8.0;
    logBox.layer.borderWidth = 0.5;
    logBox.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.12].CGColor;

    UILabel *logBody = [UILabel new];
    logBody.translatesAutoresizingMaskIntoConstraints = NO;
    logBody.numberOfLines = 0;
    logBody.font = [UIFont monospacedSystemFontOfSize:10.0 weight:UIFontWeightRegular];
    logBody.textColor = [UIColor colorWithRed:0.78 green:0.95 blue:0.82 alpha:1.0];

    NSArray *logs = [[NSUserDefaults standardUserDefaults] arrayForKey:kSHAuthLogDefaultsKey];
    logBody.text = (logs.count > 0) ? [logs componentsJoinedByString:@"\n"] : @"Sin registros de acceso todavía.";
    [logBox addSubview:logBody];
    [NSLayoutConstraint activateConstraints:@[
        [logBody.topAnchor constraintEqualToAnchor:logBox.topAnchor constant:8],
        [logBody.bottomAnchor constraintEqualToAnchor:logBox.bottomAnchor constant:-8],
        [logBody.leadingAnchor constraintEqualToAnchor:logBox.leadingAnchor constant:8],
        [logBody.trailingAnchor constraintEqualToAnchor:logBox.trailingAnchor constant:-8],
    ]];
    [v addArrangedSubview:logBox];

    // Quick utility row (Copiar HWID + Cambiar Key)
    UIStackView *utilRow = [UIStackView new];
    utilRow.axis = UILayoutConstraintAxisHorizontal;
    utilRow.distribution = UIStackViewDistributionFillEqually;
    utilRow.spacing = 8.0;
    [utilRow addArrangedSubview:SHMakePillButton(@"Copiar HWID", [UIColor colorWithWhite:0.85 alpha:1.0], @selector(tapCopyHWID))];
    [utilRow addArrangedSubview:SHMakePillButton(@"Cambiar Key", [UIColor colorWithRed:1.0 green:0.35 blue:0.42 alpha:1.0], @selector(tapResetLicense))];
    [v addArrangedSubview:utilRow];

    NSString *contactType = SHContactType();
    if (![contactType isEqualToString:@"none"]) {
        UILabel *socTitle = [UILabel new];
        socTitle.text = @"SOPORTE & COMUNIDAD";
        socTitle.font = [UIFont systemFontOfSize:10.5 weight:UIFontWeightBold];
        socTitle.textColor = [UIColor colorWithWhite:0.65 alpha:1.0];
        [v addArrangedSubview:socTitle];

        UIStackView *socRow = [UIStackView new];
        socRow.axis = UILayoutConstraintAxisHorizontal;
        socRow.distribution = UIStackViewDistributionFillEqually;
        socRow.spacing = 8.0;
        if ([contactType isEqualToString:@"whatsapp"] || [contactType isEqualToString:@"both"]) {
            [socRow addArrangedSubview:SHMakePillButton(@"WhatsApp", [UIColor colorWithRed:0.20 green:0.86 blue:0.45 alpha:1.0], @selector(tapWhatsApp))];
        }
        if ([contactType isEqualToString:@"discord"] || [contactType isEqualToString:@"both"]) {
            [socRow addArrangedSubview:SHMakePillButton(@"Discord", [UIColor colorWithRed:0.45 green:0.52 blue:1.0 alpha:1.0], @selector(tapDiscord))];
        }
        if (socRow.arrangedSubviews.count > 0) {
            [v addArrangedSubview:socRow];
        }
    }

    return card;
}

static UIStackView *SHFindVerticalStackInView(UIView *v) {
    if ([v isKindOfClass:[UIStackView class]]) {
        UIStackView *sv = (UIStackView *)v;
        if (sv.axis == UILayoutConstraintAxisVertical && sv.arrangedSubviews.count > 0) {
            return sv;
        }
    }
    for (UIView *sub in v.subviews) {
        UIStackView *found = SHFindVerticalStackInView(sub);
        if (found) return found;
    }
    return nil;
}

static UIScrollView *SHFindScrollViewInView(UIView *v) {
    if ([v isKindOfClass:[UIScrollView class]]) return (UIScrollView *)v;
    for (UIView *sub in v.subviews) {
        UIScrollView *found = SHFindScrollViewInView(sub);
        if (found) return found;
    }
    return nil;
}

static void SHInjectAjustesIntoVC(UIViewController *vc) {
    if (!vc || !vc.isViewLoaded) return;
    gSHLealSet = vc;
    if ([vc.view viewWithTag:kSHAjustesCardTag]) return;

    UIView *card = SHBuildAjustesAuthCard(vc);
    UIStackView *stack = SHFindVerticalStackInView(vc.view);
    if (stack) {
        [stack insertArrangedSubview:card atIndex:0];
        return;
    }

    UIScrollView *scroll = SHFindScrollViewInView(vc.view);
    if (scroll) {
        CGFloat w = MAX(scroll.bounds.size.width, vc.view.bounds.size.width) - 24.0;
        CGFloat y = MAX(scroll.contentSize.height, 420.0) + 12.0;
        card.translatesAutoresizingMaskIntoConstraints = YES;
        card.frame = CGRectMake(12.0, y, MAX(w, 260.0), 340.0);
        [scroll addSubview:card];
        scroll.contentSize = CGSizeMake(scroll.contentSize.width, y + 360.0);
    }
}

// ---------------------------------------------------------------------------
// Remote Config Sync (/api/public/config) + Real-Time Feature Kill-Switch
// ---------------------------------------------------------------------------

static NSString *SHMatchedFeatureIdForText(NSString *rawText) {
    if (![rawText isKindOfClass:[NSString class]] || rawText.length == 0) return nil;
    NSString *t = [[rawText stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString];
    if (t.length == 0 || t.length > 48) return nil;

    // Nunca ocultar títulos principales de pestañas o ajustes
    if ([t isEqualToString:@"aims"] || [t isEqualToString:@"visuals"] ||
        [t isEqualToString:@"jailbreak"] || [t isEqualToString:@"menu"] ||
        [t isEqualToString:@"estado"] || [t isEqualToString:@"ajustes"]) {
        return nil;
    }

    if ([t containsString:@"144"] || [t containsString:@"fps"]) return @"144 FPS";
    if ([t containsString:@"aimbody"] || [t containsString:@"body cache"] || [t containsString:@"aim cache"]) return @"Aimbody Cache";
    if ([t containsString:@"aimhead"] || [t containsString:@"aimcabeza"] || [t isEqualToString:@"head"] || [t containsString:@"cabeza"]) return @"AimHead";
    if ([t containsString:@"aimcuello"] || [t isEqualToString:@"cuello"]) return @"AimCuello";
    if ([t containsString:@"aimdrag"] || [t isEqualToString:@"drag"]) return @"AimDrag";
    if ([t containsString:@"aimlock"]) return @"AIMLOCK";
    if ([t containsString:@"aimpecho"] || [t isEqualToString:@"pecho"]) return @"AimPecho";
    if ([t containsString:@"holo armas verde"]) return @"Holo Armas Verde";
    if ([t containsString:@"holo armas rosa"]) return @"Holo Armas Rosa";
    if ([t containsString:@"reset guest"]) return @"Reset Guest";
    if ([t isEqualToString:@"original"] || [t containsString:@"restaurar"] || [t containsString:@"modo original"]) return @"Original";
    return nil;
}

static NSString *SHDirectTextSignature(UIView *v, NSInteger depth) {
    if ([v isKindOfClass:[UIButton class]]) {
        NSString *bt = ((UIButton *)v).currentTitle ?: ((UIButton *)v).titleLabel.text;
        NSString *m = SHMatchedFeatureIdForText(bt);
        if (m) return m;
    }
    if ([v isKindOfClass:[UILabel class]]) {
        NSString *m = SHMatchedFeatureIdForText(((UILabel *)v).text);
        if (m) return m;
    }
    if (depth >= 2) return nil;
    for (UIView *sub in v.subviews) {
        if ([sub isKindOfClass:[UIScrollView class]]) continue;
        NSString *m = SHDirectTextSignature(sub, depth + 1);
        if (m) return m;
    }
    return nil;
}

static void SHFilterFeaturesInView(UIView *v) {
    if (!v || v.tag == kSHLicGifTag || v.tag == kSHAjustesCardTag) return;

    NSString *taggedFeat = objc_getAssociatedObject(v, kSHFeatureTagKey);
    if (taggedFeat) {
        BOOL enabled = SHIsFeatureEnabled(taggedFeat);
        v.hidden = !enabled;
        v.userInteractionEnabled = enabled;
        return;
    }

    if ([v isKindOfClass:[UIButton class]]) {
        NSString *m = SHDirectTextSignature(v, 0);
        if (m) {
            objc_setAssociatedObject(v, kSHFeatureTagKey, m, OBJC_ASSOCIATION_COPY_NONATOMIC);
            BOOL enabled = SHIsFeatureEnabled(m);
            v.hidden = !enabled;
            v.userInteractionEnabled = enabled;
            return;
        }
    }

    // Fila / tarjeta individual pequeña dentro de LealVC (evita tocar UIScrollView o contenedores grandes)
    if (![v isKindOfClass:[UIScrollView class]] &&
        ![v isKindOfClass:[UILabel class]] &&
        v.bounds.size.height >= 24.0 &&
        v.bounds.size.height <= 96.0 &&
        v.bounds.size.width >= 90.0 &&
        v.subviews.count >= 1 && v.subviews.count <= 8) {
        NSString *m = SHDirectTextSignature(v, 0);
        if (m) {
            objc_setAssociatedObject(v, kSHFeatureTagKey, m, OBJC_ASSOCIATION_COPY_NONATOMIC);
            BOOL enabled = SHIsFeatureEnabled(m);
            v.hidden = !enabled;
            v.userInteractionEnabled = enabled;
            return;
        }
    }

    for (UIView *sub in v.subviews) {
        SHFilterFeaturesInView(sub);
    }
}

static void SHApplyRemoteFeaturesToLealVC(UIViewController *vc) {
    if (!vc || !vc.isViewLoaded) return;
    if (!SHEnabledFeaturesSetOrNil()) return;
    SHFilterFeaturesInView(vc.view);
}

static void SHApplyLiveBrandingToLicenseView(UIView *v) {
    if (!v) return;
    NSString *contactType = SHContactType();
    NSString *appName = SHAppDisplayName();

    if ([v isKindOfClass:[UILabel class]]) {
        UILabel *lbl = (UILabel *)v;
        NSString *txt = lbl.text ?: @"";
        NSString *clean = [txt stringByReplacingOccurrencesOfString:@" " withString:@""];
        if (appName.length > 0 && ![appName isEqualToString:@"STAR HACKS"] && ![appName isEqualToString:@"STAR-HACKS"]) {
            if ([clean caseInsensitiveCompare:@"STARHACKS"] == NSOrderedSame) {
                lbl.text = [appName uppercaseString];
            }
        }
    } else if ([v isKindOfClass:[UIButton class]]) {
        UIButton *btn = (UIButton *)v;
        NSString *title = [(btn.currentTitle ?: @"") lowercaseString];
        if ([title containsString:@"discord"]) {
            btn.hidden = !([contactType isEqualToString:@"discord"] || [contactType isEqualToString:@"both"]);
        } else if ([title containsString:@"whatsapp"]) {
            btn.hidden = !([contactType isEqualToString:@"whatsapp"] || [contactType isEqualToString:@"both"]);
        }
    }

    for (UIView *sub in v.subviews) {
        SHApplyLiveBrandingToLicenseView(sub);
    }
}

static void SHRefreshAllActiveUI(void) {
    if (![NSThread isMainThread]) {
        dispatch_async(dispatch_get_main_queue(), ^{ SHRefreshAllActiveUI(); });
        return;
    }
    [[SHAudioFX shared] startBGM];

    UIViewController *licVC = gSHLicVC;
    if (licVC && licVC.isViewLoaded) {
        SHInstallBgGifInView(licVC.view, YES);
        SHApplyLiveBrandingToLicenseView(licVC.view);
    }

    UIViewController *lealVC = gSHLealVC;
    if (lealVC && lealVC.isViewLoaded) {
        SHInstallBgGifInView(lealVC.view, NO);
        SHApplyRemoteFeaturesToLealVC(lealVC);
    }

    UIViewController *setVC = gSHLealSet;
    if (setVC && setVC.isViewLoaded) {
        SHInstallBgGifInView(setVC.view, NO);
        UIView *oldCard = [setVC.view viewWithTag:kSHAjustesCardTag];
        if (oldCard) {
            [oldCard removeFromSuperview];
        }
        SHInjectAjustesIntoVC(setVC);
    }
}

static void SHFetchRemoteConfigAsync(void) {
    static BOOL inFlight = NO;
    if (inFlight) return;
    inFlight = YES;

    NSString *base = SHPanelBaseURL();
    NSString *cid = SHBuildConfigID();
    NSString *urlStr = cid.length > 0
        ? [NSString stringWithFormat:@"%@/api/public/config?id=%@",
           base, [cid stringByAddingPercentEncodingWithAllowedCharacters:[NSCharacterSet URLQueryAllowedCharacterSet]]]
        : [NSString stringWithFormat:@"%@/api/public/config", base];

    NSURL *url = [NSURL URLWithString:urlStr];
    if (!url) { inFlight = NO; return; }

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url
                                                       cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                   timeoutInterval:7.0];
    [req setValue:@"STAR-HACKS-iOS/4.0" forHTTPHeaderField:@"User-Agent"];

    [[[NSURLSession sharedSession] dataTaskWithRequest:req
                                     completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        inFlight = NO;
        if (err || !data) return;
        NSHTTPURLResponse *http = [resp isKindOfClass:[NSHTTPURLResponse class]] ? (NSHTTPURLResponse *)resp : nil;
        if (http && http.statusCode != 200) return;

        id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if (![obj isKindOfClass:[NSDictionary class]]) return;

        NSDictionary *dict = (NSDictionary *)obj;
        if (![dict[@"features"] isKindOfClass:[NSArray class]]) return;

        NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
        [ud setObject:dict forKey:kSHRemoteCfgDefaultsKey];
        [ud synchronize];

        dispatch_async(dispatch_get_main_queue(), ^{
            SHRefreshAllActiveUI();
        });
    }] resume];
}

// ---------------------------------------------------------------------------
// Swizzles & Launch Sequencing (SHLicenseVC FIRST -> LealHost/LealVC AFTER)
// ---------------------------------------------------------------------------

static BOOL SHIsTargetBgName(NSString *s) {
    if (![s isKindOfClass:[NSString class]]) return NO;
    return ([s rangeOfString:@"SicksBills" options:NSCaseInsensitiveSearch].location != NSNotFound);
}

static void SHSwizzleInstance(Class cls, SEL origSel, SEL swizSel) {
    Method origM = class_getInstanceMethod(cls, origSel);
    Method swizM = class_getInstanceMethod(cls, swizSel);
    if (!origM || !swizM) return;
    if (class_addMethod(cls, origSel, method_getImplementation(swizM), method_getTypeEncoding(swizM))) {
        class_replaceMethod(cls, swizSel, method_getImplementation(origM), method_getTypeEncoding(origM));
    } else {
        method_exchangeImplementations(origM, swizM);
    }
}

static void SHSwizzleClass(Class cls, SEL origSel, SEL swizSel) {
    Class meta = object_getClass((id)cls);
    SHSwizzleInstance(meta, origSel, swizSel);
}

static BOOL SHViewTreeHasGifOverlay(UIView *v) {
    if (objc_getAssociatedObject(v, kSHGifOverlayKey)) return YES;
    for (UIView *sub in v.subviews) {
        if (SHViewTreeHasGifOverlay(sub)) return YES;
    }
    return NO;
}

static BOOL SHShouldHideMainInterface(void) {
    if (gSHGateDismissed) return NO;
    if (gSHGateShowing) return YES;
    return (SHActiveLicenseKey().length == 0);
}

static void SHApplyMainHiddenState(UIViewController *vc) {
    if (!vc || !vc.isViewLoaded) return;
    BOOL hide = SHShouldHideMainInterface();
    vc.view.hidden = hide;
    vc.view.alpha  = hide ? 0.0f : 1.0f;
}

static void SHRevealMainApp(void) {
    gSHGateDismissed = YES;
    gSHGateShowing   = NO;
    UIViewController *host = gSHLealHost;
    UIViewController *vc   = gSHLealVC;
    if (host && host.isViewLoaded) {
        host.view.hidden = NO;
        [UIView animateWithDuration:0.25 animations:^{ host.view.alpha = 1.0f; }];
    }
    if (vc && vc.isViewLoaded) {
        vc.view.hidden = NO;
        [UIView animateWithDuration:0.25 animations:^{ vc.view.alpha = 1.0f; }];
    }
}

@implementation NSJSONSerialization (SHMediaFX)

+ (id)shfx_JSONObjectWithData:(NSData *)data options:(NSJSONReadingOptions)opt error:(NSError **)error {
    id obj = [self shfx_JSONObjectWithData:data options:opt error:error];
    if ([obj isKindOfClass:[NSDictionary class]]) {
        NSDictionary *dict = (NSDictionary *)obj;
        id info = dict[@"info"];
        if ([dict[@"success"] boolValue] && [info isKindOfClass:[NSDictionary class]]) {
            NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
            id subs = ((NSDictionary *)info)[@"subscriptions"];
            if ([subs isKindOfClass:[NSArray class]] && ((NSArray *)subs).count > 0) {
                NSDictionary *firstSub = subs[0];
                if ([firstSub isKindOfClass:[NSDictionary class]]) {
                    double expEpoch = [firstSub[@"expiry"] doubleValue];
                    if (expEpoch <= 1000000000.0 && firstSub[@"timeleft"]) {
                        double left = [firstSub[@"timeleft"] doubleValue];
                        if (left > 0) expEpoch = [[NSDate date] timeIntervalSince1970] + left;
                    }
                    if (expEpoch > 1000000000.0) {
                        [ud setDouble:expEpoch forKey:kSHKeyExpiryDefaultsKey];
                    }
                    id subName = firstSub[@"subscription"];
                    if ([subName isKindOfClass:[NSString class]]) {
                        [ud setObject:subName forKey:kSHKeySubDefaultsKey];
                    }
                    [ud synchronize];
                }
            }
        }
    }
    return obj;
}

@end

@implementation UIImage (SHMediaFX)

+ (UIImage *)shfx_imageNamed:(NSString *)name {
    UIImage *img = [self shfx_imageNamed:name];
    if (img && SHIsTargetBgName(name)) {
        objc_setAssociatedObject(img, kSHIsBgImgKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    return img;
}

+ (UIImage *)shfx_imageNamed:(NSString *)name inBundle:(NSBundle *)bundle compatibleWithTraitCollection:(UITraitCollection *)tc {
    UIImage *img = [self shfx_imageNamed:name inBundle:bundle compatibleWithTraitCollection:tc];
    if (img && SHIsTargetBgName(name)) {
        objc_setAssociatedObject(img, kSHIsBgImgKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    return img;
}

+ (UIImage *)shfx_imageWithContentsOfFile:(NSString *)path {
    UIImage *img = [self shfx_imageWithContentsOfFile:path];
    if (img && SHIsTargetBgName(path)) {
        objc_setAssociatedObject(img, kSHIsBgImgKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    return img;
}

@end

@implementation UIImageView (SHMediaFX)

- (void)shfx_setImage:(UIImage *)image {
    [self shfx_setImage:image];
    BOOL isTarget = image && [objc_getAssociatedObject(image, kSHIsBgImgKey) boolValue];
    UIImageView *overlay = objc_getAssociatedObject(self, kSHGifOverlayKey);
    if (isTarget) {
        if (!overlay) {
            overlay = SHCreateGifView(self.bounds);
            [self addSubview:overlay];
            objc_setAssociatedObject(self, kSHGifOverlayKey, overlay, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        }
        overlay.frame = self.bounds;
        overlay.hidden = NO;
        if (!overlay.isAnimating && overlay.animationImages.count > 0) [overlay startAnimating];
    } else if (overlay) {
        overlay.hidden = YES;
    }
}

- (void)shfx_layoutSubviews {
    [self shfx_layoutSubviews];
    UIImageView *overlay = objc_getAssociatedObject(self, kSHGifOverlayKey);
    if (overlay && !overlay.hidden) {
        overlay.frame = self.bounds;
    }
}

@end

@implementation UIViewController (SHMediaFX)

- (void)shfx_viewDidLoad {
    [self shfx_viewDidLoad];
    NSString *clsName = NSStringFromClass([self class]);
    if ([clsName isEqualToString:@"SHLicenseVC"]) {
        gSHLicVC = self;
        gSHGateShowing = YES;
        SHApplyMainHiddenState(gSHLealHost);
        SHApplyMainHiddenState(gSHLealVC);
        SHInstallBgGifInView(self.view, YES);
        SHApplyLiveBrandingToLicenseView(self.view);
    } else if ([clsName isEqualToString:@"LealHost"]) {
        gSHLealHost = self;
    } else if ([clsName isEqualToString:@"LealVC"]) {
        gSHLealVC = self;
        if (![self.view viewWithTag:kSHLicGifTag] && !SHViewTreeHasGifOverlay(self.view)) {
            SHInstallBgGifInView(self.view, NO);
        }
        SHApplyMainHiddenState(self);
        SHApplyRemoteFeaturesToLealVC(self);
        // If a saved key exists and the gate did not appear after validation, reveal smoothly
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.2 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            if (!gSHGateDismissed && !gSHGateShowing && SHActiveLicenseKey().length > 0) {
                SHRecordAuthEvent(@"AUTO-OK", SHActiveLicenseKey());
                SHRevealMainApp();
            }
        });
    } else if ([clsName isEqualToString:@"LealSet"]) {
        SHInstallBgGifInView(self.view, NO);
        SHInjectAjustesIntoVC(self);
    }
}

- (void)shfx_viewWillAppear:(BOOL)animated {
    [self shfx_viewWillAppear:animated];
    NSString *clsName = NSStringFromClass([self class]);
    if ([clsName isEqualToString:@"SHLicenseVC"]) {
        gSHGateShowing = YES;
        SHApplyMainHiddenState(gSHLealHost);
        SHApplyMainHiddenState(gSHLealVC);
        SHInstallBgGifInView(self.view, YES);
        SHApplyLiveBrandingToLicenseView(self.view);
    } else if ([clsName isEqualToString:@"LealVC"]) {
        SHApplyMainHiddenState(self);
        SHApplyRemoteFeaturesToLealVC(self);
    } else if ([clsName isEqualToString:@"LealSet"]) {
        SHInstallBgGifInView(self.view, NO);
        SHInjectAjustesIntoVC(self);
    }
}

- (void)shfx_viewDidLayoutSubviews {
    [self shfx_viewDidLayoutSubviews];
    NSString *clsName = NSStringFromClass([self class]);
    if ([clsName isEqualToString:@"SHLicenseVC"]) {
        SHInstallBgGifInView(self.view, YES);
        SHApplyLiveBrandingToLicenseView(self.view);
    } else if ([clsName isEqualToString:@"LealSet"]) {
        SHInstallBgGifInView(self.view, NO);
    } else if ([clsName isEqualToString:@"LealVC"]) {
        UIView *bg = [self.view viewWithTag:kSHLicGifTag];
        if (bg) bg.frame = self.view.bounds;
        SHApplyRemoteFeaturesToLealVC(self);
    } else {
        UIView *bg = [self.view viewWithTag:kSHLicGifTag];
        if (bg) {
            bg.frame = self.view.bounds;
        }
    }
}

@end

static NSNumber *SHVerifyWithVercelPanel(NSString *rawKey, NSString * __autoreleasing *outMsg, BOOL *outFound) {
    if (outFound) *outFound = NO;
    if (![rawKey isKindOfClass:[NSString class]]) return nil;

    NSString *cleanKey = [[rawKey stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]]
                          stringByReplacingOccurrencesOfString:@" " withString:@""];
    cleanKey = [[cleanKey stringByReplacingOccurrencesOfString:@"\u00A0" withString:@""] uppercaseString];
    if (cleanKey.length == 0) return nil;

    // Master key se maneja sin red
    NSString *sharedKey = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"SHSharedKey"];
    if (sharedKey.length > 0 && [cleanKey isEqualToString:[sharedKey uppercaseString]]) {
        return nil;
    }

    NSString *base = SHPanelBaseURL();
    NSURL *url = [NSURL URLWithString:[NSString stringWithFormat:@"%@/api/public/license/verify", base]];
    if (!url) return nil;

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url
                                                       cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                   timeoutInterval:7.0];
    req.HTTPMethod = @"POST";
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    [req setValue:@"STAR-HACKS-iOS/4.0" forHTTPHeaderField:@"User-Agent"];

    NSDictionary *payload = @{
        @"key": cleanKey,
        @"hwid": SHDeviceHWID(),
        @"configId": SHBuildConfigID() ?: @"global",
        @"device": [[UIDevice currentDevice] model] ?: @"iPhone",
    };
    req.HTTPBody = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];

    __block NSData *respData = nil;
    __block NSError *respErr = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    [[[NSURLSession sharedSession] dataTaskWithRequest:req
                                     completionHandler:^(NSData *d, __unused NSURLResponse *r, NSError *e) {
        respData = d;
        respErr = e;
        dispatch_semaphore_signal(sem);
    }] resume];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8.0 * NSEC_PER_SEC)));

    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    if (respErr || !respData) {
        // Fallback offline temporal si esta licencia ya fue validada en el panel y aún no expira
        NSDictionary *cached = [ud dictionaryForKey:kSHPanelKeyCacheKey];
        if ([cached isKindOfClass:[NSDictionary class]] &&
            [[cached[@"key"] description] isEqualToString:cleanKey]) {
            double exp = [cached[@"expires"] doubleValue];
            if (exp > [[NSDate date] timeIntervalSince1970]) {
                if (outFound) *outFound = YES;
                if (outMsg) *outMsg = @"Licencia activa (caché panel).";
                return @YES;
            }
        }
        return nil;
    }

    id obj = [NSJSONSerialization JSONObjectWithData:respData options:0 error:nil];
    if (![obj isKindOfClass:[NSDictionary class]]) return nil;
    NSDictionary *dict = (NSDictionary *)obj;
    BOOL found = [dict[@"found"] boolValue];
    if (outFound) *outFound = found;
    if (!found) return nil;

    BOOL valid = [dict[@"valid"] boolValue];
    NSString *msg = [dict[@"message"] isKindOfClass:[NSString class]] ? dict[@"message"] : nil;
    if (outMsg && msg.length > 0) *outMsg = msg;

    if (valid) {
        double expEpoch = [dict[@"expiresAtEpoch"] doubleValue];
        NSInteger maxDev = [dict[@"maxDevices"] integerValue];
        NSInteger usedDev = [dict[@"usedDevices"] integerValue];
        if (expEpoch > 1000000000.0) {
            [ud setDouble:expEpoch forKey:kSHKeyExpiryDefaultsKey];
        }
        [ud setInteger:maxDev forKey:kSHKeyMaxDevDefaultsKey];
        [ud setInteger:usedDev forKey:kSHKeyUsedDevDefaultsKey];
        [ud setObject:@"Panel" forKey:kSHKeySourceDefaultsKey];
        [ud setObject:@{
            @"key": cleanKey,
            @"expires": @(expEpoch),
            @"max": @(maxDev),
            @"used": @(usedDev),
        } forKey:kSHPanelKeyCacheKey];
        [ud synchronize];
    } else {
        [ud removeObjectForKey:kSHPanelKeyCacheKey];
        [ud synchronize];
    }

    return @(valid);
}

static void SHHookLicenseClasses(void) {
    static BOOL didHookStatus   = NO;
    static BOOL didHookDismiss  = NO;
    static BOOL didHookPresent  = NO;
    static BOOL didHookKeyAuth  = NO;
    static BOOL didHookSetTab   = NO;

    Class keyAuthCls = NSClassFromString(@"SHKeyAuth");
    if (keyAuthCls && !didHookKeyAuth) {
        SEL ksel = NSSelectorFromString(@"validateKey:message:");
        Method km = class_getClassMethod(keyAuthCls, ksel);
        if (km) {
            didHookKeyAuth = YES;
            BOOL (*origValidate)(id, SEL, NSString *, NSString * __autoreleasing *) =
                (BOOL (*)(id, SEL, NSString *, NSString * __autoreleasing *))method_getImplementation(km);
            IMP kimp = imp_implementationWithBlock(^BOOL(id selfObj, NSString *key, NSString * __autoreleasing *outMsg) {
                NSString * __autoreleasing panelMsg = nil;
                BOOL foundInPanel = NO;
                NSNumber *panelValid = SHVerifyWithVercelPanel(key, &panelMsg, &foundInPanel);
                if (foundInPanel && panelValid != nil) {
                    if (outMsg && panelMsg.length > 0) {
                        *outMsg = panelMsg;
                    }
                    return [panelValid boolValue];
                }
                if (origValidate) {
                    return origValidate(selfObj, ksel, key, outMsg);
                }
                if (outMsg) *outMsg = @"Licencia no válida.";
                return NO;
            });
            method_setImplementation(km, kimp);
        }
    }

    Class lealCls = NSClassFromString(@"LealVC");
    if (lealCls && !didHookSetTab) {
        SEL tsel = NSSelectorFromString(@"setTab:");
        Method tm = class_getInstanceMethod(lealCls, tsel);
        if (tm) {
            didHookSetTab = YES;
            void (*origSetTab)(id, SEL, NSInteger) =
                (void (*)(id, SEL, NSInteger))method_getImplementation(tm);
            IMP timp = imp_implementationWithBlock(^(id selfObj, NSInteger idx) {
                if (origSetTab) origSetTab(selfObj, tsel, idx);
                if ([selfObj isKindOfClass:[UIViewController class]]) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        SHApplyRemoteFeaturesToLealVC((UIViewController *)selfObj);
                    });
                }
            });
            method_setImplementation(tm, timp);
        }
    }

    Class licVC = NSClassFromString(@"SHLicenseVC");
    if (licVC && !didHookStatus) {
        SEL sel = NSSelectorFromString(@"setStatus:color:");
        Method m = class_getInstanceMethod(licVC, sel);
        if (m) {
            didHookStatus = YES;
            void (*origSetStatus)(id, SEL, NSString *, UIColor *) =
                (void (*)(id, SEL, NSString *, UIColor *))method_getImplementation(m);
            IMP imp = imp_implementationWithBlock(^(id selfObj, NSString *text, UIColor *color) {
                if (origSetStatus) origSetStatus(selfObj, sel, text, color);
                if (color && text.length > 0) {
                    CGFloat r = 0, g = 0, b = 0, a = 0;
                    if ([color getRed:&r green:&g blue:&b alpha:&a]) {
                        if (g > 0.65 && r < 0.55) {
                            [[SHAudioFX shared] playValid];
                            SHRecordAuthEvent(@"OK", SHActiveLicenseKey());
                        } else if (r > 0.65 && g < 0.65) {
                            [[SHAudioFX shared] playInvalid];
                            SHRecordAuthEvent(@"FAIL", SHActiveLicenseKey());
                        }
                    }
                }
            });
            method_setImplementation(m, imp);
        }
    }

    Class gateCls = NSClassFromString(@"SHGate");
    if (gateCls) {
        if (!didHookPresent) {
            SEL psel = NSSelectorFromString(@"presentGateWithScene:");
            Method pm = class_getInstanceMethod(gateCls, psel);
            if (pm) {
                didHookPresent = YES;
                void (*origPresent)(id, SEL, id) = (void (*)(id, SEL, id))method_getImplementation(pm);
                IMP pimp = imp_implementationWithBlock(^(id selfObj, id scene) {
                    gSHGateShowing = YES;
                    gSHGateDismissed = NO;
                    SHApplyMainHiddenState(gSHLealVC);
                    if (origPresent) origPresent(selfObj, psel, scene);
                    if ([selfObj respondsToSelector:NSSelectorFromString(@"gateVC")]) {
                        id vc = [selfObj valueForKey:@"gateVC"];
                        if ([vc isKindOfClass:[UIViewController class]] && ((UIViewController *)vc).isViewLoaded) {
                            SHInstallBgGifInView(((UIViewController *)vc).view, YES);
                            SHApplyLiveBrandingToLicenseView(((UIViewController *)vc).view);
                        }
                    }
                });
                method_setImplementation(pm, pimp);
            }
        }

        if (!didHookDismiss) {
            SEL dsel = NSSelectorFromString(@"dismiss");
            Method dm = class_getInstanceMethod(gateCls, dsel);
            if (dm) {
                didHookDismiss = YES;
                void (*origDismiss)(id, SEL) = (void (*)(id, SEL))method_getImplementation(dm);
                IMP dimp = imp_implementationWithBlock(^(id selfObj) {
                    [[SHAudioFX shared] playValid];
                    SHRecordAuthEvent(@"OK", SHActiveLicenseKey());
                    SHRevealMainApp();
                    if (origDismiss) origDismiss(selfObj, dsel);
                });
                method_setImplementation(dm, dimp);
            }
        }
    }
}

@interface SHMediaFXBoot : NSObject
@end

@implementation SHMediaFXBoot

+ (void)load {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        SHSwizzleClass([NSJSONSerialization class], @selector(JSONObjectWithData:options:error:),
                       @selector(shfx_JSONObjectWithData:options:error:));
        SHSwizzleClass([UIImage class], @selector(imageNamed:), @selector(shfx_imageNamed:));
        SHSwizzleClass([UIImage class], @selector(imageNamed:inBundle:compatibleWithTraitCollection:),
                       @selector(shfx_imageNamed:inBundle:compatibleWithTraitCollection:));
        SHSwizzleClass([UIImage class], @selector(imageWithContentsOfFile:), @selector(shfx_imageWithContentsOfFile:));
        SHSwizzleInstance([UIImageView class], @selector(setImage:), @selector(shfx_setImage:));
        SHSwizzleInstance([UIImageView class], @selector(layoutSubviews), @selector(shfx_layoutSubviews));
        SHSwizzleInstance([UIViewController class], @selector(viewDidLoad), @selector(shfx_viewDidLoad));
        SHSwizzleInstance([UIViewController class], @selector(viewWillAppear:), @selector(shfx_viewWillAppear:));
        SHSwizzleInstance([UIViewController class], @selector(viewDidLayoutSubviews), @selector(shfx_viewDidLayoutSubviews));

        SHHookLicenseClasses();

        [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidFinishLaunchingNotification
                                                          object:nil
                                                           queue:[NSOperationQueue mainQueue]
                                                      usingBlock:^(__unused NSNotification *note) {
            gSHBootReady = YES;
            SHHookLicenseClasses();
            SHRunSecurityCheck();
            SHStartSecurityWatchdog();
            SHFetchRemoteConfigAsync();
            if (SHActiveLicenseKey().length > 0) {
                SHRecordAuthEvent(@"SESSION", SHActiveLicenseKey());
            }
            [[SHAudioFX shared] startBGM];
        }];

        [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationWillEnterForegroundNotification
                                                          object:nil
                                                           queue:[NSOperationQueue mainQueue]
                                                      usingBlock:^(__unused NSNotification *note) {
            SHRunSecurityCheck();
            SHFetchRemoteConfigAsync();
            [[SHAudioFX shared] startBGM];
        }];
    });
}

@end
