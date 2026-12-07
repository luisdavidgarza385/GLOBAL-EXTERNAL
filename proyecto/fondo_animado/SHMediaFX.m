#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <ImageIO/ImageIO.h>
#import <AVFoundation/AVFoundation.h>
#import <CommonCrypto/CommonDigest.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <mach-o/getsect.h>
#import <dlfcn.h>
#import <sys/sysctl.h>
#import <stdlib.h>
#import <unistd.h>

#if __has_include("sh_hashes.h")
#import "sh_hashes.h"
#endif

#ifndef P_TRACED
#define P_TRACED 0x00000800
#endif

static const void *kSHIsBgImgKey    = &kSHIsBgImgKey;
static const void *kSHGifOverlayKey = &kSHGifOverlayKey;
static const NSInteger kSHLicGifTag      = 3106901;
static const NSInteger kSHAjustesCardTag = 3106902;

static NSString *const kSHAuthLogDefaultsKey   = @"SHFX_AUTH_LOG";
static NSString *const kSHKeyExpiryDefaultsKey = @"SHFX_KEY_EXPIRY";
static NSString *const kSHKeySubDefaultsKey    = @"SHFX_KEY_SUB";
static NSString *const kSHKeyActAtDefaultsKey  = @"SHFX_KEY_ACT_AT";

static BOOL gSHGateDismissed = NO;
static BOOL gSHGateShowing   = NO;
static BOOL gSHBootReady     = NO;
static __weak UIViewController *gSHLealHost = nil;
static __weak UIViewController *gSHLealVC   = nil;
static __weak UIViewController *gSHLicVC    = nil;

// ---------------------------------------------------------------------------
// Hardened Anti-Tamper / Anti-RE / Integrity Protections
// ---------------------------------------------------------------------------

static void SHApplyAntiDebugTrap(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        typedef int (*sh_ptrace_fn)(int, pid_t, void *, int);
        sh_ptrace_fn pfn = (sh_ptrace_fn)dlsym(RTLD_DEFAULT, "ptrace");
        if (pfn) {
            pfn(31 /* PT_DENY_ATTACH */, 0, NULL, 0);
        }
    });
}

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

static BOOL SHVerifyImageTextSHA256(const struct mach_header *mh, const uint8_t *expectedXor, uint8_t mask) {
    if (!mh || mh->magic != MH_MAGIC_64) return NO;
    unsigned long secSize = 0;
    uint8_t *secPtr = getsectiondata((const struct mach_header_64 *)mh, "__TEXT", "__text", &secSize);
    if (!secPtr || secSize == 0) return NO;

    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(secPtr, (CC_LONG)secSize, digest);

    uint8_t diff = 0;
    for (size_t i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        uint8_t want = expectedXor[i] ^ mask;
        diff |= (digest[i] ^ want);
    }
    return (diff == 0);
}

static BOOL SHIMPBelongsToBundle(IMP imp, NSString *bundlePath, NSArray<NSString *> *allowedSuffixes) {
    if (!imp) return NO;
    Dl_info dli;
    memset(&dli, 0, sizeof(dli));
    if (dladdr((const void *)imp, &dli) == 0 || !dli.dli_fname) return NO;
    NSString *path = SHNormPath([NSString stringWithUTF8String:dli.dli_fname]);
    if (bundlePath.length > 0 && ![path hasPrefix:bundlePath]) return NO;
    for (NSString *suf in allowedSuffixes) {
        if ([path hasSuffix:suf]) return YES;
    }
    return NO;
}

static BOOL SHVerifyInfoPlistIntegrity(void) {
#ifdef SH_HAVE_GEN_HASHES
    NSDictionary *info = [[NSBundle mainBundle] infoDictionary];
    NSString *owner = [info[@"SHKeyAuthOwnerID"] description] ?: @"";
    NSString *url   = [[info[@"SHKeyAuthURL"] description] lowercaseString] ?: @"";
    NSString *name  = [info[@"CFBundleDisplayName"] description] ?: @"";
    NSString *wa    = [info[@"SHWhatsApp"] description] ?: @"";
    NSString *dc    = [info[@"SHDiscord"] description] ?: @"";

    NSString *combined = [NSString stringWithFormat:@"%@|%@|%@|%@|%@", owner, url, name, wa, dc];
    NSData *utf8 = [combined dataUsingEncoding:NSUTF8StringEncoding];
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(utf8.bytes, (CC_LONG)utf8.length, digest);

    uint8_t diff = 0;
    for (size_t i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        diff |= (digest[i] ^ (SH_PLIST_SHA_XOR[i] ^ SH_XOR_MASK));
    }
    return (diff == 0);
#else
    return YES;
#endif
}

static BOOL SHHasForbiddenInjectionOrTamper(void) {
    const char *envInsert = getenv("DYLD_INSERT_LIBRARIES");
    if (envInsert && envInsert[0] != '\0') {
        return YES;
    }

    NSString *bundlePath = SHNormPath([[NSBundle mainBundle] bundlePath]);
    uint32_t count = _dyld_image_count();
    BOOL foundSHLic = NO;
    BOOL foundLeal  = NO;
    BOOL foundMedia = NO;
    const struct mach_header *shlicHdr = NULL;
    const struct mach_header *lealHdr  = NULL;

    const char *blocked[] = {
        "frida", "cycript", "flexdecrypt", "libflex", "revealserver",
        "sslkillswitch", "objection", "libcycript", "dumpdecrypted",
        "cydiasubstrate", "mobilesubstrate", "libhooker", "ellekit",
        "substitute", "tweakinject", "igamegod", "satella", "localiap",
        "cracker", "clutch"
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

        if ([lower hasSuffix:@"/shlic.dylib"]) {
            if (bundlePath.length > 0 && ![lower hasPrefix:bundlePath]) return YES;
            foundSHLic = YES;
            shlicHdr = _dyld_get_image_header(i);
        } else if ([lower hasSuffix:@"/lealaim.dylib"]) {
            if (bundlePath.length > 0 && ![lower hasPrefix:bundlePath]) return YES;
            foundLeal = YES;
            lealHdr = _dyld_get_image_header(i);
        } else if ([lower hasSuffix:@"/shmediafx.dylib"]) {
            if (bundlePath.length > 0 && ![lower hasPrefix:bundlePath]) return YES;
            foundMedia = YES;
        }
    }

    if (!foundSHLic || !foundLeal || !foundMedia) return YES;

#ifdef SH_HAVE_GEN_HASHES
    if (!SHVerifyImageTextSHA256(shlicHdr, SH_SHLIC_SHA_XOR, SH_XOR_MASK)) return YES;
    if (!SHVerifyImageTextSHA256(lealHdr,  SH_LEAL_SHA_XOR,  SH_XOR_MASK)) return YES;
#endif
    if (!SHVerifyInfoPlistIntegrity()) return YES;

    // Verify critical auth & UI methods have not been hijacked by external cracking tweaks
    if (gSHBootReady) {
        NSArray<NSString *> *trusted = @[@"/shlic.dylib", @"/lealaim.dylib", @"/shmediafx.dylib"];
        Class keyAuthCls = NSClassFromString(@"SHKeyAuth");
        if (keyAuthCls) {
            Method km = class_getClassMethod(keyAuthCls, NSSelectorFromString(@"validateKey:message:"));
            if (km && !SHIMPBelongsToBundle(method_getImplementation(km), bundlePath, @[@"/shlic.dylib"])) {
                return YES;
            }
        }
        Class gateCls = NSClassFromString(@"SHGate");
        if (gateCls) {
            Method dm = class_getInstanceMethod(gateCls, NSSelectorFromString(@"dismiss"));
            if (dm && !SHIMPBelongsToBundle(method_getImplementation(dm), bundlePath, trusted)) {
                return YES;
            }
        }
        Class vcCls = NSClassFromString(@"UIViewController");
        if (vcCls) {
            Method vm = class_getInstanceMethod(vcCls, @selector(viewDidLoad));
            if (vm && !SHIMPBelongsToBundle(method_getImplementation(vm), bundlePath, trusted)) {
                Dl_info dli;
                if (dladdr((const void *)method_getImplementation(vm), &dli) && dli.dli_fname) {
                    NSString *p = SHNormPath([NSString stringWithUTF8String:dli.dli_fname]);
                    if (![p hasPrefix:@"/system/"] && ![p hasPrefix:@"/usr/lib/"] && ![p hasPrefix:bundlePath]) {
                        return YES;
                    }
                }
            }
        }
    }

    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *resBase = [[NSBundle mainBundle] bundlePath];
    NSArray<NSString *> *required = @[@"SHLic.dylib", @"LealAIM.dylib", @"SHMediaFX.dylib", @"sh_bg.gif", @"sh_valid.wav", @"sh_invalid.wav", @"sh_bgm.mp3"];
    for (NSString *item in required) {
        if (![fm fileExistsAtPath:[resBase stringByAppendingPathComponent:item]]) {
            return YES;
        }
    }
    return NO;
}

static void SHRunSecurityCheck(void) {
    SHApplyAntiDebugTrap();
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
            dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8.0 * NSEC_PER_SEC)),
                                      (uint64_t)(8.0 * NSEC_PER_SEC), (uint64_t)(2.0 * NSEC_PER_SEC));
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

    rootView.backgroundColor = [UIColor blackColor];

    // Push any original gradient layers behind the animated GIF and dim them so GIF pops
    for (CALayer *layer in [rootView.layer.sublayers copy]) {
        if ([layer isKindOfClass:[CAGradientLayer class]]) {
            layer.opacity = isLoginScreen ? 0.14f : 0.18f;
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
                    l.opacity = 0.12f;
                }
            }
        } else if (sub.tag != kSHLicGifTag) {
            for (CALayer *l in sub.layer.sublayers) {
                if ([l isKindOfClass:[CAGradientLayer class]]) {
                    l.opacity = 0.14f;
                }
            }
            if (isLoginScreen &&
                sub.bounds.size.width >= rootView.bounds.size.width * 0.85 &&
                sub.bounds.size.height >= rootView.bounds.size.height * 0.85) {
                sub.alpha = 0.15f;
            }
        }
    }

    UIImageView *existing = (UIImageView *)[rootView viewWithTag:kSHLicGifTag];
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

    return key.length > 0 ? @"Activa (KeyAuth)" : @"Sin licencia";
}

static NSString *SHDevicesAllowanceText(void) {
    NSString *key = SHActiveLicenseKey();
    if (key.length == 0) return @"0 / 0";
    NSString *sharedKey = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"SHSharedKey"];
    if (sharedKey.length > 0 && [[key uppercaseString] isEqualToString:[sharedKey uppercaseString]]) {
        return @"1 conectado · Multi-dispositivo";
    }
    return @"1 / 1 conectado (HWID Lock)";
}

static NSString *SHWhatsAppURLString(void) {
    NSString *u = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"SHWhatsApp"];
    return u.length ? u : @"https://api.whatsapp.com/send?phone=%2B50232509982";
}

static NSString *SHDiscordURLString(void) {
    NSString *u = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"SHDiscord"];
    return u.length ? u : @"https://discord.gg/WRhZvHGV3R";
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
    [ud removeObjectForKey:kSHKeyExpiryDefaultsKey];
    [ud removeObjectForKey:kSHKeySubDefaultsKey];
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

    UIView *card = [UIView new];
    card.tag = kSHAjustesCardTag;
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [UIColor colorWithRed:0.07 green:0.04 blue:0.08 alpha:0.86];
    card.layer.cornerRadius = 14.0;
    card.layer.borderWidth = 1.0;
    card.layer.borderColor = [UIColor colorWithRed:1.0 green:0.24 blue:0.42 alpha:0.45].CGColor;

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
    hdr.text = @"STAR HACKS · AUTH & LICENCIA";
    hdr.font = [UIFont systemFontOfSize:11.5 weight:UIFontWeightHeavy];
    hdr.textColor = [UIColor colorWithRed:1.0 green:0.32 blue:0.48 alpha:1.0];
    [v addArrangedSubview:hdr];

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

    // Community links row ("WhatsApp y Discord - los dos del inicio")
    UILabel *socTitle = [UILabel new];
    socTitle.text = @"SOPORTE & COMUNIDAD";
    socTitle.font = [UIFont systemFontOfSize:10.5 weight:UIFontWeightBold];
    socTitle.textColor = [UIColor colorWithWhite:0.65 alpha:1.0];
    [v addArrangedSubview:socTitle];

    UIStackView *socRow = [UIStackView new];
    socRow.axis = UILayoutConstraintAxisHorizontal;
    socRow.distribution = UIStackViewDistributionFillEqually;
    socRow.spacing = 8.0;
    [socRow addArrangedSubview:SHMakePillButton(@"WhatsApp", [UIColor colorWithRed:0.20 green:0.86 blue:0.45 alpha:1.0], @selector(tapWhatsApp))];
    [socRow addArrangedSubview:SHMakePillButton(@"Discord", [UIColor colorWithRed:0.45 green:0.52 blue:1.0 alpha:1.0], @selector(tapDiscord))];
    [v addArrangedSubview:socRow];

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
    } else if ([clsName isEqualToString:@"LealHost"]) {
        gSHLealHost = self;
        SHApplyMainHiddenState(self);
    } else if ([clsName isEqualToString:@"LealVC"]) {
        gSHLealVC = self;
        if (![self.view viewWithTag:kSHLicGifTag] && !SHViewTreeHasGifOverlay(self.view)) {
            SHInstallBgGifInView(self.view, NO);
        }
        SHApplyMainHiddenState(self);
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
    } else if ([clsName isEqualToString:@"LealHost"] || [clsName isEqualToString:@"LealVC"]) {
        SHApplyMainHiddenState(self);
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
    } else if ([clsName isEqualToString:@"LealSet"]) {
        SHInstallBgGifInView(self.view, NO);
    } else {
        UIView *bg = [self.view viewWithTag:kSHLicGifTag];
        if (bg) {
            bg.frame = self.view.bounds;
        }
    }
}

@end

static void SHHookLicenseClasses(void) {
    static BOOL didHookStatus  = NO;
    static BOOL didHookDismiss = NO;
    static BOOL didHookPresent = NO;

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
                    SHApplyMainHiddenState(gSHLealHost);
                    SHApplyMainHiddenState(gSHLealVC);
                    if (origPresent) origPresent(selfObj, psel, scene);
                    if ([selfObj respondsToSelector:NSSelectorFromString(@"gateVC")]) {
                        id vc = [selfObj valueForKey:@"gateVC"];
                        if ([vc isKindOfClass:[UIViewController class]] && ((UIViewController *)vc).isViewLoaded) {
                            SHInstallBgGifInView(((UIViewController *)vc).view, YES);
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
        SHRunSecurityCheck();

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
        gSHBootReady = YES;
        SHStartSecurityWatchdog();

        if (SHActiveLicenseKey().length > 0) {
            SHRecordAuthEvent(@"SESSION", SHActiveLicenseKey());
        }

        [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidFinishLaunchingNotification
                                                          object:nil
                                                           queue:[NSOperationQueue mainQueue]
                                                      usingBlock:^(__unused NSNotification *note) {
            SHRunSecurityCheck();
            SHHookLicenseClasses();
        gSHBootReady = YES;
        SHStartSecurityWatchdog();
            [[SHAudioFX shared] startBGM];
        }];

        [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationWillEnterForegroundNotification
                                                          object:nil
                                                           queue:[NSOperationQueue mainQueue]
                                                      usingBlock:^(__unused NSNotification *note) {
            SHRunSecurityCheck();
            [[SHAudioFX shared] startBGM];
        }];
    });
}

@end
