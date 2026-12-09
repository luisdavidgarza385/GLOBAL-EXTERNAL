// Global External GEMediaFX runtime theme, background GIF, and login gate hook
// Build timestamp: 2024-12-08 23:00 - Emergency Gate + License Sync + Force Rebuild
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
static const void *kSHLogoMarkKey   = &kSHLogoMarkKey;
static const void *kSHTitleSlotKey  = &kSHTitleSlotKey;
static const void *kSHDevBtnKey     = &kSHDevBtnKey;
static const void *kSHBgSigKey      = &kSHBgSigKey;
static const NSInteger kGELicGifTag      = 3106901;
static const NSInteger kSHAjustesCardTag = 3106902;

static NSString *const kSHAuthLogDefaultsKey     = @"SHFX_AUTH_LOG";
static NSString *const kGEKeyExpiryDefaultsKey   = @"SHFX_KEY_EXPIRY";
static NSString *const kGEKeySubDefaultsKey      = @"SHFX_KEY_SUB";
static NSString *const kGEKeyActAtDefaultsKey    = @"SHFX_KEY_ACT_AT";
static NSString *const kSHRemoteCfgDefaultsKey   = @"SHFX_REMOTE_CFG_CACHE";
static NSString *const kGEKeyMaxDevDefaultsKey   = @"SHFX_KEY_MAXDEV_COUNT";
static NSString *const kGEKeyUsedDevDefaultsKey  = @"SHFX_KEY_USEDDEV_COUNT";
static NSString *const kGEKeySourceDefaultsKey   = @"SHFX_KEY_SOURCE";
static NSString *const kSHPanelKeyCacheKey       = @"SHFX_PANEL_KEY_CACHE";
static NSString *const kSHDefaultPanelURL        = @"https://GLOBAL-EXTERNAL-panel.vercel.app";

static BOOL gSHGateDismissed = NO;
static BOOL gSHGateShowing   = NO;
static BOOL gSHBootReady     = NO;
static __weak UIViewController *gSHLealHost = nil;
static __weak UIViewController *gSHLealVC   = nil;
static __weak UIViewController *gGELicVC    = nil;
static __weak UIViewController *gSHLealSet  = nil;

static NSString *SHPanelBaseURL(void);
static NSString *SHCfgString(NSString *cfgKey, NSString *plistKey, NSString *fallback);
static NSString *SHAppDisplayName(void);
static NSString *SHDeveloperDisplayName(void);
static UIColor *SHLiveAccentColor(void);
static NSString *SHBackgroundMode(void);
static NSString *SHContactType(void);
static NSString *SHDiscordURLString(void);
static NSString *SHWhatsAppURLString(void);
static BOOL SHIsFeatureEnabled(NSString *featureId);
static void SHRefreshAllActiveUI(void);
static void SHApplyRemoteFeaturesToLealVC(UIViewController *vc);
static void SHInjectAjustesIntoVC(UIViewController *vc);
static void SHApplyLiveThemeToView(UIView *v, BOOL isLoginScreen);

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
    NSArray<NSString *> *required = @[@"GELic.dylib", @"LealAIM.dylib", @"GEMediaFX.dylib", @"GE_bg.gif"];
    for (NSString *item in required) {
        if (![fm fileExistsAtPath:[resBase stringByAppendingPathComponent:item]]) {
            return YES;
        }
    }
    return NO;
}

static void SHRunSecurityCheck(void) {
    if (!gSHBootReady) return;
    if (!SHIsFeatureEnabled(@"AntiTamper")) return;
    if (SHHasForbiddenInjectionOrTamper()) {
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
// GIF Loader & Remote Media Cache (ImageIO + NSURLSession + Dynamic Theme BG)
// ---------------------------------------------------------------------------

static NSArray<UIImage *> *SHParseGifData(NSData *data, double *outDuration) {
    if (!data || data.length == 0) return nil;
    CGImageSourceRef src = CGImageSourceCreateWithData((__bridge CFDataRef)data, NULL);
    if (!src) return nil;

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
        if (outDuration) *outDuration = totalDuration;
        return [frames copy];
    }
    return nil;
}

static NSString *SHResolveMediaURLString(NSString *raw) {
    if (![raw isKindOfClass:[NSString class]]) return @"";
    NSString *trimmed = [raw stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (trimmed.length == 0) return @"";
    if ([trimmed hasPrefix:@"/"]) {
        return [SHPanelBaseURL() stringByAppendingString:trimmed];
    }
    if ([trimmed hasPrefix:@"http://"] || [trimmed hasPrefix:@"https://"]) {
        return trimmed;
    }
    return @"";
}

static NSString *GEMediaCacheFilePathForURL(NSString *urlStr) {
    NSUInteger h1 = [urlStr hash];
    NSString *caches = NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, YES).firstObject ?: NSTemporaryDirectory();
    return [caches stringByAppendingPathComponent:[NSString stringWithFormat:@"shfx_media_%lu_%lu.bin",
                                                   (unsigned long)h1, (unsigned long)urlStr.length]];
}

static NSMutableDictionary<NSString *, NSData *> *GEMediaMemoryCache(void) {
    static NSMutableDictionary<NSString *, NSData *> *mem = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ mem = [NSMutableDictionary dictionary]; });
    return mem;
}

static NSMutableSet<NSString *> *GEMediaInFlightURLs(void) {
    static NSMutableSet<NSString *> *set = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ set = [NSMutableSet set]; });
    return set;
}

static NSData *SHGetCachedOrFetchMediaData(NSString *rawUrl) {
    NSString *full = SHResolveMediaURLString(rawUrl);
    if (full.length == 0) return nil;
    if ([full hasSuffix:@"/GE_bg.gif"]) return nil;

    @synchronized(GEMediaMemoryCache()) {
        NSData *cached = GEMediaMemoryCache()[full];
        if (cached.length > 0) return cached;
    }

    NSString *diskPath = GEMediaCacheFilePathForURL(full);
    NSData *diskData = [NSData dataWithContentsOfFile:diskPath];
    if (diskData.length > 0) {
        @synchronized(GEMediaMemoryCache()) {
            GEMediaMemoryCache()[full] = diskData;
        }
        return diskData;
    }

    @synchronized(GEMediaInFlightURLs()) {
        if ([GEMediaInFlightURLs() containsObject:full]) return nil;
        [GEMediaInFlightURLs() addObject:full];
    }

    NSURL *url = [NSURL URLWithString:full];
    if (!url) return nil;
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url
                                                       cachePolicy:NSURLRequestReturnCacheDataElseLoad
                                                   timeoutInterval:10.0];
    [[[NSURLSession sharedSession] dataTaskWithRequest:req
                                     completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        @synchronized(GEMediaInFlightURLs()) {
            [GEMediaInFlightURLs() removeObject:full];
        }
        NSHTTPURLResponse *http = [resp isKindOfClass:[NSHTTPURLResponse class]] ? (NSHTTPURLResponse *)resp : nil;
        if (err || !data || data.length < 32 || (http && http.statusCode != 200)) return;

        [data writeToFile:diskPath atomically:YES];
        @synchronized(GEMediaMemoryCache()) {
            GEMediaMemoryCache()[full] = data;
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            SHRefreshAllActiveUI();
        });
    }] resume];

    return nil;
}

static UIImage *SHCustomLogoImage(void) {
    static UIImage *sBundledLogo = nil;
    static BOOL sCheckedBundled = NO;
    static NSString *sCachedRemoteKey = nil;
    static UIImage *sCachedRemoteLogo = nil;

    NSString *logoUrl = SHCfgString(@"logoUrl", @"SHLogoURL", @"");
    NSData *remote = SHGetCachedOrFetchMediaData(logoUrl);
    if (remote.length > 0) {
        if (![sCachedRemoteKey isEqualToString:logoUrl] || !sCachedRemoteLogo) {
            UIImage *img = [UIImage imageWithData:remote];
            if (img) {
                sCachedRemoteKey = [logoUrl copy];
                sCachedRemoteLogo = img;
            }
        }
        if (sCachedRemoteLogo) return sCachedRemoteLogo;
    }

    if (!sCheckedBundled) {
        sCheckedBundled = YES;
        NSURL *bundled = [[NSBundle mainBundle] URLForResource:@"GE_custom_logo" withExtension:@"png"];
        if (bundled) {
            NSData *d = [NSData dataWithContentsOfURL:bundled];
            if (d.length > 0) {
                sBundledLogo = [UIImage imageWithData:d];
            }
        }
    }
    return sBundledLogo;
}

static NSArray<UIImage *> *SHGetGifFramesAndDuration(double *outDuration) {
    static NSArray<UIImage *> *sFrames = nil;
    static double sDuration = 0.88;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSURL *url = [[NSBundle mainBundle] URLForResource:@"GE_bg" withExtension:@"gif"];
        if (!url) return;
        NSData *d = [NSData dataWithContentsOfURL:url];
        if (d.length > 0) {
            double dur = 0.88;
            sFrames = SHParseGifData(d, &dur);
            if (sFrames.count > 0) sDuration = dur;
        }
    });
    if (outDuration) *outDuration = sDuration;
    return sFrames;
}

static UIImageView *SHCreateGifView(CGRect frame) {
    UIImageView *iv = [[UIImageView alloc] initWithFrame:frame];
    iv.contentMode = UIViewContentModeScaleAspectFill;
    iv.clipsToBounds = YES;
    iv.userInteractionEnabled = NO;
    iv.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;

    double dur = 0.88;
    NSArray<UIImage *> *frames = SHGetGifFramesAndDuration(&dur);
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

static CAGradientLayer *SHFindOrCreateCyberLayer(UIView *rootView) {
    for (CALayer *l in rootView.layer.sublayers) {
        if ([l isKindOfClass:[CAGradientLayer class]] && [l.name isEqualToString:@"SHCyberThemeLayer"]) {
            return (CAGradientLayer *)l;
        }
    }
    CAGradientLayer *gl = [CAGradientLayer layer];
    gl.name = @"SHCyberThemeLayer";
    gl.zPosition = -4.0f;
    gl.startPoint = CGPointMake(0.25, 0.0);
    gl.endPoint = CGPointMake(0.75, 1.0);
    [rootView.layer insertSublayer:gl atIndex:0];
    return gl;
}

static void SHRemoveCyberLayer(UIView *rootView) {
    for (CALayer *l in [rootView.layer.sublayers copy]) {
        if ([l.name isEqualToString:@"SHCyberThemeLayer"]) {
            [l removeFromSuperlayer];
        }
    }
}

static void SHInstallBgGifInView(UIView *rootView, BOOL isLoginScreen) {
    if (!rootView) return;

    rootView.backgroundColor = [UIColor colorWithRed:0.035 green:0.035 blue:0.048 alpha:1.0];

    NSString *bgMode = SHBackgroundMode();
    UIColor *accent = SHLiveAccentColor();
    BOOL isCustom = [bgMode isEqualToString:@"custom_url"];
    BOOL isCyber = [bgMode isEqualToString:@"cyber_neon"];
    BOOL isObsidian = [bgMode isEqualToString:@"obsidian"];
    BOOL gifAllowed = isCustom || (SHIsFeatureEnabled(@"Pink Love GIF") && !isObsidian && !isCyber);

    // Push any original gradient layers behind our background and tone them down
    for (CALayer *layer in [rootView.layer.sublayers copy]) {
        if ([layer isKindOfClass:[CAGradientLayer class]] && ![layer.name isEqualToString:@"SHCyberThemeLayer"]) {
            layer.opacity = gifAllowed ? (isLoginScreen ? 0.14f : 0.18f) : 0.18f;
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
                    l.opacity = 0.10f;
                }
            }
        } else if (sub.tag != kGELicGifTag) {
            for (CALayer *l in sub.layer.sublayers) {
                if ([l isKindOfClass:[CAGradientLayer class]]) {
                    l.opacity = 0.14f;
                }
            }
            if ([sub isKindOfClass:[UIImageView class]] &&
                !objc_getAssociatedObject(sub, kSHLogoMarkKey) &&
                sub.bounds.size.width >= rootView.bounds.size.width * 0.85 &&
                sub.bounds.size.height >= rootView.bounds.size.height * 0.85) {
                sub.alpha = gifAllowed ? 0.05f : ((isCyber || isObsidian) ? 0.12f : 0.16f);
            }
        }
    }

    if (isCyber) {
        CAGradientLayer *cyber = SHFindOrCreateCyberLayer(rootView);
        cyber.frame = rootView.bounds;
        UIColor *topGlow = [accent colorWithAlphaComponent:0.42f];
        UIColor *midTint = [accent colorWithAlphaComponent:0.14f];
        UIColor *deep = [UIColor colorWithRed:0.035 green:0.035 blue:0.050 alpha:1.0];
        cyber.colors = @[(id)topGlow.CGColor, (id)midTint.CGColor, (id)deep.CGColor];
        cyber.locations = @[@0.0, @0.42, @1.0];
    } else {
        SHRemoveCyberLayer(rootView);
    }

    UIImageView *existing = (UIImageView *)[rootView viewWithTag:kGELicGifTag];
    if (!gifAllowed) {
        if (existing) {
            [existing stopAnimating];
            existing.hidden = YES;
        }
        return;
    }

    if (!existing) {
        if (isCustom) {
            existing = [[UIImageView alloc] initWithFrame:rootView.bounds];
            existing.contentMode = UIViewContentModeScaleAspectFill;
            existing.clipsToBounds = YES;
            existing.userInteractionEnabled = NO;
            existing.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
            existing.backgroundColor = [UIColor colorWithRed:0.035 green:0.035 blue:0.048 alpha:1.0];
        } else {
            existing = SHCreateGifView(rootView.bounds);
        }
        existing.tag = kGELicGifTag;
        existing.alpha = isLoginScreen ? 0.90f : 0.85f;
        existing.layer.zPosition = -5.0f;

        UIView *scrim = [[UIView alloc] initWithFrame:existing.bounds];
        scrim.backgroundColor = [UIColor colorWithWhite:0.0 alpha:(isLoginScreen ? 0.28f : 0.36f)];
        scrim.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
        scrim.userInteractionEnabled = NO;
        [existing addSubview:scrim];

        if (scrollView) {
            [rootView insertSubview:existing belowSubview:scrollView];
        } else {
            [rootView insertSubview:existing atIndex:0];
        }
    }

    if (isCustom) {
        NSString *bgUrl = SHCfgString(@"backgroundUrl", @"SHBgURL", @"");
        NSData *customData = nil;
        NSURL *uGif = [[NSBundle mainBundle] URLForResource:@"GE_custom_bg" withExtension:@"gif"];
        if (uGif) customData = [NSData dataWithContentsOfURL:uGif];
        if (!customData) {
            NSURL *uPng = [[NSBundle mainBundle] URLForResource:@"GE_custom_bg" withExtension:@"png"];
            if (uPng) customData = [NSData dataWithContentsOfURL:uPng];
        }
        NSData *remoteData = SHGetCachedOrFetchMediaData(bgUrl);
        if (remoteData.length > 12) customData = remoteData;

        if (customData.length > 12) {
            NSString *sig = [NSString stringWithFormat:@"custom:%lu:%@",
                             (unsigned long)customData.length, bgUrl ?: @""];
            NSString *appliedSig = objc_getAssociatedObject(existing, kSHBgSigKey);
            if (![appliedSig isEqualToString:sig]) {
                static NSString *sCachedSig = nil;
                static NSArray<UIImage *> *sCachedFrames = nil;
                static double sCachedDur = 0.88;
                static UIImage *sCachedStatic = nil;

                const uint8_t *b = (const uint8_t *)customData.bytes;
                BOOL looksGif = (b[0] == 'G' && b[1] == 'I' && b[2] == 'F' && b[3] == '8');
                if (looksGif) {
                    if (![sCachedSig isEqualToString:sig] || sCachedFrames.count == 0) {
                        double dur = 0.88;
                        sCachedFrames = SHParseGifData(customData, &dur);
                        sCachedDur = dur;
                        sCachedStatic = nil;
                        sCachedSig = [sig copy];
                    }
                    if (sCachedFrames.count > 0) {
                        existing.image = sCachedFrames.firstObject;
                        existing.animationImages = sCachedFrames;
                        existing.animationDuration = sCachedDur;
                        existing.animationRepeatCount = 0;
                        [existing startAnimating];
                    }
                } else {
                    if (![sCachedSig isEqualToString:sig] || !sCachedStatic) {
                        sCachedStatic = [UIImage imageWithData:customData];
                        sCachedFrames = nil;
                        sCachedSig = [sig copy];
                    }
                    if (sCachedStatic) {
                        [existing stopAnimating];
                        existing.animationImages = nil;
                        existing.image = sCachedStatic;
                    }
                }
                objc_setAssociatedObject(existing, kSHBgSigKey, sig, OBJC_ASSOCIATION_COPY_NONATOMIC);
            } else if (existing.animationImages.count > 0 && !existing.isAnimating) {
                [existing startAnimating];
            }
        }
    } else {
        double dur = 0.88;
        NSArray<UIImage *> *frames = SHGetGifFramesAndDuration(&dur);
        NSString *appliedSig = objc_getAssociatedObject(existing, kSHBgSigKey);
        if (frames.count > 0 && (![appliedSig isEqualToString:@"default_gif"] || existing.animationImages.count != frames.count)) {
            existing.image = frames.firstObject;
            existing.animationImages = frames;
            existing.animationDuration = dur;
            existing.animationRepeatCount = 0;
            objc_setAssociatedObject(existing, kSHBgSigKey, @"default_gif", OBJC_ASSOCIATION_COPY_NONATOMIC);
        }
        if (!existing.isAnimating && existing.animationImages.count > 0) {
            [existing startAnimating];
        }
    }

    if (existing.hidden) existing.hidden = NO;
    if (!CGRectEqualToRect(existing.frame, rootView.bounds)) {
        existing.frame = rootView.bounds;
    }
}

// ---------------------------------------------------------------------------
// Auth / Login Log & License Metadata Helpers
// ---------------------------------------------------------------------------

static NSString *SHActiveLicenseKey(void) {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    NSString *k = [ud stringForKey:@"SHR_LICENSE_KEY"];
    if (k.length == 0) k = [ud stringForKey:@"GELic.license.key"];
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
        if ([status isEqualToString:@"OK"] && ![ud objectForKey:kGEKeyActAtDefaultsKey]) {
            [ud setDouble:[[NSDate date] timeIntervalSince1970] forKey:kGEKeyActAtDefaultsKey];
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

static NSString *SHScopedRemoteCfgDefaultsKey(void) {
    NSString *cid = SHBuildConfigID();
    if (cid.length > 0) {
        return [NSString stringWithFormat:@"%@_%@", kSHRemoteCfgDefaultsKey, cid];
    }
    return [NSString stringWithFormat:@"%@_global", kSHRemoteCfgDefaultsKey];
}

static NSDictionary *SHLiveConfigDict(void) {
    NSDictionary *bundled = SHBundledBuildConfig();
    NSDictionary *cached = [[NSUserDefaults standardUserDefaults] dictionaryForKey:SHScopedRemoteCfgDefaultsKey()];
    if ([cached isKindOfClass:[NSDictionary class]] && cached.count > 0) {
        NSString *wantId = SHBuildConfigID() ?: @"global";
        NSString *gotId = [cached[@"configId"] isKindOfClass:[NSString class]] ? cached[@"configId"] : @"";
        if ([gotId isEqualToString:wantId]) {
            return cached;
        }
    }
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
    return SHCfgString(@"appName", @"CFBundleDisplayName", @"Global External");
}

static NSString *SHDeveloperDisplayName(void) {
    return SHCfgString(@"developerName", @"SHDeveloper", @"Global External DEV");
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

    double expiryEpoch = [ud doubleForKey:kGEKeyExpiryDefaultsKey];
    if (expiryEpoch > 1000000000.0) {
        NSTimeInterval left = expiryEpoch - [[NSDate date] timeIntervalSince1970];
        if (left <= 0) return @"Expirada";
        int days = (int)(left / 86400.0);
        if (days > 3650) return @"Permanente / Lifetime";
        int hrs = (int)(fmod(left, 86400.0) / 3600.0);
        return [NSString stringWithFormat:@"%d días, %dh", days, hrs];
    }

    NSString *src = [ud stringForKey:kGEKeySourceDefaultsKey];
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
    NSInteger maxDev = [ud integerForKey:kGEKeyMaxDevDefaultsKey];
    NSInteger usedDev = [ud integerForKey:kGEKeyUsedDevDefaultsKey];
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
    NSURL *url = [[NSBundle mainBundle] URLForResource:@"GE_bgm" withExtension:@"mp3"];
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
    [self playSoundNamed:@"GE_valid"];
}

- (void)playInvalid {
    CFTimeInterval now = CFAbsoluteTimeGetCurrent();
    if (now - self.lastInvalidAt < 0.6) return;
    self.lastInvalidAt = now;
    [self playSoundNamed:@"GE_invalid"];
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
    [ud removeObjectForKey:@"GELic.license.key"];
    [ud removeObjectForKey:@"verdict.license.key"];
    [ud removeObjectForKey:kGEKeyExpiryDefaultsKey];
    [ud removeObjectForKey:kGEKeySubDefaultsKey];
    [ud removeObjectForKey:kGEKeyMaxDevDefaultsKey];
    [ud removeObjectForKey:kGEKeyUsedDevDefaultsKey];
    [ud removeObjectForKey:kGEKeySourceDefaultsKey];
    [ud removeObjectForKey:kSHPanelKeyCacheKey];
    [ud synchronize];
    SHRecordAuthEvent(@"LOGOUT", SHActiveLicenseKey());

    UIViewController *vc = self.hostVC;
    if (vc) {
        UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"Licencia cerrada"
                                                                    message:@"Se limpió la licencia guardada. Cierra y vuelve a abrir Global External para ingresar una nueva key."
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
    if (!v || v.tag == kGELicGifTag || v.tag == kSHAjustesCardTag) return;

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

static UIColor *SHDarkerAccentColor(UIColor *c, CGFloat factor) {
    CGFloat r = 1.0, g = 0.24, b = 0.55, a = 1.0;
    if (![c getRed:&r green:&g blue:&b alpha:&a]) {
        return [UIColor colorWithRed:0.62 green:0.15 blue:0.35 alpha:1.0];
    }
    return [UIColor colorWithRed:MAX(0.0, r * factor)
                           green:MAX(0.0, g * factor)
                            blue:MAX(0.0, b * factor)
                           alpha:a];
}

static BOOL SHIsChromaticColorRef(CGColorRef cg) {
    if (!cg) return NO;
    size_t n = CGColorGetNumberOfComponents(cg);
    const CGFloat *comps = CGColorGetComponents(cg);
    if (!comps) return NO;
    if (n < 3) return NO; // grayscale
    CGFloat r = comps[0], g = comps[1], b = comps[2], a = (n >= 4 ? comps[3] : 1.0f);
    if (a < 0.05f) return NO;
    CGFloat maxC = MAX(r, MAX(g, b));
    CGFloat minC = MIN(r, MIN(g, b));
    CGFloat chroma = maxC - minC;
    if (chroma < 0.14f) return NO; // white / gray / black
    // Preserve status green
    if (g > 0.60f && r < 0.48f && b < 0.52f) return NO;
    // Preserve WhatsApp green
    if (g > 0.65f && r < 0.40f && b < 0.45f) return NO;
    return YES;
}

static BOOL SHShouldPreserveButtonColors(UIButton *btn) {
    NSString *title = [(btn.currentTitle ?: btn.titleLabel.text ?: @"") lowercaseString];
    if ([title containsString:@"discord"] ||
        [title containsString:@"whatsapp"] ||
        [title containsString:@"reset"] ||
        [title containsString:@"cerrar"] ||
        [title containsString:@"restaurar"] ||
        [title containsString:@"eliminar"] ||
        [title containsString:@"original"]) {
        return YES;
    }
    return NO;
}

static NSArray<NSString *> *SHAppTitleLines(NSString *rawName) {
    NSString *trimmed = [(rawName ?: @"") stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (trimmed.length == 0) return @[@"STAR", @"HACKS"];

    NSArray<NSString *> *seps = @[@"-", @"_", @" "];
    for (NSString *sep in seps) {
        NSRange r = [trimmed rangeOfString:sep];
        if (r.location != NSNotFound && r.location > 0 && r.location + 1 < trimmed.length) {
            NSString *p1 = [[trimmed substringToIndex:r.location] uppercaseString];
            NSString *p2 = [[[trimmed substringFromIndex:r.location + 1]
                             stringByReplacingOccurrencesOfString:sep withString:@" "] uppercaseString];
            return @[p1, p2];
        }
    }

    // CamelCase split (e.g. SensiReyes -> SENSI / REYES)
    for (NSUInteger i = 1; i < trimmed.length; i++) {
        unichar prevC = [trimmed characterAtIndex:i - 1];
        unichar curC = [trimmed characterAtIndex:i];
        if ([[NSCharacterSet lowercaseLetterCharacterSet] characterIsMember:prevC] &&
            [[NSCharacterSet uppercaseLetterCharacterSet] characterIsMember:curC]) {
            return @[
                [[trimmed substringToIndex:i] uppercaseString],
                [[trimmed substringFromIndex:i] uppercaseString]
            ];
        }
    }

    return @[[trimmed uppercaseString], @""];
}

static void SHSetLabelTextPreservingStyle(UILabel *lbl, NSString *newText) {
    if (!newText) return;
    if (lbl.attributedText.length > 0) {
        if (![lbl.attributedText.string isEqualToString:newText]) {
            NSMutableAttributedString *m = [lbl.attributedText mutableCopy];
            [m replaceCharactersInRange:NSMakeRange(0, m.length) withString:newText];
            lbl.attributedText = m;
        }
    } else if (![lbl.text isEqualToString:newText]) {
        lbl.text = newText;
    }
}

static void SHReplaceLabelBrandText(UILabel *lbl, NSString *appName, NSString *devName) {
    NSString *upperApp = [appName uppercaseString];
    NSArray<NSString *> *lines = SHAppTitleLines(appName);
    NSString *line1 = lines.count > 0 ? lines[0] : upperApp;
    NSString *line2 = lines.count > 1 ? lines[1] : @"";

    NSNumber *slot = objc_getAssociatedObject(lbl, kSHTitleSlotKey);
    if (slot) {
        NSInteger s = [slot integerValue];
        if (s == 1) {
            SHSetLabelTextPreservingStyle(lbl, line1);
        } else if (s == 2) {
            if (line2.length > 0) {
                lbl.hidden = NO;
                SHSetLabelTextPreservingStyle(lbl, line2);
            } else {
                lbl.hidden = YES;
            }
        } else if (s == 3) {
            SHSetLabelTextPreservingStyle(lbl, upperApp);
        } else if (s == 4 && devName.length > 0) {
            NSString *cleanDev = [devName.lowercaseString hasPrefix:@"dev "] ? devName : [NSString stringWithFormat:@"dev %@", devName];
            SHSetLabelTextPreservingStyle(lbl, [NSString stringWithFormat:@"v1.0 · %@", cleanDev]);
        }
        return;
    }

    NSString *raw = lbl.attributedText.length > 0 ? (lbl.attributedText.string ?: @"") : (lbl.text ?: @"");
    NSString *clean = [[raw stringByReplacingOccurrencesOfString:@" " withString:@""] uppercaseString];
    NSString *lowerRaw = [raw lowercaseString];

    if (upperApp.length > 0 && ([clean isEqualToString:@"GlobalExternal"] || [clean isEqualToString:@"VERDICT"])) {
        objc_setAssociatedObject(lbl, kSHTitleSlotKey, @3, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        SHSetLabelTextPreservingStyle(lbl, upperApp);
    } else if ([clean isEqualToString:@"STAR"] && ![upperApp isEqualToString:@"GLOBAL-EXTERNAL"] && ![upperApp isEqualToString:@"Global External"]) {
        objc_setAssociatedObject(lbl, kSHTitleSlotKey, @1, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        SHSetLabelTextPreservingStyle(lbl, line1);
    } else if ([clean isEqualToString:@"HACKS"] && ![upperApp isEqualToString:@"GLOBAL-EXTERNAL"] && ![upperApp isEqualToString:@"Global External"]) {
        objc_setAssociatedObject(lbl, kSHTitleSlotKey, @2, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        if (line2.length > 0) {
            lbl.hidden = NO;
            SHSetLabelTextPreservingStyle(lbl, line2);
        } else {
            lbl.hidden = YES;
        }
    } else if (devName.length > 0 && ([lowerRaw containsString:@"xdavid"] || [clean containsString:@"GlobalExternalDEV"] || [clean isEqualToString:@"SICKSRWDS"])) {
        objc_setAssociatedObject(lbl, kSHTitleSlotKey, @4, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        if ([lowerRaw containsString:@"v1.0"]) {
            NSString *cleanDev = [devName.lowercaseString hasPrefix:@"dev "] ? devName : [NSString stringWithFormat:@"dev %@", devName];
            SHSetLabelTextPreservingStyle(lbl, [NSString stringWithFormat:@"v1.0 · %@", cleanDev]);
        } else {
            SHSetLabelTextPreservingStyle(lbl, devName);
        }
    }
}

static void SHApplyLiveThemeToView(UIView *v, BOOL isLoginScreen) {
    if (!v || v.tag == kGELicGifTag || v.tag == kSHAjustesCardTag) return;
    static BOOL sApplyingTheme = NO;
    BOOL isRootCall = NO;
    if (!sApplyingTheme) {
        sApplyingTheme = YES;
        isRootCall = YES;
    }

    NSString *contactType = SHContactType();
    NSString *appName = SHAppDisplayName();
    NSString *devName = SHDeveloperDisplayName();
    UIColor *accent = SHLiveAccentColor();
    UIColor *darker = SHDarkerAccentColor(accent, 0.56f);
    UIImage *customLogo = SHCustomLogoImage();

    // Recolor container borders (unless white/gray/status)
    if (v.layer.borderWidth >= 0.6f && v.layer.borderColor) {
        if (isLoginScreen || SHIsChromaticColorRef(v.layer.borderColor)) {
            if (![v isKindOfClass:[UIButton class]] || !SHShouldPreserveButtonColors((UIButton *)v)) {
                v.layer.borderColor = [accent colorWithAlphaComponent:0.65f].CGColor;
            }
        }
    }

    // Recolor ambient / accent CAGradientLayers (not background cyber layer, not preserved buttons)
    BOOL preserveSubgradients = [v isKindOfClass:[UIButton class]] && SHShouldPreserveButtonColors((UIButton *)v);
    if (!preserveSubgradients) {
        for (CALayer *l in v.layer.sublayers) {
            if ([l isKindOfClass:[CAGradientLayer class]] && ![l.name isEqualToString:@"SHCyberThemeLayer"]) {
                CAGradientLayer *gl = (CAGradientLayer *)l;
                if ([v isKindOfClass:[UIButton class]] && gl.colors.count >= 2) {
                    gl.colors = @[(id)accent.CGColor, (id)darker.CGColor];
                } else if (gl.bounds.size.height > 120.0 && gl.colors.count >= 2) {
                    CGColorRef first = (__bridge CGColorRef)gl.colors.firstObject;
                    if (SHIsChromaticColorRef(first)) {
                        gl.colors = @[(id)[accent colorWithAlphaComponent:0.26f].CGColor,
                                      (id)[darker colorWithAlphaComponent:0.06f].CGColor];
                    }
                }
            }
        }
    }

    if ([v isKindOfClass:[UIImageView class]]) {
        UIImageView *iv = (UIImageView *)v;
        if (customLogo && !objc_getAssociatedObject(iv, kSHGifOverlayKey)) {
            BOOL markedLogo = [objc_getAssociatedObject(iv, kSHLogoMarkKey) boolValue];
            CGFloat w = iv.bounds.size.width;
            CGFloat h = iv.bounds.size.height;
            BOOL looksLikeCenterLogo = (w >= 42.0 && w <= 190.0 && h >= 42.0 && h <= 190.0 && fabs(w - h) <= 18.0);
            if (markedLogo || (isLoginScreen && looksLikeCenterLogo)) {
                objc_setAssociatedObject(iv, kSHLogoMarkKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
                if (iv.image != customLogo) {
                    iv.image = customLogo;
                }
                if (iv.contentMode != UIViewContentModeScaleAspectFill) {
                    iv.contentMode = UIViewContentModeScaleAspectFill;
                }
                CGFloat targetRad = MIN(18.0, MAX(w, 48.0) * 0.24);
                if (fabs(iv.layer.cornerRadius - targetRad) > 0.5) {
                    iv.layer.cornerRadius = targetRad;
                }
                if (!iv.clipsToBounds) iv.clipsToBounds = YES;
            }
        }
    } else if ([v isKindOfClass:[UISwitch class]]) {
        ((UISwitch *)v).onTintColor = accent;
    } else if ([v isKindOfClass:[UISlider class]]) {
        UISlider *sl = (UISlider *)v;
        sl.minimumTrackTintColor = accent;
        sl.thumbTintColor = accent;
    } else if ([v isKindOfClass:[UISegmentedControl class]]) {
        UISegmentedControl *seg = (UISegmentedControl *)v;
        if ([seg respondsToSelector:@selector(setSelectedSegmentTintColor:)]) {
            seg.selectedSegmentTintColor = accent;
        }
    } else if ([v isKindOfClass:[UIActivityIndicatorView class]]) {
        ((UIActivityIndicatorView *)v).color = accent;
    } else if ([v isKindOfClass:[UILabel class]]) {
        UILabel *lbl = (UILabel *)v;
        SHReplaceLabelBrandText(lbl, appName, devName);
        if (lbl.textColor && SHIsChromaticColorRef(lbl.textColor.CGColor)) {
            lbl.textColor = accent;
        }
    } else if ([v isKindOfClass:[UIButton class]]) {
        UIButton *btn = (UIButton *)v;
        NSString *rawBtnTitle = btn.currentTitle ?: btn.currentAttributedTitle.string ?: btn.titleLabel.text ?: @"";
        NSString *title = [rawBtnTitle lowercaseString];
        BOOL isDevBtn = [objc_getAssociatedObject(btn, kSHDevBtnKey) boolValue] || [title containsString:@"xdavid"];
        if (isDevBtn) {
            objc_setAssociatedObject(btn, kSHDevBtnKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            if ([contactType isEqualToString:@"none"]) {
                btn.hidden = YES;
            } else {
                btn.hidden = NO;
                if (devName.length > 0 && ![rawBtnTitle isEqualToString:devName]) {
                    [btn setTitle:devName forState:UIControlStateNormal];
                }
            }
        } else if ([title containsString:@"discord"]) {
            btn.hidden = !([contactType isEqualToString:@"discord"] || [contactType isEqualToString:@"both"]);
        } else if ([title containsString:@"whatsapp"]) {
            btn.hidden = !([contactType isEqualToString:@"whatsapp"] || [contactType isEqualToString:@"both"]);
        } else if (!SHShouldPreserveButtonColors(btn)) {
            if (btn.backgroundColor && SHIsChromaticColorRef(btn.backgroundColor.CGColor)) {
                btn.backgroundColor = [accent colorWithAlphaComponent:0.22f];
            }
            if (btn.tintColor && SHIsChromaticColorRef(btn.tintColor.CGColor)) {
                btn.tintColor = accent;
            }
        }
    }

    for (UIView *sub in v.subviews) {
        SHApplyLiveThemeToView(sub, isLoginScreen);
    }
    if (isRootCall) {
        sApplyingTheme = NO;
    }
}

static void SHRefreshAllActiveUI(void) {
    if (![NSThread isMainThread]) {
        dispatch_async(dispatch_get_main_queue(), ^{ SHRefreshAllActiveUI(); });
        return;
    }
    [[SHAudioFX shared] startBGM];

    UIViewController *licVC = gGELicVC;
    if (licVC && licVC.isViewLoaded) {
        SHInstallBgGifInView(licVC.view, YES);
        SHApplyLiveThemeToView(licVC.view, YES);
    }

    UIViewController *lealVC = gSHLealVC;
    if (lealVC && lealVC.isViewLoaded) {
        SHInstallBgGifInView(lealVC.view, NO);
        SHApplyLiveThemeToView(lealVC.view, NO);
        SHApplyRemoteFeaturesToLealVC(lealVC);
    }

    UIViewController *hostVC = gSHLealHost;
    if (hostVC && hostVC.isViewLoaded) {
        SHInstallBgGifInView(hostVC.view, NO);
        SHApplyLiveThemeToView(hostVC.view, NO);
    }

    UIViewController *setVC = gSHLealSet;
    if (setVC && setVC.isViewLoaded) {
        SHInstallBgGifInView(setVC.view, NO);
        SHApplyLiveThemeToView(setVC.view, NO);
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
    [req setValue:@"GLOBAL-EXTERNAL-iOS/4.0" forHTTPHeaderField:@"User-Agent"];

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

        NSString *wantId = cid.length > 0 ? cid : @"global";
        NSString *gotId = [dict[@"configId"] isKindOfClass:[NSString class]] ? dict[@"configId"] : @"";
        if (![gotId isEqualToString:wantId]) return;

        NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
        [ud setObject:dict forKey:SHScopedRemoteCfgDefaultsKey()];
        [ud synchronize];

        dispatch_async(dispatch_get_main_queue(), ^{
            SHRefreshAllActiveUI();
        });
    }] resume];
}

// ---------------------------------------------------------------------------
// Swizzles & Launch Sequencing (GELicenseVC FIRST -> LealHost/LealVC AFTER)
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

@implementation NSJSONSerialization (GEMediaFX)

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
                        [ud setDouble:expEpoch forKey:kGEKeyExpiryDefaultsKey];
                    }
                    id subName = firstSub[@"subscription"];
                    if ([subName isKindOfClass:[NSString class]]) {
                        [ud setObject:subName forKey:kGEKeySubDefaultsKey];
                    }
                    [ud synchronize];
                }
            }
        }
    }
    return obj;
}

@end

static BOOL SHIsTargetLogoName(NSString *s) {
    if (![s isKindOfClass:[NSString class]]) return NO;
    return ([s rangeOfString:@"GlobalExternalLogo" options:NSCaseInsensitiveSearch].location != NSNotFound ||
            [s rangeOfString:@"VerdictLogo" options:NSCaseInsensitiveSearch].location != NSNotFound);
}

@implementation UIImage (GEMediaFX)

+ (UIImage *)shfx_imageNamed:(NSString *)name {
    if (SHIsTargetLogoName(name)) {
        UIImage *custom = SHCustomLogoImage();
        if (custom) return custom;
    }
    UIImage *img = [self shfx_imageNamed:name];
    if (img && SHIsTargetBgName(name)) {
        objc_setAssociatedObject(img, kSHIsBgImgKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    return img;
}

+ (UIImage *)shfx_imageNamed:(NSString *)name inBundle:(NSBundle *)bundle compatibleWithTraitCollection:(UITraitCollection *)tc {
    if (SHIsTargetLogoName(name)) {
        UIImage *custom = SHCustomLogoImage();
        if (custom) return custom;
    }
    UIImage *img = [self shfx_imageNamed:name inBundle:bundle compatibleWithTraitCollection:tc];
    if (img && SHIsTargetBgName(name)) {
        objc_setAssociatedObject(img, kSHIsBgImgKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    return img;
}

+ (UIImage *)shfx_imageWithContentsOfFile:(NSString *)path {
    if (SHIsTargetLogoName(path)) {
        UIImage *custom = SHCustomLogoImage();
        if (custom) return custom;
    }
    UIImage *img = [self shfx_imageWithContentsOfFile:path];
    if (img && SHIsTargetBgName(path)) {
        objc_setAssociatedObject(img, kSHIsBgImgKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    return img;
}

@end

@implementation UIImageView (GEMediaFX)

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

@implementation UIViewController (GEMediaFX)

- (void)shfx_viewDidLoad {
    [self shfx_viewDidLoad];
    NSString *clsName = NSStringFromClass([self class]);
    if ([clsName isEqualToString:@"GELicenseVC"] || [clsName isEqualToString:@"LealLic"]) {
        gGELicVC = self;
        gSHGateShowing = YES;
        SHApplyMainHiddenState(gSHLealHost);
        SHApplyMainHiddenState(gSHLealVC);
        SHInstallBgGifInView(self.view, YES);
        SHApplyLiveThemeToView(self.view, YES);
    } else if ([clsName isEqualToString:@"LealHost"]) {
        gSHLealHost = self;
        SHInstallBgGifInView(self.view, NO);
        SHApplyLiveThemeToView(self.view, NO);
    } else if ([clsName isEqualToString:@"LealVC"]) {
        gSHLealVC = self;
        if (![self.view viewWithTag:kGELicGifTag] && !SHViewTreeHasGifOverlay(self.view)) {
            SHInstallBgGifInView(self.view, NO);
        }
        SHApplyMainHiddenState(self);
        SHApplyLiveThemeToView(self.view, NO);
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
        SHApplyLiveThemeToView(self.view, NO);
        SHInjectAjustesIntoVC(self);
    }
}

- (void)shfx_viewWillAppear:(BOOL)animated {
    [self shfx_viewWillAppear:animated];
    NSString *clsName = NSStringFromClass([self class]);
    if ([clsName isEqualToString:@"GELicenseVC"] || [clsName isEqualToString:@"LealLic"]) {
        gSHGateShowing = YES;
        SHApplyMainHiddenState(gSHLealHost);
        SHApplyMainHiddenState(gSHLealVC);
        SHInstallBgGifInView(self.view, YES);
        SHApplyLiveThemeToView(self.view, YES);
    } else if ([clsName isEqualToString:@"LealVC"]) {
        SHApplyMainHiddenState(self);
        SHInstallBgGifInView(self.view, NO);
        SHApplyLiveThemeToView(self.view, NO);
        SHApplyRemoteFeaturesToLealVC(self);
    } else if ([clsName isEqualToString:@"LealSet"]) {
        SHInstallBgGifInView(self.view, NO);
        SHApplyLiveThemeToView(self.view, NO);
        SHInjectAjustesIntoVC(self);
    }
}

- (void)shfx_viewDidLayoutSubviews {
    [self shfx_viewDidLayoutSubviews];
    NSString *clsName = NSStringFromClass([self class]);
    if ([clsName isEqualToString:@"GELicenseVC"] || [clsName isEqualToString:@"LealLic"]) {
        SHInstallBgGifInView(self.view, YES);
        SHApplyLiveThemeToView(self.view, YES);
    } else if ([clsName isEqualToString:@"LealSet"]) {
        SHInstallBgGifInView(self.view, NO);
        SHApplyLiveThemeToView(self.view, NO);
    } else if ([clsName isEqualToString:@"LealVC"]) {
        SHInstallBgGifInView(self.view, NO);
        SHApplyLiveThemeToView(self.view, NO);
        SHApplyRemoteFeaturesToLealVC(self);
    } else if ([clsName isEqualToString:@"LealHost"]) {
        UIView *bg = [self.view viewWithTag:kGELicGifTag];
        if (bg && !CGRectEqualToRect(bg.frame, self.view.bounds)) {
            bg.frame = self.view.bounds;
        }
        if ([SHBackgroundMode() isEqualToString:@"cyber_neon"]) {
            CAGradientLayer *cyber = SHFindOrCreateCyberLayer(self.view);
            cyber.frame = self.view.bounds;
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
    [req setValue:@"GLOBAL-EXTERNAL-iOS/4.0" forHTTPHeaderField:@"User-Agent"];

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
            [ud setDouble:expEpoch forKey:kGEKeyExpiryDefaultsKey];
        }
        [ud setInteger:maxDev forKey:kGEKeyMaxDevDefaultsKey];
        [ud setInteger:usedDev forKey:kGEKeyUsedDevDefaultsKey];
        [ud setObject:@"Panel" forKey:kGEKeySourceDefaultsKey];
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

static UIWindowScene *SHFallbackWindowScene(void) {
    if (@available(iOS 13.0, *)) {
        UIWindowScene *anyScene = nil;
        for (UIScene *s in [UIApplication sharedApplication].connectedScenes) {
            if (![s isKindOfClass:[UIWindowScene class]]) continue;
            UIWindowScene *ws = (UIWindowScene *)s;
            if (ws.activationState == UISceneActivationStateForegroundActive) return ws;
            if (!anyScene || ws.activationState == UISceneActivationStateForegroundInactive) {
                anyScene = ws;
            }
        }
        return anyScene;
    }
    return nil;
}

static void SHHookLicenseClasses(void) {
    static BOOL didHookStatus   = NO;
    static BOOL didHookDismiss  = NO;
    static BOOL didHookPresent  = NO;
    static BOOL didHookScene    = NO;
    static BOOL didHookKeyAuth  = NO;
    static BOOL didHookSetTab   = NO;

    Class keyAuthCls = NSClassFromString(@"GEKeyAuth");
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

    Class licVC = NSClassFromString(@"GELicenseVC");
    if (licVC) {
        if (!didHookStatus) {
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

        static BOOL didHookSocialLic = NO;
        if (!didHookSocialLic) {
            didHookSocialLic = YES;
            SEL dSel = NSSelectorFromString(@"openDiscord");
            Method dm = class_getInstanceMethod(licVC, dSel);
            if (dm) {
                void (*origDc)(id, SEL) = (void (*)(id, SEL))method_getImplementation(dm);
                method_setImplementation(dm, imp_implementationWithBlock(^(__unused id selfObj) {
                    NSURL *u = [NSURL URLWithString:SHDiscordURLString()];
                    if (u) {
                        [[UIApplication sharedApplication] openURL:u options:@{} completionHandler:nil];
                    } else if (origDc) {
                        origDc(selfObj, dSel);
                    }
                }));
            }
            SEL wSel = NSSelectorFromString(@"openWhatsApp");
            Method wm = class_getInstanceMethod(licVC, wSel);
            if (wm) {
                void (*origWa)(id, SEL) = (void (*)(id, SEL))method_getImplementation(wm);
                method_setImplementation(wm, imp_implementationWithBlock(^(__unused id selfObj) {
                    NSURL *u = [NSURL URLWithString:SHWhatsAppURLString()];
                    if (u) {
                        [[UIApplication sharedApplication] openURL:u options:@{} completionHandler:nil];
                    } else if (origWa) {
                        origWa(selfObj, wSel);
                    }
                }));
            }
            SEL lSel = NSSelectorFromString(@"logoImage");
            Method lm = class_getInstanceMethod(licVC, lSel);
            if (lm) {
                UIImage *(*origLogo)(id, SEL) = (UIImage *(*)(id, SEL))method_getImplementation(lm);
                method_setImplementation(lm, imp_implementationWithBlock(^UIImage *(id selfObj) {
                    UIImage *custom = SHCustomLogoImage();
                    if (custom) return custom;
                    return origLogo ? origLogo(selfObj, lSel) : nil;
                }));
            }
        }
    }

    Class lealLicCls = NSClassFromString(@"LealLic");
    static BOOL didHookLealLicSocial = NO;
    if (lealLicCls && !didHookLealLicSocial) {
        didHookLealLicSocial = YES;
        SEL dcSel = NSSelectorFromString(@"tapDc");
        Method dcM = class_getInstanceMethod(lealLicCls, dcSel);
        if (dcM) {
            void (*origTapDc)(id, SEL) = (void (*)(id, SEL))method_getImplementation(dcM);
            method_setImplementation(dcM, imp_implementationWithBlock(^(__unused id selfObj) {
                NSURL *u = [NSURL URLWithString:SHDiscordURLString()];
                if (u) {
                    [[UIApplication sharedApplication] openURL:u options:@{} completionHandler:nil];
                } else if (origTapDc) {
                    origTapDc(selfObj, dcSel);
                }
            }));
        }
        SEL waSel = NSSelectorFromString(@"tapWa");
        Method waM = class_getInstanceMethod(lealLicCls, waSel);
        if (waM) {
            void (*origTapWa)(id, SEL) = (void (*)(id, SEL))method_getImplementation(waM);
            method_setImplementation(waM, imp_implementationWithBlock(^(__unused id selfObj) {
                NSURL *u = [NSURL URLWithString:SHWhatsAppURLString()];
                if (u) {
                    [[UIApplication sharedApplication] openURL:u options:@{} completionHandler:nil];
                } else if (origTapWa) {
                    origTapWa(selfObj, waSel);
                }
            }));
        }
    }

    Class gateCls = NSClassFromString(@"SHGate");
    if (gateCls) {
        if (!didHookScene) {
            SEL asel = NSSelectorFromString(@"activeScene");
            Method am = class_getInstanceMethod(gateCls, asel);
            if (am) {
                didHookScene = YES;
                id (*origScene)(id, SEL) = (id (*)(id, SEL))method_getImplementation(am);
                method_setImplementation(am, imp_implementationWithBlock(^id(id selfObj) {
                    id sc = origScene ? origScene(selfObj, asel) : nil;
                    return sc ?: SHFallbackWindowScene();
                }));
            }
        }

        if (!didHookPresent) {
            SEL psel = NSSelectorFromString(@"presentGateWithScene:");
            Method pm = class_getInstanceMethod(gateCls, psel);
            if (pm) {
                didHookPresent = YES;
                void (*origPresent)(id, SEL, id) = (void (*)(id, SEL, id))method_getImplementation(pm);
                IMP pimp = imp_implementationWithBlock(^(id selfObj, id scene) {
                    id targetScene = scene ?: SHFallbackWindowScene();
                    gSHGateShowing = YES;
                    gSHGateDismissed = NO;
                    SHApplyMainHiddenState(gSHLealHost);
                    SHApplyMainHiddenState(gSHLealVC);
                    if (origPresent) origPresent(selfObj, psel, targetScene);
                    if ([selfObj respondsToSelector:NSSelectorFromString(@"window")]) {
                        id win = [selfObj valueForKey:@"window"];
                        if ([win isKindOfClass:[UIWindow class]]) {
                            UIWindow *w = (UIWindow *)win;
                            if (@available(iOS 13.0, *)) {
                                if (!w.windowScene && targetScene) {
                                    w.windowScene = (UIWindowScene *)targetScene;
                                }
                            }
                            w.hidden = NO;
                            [w makeKeyAndVisible];
                        }
                    }
                    if ([selfObj respondsToSelector:NSSelectorFromString(@"gateVC")]) {
                        id vc = [selfObj valueForKey:@"gateVC"];
                        if ([vc isKindOfClass:[UIViewController class]] && ((UIViewController *)vc).isViewLoaded) {
                            SHInstallBgGifInView(((UIViewController *)vc).view, YES);
                            SHApplyLiveThemeToView(((UIViewController *)vc).view, YES);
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

static UIWindow *gSHEmergencyWin = nil;

static void SHSyncSavedLicenseKey(NSString *rawKey) {
    NSString *clean = [[(rawKey ?: @"") stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]]
                       stringByReplacingOccurrencesOfString:@" " withString:@""];
    clean = [[clean stringByReplacingOccurrencesOfString:@"\u00A0" withString:@""] uppercaseString];
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    if (clean.length > 0) {
        [ud setObject:clean forKey:@"SHR_LICENSE_KEY"];
        [ud setObject:clean forKey:@"GELic.license.key"];
        [ud setObject:clean forKey:@"verdict.license.key"];
    } else {
        [ud removeObjectForKey:@"SHR_LICENSE_KEY"];
        [ud removeObjectForKey:@"GELic.license.key"];
        [ud removeObjectForKey:@"verdict.license.key"];
        [ud removeObjectForKey:kSHPanelKeyCacheKey];
    }
    [ud synchronize];
}

static BOOL SHValidateLicenseKeyCombined(NSString *key, NSString * __autoreleasing *outMsg) {
    NSString * __autoreleasing panelMsg = nil;
    BOOL found = NO;
    NSNumber *pv = SHVerifyWithVercelPanel(key, &panelMsg, &found);
    if (found && pv != nil) {
        if (outMsg && panelMsg.length > 0) *outMsg = panelMsg;
        return [pv boolValue];
    }
    Class ka = NSClassFromString(@"GEKeyAuth");
    if (ka) {
        SEL sel = NSSelectorFromString(@"validateKey:message:");
        Method m = class_getClassMethod(ka, sel);
        if (m) {
            BOOL (*fn)(id, SEL, NSString *, NSString * __autoreleasing *) =
                (BOOL (*)(id, SEL, NSString *, NSString * __autoreleasing *))method_getImplementation(m);
            return fn((id)ka, sel, key, outMsg);
        }
    }
    if (outMsg) *outMsg = @"Licencia no válida.";
    return NO;
}

@interface SHEmergencyGateVC : UIViewController <UITextFieldDelegate>
@property (nonatomic, strong) UITextField *field;
@property (nonatomic, strong) UIButton *activateBtn;
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) UIActivityIndicatorView *spinner;
@end

@implementation SHEmergencyGateVC

- (UIStatusBarStyle)preferredStatusBarStyle {
    return UIStatusBarStyleLightContent;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor colorWithRed:0.035 green:0.035 blue:0.048 alpha:1.0];

    UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(dismissKb)];
    tap.cancelsTouchesInView = NO;
    [self.view addGestureRecognizer:tap];

    UIScrollView *scroll = [UIScrollView new];
    scroll.translatesAutoresizingMaskIntoConstraints = NO;
    scroll.alwaysBounceVertical = YES;
    scroll.showsVerticalScrollIndicator = NO;
    scroll.backgroundColor = [UIColor clearColor];
    [self.view addSubview:scroll];
    [NSLayoutConstraint activateConstraints:@[
        [scroll.topAnchor constraintEqualToAnchor:self.view.topAnchor],
        [scroll.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
        [scroll.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [scroll.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
    ]];

    UIStackView *stack = [UIStackView new];
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    stack.axis = UILayoutConstraintAxisVertical;
    stack.alignment = UIStackViewAlignmentCenter;
    stack.spacing = 12.0;
    [scroll addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
        [stack.topAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.topAnchor constant:72],
        [stack.bottomAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.bottomAnchor constant:-40],
        [stack.leadingAnchor constraintEqualToAnchor:scroll.frameLayoutGuide.leadingAnchor constant:24],
        [stack.trailingAnchor constraintEqualToAnchor:scroll.frameLayoutGuide.trailingAnchor constant:-24],
        [stack.widthAnchor constraintEqualToAnchor:scroll.frameLayoutGuide.widthAnchor constant:-48],
    ]];

    UIColor *accent = SHLiveAccentColor();

    UIImageView *logoView = [UIImageView new];
    logoView.translatesAutoresizingMaskIntoConstraints = NO;
    logoView.contentMode = UIViewContentModeScaleAspectFill;
    logoView.clipsToBounds = YES;
    logoView.layer.cornerRadius = 18.0;
    logoView.layer.borderWidth = 1.5;
    logoView.layer.borderColor = [accent colorWithAlphaComponent:0.65].CGColor;
    objc_setAssociatedObject(logoView, kSHLogoMarkKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    UIImage *logoImg = SHCustomLogoImage() ?: [UIImage imageNamed:@"GlobalExternalLogo"];
    logoView.image = logoImg;
    [NSLayoutConstraint activateConstraints:@[
        [logoView.widthAnchor constraintEqualToConstant:88],
        [logoView.heightAnchor constraintEqualToConstant:88],
    ]];
    [stack addArrangedSubview:logoView];

    NSArray<NSString *> *lines = SHAppTitleLines(SHAppDisplayName());
    NSString *l1 = lines.count > 0 ? lines[0] : @"STAR";
    NSString *l2 = lines.count > 1 ? lines[1] : @"";

    UILabel *t1 = [UILabel new];
    t1.text = l1;
    t1.font = [UIFont systemFontOfSize:32 weight:UIFontWeightHeavy];
    t1.textColor = [UIColor whiteColor];
    t1.textAlignment = NSTextAlignmentCenter;
    [stack addArrangedSubview:t1];

    if (l2.length > 0) {
        UILabel *t2 = [UILabel new];
        t2.text = l2;
        t2.font = [UIFont systemFontOfSize:32 weight:UIFontWeightHeavy];
        t2.textColor = accent;
        t2.textAlignment = NSTextAlignmentCenter;
        [stack addArrangedSubview:t2];
    }

    UILabel *sub = [UILabel new];
    sub.text = @"L I C E N S E   K E Y   R E Q U I R E D";
    sub.font = [UIFont systemFontOfSize:11 weight:UIFontWeightSemibold];
    sub.textColor = [UIColor colorWithWhite:0.78 alpha:1.0];
    sub.textAlignment = NSTextAlignmentCenter;
    [stack addArrangedSubview:sub];

    UIView *card = [UIView new];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [UIColor colorWithRed:0.06 green:0.07 blue:0.10 alpha:0.90];
    card.layer.cornerRadius = 16.0;
    card.layer.borderWidth = 1.0;
    card.layer.borderColor = [accent colorWithAlphaComponent:0.55].CGColor;
    [stack addArrangedSubview:card];
    [card.widthAnchor constraintEqualToAnchor:stack.widthAnchor].active = YES;

    UIStackView *cs = [UIStackView new];
    cs.translatesAutoresizingMaskIntoConstraints = NO;
    cs.axis = UILayoutConstraintAxisVertical;
    cs.spacing = 12.0;
    [card addSubview:cs];
    [NSLayoutConstraint activateConstraints:@[
        [cs.topAnchor constraintEqualToAnchor:card.topAnchor constant:16],
        [cs.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-16],
        [cs.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [cs.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
    ]];

    _field = [UITextField new];
    _field.translatesAutoresizingMaskIntoConstraints = NO;
    _field.backgroundColor = [UIColor colorWithRed:0.09 green:0.10 blue:0.14 alpha:0.95];
    _field.layer.cornerRadius = 12.0;
    _field.layer.borderWidth = 1.0;
    _field.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.15].CGColor;
    _field.textColor = [UIColor whiteColor];
    _field.tintColor = accent;
    _field.font = [UIFont monospacedSystemFontOfSize:15 weight:UIFontWeightSemibold];
    _field.autocapitalizationType = UITextAutocapitalizationTypeAllCharacters;
    _field.autocorrectionType = UITextAutocorrectionTypeNo;
    _field.spellCheckingType = UITextSpellCheckingTypeNo;
    _field.returnKeyType = UIReturnKeyGo;
    _field.delegate = self;
    _field.attributedPlaceholder = [[NSAttributedString alloc] initWithString:@"Introduce tu licencia"
                                                                   attributes:@{NSForegroundColorAttributeName: [UIColor colorWithWhite:0.65 alpha:1.0]}];
    _field.leftView = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 14, 48)];
    _field.leftViewMode = UITextFieldViewModeAlways;
    [_field.heightAnchor constraintEqualToConstant:48].active = YES;
    [cs addArrangedSubview:_field];

    _activateBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    _activateBtn.translatesAutoresizingMaskIntoConstraints = NO;
    _activateBtn.backgroundColor = accent;
    _activateBtn.layer.cornerRadius = 12.0;
    [_activateBtn setTitle:@"ACTIVAR" forState:UIControlStateNormal];
    [_activateBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    _activateBtn.titleLabel.font = [UIFont systemFontOfSize:16 weight:UIFontWeightHeavy];
    [_activateBtn.heightAnchor constraintEqualToConstant:48].active = YES;
    [_activateBtn addTarget:self action:@selector(activateTapped) forControlEvents:UIControlEventTouchUpInside];
    [cs addArrangedSubview:_activateBtn];

    _spinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
    _spinner.color = accent;
    _spinner.hidesWhenStopped = YES;
    [cs addArrangedSubview:_spinner];

    _statusLabel = [UILabel new];
    _statusLabel.text = @"";
    _statusLabel.font = [UIFont systemFontOfSize:13 weight:UIFontWeightSemibold];
    _statusLabel.textColor = [UIColor whiteColor];
    _statusLabel.textAlignment = NSTextAlignmentCenter;
    _statusLabel.numberOfLines = 0;
    [cs addArrangedSubview:_statusLabel];

    NSString *ct = SHContactType();
    if (![ct isEqualToString:@"none"]) {
        UIStackView *row = [UIStackView new];
        row.axis = UILayoutConstraintAxisHorizontal;
        row.distribution = UIStackViewDistributionFillEqually;
        row.spacing = 8.0;
        if ([ct isEqualToString:@"whatsapp"] || [ct isEqualToString:@"both"]) {
            [row addArrangedSubview:SHMakePillButton(@"WhatsApp", [UIColor colorWithRed:0.20 green:0.86 blue:0.45 alpha:1.0], @selector(tapWhatsApp))];
        }
        if ([ct isEqualToString:@"discord"] || [ct isEqualToString:@"both"]) {
            [row addArrangedSubview:SHMakePillButton(@"Discord", accent, @selector(tapDiscord))];
        }
        NSString *devTitle = SHDeveloperDisplayName();
        if (devTitle.length > 0) {
            UIButton *db = SHMakePillButton(devTitle, [UIColor colorWithWhite:0.90 alpha:1.0], @selector(tapDiscord));
            [row addArrangedSubview:db];
        }
        [stack addArrangedSubview:row];
        [row.widthAnchor constraintEqualToAnchor:stack.widthAnchor].active = YES;
    }

    UILabel *foot = [UILabel new];
    NSString *devN = SHDeveloperDisplayName();
    NSString *cleanDev = [devN.lowercaseString hasPrefix:@"dev "] ? devN : [NSString stringWithFormat:@"dev %@", devN];
    foot.text = [NSString stringWithFormat:@"v1.0 · %@", cleanDev];
    foot.font = [UIFont systemFontOfSize:11 weight:UIFontWeightMedium];
    foot.textColor = [UIColor colorWithWhite:0.65 alpha:1.0];
    foot.textAlignment = NSTextAlignmentCenter;
    [stack addArrangedSubview:foot];

    SHInstallBgGifInView(self.view, YES);
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    SHInstallBgGifInView(self.view, YES);
}

- (void)dismissKb {
    [self.view endEditing:YES];
}

- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    [self activateTapped];
    return YES;
}

- (void)activateTapped {
    [self dismissKb];
    NSString *key = self.field.text ?: @"";
    if ([key stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]].length == 0) {
        self.statusLabel.textColor = [UIColor systemOrangeColor];
        self.statusLabel.text = @"Escribe tu licencia.";
        return;
    }
    self.activateBtn.enabled = NO;
    self.activateBtn.alpha = 0.6;
    [self.spinner startAnimating];
    self.statusLabel.textColor = [UIColor colorWithWhite:0.85 alpha:1.0];
    self.statusLabel.text = @"Verificando licencia...";

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSString * __autoreleasing msg = nil;
        BOOL ok = SHValidateLicenseKeyCombined(key, &msg);
        NSString *finalMsg = [msg copy];
        dispatch_async(dispatch_get_main_queue(), ^{
            [self.spinner stopAnimating];
            self.activateBtn.enabled = YES;
            self.activateBtn.alpha = 1.0;
            if (ok) {
                SHSyncSavedLicenseKey(key);
                [[SHAudioFX shared] playValid];
                SHRecordAuthEvent(@"OK", key);
                self.statusLabel.textColor = [UIColor systemGreenColor];
                self.statusLabel.text = finalMsg.length ? finalMsg : @"Licencia activada.";
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.45 * NSEC_PER_SEC)),
                               dispatch_get_main_queue(), ^{
                    gSHEmergencyWin.hidden = YES;
                    gSHEmergencyWin = nil;
                    SHRevealMainApp();
                    UIViewController *host = gSHLealHost;
                    if (host && [host respondsToSelector:NSSelectorFromString(@"showAim")]) {
                        SEL s = NSSelectorFromString(@"showAim");
                        Method m = class_getInstanceMethod([host class], s);
                        if (m) {
                            void (*fn)(id, SEL) = (void (*)(id, SEL))method_getImplementation(m);
                            fn(host, s);
                        }
                    }
                });
            } else {
                [[SHAudioFX shared] playInvalid];
                SHRecordAuthEvent(@"FAIL", key);
                self.statusLabel.textColor = [UIColor systemRedColor];
                self.statusLabel.text = finalMsg.length ? finalMsg : @"Licencia no válida.";
            }
        });
    });
}

@end

static void SHPresentEmergencyGate(void) {
    if (gSHGateDismissed) return;
    if (!gSHEmergencyWin) {
        UIWindow *w = nil;
        if (@available(iOS 13.0, *)) {
            UIWindowScene *ws = SHFallbackWindowScene();
            if (ws) {
                w = [[UIWindow alloc] initWithWindowScene:ws];
                w.frame = ws.coordinateSpace.bounds;
            }
        }
        if (!w) {
            w = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
        }
        w.windowLevel = UIWindowLevelAlert + 50.0;
        w.rootViewController = [SHEmergencyGateVC new];
        gSHEmergencyWin = w;
    } else if (@available(iOS 13.0, *)) {
        UIWindowScene *ws = SHFallbackWindowScene();
        if (!gSHEmergencyWin.windowScene && ws) {
            gSHEmergencyWin.windowScene = ws;
        }
    }
    gSHGateShowing = YES;
    SHApplyMainHiddenState(gSHLealHost);
    SHApplyMainHiddenState(gSHLealVC);
    gSHEmergencyWin.hidden = NO;
    gSHEmergencyWin.alpha = 1.0f;
    [gSHEmergencyWin makeKeyAndVisible];
}

static void SHEnsureGateVisibleIfNeeded(BOOL allowEmergency) {
    if (gSHGateDismissed) return;
    if (gSHEmergencyWin && !gSHEmergencyWin.hidden && gSHEmergencyWin.alpha > 0.05f) {
        [gSHEmergencyWin makeKeyAndVisible];
        return;
    }
    UIViewController *lic = gGELicVC;
    if (lic && lic.isViewLoaded && lic.view.window && !lic.view.window.hidden && lic.view.window.alpha > 0.05f) {
        return;
    }

    NSString *saved = SHActiveLicenseKey();
    if (saved.length > 0) {
        static BOOL sCheckedSaved = NO;
        if (!sCheckedSaved) {
            sCheckedSaved = YES;
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                NSString * __autoreleasing msg = nil;
                BOOL ok = SHValidateLicenseKeyCombined(saved, &msg);
                dispatch_async(dispatch_get_main_queue(), ^{
                    if (ok) {
                        SHSyncSavedLicenseKey(saved);
                        SHRevealMainApp();
                        UIViewController *host = gSHLealHost;
                        if (host && [host respondsToSelector:NSSelectorFromString(@"showAim")]) {
                            SEL s = NSSelectorFromString(@"showAim");
                            Method m = class_getInstanceMethod([host class], s);
                            if (m) {
                                void (*fn)(id, SEL) = (void (*)(id, SEL))method_getImplementation(m);
                                fn(host, s);
                            }
                        }
                    } else {
                        SHSyncSavedLicenseKey(@"");
                        SHEnsureGateVisibleIfNeeded(YES);
                    }
                });
            });
        }
        return;
    }

    Class gCls = NSClassFromString(@"SHGate");
    if (gCls) {
        Method sm = class_getClassMethod(gCls, NSSelectorFromString(@"shared"));
        if (sm) {
            id (*fnShared)(id, SEL) = (id (*)(id, SEL))method_getImplementation(sm);
            id gate = fnShared((id)gCls, NSSelectorFromString(@"shared"));
            if (gate) {
                Method pm = class_getInstanceMethod(gCls, NSSelectorFromString(@"presentGateWithScene:"));
                if (pm && (!gGELicVC || !gGELicVC.view.window)) {
                    void (*fnPresent)(id, SEL, id) = (void (*)(id, SEL, id))method_getImplementation(pm);
                    fnPresent(gate, NSSelectorFromString(@"presentGateWithScene:"), SHFallbackWindowScene());
                } else {
                    Method tm = class_getInstanceMethod(gCls, NSSelectorFromString(@"start"));
                    if (tm) {
                        void (*fnStart)(id, SEL) = (void (*)(id, SEL))method_getImplementation(tm);
                        fnStart(gate, NSSelectorFromString(@"start"));
                    }
                }
            }
        }
    }

    UIViewController *afterLic = gGELicVC;
    if (allowEmergency && (!afterLic || !afterLic.isViewLoaded || !afterLic.view.window || afterLic.view.window.hidden)) {
        SHPresentEmergencyGate();
    }
}

@interface GEMediaFXBoot : NSObject
@end

@implementation GEMediaFXBoot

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
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.35 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                SHEnsureGateVisibleIfNeeded(NO);
            });
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.1 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                SHEnsureGateVisibleIfNeeded(YES);
            });
        }];

        [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidBecomeActiveNotification
                                                          object:nil
                                                           queue:[NSOperationQueue mainQueue]
                                                      usingBlock:^(__unused NSNotification *note) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.45 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                SHEnsureGateVisibleIfNeeded(NO);
            });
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
