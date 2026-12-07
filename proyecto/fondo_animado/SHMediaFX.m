#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <ImageIO/ImageIO.h>
#import <AVFoundation/AVFoundation.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <sys/sysctl.h>
#import <unistd.h>

#ifndef P_TRACED
#define P_TRACED 0x00000800
#endif

static const void *kSHIsBgImgKey    = &kSHIsBgImgKey;
static const void *kSHGifOverlayKey = &kSHGifOverlayKey;
static const NSInteger kSHLicGifTag = 3106901;

static BOOL gSHGateDismissed = NO;
static __weak UIViewController *gSHLealVC = nil;

// ---------------------------------------------------------------------------
// Anti-Tamper / Integrity Protections (Debugger, RE tools, Bundle verify)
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
        s = [s substringFromIndex:8]; // strip "/private" -> "/var/..."
    }
    return s;
}

static BOOL SHHasForbiddenInjectionOrTamper(void) {
    NSString *bundlePath = SHNormPath([[NSBundle mainBundle] bundlePath]);
    uint32_t count = _dyld_image_count();
    BOOL foundSHLic = NO;
    BOOL foundLeal  = NO;

    const char *blocked[] = {
        "frida", "cycript", "flexdecrypt", "libflex", "revealserver",
        "sslkillswitch", "objection", "libcycript", "dumpdecrypted"
    };
    size_t blockedCount = sizeof(blocked) / sizeof(blocked[0]);

    for (uint32_t i = 0; i < count; i++) {
        const char *cname = _dyld_get_image_name(i);
        if (!cname) continue;
        NSString *lower = SHNormPath([NSString stringWithUTF8String:cname]);

        for (size_t b = 0; b < blockedCount; b++) {
            if (strstr([lower UTF8String], blocked[b]) != NULL) {
                return YES;
            }
        }

        if ([lower hasSuffix:@"/shlic.dylib"]) {
            if (bundlePath.length > 0 && ![lower hasPrefix:bundlePath]) return YES;
            foundSHLic = YES;
        } else if ([lower hasSuffix:@"/lealaim.dylib"]) {
            if (bundlePath.length > 0 && ![lower hasPrefix:bundlePath]) return YES;
            foundLeal = YES;
        }
    }

    if (!foundSHLic || !foundLeal) return YES;

    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *resBase = [[NSBundle mainBundle] bundlePath];
    NSArray<NSString *> *required = @[@"SHLic.dylib", @"LealAIM.dylib", @"sh_bg.gif", @"sh_valid.wav", @"sh_invalid.wav", @"sh_bgm.mp3"];
    for (NSString *item in required) {
        if (![fm fileExistsAtPath:[resBase stringByAppendingPathComponent:item]]) {
            return YES;
        }
    }
    return NO;
}

static void SHRunSecurityCheck(void) {
    if (SHIsDebuggerAttached() || SHHasForbiddenInjectionOrTamper()) {
        _exit(0);
    }
}

// ---------------------------------------------------------------------------
// GIF Loader (ImageIO -> UIImage animatedImageWithImages)
// ---------------------------------------------------------------------------

static UIImage *SHLoadAnimatedGif(void) {
    static UIImage *cached = nil;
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
            cached = [UIImage animatedImageWithImages:frames duration:totalDuration];
        }
    });
    return cached;
}

static UIImageView *SHCreateGifView(CGRect frame) {
    UIImageView *iv = [[UIImageView alloc] initWithFrame:frame];
    iv.contentMode = UIViewContentModeScaleAspectFill;
    iv.clipsToBounds = YES;
    iv.userInteractionEnabled = NO;
    iv.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    UIImage *gif = SHLoadAnimatedGif();
    if (gif) {
        iv.image = gif;
    } else {
        iv.backgroundColor = [UIColor colorWithRed:0.04 green:0.01 blue:0.02 alpha:1.0];
    }
    return iv;
}

static void SHInstallLoginGifInView(UIView *rootView) {
    if (!rootView) return;

    // Make any opaque background subviews or gradient layers translucent so the GIF shows through
    rootView.backgroundColor = [UIColor blackColor];
    for (CALayer *layer in rootView.layer.sublayers) {
        if ([layer isKindOfClass:[CAGradientLayer class]]) {
            layer.opacity = 0.35f;
        }
    }

    UIView *scrollView = nil;
    for (UIView *sub in rootView.subviews) {
        if ([sub isKindOfClass:[UIScrollView class]]) {
            scrollView = sub;
            sub.backgroundColor = [UIColor clearColor];
        } else if (sub.tag != kSHLicGifTag && sub.bounds.size.width >= rootView.bounds.size.width * 0.9 &&
                   sub.bounds.size.height >= rootView.bounds.size.height * 0.9) {
            // Hide opaque full-screen background views added by buildBackground
            sub.alpha = 0.30f;
        }
    }

    UIImageView *existing = (UIImageView *)[rootView viewWithTag:kSHLicGifTag];
    if (!existing) {
        existing = SHCreateGifView(rootView.bounds);
        existing.tag = kSHLicGifTag;
        existing.alpha = 0.95f;
        if (scrollView) {
            [rootView insertSubview:existing belowSubview:scrollView];
        } else {
            [rootView insertSubview:existing atIndex:0];
        }
    }
    existing.frame = rootView.bounds;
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
// Swizzles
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

static void SHRevealLealVC(void) {
    gSHGateDismissed = YES;
    UIViewController *vc = gSHLealVC;
    if (vc && vc.isViewLoaded) {
        [UIView animateWithDuration:0.25 animations:^{
            vc.view.alpha = 1.0f;
        }];
    }
}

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
        SHInstallLoginGifInView(self.view);
    } else if ([clsName isEqualToString:@"LealVC"]) {
        gSHLealVC = self;
        if (![self.view viewWithTag:kSHLicGifTag] && !SHViewTreeHasGifOverlay(self.view)) {
            UIImageView *bg = SHCreateGifView(self.view.bounds);
            bg.tag = kSHLicGifTag;
            bg.alpha = 0.90f;
            [self.view insertSubview:bg atIndex:0];
        }
        // Prevent flashing LealVC before SHLicenseVC appears when no saved key exists
        NSString *savedKey = [[NSUserDefaults standardUserDefaults] stringForKey:@"SHR_LICENSE_KEY"];
        if (!gSHGateDismissed && savedKey.length == 0) {
            self.view.alpha = 0.0f;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                if (!gSHGateDismissed && [[NSUserDefaults standardUserDefaults] stringForKey:@"SHR_LICENSE_KEY"].length > 0) {
                    SHRevealLealVC();
                }
            });
        }
    }
}

- (void)shfx_viewDidLayoutSubviews {
    [self shfx_viewDidLayoutSubviews];
    NSString *clsName = NSStringFromClass([self class]);
    if ([clsName isEqualToString:@"SHLicenseVC"]) {
        SHInstallLoginGifInView(self.view);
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
                        } else if (r > 0.65 && g < 0.65) {
                            [[SHAudioFX shared] playInvalid];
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
                    if (origPresent) origPresent(selfObj, psel, scene);
                    if ([selfObj respondsToSelector:NSSelectorFromString(@"gateVC")]) {
                        id vc = [selfObj valueForKey:@"gateVC"];
                        if ([vc isKindOfClass:[UIViewController class]] && ((UIViewController *)vc).isViewLoaded) {
                            SHInstallLoginGifInView(((UIViewController *)vc).view);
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
                    SHRevealLealVC();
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

        SHSwizzleClass([UIImage class], @selector(imageNamed:), @selector(shfx_imageNamed:));
        SHSwizzleClass([UIImage class], @selector(imageNamed:inBundle:compatibleWithTraitCollection:),
                       @selector(shfx_imageNamed:inBundle:compatibleWithTraitCollection:));
        SHSwizzleClass([UIImage class], @selector(imageWithContentsOfFile:), @selector(shfx_imageWithContentsOfFile:));
        SHSwizzleInstance([UIImageView class], @selector(setImage:), @selector(shfx_setImage:));
        SHSwizzleInstance([UIImageView class], @selector(layoutSubviews), @selector(shfx_layoutSubviews));
        SHSwizzleInstance([UIViewController class], @selector(viewDidLoad), @selector(shfx_viewDidLoad));
        SHSwizzleInstance([UIViewController class], @selector(viewDidLayoutSubviews), @selector(shfx_viewDidLayoutSubviews));

        SHHookLicenseClasses();

        [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidFinishLaunchingNotification
                                                          object:nil
                                                           queue:[NSOperationQueue mainQueue]
                                                      usingBlock:^(__unused NSNotification *note) {
            SHRunSecurityCheck();
            SHHookLicenseClasses();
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
