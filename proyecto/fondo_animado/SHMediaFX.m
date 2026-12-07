#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <ImageIO/ImageIO.h>
#import <AVFoundation/AVFoundation.h>
#import <objc/runtime.h>

static const void *kSHIsBgImgKey    = &kSHIsBgImgKey;
static const void *kSHGifOverlayKey = &kSHGifOverlayKey;
static const NSInteger kSHLicGifTag = 3106901;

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
    if ([clsName isEqualToString:@"SHLicenseVC"] || [clsName isEqualToString:@"LealVC"]) {
        if (![self.view viewWithTag:kSHLicGifTag] && !SHViewTreeHasGifOverlay(self.view)) {
            UIImageView *bg = SHCreateGifView(self.view.bounds);
            bg.tag = kSHLicGifTag;
            bg.alpha = 0.85f;
            [self.view insertSubview:bg atIndex:0];
        }
    }
}

- (void)shfx_viewDidLayoutSubviews {
    [self shfx_viewDidLayoutSubviews];
    UIView *bg = [self.view viewWithTag:kSHLicGifTag];
    if (bg) {
        bg.frame = self.view.bounds;
    }
}

@end

static void SHHookLicenseAudio(void) {
    static BOOL didHookStatus = NO;
    static BOOL didHookDismiss = NO;

    if (!didHookStatus) {
        Class licVC = NSClassFromString(@"SHLicenseVC");
        if (licVC) {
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
    }

    if (!didHookDismiss) {
        Class gateCls = NSClassFromString(@"SHGate");
        if (gateCls) {
            SEL dsel = NSSelectorFromString(@"dismiss");
            Method dm = class_getInstanceMethod(gateCls, dsel);
            if (dm) {
                didHookDismiss = YES;
                void (*origDismiss)(id, SEL) = (void (*)(id, SEL))method_getImplementation(dm);
                IMP dimp = imp_implementationWithBlock(^(id selfObj) {
                    [[SHAudioFX shared] playValid];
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
        SHSwizzleClass([UIImage class], @selector(imageNamed:), @selector(shfx_imageNamed:));
        SHSwizzleClass([UIImage class], @selector(imageNamed:inBundle:compatibleWithTraitCollection:),
                       @selector(shfx_imageNamed:inBundle:compatibleWithTraitCollection:));
        SHSwizzleClass([UIImage class], @selector(imageWithContentsOfFile:), @selector(shfx_imageWithContentsOfFile:));
        SHSwizzleInstance([UIImageView class], @selector(setImage:), @selector(shfx_setImage:));
        SHSwizzleInstance([UIImageView class], @selector(layoutSubviews), @selector(shfx_layoutSubviews));
        SHSwizzleInstance([UIViewController class], @selector(viewDidLoad), @selector(shfx_viewDidLoad));
        SHSwizzleInstance([UIViewController class], @selector(viewDidLayoutSubviews), @selector(shfx_viewDidLayoutSubviews));

        SHHookLicenseAudio();

        [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidFinishLaunchingNotification
                                                          object:nil
                                                           queue:[NSOperationQueue mainQueue]
                                                      usingBlock:^(__unused NSNotification *note) {
            SHHookLicenseAudio();
            [[SHAudioFX shared] startBGM];
        }];

        [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationWillEnterForegroundNotification
                                                          object:nil
                                                           queue:[NSOperationQueue mainQueue]
                                                      usingBlock:^(__unused NSNotification *note) {
            [[SHAudioFX shared] startBGM];
        }];
    });
}

@end
