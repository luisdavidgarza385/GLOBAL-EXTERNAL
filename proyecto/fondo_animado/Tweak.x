#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <QuartzCore/QuartzCore.h>
#import <objc/runtime.h>
#import <math.h>

static const void *kSHIsParticleImgKey = &kSHIsParticleImgKey;
static const void *kSHParticleViewKey  = &kSHParticleViewKey;

typedef struct {
    CGFloat x, y;
    CGFloat vx, vy;
    CGFloat radius;
} SHNode;

@interface SHParticleNetworkView : UIView
@end

@implementation SHParticleNetworkView {
    CADisplayLink *_link;
    SHNode *_nodes;
    NSUInteger _count;
    CGSize _lastSize;
    CAGradientLayer *_grad;
}

- (instancetype)initWithFrame:(CGRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.userInteractionEnabled = NO;
        self.opaque = YES;
        self.backgroundColor = [UIColor colorWithRed:0.03 green:0.008 blue:0.015 alpha:1.0];
        self.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;

        _grad = [CAGradientLayer layer];
        _grad.colors = @[
            (id)[UIColor colorWithRed:0.025 green:0.006 blue:0.014 alpha:1.0].CGColor,
            (id)[UIColor colorWithRed:0.11  green:0.012 blue:0.028 alpha:1.0].CGColor
        ];
        _grad.startPoint = CGPointMake(0.5, 0.0);
        _grad.endPoint   = CGPointMake(0.5, 1.0);
        [self.layer insertSublayer:_grad atIndex:0];

        _count = 44;
        _nodes = (SHNode *)calloc(_count, sizeof(SHNode));
        _lastSize = CGSizeZero;
    }
    return self;
}

- (void)dealloc {
    [_link invalidate];
    _link = nil;
    if (_nodes) {
        free(_nodes);
        _nodes = NULL;
    }
}

- (void)seedNodesForSize:(CGSize)size {
    if (size.width <= 0 || size.height <= 0) return;
    _lastSize = size;
    for (NSUInteger i = 0; i < _count; i++) {
        _nodes[i].x = ((CGFloat)arc4random_uniform(10000) / 10000.0) * size.width;
        _nodes[i].y = ((CGFloat)arc4random_uniform(10000) / 10000.0) * size.height;
        CGFloat angle = ((CGFloat)arc4random_uniform(6283) / 1000.0);
        CGFloat speed = 0.28 + ((CGFloat)arc4random_uniform(45) / 100.0);
        _nodes[i].vx = cos(angle) * speed;
        _nodes[i].vy = sin(angle) * speed;
        _nodes[i].radius = 1.8 + ((CGFloat)arc4random_uniform(22) / 10.0);
    }
}

- (void)didMoveToWindow {
    [super didMoveToWindow];
    if (self.window) {
        if (!_link) {
            _link = [CADisplayLink displayLinkWithTarget:self selector:@selector(tick)];
            if (@available(iOS 15.0, *)) {
                _link.preferredFrameRateRange = CAFrameRateRangeMake(30, 60, 60);
            }
            [_link addToRunLoop:[NSRunLoop mainRunLoop] forMode:NSRunLoopCommonModes];
        }
    } else {
        [_link invalidate];
        _link = nil;
    }
}

- (void)layoutSubviews {
    [super layoutSubviews];
    _grad.frame = self.bounds;
    if (!CGSizeEqualToSize(self.bounds.size, _lastSize) &&
        self.bounds.size.width > 10 && self.bounds.size.height > 10) {
        if (_lastSize.width <= 0) {
            [self seedNodesForSize:self.bounds.size];
        } else {
            _lastSize = self.bounds.size;
        }
    }
}

- (void)tick {
    CGFloat w = self.bounds.size.width;
    CGFloat h = self.bounds.size.height;
    if (w <= 0 || h <= 0) return;
    if (_lastSize.width <= 0) [self seedNodesForSize:self.bounds.size];

    for (NSUInteger i = 0; i < _count; i++) {
        _nodes[i].x += _nodes[i].vx;
        _nodes[i].y += _nodes[i].vy;
        if (_nodes[i].x < 0) { _nodes[i].x = 0; _nodes[i].vx = fabs(_nodes[i].vx); }
        else if (_nodes[i].x > w) { _nodes[i].x = w; _nodes[i].vx = -fabs(_nodes[i].vx); }
        if (_nodes[i].y < 0) { _nodes[i].y = 0; _nodes[i].vy = fabs(_nodes[i].vy); }
        else if (_nodes[i].y > h) { _nodes[i].y = h; _nodes[i].vy = -fabs(_nodes[i].vy); }
    }
    [self setNeedsDisplay];
}

- (void)drawRect:(CGRect)rect {
    CGContextRef ctx = UIGraphicsGetCurrentContext();
    if (!ctx || !_nodes) return;

    CGContextClearRect(ctx, rect);
    const CGFloat maxDist = 115.0;
    const CGFloat maxDistSq = maxDist * maxDist;

    CGContextSetLineWidth(ctx, 1.1);
    for (NSUInteger i = 0; i < _count; i++) {
        for (NSUInteger j = i + 1; j < _count; j++) {
            CGFloat dx = _nodes[i].x - _nodes[j].x;
            CGFloat dy = _nodes[i].y - _nodes[j].y;
            CGFloat d2 = dx * dx + dy * dy;
            if (d2 < maxDistSq) {
                CGFloat d = sqrt(d2);
                CGFloat alpha = 0.72 * (1.0 - (d / maxDist));
                CGContextSetRGBStrokeColor(ctx, 0.94, 0.10, 0.17, alpha);
                CGContextMoveToPoint(ctx, _nodes[i].x, _nodes[i].y);
                CGContextAddLineToPoint(ctx, _nodes[j].x, _nodes[j].y);
                CGContextStrokePath(ctx);
            }
        }
    }

    for (NSUInteger i = 0; i < _count; i++) {
        CGFloat r = _nodes[i].radius;
        CGFloat gr = r * 3.0;
        CGContextSetRGBFillColor(ctx, 1.0, 0.11, 0.19, 0.22);
        CGContextFillEllipseInRect(ctx, CGRectMake(_nodes[i].x - gr, _nodes[i].y - gr, gr * 2.0, gr * 2.0));

        CGContextSetRGBFillColor(ctx, 1.0, 0.30, 0.35, 0.95);
        CGContextFillEllipseInRect(ctx, CGRectMake(_nodes[i].x - r, _nodes[i].y - r, r * 2.0, r * 2.0));
    }
}

@end

static BOOL SHIsBackgroundImageName(NSString *name) {
    if (![name isKindOfClass:[NSString class]]) return NO;
    return ([name rangeOfString:@"SicksBills" options:NSCaseInsensitiveSearch].location != NSNotFound);
}

%hook UIImage

+ (UIImage *)imageNamed:(NSString *)name {
    UIImage *img = %orig;
    if (img && SHIsBackgroundImageName(name)) {
        objc_setAssociatedObject(img, kSHIsParticleImgKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    return img;
}

+ (UIImage *)imageWithContentsOfFile:(NSString *)path {
    UIImage *img = %orig;
    if (img && SHIsBackgroundImageName(path)) {
        objc_setAssociatedObject(img, kSHIsParticleImgKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    return img;
}

%end

%hook UIImageView

- (void)setImage:(UIImage *)image {
    %orig;
    BOOL isTarget = image && [objc_getAssociatedObject(image, kSHIsParticleImgKey) boolValue];
    SHParticleNetworkView *existing = objc_getAssociatedObject(self, kSHParticleViewKey);
    if (isTarget) {
        if (!existing) {
            existing = [[SHParticleNetworkView alloc] initWithFrame:self.bounds];
            [self addSubview:existing];
            objc_setAssociatedObject(self, kSHParticleViewKey, existing, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        }
        existing.frame = self.bounds;
        existing.hidden = NO;
    } else if (existing) {
        existing.hidden = YES;
    }
}

- (void)layoutSubviews {
    %orig;
    SHParticleNetworkView *existing = objc_getAssociatedObject(self, kSHParticleViewKey);
    if (existing && !existing.hidden) {
        existing.frame = self.bounds;
    }
}

%end
