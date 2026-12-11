#import <Cocoa/Cocoa.h>

static NSImage *RenderIcon(int pixelSize) {
    NSImage *img = [[NSImage alloc] initWithSize:NSMakeSize(pixelSize, pixelSize)];
    [img lockFocus];

    CGFloat s = (CGFloat)pixelSize;
    CGContextRef ctx = [[NSGraphicsContext currentContext] CGContext];
    CGContextSetAllowsAntialiasing(ctx, true);
    CGContextSetShouldAntialias(ctx, true);

    CGFloat inset = s * 0.097;
    NSRect cardRect = NSMakeRect(inset, inset, s - inset * 2.0, s - inset * 2.0);
    CGFloat radius = cardRect.size.width * 0.225;
    NSBezierPath *cardPath = [NSBezierPath bezierPathWithRoundedRect:cardRect xRadius:radius yRadius:radius];

    CGContextSaveGState(ctx);
    [cardPath addClip];

    NSGradient *bgGrad = [[NSGradient alloc] initWithColors:@[
        [NSColor colorWithCalibratedRed:0.055 green:0.090 blue:0.165 alpha:1.0],
        [NSColor colorWithCalibratedRed:0.035 green:0.055 blue:0.110 alpha:1.0]
    ]];
    [bgGrad drawInRect:cardRect angle:-65.0];

    NSPoint auraCenter = NSMakePoint(NSMaxX(cardRect) - cardRect.size.width * 0.22,
                                     NSMaxY(cardRect) - cardRect.size.height * 0.22);
    NSGradient *auraGrad = [[NSGradient alloc] initWithColors:@[
        [NSColor colorWithCalibratedRed:0.06 green:0.72 blue:0.51 alpha:0.34],
        [NSColor colorWithCalibratedRed:0.06 green:0.72 blue:0.51 alpha:0.0]
    ]];
    [auraGrad drawFromCenter:auraCenter radius:0.0 toCenter:auraCenter radius:cardRect.size.width * 0.75 options:0];
    CGContextRestoreGState(ctx);

    CGFloat rimDx = MAX(0.75, s * 0.002);
    NSBezierPath *rimPath = [NSBezierPath bezierPathWithRoundedRect:NSInsetRect(cardRect, rimDx, rimDx)
                                                            xRadius:radius
                                                            yRadius:radius];
    rimPath.lineWidth = MAX(1.0, s * 0.003);
    [[NSColor colorWithCalibratedWhite:1.0 alpha:0.18] setStroke];
    [rimPath stroke];

    CGFloat cx = s * 0.5;
    CGFloat cy = s * 0.5;
    CGFloat u = cardRect.size.width;

    NSBezierPath *shield = [NSBezierPath bezierPath];
    [shield moveToPoint:NSMakePoint(cx, cy + u * 0.29)];
    [shield lineToPoint:NSMakePoint(cx + u * 0.23, cy + u * 0.20)];
    [shield lineToPoint:NSMakePoint(cx + u * 0.23, cy - u * 0.01)];
    [shield curveToPoint:NSMakePoint(cx, cy - u * 0.30)
           controlPoint1:NSMakePoint(cx + u * 0.23, cy - u * 0.15)
           controlPoint2:NSMakePoint(cx + u * 0.12, cy - u * 0.25)];
    [shield curveToPoint:NSMakePoint(cx - u * 0.23, cy - u * 0.01)
           controlPoint1:NSMakePoint(cx - u * 0.12, cy - u * 0.25)
           controlPoint2:NSMakePoint(cx - u * 0.23, cy - u * 0.15)];
    [shield lineToPoint:NSMakePoint(cx - u * 0.23, cy + u * 0.20)];
    [shield closePath];

    [[NSColor colorWithCalibratedRed:0.06 green:0.72 blue:0.51 alpha:0.16] setFill];
    [shield fill];
    shield.lineWidth = MAX(1.5, u * 0.048);
    shield.lineJoinStyle = NSLineJoinStyleRound;
    shield.lineCapStyle = NSLineCapStyleRound;
    [[NSColor colorWithCalibratedWhite:0.98 alpha:0.96] setStroke];
    [shield stroke];

    NSBezierPath *roof = [NSBezierPath bezierPath];
    [roof moveToPoint:NSMakePoint(cx - u * 0.115, cy - u * 0.015)];
    [roof lineToPoint:NSMakePoint(cx, cy + u * 0.095)];
    [roof lineToPoint:NSMakePoint(cx + u * 0.115, cy - u * 0.015)];
    roof.lineWidth = MAX(1.2, u * 0.042);
    roof.lineJoinStyle = NSLineJoinStyleRound;
    roof.lineCapStyle = NSLineCapStyleRound;
    [[NSColor colorWithCalibratedRed:0.20 green:0.85 blue:0.62 alpha:1.0] setStroke];
    [roof stroke];

    CGFloat dotR = MAX(1.2, u * 0.044);
    NSBezierPath *dot = [NSBezierPath bezierPathWithOvalInRect:NSMakeRect(cx - dotR, cy - u * 0.085 - dotR, dotR * 2.0, dotR * 2.0)];
    [[NSColor colorWithCalibratedWhite:1.0 alpha:0.95] setFill];
    [dot fill];

    [img unlockFocus];
    return img;
}

static void WritePNG(int px, NSString *outPath) {
    NSImage *img = RenderIcon(px);
    NSBitmapImageRep *rep = [[NSBitmapImageRep alloc]
        initWithBitmapDataPlanes:NULL
                      pixelsWide:px
                      pixelsHigh:px
                   bitsPerSample:8
                 samplesPerPixel:4
                        hasAlpha:YES
                        isPlanar:NO
                  colorSpaceName:NSCalibratedRGBColorSpace
                     bytesPerRow:0
                    bitsPerPixel:0];
    rep.size = NSMakeSize(px, px);
    [NSGraphicsContext saveGraphicsState];
    [NSGraphicsContext setCurrentContext:[NSGraphicsContext graphicsContextWithBitmapImageRep:rep]];
    [img drawInRect:NSMakeRect(0, 0, px, px) fromRect:NSZeroRect operation:NSCompositingOperationCopy fraction:1.0];
    [NSGraphicsContext restoreGraphicsState];
    NSData *png = [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
    [png writeToFile:outPath atomically:YES];
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc < 2) {
            fprintf(stderr, "Usage: gen-icon <output.icns> | --png-dir <dir>\n");
            return 2;
        }
        NSFileManager *fm = [NSFileManager defaultManager];
        if (argc >= 3 && strcmp(argv[1], "--png-dir") == 0) {
            NSString *outDir = [NSString stringWithUTF8String:argv[2]];
            [fm createDirectoryAtPath:outDir withIntermediateDirectories:YES attributes:nil error:nil];
            int sizes[] = {16, 24, 32, 48, 64, 256};
            for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
                NSString *name = [NSString stringWithFormat:@"icon_%d.png", sizes[i]];
                WritePNG(sizes[i], [outDir stringByAppendingPathComponent:name]);
            }
            return 0;
        }

        NSString *outputICNS = [NSString stringWithUTF8String:argv[1]];
        NSString *tmpRoot = [NSTemporaryDirectory() stringByAppendingPathComponent:
                             [NSString stringWithFormat:@"myhomeip-icon-%d.iconset", getpid()]];
        [fm removeItemAtPath:tmpRoot error:nil];
        [fm createDirectoryAtPath:tmpRoot withIntermediateDirectories:YES attributes:nil error:nil];

        struct { const char *name; int px; } entries[] = {
            {"icon_16x16.png", 16},
            {"icon_16x16@2x.png", 32},
            {"icon_32x32.png", 32},
            {"icon_32x32@2x.png", 64},
            {"icon_128x128.png", 128},
            {"icon_128x128@2x.png", 256},
            {"icon_256x256.png", 256},
            {"icon_256x256@2x.png", 512},
            {"icon_512x512.png", 512},
            {"icon_512x512@2x.png", 1024},
        };

        for (size_t i = 0; i < sizeof(entries) / sizeof(entries[0]); i++) {
            NSString *outPath = [tmpRoot stringByAppendingPathComponent:[NSString stringWithUTF8String:entries[i].name]];
            WritePNG(entries[i].px, outPath);
        }

        NSTask *task = [[NSTask alloc] init];
        task.executableURL = [NSURL fileURLWithPath:@"/usr/bin/iconutil"];
        task.arguments = @[@"-c", @"icns", tmpRoot, @"-o", outputICNS];
        [task launchAndReturnError:nil];
        [task waitUntilExit];
        [fm removeItemAtPath:tmpRoot error:nil];
        return task.terminationStatus;
    }
}
