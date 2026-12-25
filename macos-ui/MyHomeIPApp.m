#import <Cocoa/Cocoa.h>
#import <WebKit/WebKit.h>
#include <unistd.h>

@interface AppIconSchemeHandler : NSObject <WKURLSchemeHandler>
@end

@implementation AppIconSchemeHandler
- (void)webView:(WKWebView *)webView startURLSchemeTask:(id<WKURLSchemeTask>)task {
    NSURLComponents *comps = [NSURLComponents componentsWithURL:task.request.URL resolvingAgainstBaseURL:NO];
    NSString *appPath = nil;
    for (NSURLQueryItem *item in comps.queryItems) {
        if ([item.name isEqualToString:@"path"]) {
            appPath = item.value;
            break;
        }
    }
    NSData *pngData = nil;
    if (appPath.length > 0) {
        NSImage *icon = [[NSWorkspace sharedWorkspace] iconForFile:appPath];
        [icon setSize:NSMakeSize(64, 64)];
        CGImageRef cgRef = [icon CGImageForProposedRect:NULL context:nil hints:nil];
        if (cgRef) {
            NSBitmapImageRep *rep = [[NSBitmapImageRep alloc] initWithCGImage:cgRef];
            pngData = [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
        }
    }
    if (!pngData) {
        pngData = [NSData data];
    }
    NSURLResponse *resp = [[NSURLResponse alloc] initWithURL:task.request.URL
                                                    MIMEType:@"image/png"
                                       expectedContentLength:pngData.length
                                            textEncodingName:nil];
    [task didReceiveResponse:resp];
    [task didReceiveData:pngData];
    [task didFinish];
}
- (void)webView:(WKWebView *)webView stopURLSchemeTask:(id<WKURLSchemeTask>)task {}
@end

@interface DraggableWKWebView : WKWebView
@property (strong, nonatomic) NSEvent *lastMouseDownEvent;
@end

@implementation DraggableWKWebView
- (void)mouseDown:(NSEvent *)event {
    self.lastMouseDownEvent = event;
    [super mouseDown:event];
}
@end

@interface AppDelegate : NSObject <NSApplicationDelegate, WKScriptMessageHandler>
@property (strong, nonatomic) NSStatusItem *statusItem;
@property (strong, nonatomic) NSWindow *window;
@property (strong, nonatomic) DraggableWKWebView *webView;
@property (strong, nonatomic) NSTask *userDaemonTask;
@property (assign, nonatomic) BOOL didPromptDaemonUpgrade;
@end

@implementation AppDelegate

- (NSString *)configDirPath {
    return [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Application Support/MyHomeIP"];
}

- (NSString *)readAPIToken {
    NSString *tokenPath = [[self configDirPath] stringByAppendingPathComponent:@"api.token"];
    NSString *tok = [NSString stringWithContentsOfFile:tokenPath encoding:NSUTF8StringEncoding error:nil];
    return [tok stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] ?: @"";
}

- (NSDictionary *)pingDaemonInfoSync {
    NSURL *url = [NSURL URLWithString:@"http://127.0.0.1:21899/api/ping"];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url
                                                       cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                   timeoutInterval:0.8];
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block NSDictionary *info = nil;
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        NSHTTPURLResponse *http = (NSHTTPURLResponse *)resp;
        if (!err && http.statusCode == 200 && data.length > 0) {
            id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
            if ([parsed isKindOfClass:[NSDictionary class]]) {
                info = (NSDictionary *)parsed;
            } else {
                info = @{@"ok": @YES};
            }
        }
        dispatch_semaphore_signal(sem);
    }] resume];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)));
    return info;
}

- (BOOL)pingDaemonSync {
    return [self pingDaemonInfoSync] != nil;
}

- (BOOL)triggerSilentDaemonReloadSync {
    NSString *tok = [self readAPIToken];
    if (tok.length == 0) return NO;
    NSURL *url = [NSURL URLWithString:@"http://127.0.0.1:21899/api/daemon/reload"];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url
                                                       cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                   timeoutInterval:1.5];
    req.HTTPMethod = @"POST";
    [req setValue:tok forHTTPHeaderField:@"X-MyHomeIP-Token"];
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    req.HTTPBody = [@"{}" dataUsingEncoding:NSUTF8StringEncoding];
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block BOOL ok = NO;
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        NSHTTPURLResponse *http = (NSHTTPURLResponse *)resp;
        if (!err && http.statusCode == 200) {
            ok = YES;
        }
        dispatch_semaphore_signal(sem);
    }] resume];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.8 * NSEC_PER_SEC)));
    if (!ok) return NO;
    for (int i = 0; i < 15; i++) {
        usleep(150000);
        if ([self pingDaemonSync]) return YES;
    }
    return NO;
}

- (void)ensureDaemonRunning {
    NSString *bundleVer = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleShortVersionString"] ?: @"2.2.2";
    BOOL hasLaunchDaemon = [[NSFileManager defaultManager] fileExistsAtPath:@"/Library/LaunchDaemons/com.myhomeip.daemon.plist"];
    NSDictionary *ping = [self pingDaemonInfoSync];
    if (!ping && hasLaunchDaemon) {
        // Wait briefly if LaunchDaemon is mid-restart (e.g. right after an auto-update swap)
        for (int i = 0; i < 25 && !ping; i++) {
            usleep(150000);
            ping = [self pingDaemonInfoSync];
        }
    }
    if (ping) {
        BOOL priv = [ping[@"privileged"] boolValue];
        NSString *ver = [ping[@"version"] isKindOfClass:[NSString class]] ? ping[@"version"] : @"";
        if (priv && ![ver isEqualToString:bundleVer] && !self.didPromptDaemonUpgrade) {
            self.didPromptDaemonUpgrade = YES;
            if ([self triggerSilentDaemonReloadSync]) {
                return;
            }
            dispatch_async(dispatch_get_main_queue(), ^{
                [self performPrivilegeChange:YES];
            });
        }
        return;
    }
    if (self.userDaemonTask && self.userDaemonTask.isRunning) {
        return;
    }
    NSString *macOSDir = [[[NSBundle mainBundle] executablePath] stringByDeletingLastPathComponent];
    NSString *myhomeipdPath = [macOSDir stringByAppendingPathComponent:@"myhomeipd"];
    NSString *singboxPath = [macOSDir stringByAppendingPathComponent:@"sing-box"];
    NSString *trafficBoxPath = [macOSDir stringByAppendingPathComponent:@"traffic-box"];
    if (![[NSFileManager defaultManager] isExecutableFileAtPath:myhomeipdPath]) {
        return;
    }
    NSTask *task = [[NSTask alloc] init];
    task.executableURL = [NSURL fileURLWithPath:myhomeipdPath];
    NSMutableArray<NSString *> *args = [NSMutableArray arrayWithArray:@[
        @"--config-dir", [self configDirPath],
        @"--user-home", NSHomeDirectory()
    ]];
    if ([[NSFileManager defaultManager] isExecutableFileAtPath:singboxPath]) {
        [args addObjectsFromArray:@[@"--singbox-bin", singboxPath]];
    } else if ([[NSFileManager defaultManager] isExecutableFileAtPath:trafficBoxPath]) {
        [args addObjectsFromArray:@[@"--singbox-bin", trafficBoxPath]];
    }
    task.arguments = args;
    [task launchAndReturnError:nil];
    self.userDaemonTask = task;

    for (int i = 0; i < 15; i++) {
        usleep(120000);
        if ([self pingDaemonSync]) break;
    }
}

- (void)injectTokenScriptIntoController:(WKUserContentController *)ucc {
    [ucc removeAllUserScripts];
    NSString *tok = [self readAPIToken];
    NSString *js = [NSString stringWithFormat:
        @"window.__MYHOMEIP_TOKEN__ = \"%@\";\n"
        "(function(){\n"
        "  if (window.__myhomeipDragInstalled) return;\n"
        "  window.__myhomeipDragInstalled = true;\n"
        "  var INTERACTIVE = 'button, a, input, select, textarea, label, [role=\"button\"], [role=\"switch\"], [role=\"combobox\"], [role=\"menuitem\"], [role=\"option\"], [data-no-drag]';\n"
        "  window.addEventListener('mousedown', function(e) {\n"
        "    if (e.button !== 0 || e.ctrlKey) return;\n"
        "    var el = e.target instanceof Element ? e.target : null;\n"
        "    if (el && el.closest(INTERACTIVE)) return;\n"
        "    var inDrag = (el && el.closest('[data-drag-region]')) || (e.clientY < 32 && !document.querySelector('[data-drag-region]'));\n"
        "    if (!inDrag) return;\n"
        "    if (!window.webkit || !window.webkit.messageHandlers || !window.webkit.messageHandlers.nativeBridge) return;\n"
        "    e.preventDefault();\n"
        "    if (e.detail === 2) {\n"
        "      window.webkit.messageHandlers.nativeBridge.postMessage({ action: 'zoomWindow' });\n"
        "    } else if (e.detail === 1) {\n"
        "      window.webkit.messageHandlers.nativeBridge.postMessage({ action: 'startWindowDrag' });\n"
        "    }\n"
        "  }, false);\n"
        "})();", tok];
    WKUserScript *script = [[WKUserScript alloc] initWithSource:js
                                                  injectionTime:WKUserScriptInjectionTimeAtDocumentStart
                                               forMainFrameOnly:YES];
    [ucc addUserScript:script];
}

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    BOOL silentLaunch = [[[NSProcessInfo processInfo] arguments] containsObject:@"--silent"];
    [NSApp setActivationPolicy:silentLaunch ? NSApplicationActivationPolicyAccessory : NSApplicationActivationPolicyRegular];
    [self installMainMenuForShortcuts];
    [self ensureDaemonRunning];

    self.statusItem = [[NSStatusBar systemStatusBar] statusItemWithLength:NSVariableStatusItemLength];
    NSImage *icon = [NSImage imageWithSystemSymbolName:@"house.and.flag.fill" accessibilityDescription:@"MyHomeIP"];
    [icon setTemplate:YES];
    self.statusItem.button.image = icon;
    self.statusItem.button.target = self;
    self.statusItem.button.action = @selector(handleStatusBarClick:);
    [self.statusItem.button sendActionOn:(NSEventMaskLeftMouseUp | NSEventMaskRightMouseUp)];

    WKWebViewConfiguration *cfg = [[WKWebViewConfiguration alloc] init];
    [cfg setURLSchemeHandler:[[AppIconSchemeHandler alloc] init] forURLScheme:@"appicon"];
    WKUserContentController *ucc = [[WKUserContentController alloc] init];
    [ucc addScriptMessageHandler:self name:@"nativeBridge"];
    [self injectTokenScriptIntoController:ucc];
    cfg.userContentController = ucc;

    NSWindowStyleMask mask = NSWindowStyleMaskTitled | NSWindowStyleMaskClosable |
                             NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable |
                             NSWindowStyleMaskFullSizeContentView;
    self.window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 940, 640)
                                              styleMask:mask
                                                backing:NSBackingStoreBuffered
                                                  defer:NO];
    self.window.title = @"MyHomeIP";
    self.window.titleVisibility = NSWindowTitleHidden;
    self.window.titlebarAppearsTransparent = YES;
    self.window.movable = YES;
    [self.window setMinSize:NSMakeSize(800, 540)];
    [self.window setReleasedWhenClosed:NO];
    if (![self.window setFrameUsingName:@"MyHomeIPMainWindow"]) {
        [self.window center];
    }
    [self.window setFrameAutosaveName:@"MyHomeIPMainWindow"];

    self.webView = [[DraggableWKWebView alloc] initWithFrame:self.window.contentView.bounds configuration:cfg];
    self.webView.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    [self.window.contentView addSubview:self.webView];

    [self.webView loadRequest:[NSURLRequest requestWithURL:[NSURL URLWithString:@"http://127.0.0.1:21899/"]
                                               cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                           timeoutInterval:5.0]];
    if (!silentLaunch) {
        [self showWindow];
    }
}

- (BOOL)applicationShouldHandleReopen:(NSApplication *)theApplication hasVisibleWindows:(BOOL)flag {
    [self showWindow];
    return YES;
}

- (void)applicationWillTerminate:(NSNotification *)notification {
    if (self.userDaemonTask && self.userDaemonTask.isRunning) {
        [self.userDaemonTask terminate];
    }
}

- (BOOL)isAutoStartEnabled {
    NSString *plist = [NSHomeDirectory() stringByAppendingPathComponent:@"Library/LaunchAgents/local.myhomeip.app.plist"];
    return [[NSFileManager defaultManager] fileExistsAtPath:plist];
}

- (void)postDaemonJSON:(NSString *)apiPath bodyObj:(NSDictionary *)bodyObj {
    NSString *tok = [self readAPIToken];
    if (tok.length == 0) return;
    NSString *urlStr = [@"http://127.0.0.1:21899" stringByAppendingString:apiPath];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:urlStr]
                                                       cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                   timeoutInterval:4.0];
    req.HTTPMethod = @"POST";
    [req setValue:tok forHTTPHeaderField:@"X-MyHomeIP-Token"];
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    NSData *jsonData = [NSJSONSerialization dataWithJSONObject:bodyObj options:0 error:nil];
    req.HTTPBody = jsonData;
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self.webView evaluateJavaScript:@"window.dispatchEvent(new Event('focus'));" completionHandler:nil];
        });
    }] resume];
}

- (NSDictionary *)fetchTrayStateSync {
    NSString *tok = [self readAPIToken];
    if (tok.length == 0) return nil;
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:@"http://127.0.0.1:21899/api/tray-state"]
                                                       cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                   timeoutInterval:0.35];
    [req setValue:tok forHTTPHeaderField:@"X-MyHomeIP-Token"];
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block NSDictionary *result = nil;
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        if (!err && data && [(NSHTTPURLResponse *)resp statusCode] == 200) {
            id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
            if ([obj isKindOfClass:[NSDictionary class]]) {
                result = (NSDictionary *)obj;
            }
        }
        dispatch_semaphore_signal(sem);
    }] resume];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(350 * NSEC_PER_MSEC)));
    return result;
}

- (void)toggleAutoStart {
    BOOL next = ![self isAutoStartEnabled];
    [self postDaemonJSON:@"/api/settings" bodyObj:@{@"auto_start": @(next)}];
}

- (void)trayToggleSystemProxy:(NSMenuItem *)sender {
    BOOL next = (sender.state != NSControlStateValueOn);
    [self postDaemonJSON:@"/api/settings" bodyObj:@{@"set_system_proxy": @(next)}];
}

- (void)trayToggleTUN:(NSMenuItem *)sender {
    BOOL isPriv = [sender.representedObject[@"privileged"] boolValue];
    BOOL curTun = [sender.representedObject[@"tun_enabled"] boolValue];
    if (!isPriv) {
        [self showWindow];
        [self performPrivilegeChange:YES];
        return;
    }
    [self postDaemonJSON:@"/api/toggle" bodyObj:@{@"tun_enabled": @(!curTun)}];
}

- (void)trayToggleClashEnabled:(NSMenuItem *)sender {
    BOOL next = (sender.state != NSControlStateValueOn);
    [self postDaemonJSON:@"/api/clash/toggle" bodyObj:@{@"enabled": @(next)}];
}

- (void)traySelectClashMode:(NSMenuItem *)sender {
    NSString *mode = [sender.representedObject isKindOfClass:[NSString class]] ? sender.representedObject : @"rule";
    [self postDaemonJSON:@"/api/clash/toggle" bodyObj:@{@"mode": mode}];
}

- (void)trayToggleResidential:(NSMenuItem *)sender {
    BOOL next = (sender.state != NSControlStateValueOn);
    [self postDaemonJSON:@"/api/toggle" bodyObj:@{@"enabled": @(next)}];
}

- (void)traySelectEngineCore:(NSMenuItem *)sender {
    NSString *core = [sender.representedObject isKindOfClass:[NSString class]] ? sender.representedObject : @"traffic-box";
    [self postDaemonJSON:@"/api/settings" bodyObj:@{@"engine_core": core}];
}

- (void)trayCopyShellProxyCmd:(NSMenuItem *)sender {
    NSInteger port = [sender.representedObject respondsToSelector:@selector(integerValue)] ? [sender.representedObject integerValue] : 21900;
    if (port <= 0) port = 21900;
    NSString *cmd = [NSString stringWithFormat:@"export https_proxy=http://127.0.0.1:%ld http_proxy=http://127.0.0.1:%ld all_proxy=socks5://127.0.0.1:%ld", (long)port, (long)port, (long)port];
    NSPasteboard *pb = [NSPasteboard generalPasteboard];
    [pb clearContents];
    [pb setString:cmd forType:NSPasteboardTypeString];
}

- (void)handleStatusBarClick:(id)sender {
    NSEvent *ev = [NSApp currentEvent];
    BOOL isContextClick = (ev.type == NSEventTypeRightMouseUp) ||
                          ((ev.modifierFlags & NSEventModifierFlagControl) != 0);
    if (isContextClick) {
        NSDictionary *st = [self fetchTrayStateSync];
        BOOL hasState = (st != nil);
        BOOL priv = [st[@"privileged"] boolValue];
        BOOL sysProxy = hasState ? [st[@"set_system_proxy"] boolValue] : YES;
        BOOL tunEnabled = [st[@"tun_enabled"] boolValue];
        BOOL tunActive = [st[@"tun_active"] boolValue];
        BOOL clashEnabled = [st[@"clash_enabled"] boolValue];
        NSString *clashMode = [st[@"clash_mode"] isKindOfClass:[NSString class]] ? st[@"clash_mode"] : @"rule";
        NSString *activeNode = [st[@"clash_active_node"] isKindOfClass:[NSString class]] ? st[@"clash_active_node"] : @"";
        BOOL resEnabled = [st[@"res_enabled"] boolValue];
        NSInteger seriesCount = [st[@"enabled_series_count"] respondsToSelector:@selector(integerValue)] ? [st[@"enabled_series_count"] integerValue] : 0;
        NSInteger dispPort = [st[@"dispatcher_port"] respondsToSelector:@selector(integerValue)] ? [st[@"dispatcher_port"] integerValue] : 21900;
        NSString *engineCore = [st[@"engine_core"] isKindOfClass:[NSString class]] ? st[@"engine_core"] : @"traffic-box";
        NSString *tbVer = [st[@"traffic_box_version"] isKindOfClass:[NSString class]] ? st[@"traffic_box_version"] : @"";
        NSString *sbVer = [st[@"sing_box_version"] isKindOfClass:[NSString class]] ? st[@"sing_box_version"] : @"";
        BOOL tbAvail = st[@"traffic_box_available"] ? [st[@"traffic_box_available"] boolValue] : YES;
        BOOL sbAvail = st[@"sing_box_available"] ? [st[@"sing_box_available"] boolValue] : YES;

        NSMenu *menu = [[NSMenu alloc] init];
        menu.autoenablesItems = NO;

        NSMenuItem *openItem = [[NSMenuItem alloc] initWithTitle:@"打开控制面板" action:@selector(showWindow) keyEquivalent:@""];
        openItem.target = self;
        [menu addItem:openItem];

        if (hasState) {
            NSString *modeZh = [clashMode isEqualToString:@"global"] ? @"全局" : ([clashMode isEqualToString:@"direct"] ? @"直连" : @"规则");
            NSString *clashSummary = clashEnabled
                ? (activeNode.length > 0 ? [NSString stringWithFormat:@"常规代理: %@ / %@", modeZh, activeNode] : [NSString stringWithFormat:@"常规代理: %@", modeZh])
                : @"常规代理: 已关闭";
            NSMenuItem *sum1 = [[NSMenuItem alloc] initWithTitle:clashSummary action:nil keyEquivalent:@""];
            sum1.enabled = NO;
            [menu addItem:sum1];

            NSString *resSummary = resEnabled
                ? [NSString stringWithFormat:@"家宽模板: 已开启 (%ld 个生效)", (long)seriesCount]
                : @"家宽模板: 已关闭";
            NSMenuItem *sum2 = [[NSMenuItem alloc] initWithTitle:resSummary action:nil keyEquivalent:@""];
            sum2.enabled = NO;
            [menu addItem:sum2];
        }

        [menu addItem:[NSMenuItem separatorItem]];

        NSMenuItem *sysItem = [[NSMenuItem alloc] initWithTitle:@"系统代理接管" action:@selector(trayToggleSystemProxy:) keyEquivalent:@""];
        sysItem.target = self;
        sysItem.enabled = hasState;
        sysItem.state = sysProxy ? NSControlStateValueOn : NSControlStateValueOff;
        [menu addItem:sysItem];

        NSString *tunTitle = priv ? @"TUN 虚拟网卡" : @"TUN 虚拟网卡 (需授权)";
        NSMenuItem *tunItem = [[NSMenuItem alloc] initWithTitle:tunTitle action:@selector(trayToggleTUN:) keyEquivalent:@""];
        tunItem.target = self;
        tunItem.enabled = hasState;
        tunItem.representedObject = @{@"privileged": @(priv), @"tun_enabled": @(tunEnabled)};
        tunItem.state = (priv && (tunActive || tunEnabled)) ? NSControlStateValueOn : NSControlStateValueOff;
        [menu addItem:tunItem];

        [menu addItem:[NSMenuItem separatorItem]];

        NSMenuItem *clashItem = [[NSMenuItem alloc] initWithTitle:@"常规代理总开关" action:@selector(trayToggleClashEnabled:) keyEquivalent:@""];
        clashItem.target = self;
        clashItem.enabled = hasState;
        clashItem.state = clashEnabled ? NSControlStateValueOn : NSControlStateValueOff;
        [menu addItem:clashItem];

        NSMenuItem *modeRoot = [[NSMenuItem alloc] initWithTitle:@"常规分流模式" action:nil keyEquivalent:@""];
        NSMenu *modeSub = [[NSMenu alloc] init];
        modeSub.autoenablesItems = NO;
        NSArray<NSArray<NSString *> *> *modes = @[
            @[@"rule", @"规则模式"],
            @[@"global", @"全局模式"],
            @[@"direct", @"直连模式"]
        ];
        for (NSArray<NSString *> *pair in modes) {
            NSMenuItem *mi = [[NSMenuItem alloc] initWithTitle:pair[1] action:@selector(traySelectClashMode:) keyEquivalent:@""];
            mi.target = self;
            mi.enabled = hasState;
            mi.representedObject = pair[0];
            mi.state = [clashMode isEqualToString:pair[0]] ? NSControlStateValueOn : NSControlStateValueOff;
            [modeSub addItem:mi];
        }
        modeRoot.submenu = modeSub;
        [menu addItem:modeRoot];

        NSMenuItem *resItem = [[NSMenuItem alloc] initWithTitle:@"家宽模板锁定" action:@selector(trayToggleResidential:) keyEquivalent:@""];
        resItem.target = self;
        resItem.enabled = hasState;
        resItem.state = resEnabled ? NSControlStateValueOn : NSControlStateValueOff;
        [menu addItem:resItem];

        NSMenuItem *coreRoot = [[NSMenuItem alloc] initWithTitle:@"代理内核" action:nil keyEquivalent:@""];
        NSMenu *coreSub = [[NSMenu alloc] init];
        coreSub.autoenablesItems = NO;
        NSString *tbTitle = tbVer.length > 0 ? [NSString stringWithFormat:@"traffic-box v%@", tbVer] : @"traffic-box";
        NSString *sbTitle = sbVer.length > 0 ? [NSString stringWithFormat:@"sing-box v%@", sbVer] : @"sing-box";
        NSArray<NSDictionary *> *cores = @[
            @{@"id": @"traffic-box", @"title": tbTitle, @"avail": @(tbAvail)},
            @{@"id": @"sing-box", @"title": sbTitle, @"avail": @(sbAvail)}
        ];
        for (NSDictionary *entry in cores) {
            NSMenuItem *ci = [[NSMenuItem alloc] initWithTitle:entry[@"title"] action:@selector(traySelectEngineCore:) keyEquivalent:@""];
            ci.target = self;
            ci.enabled = hasState && [entry[@"avail"] boolValue];
            ci.representedObject = entry[@"id"];
            ci.state = [engineCore isEqualToString:entry[@"id"]] ? NSControlStateValueOn : NSControlStateValueOff;
            [coreSub addItem:ci];
        }
        coreRoot.submenu = coreSub;
        [menu addItem:coreRoot];

        [menu addItem:[NSMenuItem separatorItem]];

        NSMenuItem *copyItem = [[NSMenuItem alloc] initWithTitle:@"复制终端代理命令" action:@selector(trayCopyShellProxyCmd:) keyEquivalent:@""];
        copyItem.target = self;
        copyItem.representedObject = @(dispPort);
        [menu addItem:copyItem];

        NSMenuItem *autoItem = [[NSMenuItem alloc] initWithTitle:@"开机自动启动" action:@selector(toggleAutoStart) keyEquivalent:@""];
        autoItem.target = self;
        autoItem.state = [self isAutoStartEnabled] ? NSControlStateValueOn : NSControlStateValueOff;
        [menu addItem:autoItem];

        [menu addItem:[NSMenuItem separatorItem]];
        NSMenuItem *quitItem = [[NSMenuItem alloc] initWithTitle:@"退出 MyHomeIP" action:@selector(quitApp) keyEquivalent:@"q"];
        quitItem.target = self;
        [menu addItem:quitItem];

        self.statusItem.menu = menu;
        [self.statusItem.button performClick:nil];
        self.statusItem.menu = nil;
    } else {
        if (self.window.isVisible && [NSApp isActive]) {
            [self.window orderOut:nil];
        } else {
            [self showWindow];
        }
    }
}

- (void)showWindow {
    if ([NSApp activationPolicy] != NSApplicationActivationPolicyRegular) {
        [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
    }
    [NSApp activateIgnoringOtherApps:YES];
    [self.window makeKeyAndOrderFront:nil];
}

- (void)quitApp {
    [NSApp terminate:nil];
}

- (void)userContentController:(WKUserContentController *)ucc didReceiveScriptMessage:(WKScriptMessage *)message {
    if (![message.body isKindOfClass:[NSDictionary class]]) return;
    NSDictionary *dict = (NSDictionary *)message.body;
    NSString *action = dict[@"action"];

    if ([action isEqualToString:@"pickApp"]) {
        NSOpenPanel *panel = [NSOpenPanel openPanel];
        panel.canChooseFiles = YES;
        panel.canChooseDirectories = NO;
        panel.allowsMultipleSelection = NO;
        panel.treatsFilePackagesAsDirectories = NO;
        panel.directoryURL = [NSURL fileURLWithPath:@"/Applications"];
        NSString *customTitle = [dict[@"title"] isKindOfClass:[NSString class]] ? dict[@"title"] : @"";
        if (customTitle.length > 0) {
            panel.message = customTitle;
        }
        panel.prompt = @"选择应用";
        if ([panel runModal] == NSModalResponseOK && panel.URL) {
            NSString *path = panel.URL.path;
            NSString *name = [[path lastPathComponent] stringByDeletingPathExtension];
            NSString *escapedPath = [[path stringByReplacingOccurrencesOfString:@"\\" withString:@"\\\\"]
                                     stringByReplacingOccurrencesOfString:@"\"" withString:@"\\\""];
            NSString *escapedName = [[name stringByReplacingOccurrencesOfString:@"\\" withString:@"\\\\"]
                                     stringByReplacingOccurrencesOfString:@"\"" withString:@"\\\""];
            NSString *js = [NSString stringWithFormat:@"window.__onPickedApp(\"%@\", \"%@\");", escapedPath, escapedName];
            [self.webView evaluateJavaScript:js completionHandler:nil];
        }
    } else if ([action isEqualToString:@"setPrivilege"]) {
        BOOL enable = [dict[@"enable"] boolValue];
        [self performPrivilegeChange:enable];
    } else if ([action isEqualToString:@"startWindowDrag"]) {
        NSEvent *ev = self.webView.lastMouseDownEvent ?: [NSApp currentEvent];
        if (ev && self.window) {
            [self.window performWindowDragWithEvent:ev];
        }
    } else if ([action isEqualToString:@"zoomWindow"]) {
        if (self.window) {
            [self.window zoom:nil];
        }
    } else if ([action isEqualToString:@"openExternalURL"]) {
        NSString *urlStr = [dict[@"url"] isKindOfClass:[NSString class]] ? dict[@"url"] : @"";
        if ([urlStr hasPrefix:@"https://"]) {
            NSURL *u = [NSURL URLWithString:urlStr];
            if (u) {
                [[NSWorkspace sharedWorkspace] openURL:u];
            }
        }
    } else if ([action isEqualToString:@"openConfigDir"]) {
        NSString *dir = [self configDirPath];
        [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
        [[NSWorkspace sharedWorkspace] openURL:[NSURL fileURLWithPath:dir isDirectory:YES]];
    } else if ([action isEqualToString:@"clearWebCache"]) {
        [[NSURLCache sharedURLCache] removeAllCachedResponses];
        NSSet *cacheTypes = [NSSet setWithArray:@[
            WKWebsiteDataTypeDiskCache,
            WKWebsiteDataTypeMemoryCache,
            WKWebsiteDataTypeFetchCache,
            WKWebsiteDataTypeOfflineWebApplicationCache
        ]];
        [[WKWebsiteDataStore defaultDataStore] removeDataOfTypes:cacheTypes
                                                   modifiedSince:[NSDate distantPast]
                                               completionHandler:^{}];
    }
}

- (NSString *)shellQuote:(NSString *)s {
    return [NSString stringWithFormat:@"'%@'", [s stringByReplacingOccurrencesOfString:@"'" withString:@"'\\''"]];
}

- (void)performPrivilegeChange:(BOOL)enable {
    NSString *scriptPath = [[[NSBundle mainBundle] resourcePath] stringByAppendingPathComponent:@"privilege-ctl.sh"];
    NSString *bundlePath = [[NSBundle mainBundle] bundlePath];
    NSString *user = NSUserName();
    NSString *uid = [NSString stringWithFormat:@"%u", getuid()];
    NSString *gid = [NSString stringWithFormat:@"%u", getgid()];

    if (enable && self.userDaemonTask && self.userDaemonTask.isRunning) {
        [self.userDaemonTask terminate];
        [self.userDaemonTask waitUntilExit];
        self.userDaemonTask = nil;
    }

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSString *cmd = [NSString stringWithFormat:@"%@ %@ %@ %@ %@ %@",
                         [self shellQuote:scriptPath],
                         enable ? @"install" : @"uninstall",
                         [self shellQuote:bundlePath],
                         [self shellQuote:user],
                         uid, gid];
        NSString *escaped = [[cmd stringByReplacingOccurrencesOfString:@"\\" withString:@"\\\\"]
                             stringByReplacingOccurrencesOfString:@"\"" withString:@"\\\""];
        NSString *osa = [NSString stringWithFormat:@"do shell script \"%@\" with administrator privileges", escaped];

        NSTask *task = [[NSTask alloc] init];
        task.executableURL = [NSURL fileURLWithPath:@"/usr/bin/osascript"];
        task.arguments = @[@"-e", osa];
        NSPipe *errPipe = [NSPipe pipe];
        task.standardError = errPipe;

        NSError *launchErr = nil;
        [task launchAndReturnError:&launchErr];
        if (!launchErr) {
            [task waitUntilExit];
        }
        BOOL ok = (!launchErr && task.terminationStatus == 0);
        NSData *errData = [[errPipe fileHandleForReading] readDataToEndOfFile];
        NSString *errStr = [[NSString alloc] initWithData:errData encoding:NSUTF8StringEncoding] ?: @"";
        errStr = [errStr stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];

        usleep(600000);
        dispatch_async(dispatch_get_main_queue(), ^{
            [self ensureDaemonRunning];
            [self injectTokenScriptIntoController:self.webView.configuration.userContentController];
            NSString *tok = [self readAPIToken];
            NSString *msg = ok
                ? (enable ? @"已启用全局特权接管（高于 Clash 系统代理与 TUN）" : @"已停用特权服务")
                : (errStr.length > 0 ? errStr : @"授权取消或执行失败");
            NSString *escMsg = [[msg stringByReplacingOccurrencesOfString:@"\\" withString:@"\\\\"]
                                stringByReplacingOccurrencesOfString:@"\"" withString:@"\\\""];
            [self.webView loadRequest:[NSURLRequest requestWithURL:[NSURL URLWithString:@"http://127.0.0.1:21899/"]
                                                       cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                   timeoutInterval:5.0]];
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.35 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                NSString *js = [NSString stringWithFormat:@"if(window.__onPrivilegeResult){window.__onPrivilegeResult(%@, \"%@\", \"%@\");}",
                                ok ? @"true" : @"false", escMsg, tok];
                [self.webView evaluateJavaScript:js completionHandler:nil];
            });
        });
    });
}

- (void)reloadWebView {
    [self.webView loadRequest:[NSURLRequest requestWithURL:[NSURL URLWithString:@"http://127.0.0.1:21899/"]
                                               cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                           timeoutInterval:5.0]];
}

- (void)installMainMenuForShortcuts {
    NSMenu *mainMenu = [[NSMenu alloc] init];
    NSMenuItem *appItem = [[NSMenuItem alloc] init];
    [mainMenu addItem:appItem];
    NSMenu *appMenu = [[NSMenu alloc] init];
    [appMenu addItemWithTitle:@"Quit MyHomeIP" action:@selector(terminate:) keyEquivalent:@"q"];
    appItem.submenu = appMenu;

    NSMenuItem *editItem = [[NSMenuItem alloc] init];
    [mainMenu addItem:editItem];
    NSMenu *editMenu = [[NSMenu alloc] initWithTitle:@"Edit"];
    [editMenu addItemWithTitle:@"Undo" action:NSSelectorFromString(@"undo:") keyEquivalent:@"z"];
    [editMenu addItemWithTitle:@"Redo" action:NSSelectorFromString(@"redo:") keyEquivalent:@"Z"];
    [editMenu addItem:[NSMenuItem separatorItem]];
    [editMenu addItemWithTitle:@"Cut" action:@selector(cut:) keyEquivalent:@"x"];
    [editMenu addItemWithTitle:@"Copy" action:@selector(copy:) keyEquivalent:@"c"];
    [editMenu addItemWithTitle:@"Paste" action:@selector(paste:) keyEquivalent:@"v"];
    [editMenu addItemWithTitle:@"Select All" action:@selector(selectAll:) keyEquivalent:@"a"];
    editItem.submenu = editMenu;

    NSMenuItem *viewItem = [[NSMenuItem alloc] init];
    [mainMenu addItem:viewItem];
    NSMenu *viewMenu = [[NSMenu alloc] initWithTitle:@"View"];
    [viewMenu addItemWithTitle:@"Reload" action:@selector(reloadWebView) keyEquivalent:@"r"];
    viewItem.submenu = viewMenu;

    NSMenuItem *winItem = [[NSMenuItem alloc] init];
    [mainMenu addItem:winItem];
    NSMenu *winMenu = [[NSMenu alloc] initWithTitle:@"Window"];
    [winMenu addItemWithTitle:@"Close Window" action:@selector(performClose:) keyEquivalent:@"w"];
    [winMenu addItemWithTitle:@"Minimize" action:@selector(performMiniaturize:) keyEquivalent:@"m"];
    winItem.submenu = winMenu;
    [NSApp setWindowsMenu:winMenu];

    [NSApp setMainMenu:mainMenu];
}

@end

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        NSApplication *app = [NSApplication sharedApplication];
        AppDelegate *delegate = [[AppDelegate alloc] init];
        app.delegate = delegate;
        [app run];
    }
    return 0;
}
