//
//  EnvironmentManager.m
//  Dopamine
//
//  Created by Lars Fröder on 10.01.24.
//

#import "DOEnvironmentManager.h"
#import "UIImage+JPEG2000.h"

#import <sys/sysctl.h>
#import <sys/mount.h>
#import <sys/utsname.h>
#import <sys/stat.h>
#import <signal.h>
#import <errno.h>
#import <unistd.h>
#import <mach-o/dyld.h>
#import <libgrabkernel2/libgrabkernel2.h>
#import <libjailbreak/info.h>
#import <libjailbreak/codesign.h>
#import <libjailbreak/util.h>
#import <libjailbreak/display.h>
#import <libjailbreak/machine_info.h>
#import <libjailbreak/carboncopy.h>

#import <IOKit/IOKitLib.h>
#import "DOUIManager.h"
#import "DOExploitManager.h"
#import "DOPreferenceManager.h"
#import "NSData+Hex.h"
#import <LocalAuthentication/LocalAuthentication.h>

int reboot3(uint64_t flags, ...);

// The iOS SDK does not ship <sys/reboot.h>. Declare the plain reboot(2) entry
// point directly; 0 is the "reboot now" command and needs no constants.
// killall is already declared by libjailbreak/util.h as returning void.
int reboot(int howto);
CFPropertyListRef MGCopyAnswer(CFStringRef);
extern char **environ;

@implementation DOEnvironmentManager

+ (instancetype)sharedManager
{
    static DOEnvironmentManager *shared;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        shared = [[DOEnvironmentManager alloc] init];
    });
    return shared;
}

- (instancetype)init
{
    self = [super init];
    if (self) {
        _bootstrapNeedsMigration = NO;
        _bootstrapper = [[DOBootstrapper alloc] init];
        if ([self isJailbroken]) {
            gSystemInfo.jailbreakInfo.rootPath = strdup(jbclient_get_jbroot() ?: "");
        }
        else if ([self isInstalledThroughTrollStore]) {
            [self locateJailbreakRoot];
        }
    }
    return self;
}

- (NSString *)nightlyHash
{
#ifdef NIGHTLY
    return [NSString stringWithUTF8String:COMMIT_HASH];
#else
    return nil;
#endif
}

- (NSString *)appVersion
{
    return [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleShortVersionString"];
}

- (NSString *)appVersionDisplayString
{
    NSString *nightlyHash = [self nightlyHash];
    if (nightlyHash) {
        return [NSString stringWithFormat:@"%@~%@", self.appVersion, [nightlyHash substringToIndex:6]];
    }
    else {
        return [self appVersion];
    }
}

- (NSString *)privatePrebootPath
{
    return @"/private/preboot";
}

- (NSString *)activePrebootPath
{
    NSString *bootManifestString = [NSString stringWithUTF8String:boot_manifest_hash()];
    return [[self privatePrebootPath] stringByAppendingPathComponent:bootManifestString];
}

- (void)locateJailbreakRoot
{
    if (!gSystemInfo.jailbreakInfo.rootPath) {
        NSString *activePrebootPath = [self activePrebootPath];
        
        NSString *randomizedJailbreakPath;
        
        for (NSString *subItem in [[NSFileManager defaultManager] contentsOfDirectoryAtPath:activePrebootPath error:nil]) {
            if (subItem.length == 15 && [subItem hasPrefix:@"dopamine-"]) {
                randomizedJailbreakPath = [activePrebootPath stringByAppendingPathComponent:subItem];
                break;
            }
        }
        
        if (!randomizedJailbreakPath) {
            for (NSString *subItem in [[NSFileManager defaultManager] contentsOfDirectoryAtPath:activePrebootPath error:nil]) {
                if (subItem.length == 9 && [subItem hasPrefix:@"jb-"]) {
                    NSString *candidateLegacyPath = [activePrebootPath stringByAppendingPathComponent:subItem];
                    
                    BOOL installedDopamine = [[NSFileManager defaultManager] fileExistsAtPath:[candidateLegacyPath stringByAppendingPathComponent:@"procursus/.installed_dopamine"]];
                    
                    if (installedDopamine) {
                        BOOL installedNekoJB = [[NSFileManager defaultManager] fileExistsAtPath:[candidateLegacyPath stringByAppendingPathComponent:@"procursus/.installed_nekojb"]];
                        BOOL installedDefinitelyNotAGoodName = [[NSFileManager defaultManager] fileExistsAtPath:[candidateLegacyPath stringByAppendingPathComponent:@"procursus/.xia0o0o0o_jb_installed"]];
                        BOOL installedPalera1n = [[NSFileManager defaultManager] fileExistsAtPath:[candidateLegacyPath stringByAppendingPathComponent:@"procursus/.palecursus_strapped"]];
                        if (installedNekoJB || installedPalera1n || installedDefinitelyNotAGoodName) {
                            continue;
                        }
                        
                        randomizedJailbreakPath = candidateLegacyPath;
                        _bootstrapNeedsMigration = YES;
                        break;
                    }
                }
            }
        }
        
        if (randomizedJailbreakPath) {
            NSString *jailbreakRootPath = [randomizedJailbreakPath stringByAppendingPathComponent:@"procursus"];
            if ([[NSFileManager defaultManager] fileExistsAtPath:jailbreakRootPath]) {
                gSystemInfo.jailbreakInfo.rootPath = strdup(jailbreakRootPath.fileSystemRepresentation);
            }
        }
    }
}

- (NSError *)ensureJailbreakRootExists
{
    NSError *error = nil;

    [self locateJailbreakRoot];

    if (!gSystemInfo.jailbreakInfo.rootPath || _bootstrapNeedsMigration) {
        [_bootstrapper ensurePrivatePrebootIsWritable];

        NSString *activePrebootPath = [self activePrebootPath];

        NSString *characterSet = @"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        NSUInteger stringLen = 6;
        NSMutableString *randomString = [NSMutableString stringWithCapacity:stringLen];
        for (NSUInteger i = 0; i < stringLen; i++) {
            NSUInteger randomIndex = arc4random_uniform((uint32_t)[characterSet length]);
            unichar randomCharacter = [characterSet characterAtIndex:randomIndex];
            [randomString appendFormat:@"%C", randomCharacter];
        }
        
        NSString *randomJailbreakFolderName = [NSString stringWithFormat:@"dopamine-%@", randomString];
        NSString *randomizedJailbreakPath = [activePrebootPath stringByAppendingPathComponent:randomJailbreakFolderName];
        NSString *jailbreakRootPath = [randomizedJailbreakPath stringByAppendingPathComponent:@"procursus"];
        
        if (_bootstrapNeedsMigration) {
            NSString *oldRandomizedJailbreakPath = [[NSString stringWithUTF8String:gSystemInfo.jailbreakInfo.rootPath] stringByDeletingLastPathComponent];
            [[NSFileManager defaultManager] moveItemAtPath:oldRandomizedJailbreakPath toPath:randomizedJailbreakPath error:&error];
        }
        else {
            if (![[NSFileManager defaultManager] fileExistsAtPath:jailbreakRootPath]) {
                [[NSFileManager defaultManager] createDirectoryAtPath:jailbreakRootPath withIntermediateDirectories:YES attributes:nil error:&error];
            }
        }
        
        if (!error) {
            gSystemInfo.jailbreakInfo.rootPath = strdup(jailbreakRootPath.UTF8String);
        }
    }
    
    return error;
}

- (BOOL)isArm64e
{
    cpu_subtype_t cpusubtype = 0;
    size_t len = sizeof(cpusubtype);
    if (sysctlbyname("hw.cpusubtype", &cpusubtype, &len, NULL, 0) == -1) return NO;
    return (cpusubtype & ~CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E;
}

- (BOOL)isSPTM
{
    if (@available(iOS 17.0, *)) {
        io_registry_entry_t memory_map = IORegistryEntryFromPath(kIOMainPortDefault, "IODeviceTree:/chosen/memory-map");
        if (memory_map == IO_OBJECT_NULL)   return NO;

        CFArrayRef keys = (CFArrayRef)IORegistryEntryCreateCFProperty(memory_map, CFSTR(kIORegistryEntryPropertyKeysKey), kCFAllocatorDefault, 0);
        IOObjectRelease(memory_map);
        if (!keys)  return NO;

        CFRange range = CFRangeMake(0, CFArrayGetCount(keys));

        bool isSPTM = CFArrayContainsValue(keys, range, CFSTR("SPTM")) && CFArrayContainsValue(keys, range, CFSTR("TXM"));
        CFRelease(keys);

        return isSPTM;
    }
    return false;
}

- (NSString *)versionSupportString
{
    cpu_subtype_t cpuFamily = 0;
    size_t cpuFamilySize = sizeof(cpuFamily);
    sysctlbyname("hw.cpufamily", &cpuFamily, &cpuFamilySize, NULL, 0);
    
    if ([self isArm64e]) {
        if (cpuFamily == CPUFAMILY_ARM_VORTEX_TEMPEST || cpuFamily == CPUFAMILY_ARM_LIGHTNING_THUNDER) {
            return @"iOS 15.0 - 18.7.1, 26.0 - 26.0.1 (A12/A13, PPL)";
        }
        else if (![self isSPTM]) {
            return @"iOS 15.0 - 17.3.1 (PPL)";
        }
        else {
            return @"iOS 17.0 - 17.3.1 (SPTM)";
        }
    }
    else {
        return @"iOS 15.0 - 18.7.1 (arm64)";
    }
}

- (BOOL)isInstalledThroughTrollStore
{
    static BOOL trollstoreInstallation = NO;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSString* trollStoreMarkerPath = [[[NSBundle mainBundle].bundlePath stringByDeletingLastPathComponent] stringByAppendingPathComponent:@"_TrollStore"];
        trollstoreInstallation = [[NSFileManager defaultManager] fileExistsAtPath:trollStoreMarkerPath];
    });
    return trollstoreInstallation;
}

- (void)updateJailbreakState
{
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        char *jbVersionC = NULL;
        _isJailbroken = jbclient_dopamine_is_jailbroken(&jbVersionC);
        if (jbVersionC) {
            _jailbrokenVersion = [NSString stringWithUTF8String:jbVersionC];
            free(jbVersionC);
        }
    });
}

- (BOOL)isJailbroken
{
    [self updateJailbreakState];
    return _isJailbroken;
}

- (void)setJailbroken:(BOOL)jailbroken withVersion:(NSString *)version
{
    _isJailbroken = jailbroken;
    if (_isJailbroken) _jailbrokenVersion = version;
}

- (BOOL)isJailbrokenWithOtherJailbreak
{
    if (![self isJailbroken]) {
        uint32_t csFlags = 0;
        csops(getpid(), CS_OPS_STATUS, &csFlags, sizeof(csFlags));
        
        if (csFlags & CS_PLATFORM_BINARY) return YES;
        
        if (!access("/usr/lib/systemhook.dylib", F_OK)) return YES;
    }
    return NO;
}

- (NSString *)jailbrokenVersion
{
    [self updateJailbreakState];
    if (!_isJailbroken) return nil;
    return _jailbrokenVersion;
}

- (NSString *)systemVersion
{
    return (__bridge NSString *)MGCopyAnswer((__bridge CFStringRef)@"ProductVersion");
}

- (BOOL)isBootstrapped
{
    return (BOOL)jbinfo(rootPath);
}

- (void)runUnsandboxed:(void (^)(void))unsandboxBlock
{
    if ([self isInstalledThroughTrollStore]) {
        unsandboxBlock();
    }
    else if ([self isJailbroken]) {
        uint64_t labelBackup = 0;
        jbclient_root_set_mac_label(1, -1, &labelBackup);
        unsandboxBlock();
        jbclient_root_set_mac_label(1, labelBackup, NULL);
    }
    else {
        unsandboxBlock();
    }
}

- (void)runAsRoot:(void (^)(void))rootBlock
{
    uint32_t orgUser = geteuid();
    uint32_t orgGroup = getegid();
    
    if (orgUser == 0 && orgGroup == 0) {
        rootBlock();
        return;
    }

    if (self.isJailbroken) {
        if (jbclient_dopamine_get_root() == 0) {
            rootBlock();
            jbclient_dopamine_drop_root();
        }
    }
}

- (int)spawnJbctlAsRootWithArgs:(NSArray *)args
{
    bool needsLegacySolution = false;
    if (self.jailbrokenVersion) {
        needsLegacySolution = (strcmp(self.jailbrokenVersion.UTF8String, "3.0.5") < 0);
    }

    char **argBuf = malloc((args.count + 4) * sizeof(char *));
    argBuf[0] = strdup(JBROOT_PATH("/basebin/jbctl"));
    int i = 1;
    for (NSString *arg in args) {
        argBuf[i++] = strdup(arg.UTF8String);
    }

    if (!needsLegacySolution) {
        argBuf[i++] = strdup("--waitfor");
        argBuf[i++] = strdup("3");
    }
    argBuf[i++] = NULL;
    
    posix_spawn_file_actions_t act = NULL;
	posix_spawn_file_actions_init(&act);
    posix_spawnattr_t attr = NULL;
    posix_spawnattr_init(&attr);
     
    int waitPipe[2];
    
    if (!needsLegacySolution) {
        pipe(waitPipe);
        posix_spawn_file_actions_adddup2(&act, waitPipe[0], 3);
    }
    else {
        posix_spawnattr_setflags(&attr, POSIX_SPAWN_START_SUSPENDED);
    }

    __block int pid = 0;
    __block int r = -1;

    [self runAsRoot:^{
        [self runUnsandboxed:^{
            r = posix_spawn(&pid, argBuf[0], &act, &attr, (char *const *)argBuf, (char *const *)environ);
            if (needsLegacySolution) {
                kill(pid, SIGCONT);
            }
        }];
    }];

    posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&act);
    for (int y = 0; y < i; y++) {
        free(argBuf[y]);
    }
    free(argBuf);

    if (!needsLegacySolution) {
        if (r == 0) {
            char w = 'w';
            write(waitPipe[1], &w, sizeof(w));
        }

        close(waitPipe[0]);
        close(waitPipe[1]);
    }

    return cmd_wait_for_exit(pid);
}

- (int)runTrollStoreAction:(NSString *)action
{
    if (![self isInstalledThroughTrollStore]) return -1;
    
    uint32_t selfPathSize = PATH_MAX;
    char selfPath[selfPathSize];
    _NSGetExecutablePath(selfPath, &selfPathSize);
    return exec_cmd_root(selfPath, "trollstore", action.UTF8String, NULL);
}

// Restarting SpringBoard or tearing down the userspace while the jailbreak is
// hidden hangs / comes back broken: /var/jb is gone and the audit-hidden
// libraries stay moved away, so the processes that get restarted cannot find the
// jailbreak they expect. Force the jailbreak back to a fully visible state
// first. This is a no-op when nothing is hidden.
//
// IMPORTANT: this must never run while the jailbreak is still being set up.
// `finalize` calls rebootUserspace at the very end of a jailbreak run, and
// DOBootstrapper deletes then re-creates the /var/jb symlink during bootstrap, so
// a bare "/var/jb is missing" probe can fire right in the middle of that. Calling
// setJailbreakHidden:NO there is fatal: it spawns jbctl synchronously (with
// --waitfor) before the jbserver is up, which hangs and ends in a watchdog reboot.
// The jailbroken flag is the guard: it only turns on once the jailbreak is really
// established, so before that we never touch the hidden state.
- (void)ensureJailbreakVisibleBeforeRestart
{
    if (!self.isJailbroken) return;
    if (![self isJailbreakHidden]) return;

    NSLog(@"[HideJailbreak] Jailbreak is hidden, unhiding before restart");
    [self setJailbreakHidden:NO];
}

- (void)respring
{
    [self ensureJailbreakVisibleBeforeRestart];
    [self spawnJbctlAsRootWithArgs:@[@"respring"]];
}

- (void)rebootUserspace
{
    [self ensureJailbreakVisibleBeforeRestart];
    [self spawnJbctlAsRootWithArgs:@[@"reboot_userspace"]];
}

// Records that the user asked for the jailbreak to be hidden.
//
// This is a *separate* file from the ones the hide itself touches, on purpose.
// Its only job is to survive a reboot or a crash and answer the one question
// that cannot be answered from the live state: "did the user want this hidden?".
//
// .DopamineCrashReporterDisabled cannot serve that purpose — the crash reporter
// setting writes and removes it independently, so a user who merely turned the
// crash reporter off would look like a half-finished hide. Likewise /var/jb and
// .safe_mode are the hide's *effects*, not its intent, and an effect that is
// still present after a reboot tells us nothing about whether it was meant to be.
- (NSString *)hideIntentMarkerPath
{
    return @"/var/mobile/.DopamineHideRequested";
}

- (BOOL)isHideRequested
{
    return [[NSFileManager defaultManager] fileExistsAtPath:[self hideIntentMarkerPath]];
}

- (void)setHideRequested:(BOOL)requested
{
    NSString *path = [self hideIntentMarkerPath];
    if (requested) {
        // Non-atomic: /var/mobile is cfprefsd-adjacent and an atomic write has to
        // rename into it, which iOS 17 refuses for this process. The file is empty,
        // so a failed write simply leaves it absent, which reads as "not requested"
        // and is the safe direction to fail in.
        [[NSData data] writeToFile:path atomically:NO];
    } else {
        [[NSFileManager defaultManager] removeItemAtPath:path error:nil];
    }
}
//
// The intent marker is what makes this safe to run: it only fires when the user
// Finish a jailbreak hide that was requested but never completed.
//
// The hide is a chain of independent steps (unregister apps, unmount fakelib,
// write .safe_mode, fake devmode, hide url schemes, remove /var/jb, quarantine
// files). If it is interrupted — a reboot, a logout, a crash, a jbctl call that
// never returns — the result is a jailbreak that is *partly* hidden: /var/jb is
// gone but tweaks still load, or the reverse. Nothing used to notice, so the
// state simply persisted until the user opened the app and toggled it.
//
// The intent marker is what makes this safe to run: it only fires when the user
// actually asked for the jailbreak to be hidden. Without it, a jailbreak that
// was never hidden would be hidden by this code, which is the exact opposite of
// what the user asked for.
- (void)verifyAndCompleteHiddenState
{
    if (![self isHideRequested]) return;
    if (![self isJailbroken]) return;

    // Work out what is actually missing rather than re-running the whole hide.
    // Each step is idempotent, so redoing them all would also be correct — but it
    // would reboot every jailbreak app and churn the URL scheme database on every
    // jailbreak, which is exactly the kind of disruption this check exists to
    // avoid.
    NSFileManager *fm = [NSFileManager defaultManager];
    BOOL symlinkGone = ![fm fileExistsAtPath:@"/var/jb"];
    BOOL safeModeSet = [fm fileExistsAtPath:JBROOT_PATH(@"/basebin/.safe_mode")];
    // The audit writes its map before moving anything, so a populated map means
    // files are still quarantined; an empty one means the hide never got there.
    BOOL filesQuarantined = [fm fileExistsAtPath:@"/var/mobile/.DopamineHideQuarantine/map.plist"];

    if (symlinkGone && safeModeSet && !filesQuarantined) {
        // The two defining effects are both in place and nothing is left
        // quarantined. Treat the hide as complete.
        return;
    }

    NSLog(@"[HideVerify] hide was requested but incomplete (symlinkGone=%d safeMode=%d quarantined=%d), completing it",
          symlinkGone, safeModeSet, filesQuarantined);

    // Re-run setJailbreakHidden:YES through the normal path. It early-outs when
    // it believes the jailbreak is already hidden, so drive the remaining pieces
    // explicitly instead of relying on that.
    if (!safeModeSet) {
        [[NSData data] writeToFile:JBROOT_PATH(@"/basebin/.safe_mode") atomically:YES];
        [self setForkfixEnabled:NO];
    }

    if (!symlinkGone) {
        [[NSFileManager defaultManager] removeItemAtPath:@"/var/jb" error:nil];
    }

    if (!filesQuarantined) {
        [self hideJailbreakURLSchemes];
        [self runJailbreakLibraryAudit];
    }

    // fakelib and preboot protection back to their hidden values. Both are cheap
    // and idempotent, so unconditionally.
    [self setPrivatePrebootProtected:NO];
    [self setFakelibMounted:NO];

    NSLog(@"[HideVerify] completed the requested hide");
}

// Used by the jailbreak flow itself (right after a successful bootstrap). The
// jailbreak was just created, so it is visible by definition and no unhide is
// needed - and probing the hidden state here is exactly what used to hang the
// initialization, because the bootstrapper is still moving the /var/jb symlink
// around at this point.
//
// The hidden-state check deliberately does NOT run here. This method is the last
// thing finalize() does before the userspace reboot tears this process down, so
// anything scheduled now would race this process's own death. It runs on the next
// launch instead (see -verifyAndCompleteHiddenStateOnLaunch), which is both
// reliable and later - by then a reboot or logout in between has also landed.
- (void)rebootUserspaceAfterJailbreak
{
    [self spawnJbctlAsRootWithArgs:@[@"reboot_userspace"]];
}

// Run the completion check once, shortly after launch, when a hide was requested.
//
// Covers every way the jailbreak can come back up: the normal jailbreak flow, a
// reboot or logout while hidden, and a hide that died part-way through. Late
// enough that the userspace has settled, early enough that a user who reopens the
// app to check sees the corrected state.
- (void)verifyAndCompleteHiddenStateOnLaunch
{
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        // isJailbroken must already be true: during bootstrap the /var/jb symlink
        // is in flux, and probing or touching the hidden state there hangs the app.
        if (![self isJailbroken]) return;
        if (![self isHideRequested]) return;

        // Let the launch settle first, for the same reason.
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC),
                       dispatch_get_main_queue(), ^{
            [self verifyAndCompleteHiddenState];
        });
    });
}

- (void)rebuildIconCache
{
    [self spawnJbctlAsRootWithArgs:@[@"rebuild               _icon_cache"]];
}

- (void)refreshJailbreakApps
{
    [self runAsRoot:^{
        [self runUnsandboxed:^{
            exec_cmd(JBROOT_PATH("/usr/bin/uicache"), "-a", NULL);
        }];
    }];
}

- (void)unregisterJailbreakApps
{
    [self runAsRoot:^{
        [self runUnsandboxed:^{
            NSArray *jailbreakApps = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:JBROOT_PATH(@"/Applications") error:nil];
            if (jailbreakApps.count) {
                for (NSString *jailbreakApp in jailbreakApps) {
                    NSString *jailbreakAppPath = [JBROOT_PATH(@"/Applications") stringByAppendingPathComponent:jailbreakApp];
                    exec_cmd(JBROOT_PATH("/usr/bin/uicache"), "-u", jailbreakAppPath.fileSystemRepresentation, NULL);
                }
            }
        }];
    }];
}

- (void)reboot
{
    [self runAsRoot:^{
        [self runUnsandboxed:^{
            // reboot3 with this flag asks for a full device reboot. On some
            // kernels the call returns instead of resetting (unsupported flag,
            // or the personality rejects it), which looked like the button doing
            // nothing at all. Fall back to the plain reboot syscall, then kill
            // launchd as a last resort so the user is never left with a dead
            // button.
            int r3 = reboot3(0x8000000000000000, 0);
            if (r3 == 0) return;

            int r = reboot(0);
            if (r == 0) return;

            killall("/sbin/launchd", SIGTERM);
        }];
    }];
}


- (void)changeMobilePassword:(NSString *)newPassword
{
    [self runAsRoot:^{
        [self runUnsandboxed:^{
            NSString *dashCommand = [NSString stringWithFormat:@"printf \"%%s\\n\" \"%@\" | %@ usermod 501 -h 0", newPassword, JBROOT_PATH(@"/usr/sbin/pw")];
            exec_cmd(JBROOT_PATH("/usr/bin/dash"), "-c", dashCommand.UTF8String, NULL);
        }];
    }];
}

- (NSError*)updateEnvironment
{
    NSString *newBasebinTarPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"basebin.tar"];
    int result = jbclient_platform_stage_jailbreak_update(newBasebinTarPath.fileSystemRepresentation);
    if (result == 0) {
        [self rebootUserspace];
        return nil;
    }
    return [NSError errorWithDomain:@"Dopamine" code:result userInfo:nil];
}

- (void)updateJailbreakFromTIPA:(NSString *)tipaPath
{
    [self spawnJbctlAsRootWithArgs:@[@"update", @"tipa", tipaPath]];
}

- (BOOL)isTweakInjectionEnabled
{
    return ![[NSFileManager defaultManager] fileExistsAtPath:JBROOT_PATH(@"/basebin/.safe_mode")];
}

- (void)setTweakInjectionEnabled:(BOOL)enabled
{
    NSString *safeModePath = JBROOT_PATH(@"/basebin/.safe_mode");
    if ([self isJailbroken]) {
        [self runAsRoot:^{
            [self runUnsandboxed:^{
                if (enabled) {
                    [[NSFileManager defaultManager] removeItemAtPath:safeModePath error:nil];
                }
                else {
                    [[NSData data] writeToFile:safeModePath atomically:YES];
                }
            }];
        }];
    }
}

- (BOOL)isIDownloadEnabled
{
    __block BOOL isEnabled = NO;
    [self runAsRoot:^{
        [self runUnsandboxed:^{
            NSDictionary *disabledDict = [NSDictionary dictionaryWithContentsOfFile:@"/var/db/com.apple.xpc.launchd/disabled.plist"];
            NSNumber *idownloaddDisabledNum = disabledDict[@"com.opa334.Dopamine.idownloadd"];
            if (idownloaddDisabledNum) {
                isEnabled = ![idownloaddDisabledNum boolValue];
            }
            else {
                isEnabled = NO;
            }
        }];
    }];
    return isEnabled;
}

- (void)setIDownloadEnabled:(BOOL)enabled needsUnsandbox:(BOOL)needsUnsandbox
{
    void (^updateBlock)(void) = ^{
        if (enabled) {
            exec_cmd_trusted(JBROOT_PATH("/usr/bin/launchctl"), "enable", "system/com.opa334.Dopamine.idownloadd", NULL);
        }
        else {
            exec_cmd_trusted(JBROOT_PATH("/usr/bin/launchctl"), "disable", "system/com.opa334.Dopamine.idownloadd", NULL);
        }
    };

    if (needsUnsandbox) {
        [self runAsRoot:^{
            [self runUnsandboxed:updateBlock];
        }];
    }
    else {
        updateBlock();
    }
}

- (void)setIDownloadLoaded:(BOOL)loaded needsUnsandbox:(BOOL)needsUnsandbox
{
    if (loaded) {
        [self setIDownloadEnabled:loaded needsUnsandbox:needsUnsandbox];
    }
    
    void (^updateBlock)(void) = ^{
        if (loaded) {
            exec_cmd(JBROOT_PATH("/usr/bin/launchctl"), "load", JBROOT_PATH("/basebin/LaunchDaemons/com.opa334.Dopamine.idownloadd.plist"), NULL);
        }
        else {
            exec_cmd(JBROOT_PATH("/usr/bin/launchctl"), "unload", JBROOT_PATH("/basebin/LaunchDaemons/com.opa334.Dopamine.idownloadd.plist"), NULL);
        }
    };
    
    if (needsUnsandbox) {
        [self runAsRoot:^{
            [self runUnsandboxed:updateBlock];
        }];
    }
    else {
        updateBlock();
    }
    
    if (!loaded) {
        [self setIDownloadEnabled:loaded needsUnsandbox:needsUnsandbox];
    }
}

- (BOOL)isFakelibMounted
{
    struct statfs fsb;
    if (statfs("/usr/lib", &fsb) != 0) return NO;
    return strcmp(fsb.f_mntonname, "/usr/lib") == 0;
}

- (int)setFakelibMounted:(BOOL)mounted
{
    int r = 0;
    if (mounted != [self isFakelibMounted]) {
        NSString *arg = mounted ? @"mount" : @"unmount";
        r = [self spawnJbctlAsRootWithArgs:@[@"internal", @"fakelib", arg]];
    }
    return r;
}

- (int)setPrivatePrebootProtected:(BOOL)protected
{
    NSString *arg = protected ? @"activate" : @"deactivate";
    return [self spawnJbctlAsRootWithArgs:@[@"internal", @"protection", arg]];
}

- (BOOL)doAuditName:(NSString *)name matchesExact:(NSArray<NSString *> *)exact regex:(NSArray<NSString *> *)regex
{
    if ([exact containsObject:name]) return YES;
    for (NSString *pattern in regex) {
        NSRegularExpression *expression = [NSRegularExpression regularExpressionWithPattern:pattern options:0 error:nil];
        if ([expression firstMatchInString:name options:0 range:NSMakeRange(0, name.length)]) return YES;
    }
    return NO;
}

- (NSString *)hideQuarantineRoot
{
    return @"/var/mobile/.DopamineHideQuarantine";
}

- (NSString *)hideMapPath
{
    return [[self hideQuarantineRoot] stringByAppendingPathComponent:@"map.plist"];
}

- (void)hideItemAtPath:(NSString *)src
{
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *root = [self hideQuarantineRoot];

    [fm createDirectoryAtPath:root
  withIntermediateDirectories:YES
                   attributes:nil
                        error:nil];

    NSString *dst = [root stringByAppendingPathComponent:[NSUUID UUID].UUIDString];

    NSError *err = nil;
    if (![fm moveItemAtPath:src toPath:dst error:&err]) {
        NSLog(@"[HideJailbreak] move failed %@ -> %@: %@", src, dst, err);
        return;
    }

    NSMutableArray *map = [[NSArray arrayWithContentsOfFile:[self hideMapPath]] mutableCopy] ?: [NSMutableArray array];
    [map addObject:@{ @"src": src, @"dst": dst }];
    [map writeToFile:[self hideMapPath] atomically:YES];

    NSLog(@"[HideJailbreak] hidden %@ -> %@", src, dst);
}

- (void)restoreHiddenItems
{
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray *map = [NSArray arrayWithContentsOfFile:[self hideMapPath]];

    for (NSDictionary *entry in [map reverseObjectEnumerator]) {
        NSString *src = entry[@"src"];
        NSString *dst = entry[@"dst"];

        if (!src || !dst) continue;
        if ([fm fileExistsAtPath:src]) continue;

        [fm createDirectoryAtPath:[src stringByDeletingLastPathComponent]
      withIntermediateDirectories:YES
                       attributes:nil
                            error:nil];

        NSError *err = nil;
        if (![fm moveItemAtPath:dst toPath:src error:&err]) {
            NSLog(@"[HideJailbreak] restore failed %@ -> %@: %@", dst, src, err);
        } else {
            NSLog(@"[HideJailbreak] restored %@", src);
        }
    }

    [fm removeItemAtPath:[self hideMapPath] error:nil];
}

#pragma mark - Injection Blocking Rules

// Read caches for the two rule files. Both live in cfprefsd's directory and are
// only reachable after dropping root and swapping the sandbox label (see
// -appHideRules and -injectionRules), which is far too expensive to repeat for
// every installed App in the settings list. Declared here, ahead of both
// readers, because a static variable must be declared before it is used.
static NSDictionary *gInjectionRulesCache = nil;
static BOOL gInjectionRulesCacheValid = NO;
static NSDictionary *gAppHideRulesCache = nil;
static BOOL gAppHideRulesCacheValid = NO;

+ (void)invalidateAppHideRulesCache
{
    gAppHideRulesCache = nil;
    gAppHideRulesCacheValid = NO;
}

+ (void)updateAppHideRulesCache:(NSDictionary *)rules
{
    gAppHideRulesCache = rules ?: @{};
    gAppHideRulesCacheValid = YES;
}

+ (void)invalidateInjectionRulesCache
{
    gInjectionRulesCache = nil;
    gInjectionRulesCacheValid = NO;
}

+ (void)updateInjectionRulesCache:(NSDictionary *)rules
{
    gInjectionRulesCache = rules ?: @{};
    gInjectionRulesCacheValid = YES;
}

- (NSString *)injectionRulesPath
{
    return @"/var/mobile/Library/Preferences/.DopamineInjectionRules.plist";
}

- (NSDictionary *)injectionRules
{
    // Same reasoning as -appHideRules: the file is written as root and
    // unsandboxed, so on iOS 17 the sandboxed App cannot read it back and every
    // injection toggle would appear to revert on the next launch. Cached for the
    // same reason: this is consulted once per App in the settings list.
    __block NSDictionary *rules = nil;
    [self runAsRoot:^{
        [self runUnsandboxed:^{
            if (gInjectionRulesCacheValid) {
                rules = gInjectionRulesCache;
                return;
            }
            rules = [NSDictionary dictionaryWithContentsOfFile:[self injectionRulesPath]];
            gInjectionRulesCache = rules ?: @{};
            gInjectionRulesCacheValid = YES;
        }];
    }];
    return rules ?: @{};
}

- (BOOL)isInjectionBlockedForBundleID:(NSString *)bundleID
{
    if (!bundleID) return NO;
    NSDictionary *rules = [self injectionRules];
    NSDictionary *appRule = rules[bundleID];
    if (appRule) {
        return [appRule[@"BlockInjection"] boolValue];
    }
    return NO;
}

- (BOOL)setInjectionBlocked:(BOOL)blocked forBundleID:(NSString *)bundleID
{
    if (!bundleID) return NO;

    NSMutableDictionary *rules = [[self injectionRules] mutableCopy];
    if (blocked) {
        rules[bundleID] = @{@"BlockInjection": @YES};
    } else {
        [rules removeObjectForKey:bundleID];
    }

    // Write the same way -appHideRules does: as root, unsandboxed, and without
    // an atomic replace.
    //
    // This previously wrote straight from the sandbox with atomically:YES, which
    // needs to create a temp file inside /var/mobile/Library/Preferences and
    // rename over the target — a step the App is refused on iOS 17. That is why
    // the injection toggle wrote nothing there while the hide toggle worked.
    __block BOOL success = NO;
    [self runAsRoot:^{
        [self runUnsandboxed:^{
            [DOEnvironmentManager invalidateInjectionRulesCache];
            NSString *path = [self injectionRulesPath];
            NSError *error = nil;
            NSData *data = [NSPropertyListSerialization dataWithPropertyList:rules
                                                                      format:NSPropertyListXMLFormat_v1_0
                                                                     options:0
                                                                       error:&error];
            if (!data || ![data writeToFile:path atomically:NO]) {
                NSLog(@"[InjectionBlock] failed to write %@: %@", path, error.localizedDescription);
                return;
            }
            chown(path.fileSystemRepresentation, 501, 501);
            chmod(path.fileSystemRepresentation, 0644);

            NSDictionary *verify = [NSDictionary dictionaryWithContentsOfFile:path];
            if ([verify isEqualToDictionary:rules]) {
                [DOEnvironmentManager updateInjectionRulesCache:verify];
                success = YES;
            } else {
                NSLog(@"[InjectionBlock] write verification failed for %@", path);
            }
        }];
    }];

    if (!success) {
        NSLog(@"[InjectionBlock] %@ -> %@ (NOT persisted)", bundleID, blocked ? @"blocked" : @"allowed");
        return NO;
    }
    NSLog(@"[InjectionBlock] %@ -> %@", bundleID, blocked ? @"blocked" : @"allowed");
    return YES;
}

- (NSArray<NSString *> *)allInjectionBlockedBundleIDs
{
    NSDictionary *rules = [self injectionRules];
    NSMutableArray<NSString *> *result = [NSMutableArray array];
    for (NSString *bundleID in rules) {
        if ([rules[bundleID][@"BlockInjection"] boolValue]) {
            [result addObject:bundleID];
        }
    }
    return result;
}

#pragma mark - App Hide Rules

- (NSString *)appHideRulesPath
{
    return @"/var/mobile/Library/Preferences/.DopamineAppHideRules.plist";
}

// Persist the Hide-for-App rules.
//
// Why this is deliberately NOT an atomic write:
//
// The target directory, /var/mobile/Library/Preferences/, belongs to cfprefsd. An
// atomic write has to create a temp file *inside that directory* and then rename
// it over the target, and on iOS 17 that rename is refused for this process - the
// toggle silently did nothing. Writing the bytes straight through has no rename
// step and is accepted on every version.
//
// A non-atomic write can in theory leave a truncated file if the process dies
// mid-write, so the read-back below is what actually guarantees correctness:
// launchdhook re-reads this file on every spawn, and we would rather report a
// failed toggle to the user than hand a half-written plist to launchd.
//
// This runs as root and unsandboxed, matching every other filesystem call here.
- (BOOL)writeAppHideRules:(NSDictionary *)rules
{
    __block BOOL success = NO;
    [self runAsRoot:^{
        [self runUnsandboxed:^{
            // Drop the read cache first: the bytes on disk are about to change,
            // and leaving a stale copy would make the toggle appear to revert.
            [DOEnvironmentManager invalidateAppHideRulesCache];
            NSString *path = [self appHideRulesPath];
            NSError *error = nil;
            NSData *data = [NSPropertyListSerialization dataWithPropertyList:rules
                                                                      format:NSPropertyListXMLFormat_v1_0
                                                                     options:0
                                                                       error:&error];
            if (!data) {
                NSLog(@"[AppHide] failed to serialise rules: %@", error.localizedDescription);
                return;
            }

            // atomically:NO -> overwrite in place. No auxiliary file, no rename.
            // That matters because /var/mobile/Library/Preferences belongs to
            // cfprefsd; on iOS 17 the App is not allowed to rename into it.
            if (![data writeToFile:path atomically:NO]) {
                NSLog(@"[AppHide] failed to write %@: %@ (errno %d)", path, [error localizedDescription], errno);
                return;
            }

            // Fix ownership explicitly. We wrote as root inside runAsRoot, so the
            // new inode is root:wheel. launchd reads this file as mobile (501) on
            // every spawn, and the App re-reads it on its next launch, so a root
            // owned file in cfprefsd's directory is only readable for as long as
            // runUnsandboxed's temporary label swap lasts. Hand it to mobile:mobile
            // so both readers can always see it.
            chown(path.fileSystemRepresentation, 501, 501);
            chmod(path.fileSystemRepresentation, 0644);

            // Read back: the only proof that the rules really landed. Compare the
            // actual bundle IDs, not just the count: a stale file can have the same
            // number of entries as the one we meant to write.
            NSDictionary *verify = [NSDictionary dictionaryWithContentsOfFile:path];
            if (![verify isEqualToDictionary:rules]) {
                NSLog(@"[AppHide] write verification failed for %@ (wrote %lu entries, read back %lu)",
                      path, (unsigned long)[rules count], (unsigned long)[verify count]);
                return;
            }

            // Repopulate the cache with what we just verified, so the list that
            // follows this toggle does not need another elevated read and cannot
            // disagree with what was written.
            [DOEnvironmentManager updateAppHideRulesCache:verify];
            success = YES;
        }];
    }];
    return success;
}

- (NSDictionary *)appHideRules
{
    // Read as root and unsandboxed, mirroring writeAppHideRules:.
    //
    // The write has to do that (the App may not write into cfprefsd's directory,
    // and on iOS 17 it may not rename into it either), so the file is only ever
    // *readable* from that same context. Reading it from the plain sandboxed App
    // silently returns nil on iOS 17, which is why a toggle that demonstrably
    // wrote to disk appeared to revert on the next launch: the file was fine, the
    // reader could not see it.
    // Reading as root is not free (two sandbox transitions per call), and the
    // settings list asks for one lookup per installed App. Cache the result so a
    // full list costs one elevated read instead of one per row; the cache is
    // dropped whenever writeAppHideRules: runs.
    __block NSDictionary *rules = nil;
    [self runAsRoot:^{
        [self runUnsandboxed:^{
            if (gAppHideRulesCacheValid) {
                rules = gAppHideRulesCache;
                return;
            }
            rules = [NSDictionary dictionaryWithContentsOfFile:[self appHideRulesPath]];
            gAppHideRulesCache = rules ?: @{};
            gAppHideRulesCacheValid = YES;
        }];
    }];
    return rules ?: @{};
}

- (BOOL)isEnvironmentHiddenForBundleID:(NSString *)bundleID
{
    if (!bundleID) return NO;
    NSDictionary *appRule = [self appHideRules][bundleID];
    if (appRule) {
        return [appRule[@"HideEnvironment"] boolValue];
    }
    return NO;
}

- (BOOL)isEnvironmentNoInjectForBundleID:(NSString *)bundleID
{
    if (!bundleID) return NO;
    NSDictionary *appRule = [self appHideRules][bundleID];
    if (appRule) {
        return [appRule[@"HideNoInject"] boolValue];
    }
    return NO;
}

- (BOOL)setEnvironmentHidden:(BOOL)hidden forBundleID:(NSString *)bundleID
{
    if (!bundleID) return NO;

    NSMutableDictionary *rules = [[self appHideRules] mutableCopy];
    if (hidden) {
        NSMutableDictionary *appRule = [rules[bundleID] mutableCopy] ?: [NSMutableDictionary dictionary];
        appRule[@"HideEnvironment"] = @YES;
        rules[bundleID] = appRule;
    } else {
        [rules removeObjectForKey:bundleID];
    }

    BOOL ok = [self writeAppHideRules:rules];

    NSLog(@"[AppHide] %@ -> %@ (write %@)", bundleID, hidden ? @"hidden" : @"visible", ok ? @"ok" : @"FAILED");
    return ok;
}

- (BOOL)setEnvironmentNoInject:(BOOL)noInject forBundleID:(NSString *)bundleID
{
    if (!bundleID) return NO;

    NSMutableDictionary *rules = [[self appHideRules] mutableCopy];
    NSMutableDictionary *appRule = [rules[bundleID] mutableCopy] ?: [NSMutableDictionary dictionary];
    if (noInject) {
        appRule[@"HideNoInject"] = @YES;
        appRule[@"HideEnvironment"] = @YES; // no-injection implies hidden
    } else {
        [appRule removeObjectForKey:@"HideNoInject"];
    }
    rules[bundleID] = appRule;

    BOOL ok = [self writeAppHideRules:rules];

    NSLog(@"[AppHide] %@ no-inject -> %@ (write %@)", bundleID, noInject ? @"on" : @"off", ok ? @"ok" : @"FAILED");
    return ok;
}

- (NSArray<NSString *> *)allEnvironmentHiddenBundleIDs
{
    NSDictionary *rules = [self appHideRules];
    NSMutableArray<NSString *> *result = [NSMutableArray array];
    for (NSString *bundleID in rules) {
        if ([rules[bundleID][@"HideEnvironment"] boolValue]) {
            [result addObject:bundleID];
        }
    }
    return result;
}


// ===== Hide Manager unified level =====
// A single per-app level derived from (and written back to) the ORIGINAL rule
// files, so the on-disk format is unchanged:
//   0 = Off      (no entries in either file)
//   1 = Low      (BlockInjection in .DopamineInjectionRules.plist)
//   2 = High     (HideEnvironment in .DopamineAppHideRules.plist)
//   3 = Max      (HideEnvironment + HideNoInject)

- (NSInteger)hideLevelForBundleID:(NSString *)bundleID
{
    if (!bundleID) return 0;
    if ([self isEnvironmentNoInjectForBundleID:bundleID]) return 3;
    if ([self isEnvironmentHiddenForBundleID:bundleID]) return 2;
    if ([self isInjectionBlockedForBundleID:bundleID]) return 1;
    return 0;
}

// Distinguish a new store from a store that cannot safely be read.
static NSDictionary *DOReadSettingsDictionary(NSString *path, NSError **error)
{
    NSError *readError = nil;
    NSData *data = [NSData dataWithContentsOfFile:path options:0 error:&readError];
    if (!data) {
        if ([readError.domain isEqualToString:NSCocoaErrorDomain] &&
            (readError.code == NSFileReadNoSuchFileError || readError.code == NSFileNoSuchFileError)) return @{};
        if (error) *error = readError;
        return nil;
    }
    id plist = [NSPropertyListSerialization propertyListWithData:data options:0 format:NULL error:&readError];
    if ([plist isKindOfClass:NSDictionary.class]) return plist;
    if (error) *error = readError ?: [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileReadCorruptFileError userInfo:nil];
    return nil;
}

- (NSInteger)readPersistedHideLevelForBundleID:(NSString *)bundleID
{
    [DOEnvironmentManager invalidateInjectionRulesCache];
    [DOEnvironmentManager invalidateAppHideRulesCache];
    __block NSInteger level = -1;
    [self runAsRoot:^{
        [self runUnsandboxed:^{
            NSDictionary *hide = DOReadSettingsDictionary([self appHideRulesPath], NULL);
            NSDictionary *injection = DOReadSettingsDictionary([self injectionRulesPath], NULL);
            if (!hide || !injection) return;
            id hideRule = hide[bundleID];
            id injectionRule = injection[bundleID];
            if ((hideRule && ![hideRule isKindOfClass:NSDictionary.class]) ||
                (injectionRule && ![injectionRule isKindOfClass:NSDictionary.class])) return;
            id max = hideRule[@"HideNoInject"], high = hideRule[@"HideEnvironment"], low = injectionRule[@"BlockInjection"];
            for (id value in @[max ?: @NO, high ?: @NO, low ?: @NO]) {
                if (![value isKindOfClass:NSNumber.class] && ![value isKindOfClass:NSString.class]) return;
            }
            level = [max boolValue] ? 3 : [high boolValue] ? 2 : [low boolValue] ? 1 : 0;
        }];
    }];
    return level;
}

- (BOOL)setHideLevel:(NSInteger)level forBundleID:(NSString *)bundleID
{
    if (!bundleID) return NO;

    switch (level) {
        case 0:
            return [self setInjectionBlocked:NO forBundleID:bundleID] &&
                   [self setEnvironmentHidden:NO forBundleID:bundleID];
        case 1:
            return [self setEnvironmentHidden:NO forBundleID:bundleID] &&
                   [self setInjectionBlocked:YES forBundleID:bundleID];
        case 2:
            return [self setInjectionBlocked:NO forBundleID:bundleID] &&
                   [self setEnvironmentNoInject:NO forBundleID:bundleID] &&
                   [self setEnvironmentHidden:YES forBundleID:bundleID];
        case 3:
            return [self setInjectionBlocked:NO forBundleID:bundleID] &&
                   [self setEnvironmentNoInject:YES forBundleID:bundleID];
        default:
            return NO;
    }
}

#pragma mark - forkfix

- (NSString *)forkfixPath
{
    return [NSString stringWithUTF8String:JBROOT_PATH("/basebin/forkfix.dylib")];
}

- (NSString *)forkfixDisabledPath
{
    return [NSString stringWithUTF8String:JBROOT_PATH("/basebin/forkfix.dylib.disabled")];
}

- (NSString *)forkfixQuarantinePath
{
    return [[self hideQuarantineRoot] stringByAppendingPathComponent:@".ffx"];
}

- (void)setForkfixEnabled:(BOOL)enabled
{
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *enabledPath = [self forkfixPath];
    NSString *disabledPath = [self forkfixDisabledPath];
    NSString *quarantinePath = [self forkfixQuarantinePath];

    if (enabled) {
        if ([fm fileExistsAtPath:quarantinePath] && ![fm fileExistsAtPath:enabledPath]) {
            [fm moveItemAtPath:quarantinePath toPath:enabledPath error:nil];
            NSLog(@"[HideJailbreak] forkfix restored from quarantine");
        }
        else if ([fm fileExistsAtPath:disabledPath] && ![fm fileExistsAtPath:enabledPath]) {
            [fm moveItemAtPath:disabledPath toPath:enabledPath error:nil];
            NSLog(@"[HideJailbreak] forkfix enabled");
        }
    } else {

        [fm createDirectoryAtPath:[self hideQuarantineRoot]
      withIntermediateDirectories:YES
                       attributes:nil
                            error:nil];

        if ([fm fileExistsAtPath:enabledPath]) {
            [fm removeItemAtPath:quarantinePath error:nil];
            [fm moveItemAtPath:enabledPath toPath:quarantinePath error:nil];
            NSLog(@"[HideJailbreak] forkfix hidden to quarantine");
        } else if ([fm fileExistsAtPath:disabledPath]) {
            [fm removeItemAtPath:quarantinePath error:nil];
            [fm moveItemAtPath:disabledPath toPath:quarantinePath error:nil];
            NSLog(@"[HideJailbreak] forkfix .disabled moved to quarantine");
        }
    }
}

#pragma mark - URL Scheme Hiding (Info.plist based)

- (NSString *)findAppPathForBundleName:(NSString *)appName
{
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray<NSString *> *roots = @[@"/var/containers/Bundle/Application", @"/Applications"];
    for (NSString *root in roots) {
        NSArray *uuids = [fm contentsOfDirectoryAtPath:root error:nil];
        for (NSString *uuid in uuids) {
            NSString *uuidPath = [root stringByAppendingPathComponent:uuid];
            NSArray *contents = [fm contentsOfDirectoryAtPath:uuidPath error:nil];
            for (NSString *item in contents) {
                if ([item isEqualToString:appName]) {
                    NSString *fullPath = [uuidPath stringByAppendingPathComponent:item];
                    BOOL isDir = NO;
                    if ([fm fileExistsAtPath:fullPath isDirectory:&isDir] && isDir) {
                        NSLog(@"[HideURLScheme] found %@", fullPath);
                        return fullPath;
                    }
                }
            }
        }
    }
    NSLog(@"[HideURLScheme] app not found: %@", appName);
    return nil;
}

- (BOOL)hideURLScheme:(NSString *)scheme forAppAtPath:(NSString *)appPath
{
    NSString *infoPlistPath = [appPath stringByAppendingPathComponent:@"Info.plist"];
    NSFileManager *fm = [NSFileManager defaultManager];

    NSLog(@"[HideURLScheme] target scheme=%@ app=%@", scheme, appPath);

    if (![fm fileExistsAtPath:infoPlistPath]) {
        NSLog(@"[HideURLScheme] Info.plist not found at %@", infoPlistPath);
        return NO;
    }

    NSError *readErr = nil;
    NSData *data = [NSData dataWithContentsOfFile:infoPlistPath options:0 error:&readErr];
    if (!data) {
        NSLog(@"[HideURLScheme] read failed: %@", readErr);
        return NO;
    }

    NSError *parseErr = nil;
    id parsed = [NSPropertyListSerialization propertyListWithData:data
                                                          options:NSPropertyListMutableContainersAndLeaves
                                                           format:NULL
                                                            error:&parseErr];
    if (![parsed isKindOfClass:[NSMutableDictionary class]]) {
        NSLog(@"[HideURLScheme] parse failed: %@", parseErr);
        return NO;
    }

    NSMutableDictionary *plist = (NSMutableDictionary *)parsed;
    BOOL modified = NO;

    NSArray *urlTypes = plist[@"CFBundleURLTypes"];
    if ([urlTypes isKindOfClass:[NSArray class]]) {
        NSMutableArray *newUrlTypes = [NSMutableArray array];
        for (NSDictionary *urlType in urlTypes) {
            NSArray *schemes = urlType[@"CFBundleURLSchemes"];
            if ([schemes isKindOfClass:[NSArray class]] && [schemes containsObject:scheme]) {
                NSMutableDictionary *newUrlType = [urlType mutableCopy];
                NSMutableArray *newSchemes = [schemes mutableCopy];
                [newSchemes removeObject:scheme];
                if (newSchemes.count > 0) {
                    newUrlType[@"CFBundleURLSchemes"] = newSchemes;
                    [newUrlTypes addObject:newUrlType];
                }
                modified = YES;
                NSLog(@"[HideURLScheme] removed '%@' from CFBundleURLTypes", scheme);
            } else {
                [newUrlTypes addObject:urlType];
            }
        }
        if (modified) {
            plist[@"CFBundleURLTypes"] = newUrlTypes;
        }
    }

    NSArray *queriesSchemes = plist[@"LSApplicationQueriesSchemes"];
    if ([queriesSchemes isKindOfClass:[NSArray class]] && [queriesSchemes containsObject:scheme]) {
        NSMutableArray *newQueries = [queriesSchemes mutableCopy];
        [newQueries removeObject:scheme];
        plist[@"LSApplicationQueriesSchemes"] = newQueries;
        modified = YES;
        NSLog(@"[HideURLScheme] removed '%@' from LSApplicationQueriesSchemes", scheme);
    }

    if (!modified) {
        NSLog(@"[HideURLScheme] scheme '%@' not found in %@", scheme, infoPlistPath);
        return NO;
    }

    NSString *backupPath = [infoPlistPath stringByAppendingString:@".hideurl_backup"];
    if (![fm fileExistsAtPath:backupPath]) {
        NSError *cpErr = nil;
        if (![fm copyItemAtPath:infoPlistPath toPath:backupPath error:&cpErr]) {
            NSLog(@"[HideURLScheme] backup failed: %@", cpErr);
            return NO;
        }
    }

    NSError *writeErr = nil;
    NSData *outData = [NSPropertyListSerialization dataWithPropertyList:plist
                                                                  format:NSPropertyListXMLFormat_v1_0
                                                                 options:0
                                                                   error:&writeErr];
    if (!outData) {
        NSLog(@"[HideURLScheme] serialize failed: %@", writeErr);
        return NO;
    }

    if (![outData writeToFile:infoPlistPath options:NSDataWritingAtomic error:&writeErr]) {
        NSLog(@"[HideURLScheme] write failed: %@", writeErr);
        return NO;
    }

    NSLog(@"[HideURLScheme] wrote %lu bytes to %@", (unsigned long)outData.length, infoPlistPath);
    return YES;
}

- (NSString *)reportInfoPlistRecoveryAtAppPath:(NSString *)appPath
{
    NSString *infoPath = [appPath stringByAppendingPathComponent:@"Info.plist"];
    NSString *backupPath = [infoPath stringByAppendingString:@".hideurl_backup"];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSError *error = nil;
    NSDictionary *backupAttributes = [fm attributesOfItemAtPath:backupPath error:&error];
    NSString *status;
    BOOL skipped = YES;
    if (!backupAttributes && [error.domain isEqualToString:NSCocoaErrorDomain] &&
        (error.code == NSFileNoSuchFileError || error.code == NSFileReadNoSuchFileError)) {
        // No recovery was needed for an app without a backup. Keep this out of the UI log.
        NSLog(@"[InfoPlistRecovery] No backup found for %@", appPath);
        return nil;
    }
    if (![backupAttributes[NSFileType] isEqual:NSFileTypeRegular] ||
        ![[fm attributesOfItemAtPath:infoPath error:nil][NSFileType] isEqual:NSFileTypeRegular]) {
        status = NSLocalizedString(@"Info.plist recovery skipped: the current file or backup could not be verified. No files were changed.", nil);
    } else {
        NSData *currentData = [NSData dataWithContentsOfFile:infoPath];
        NSData *backupData = [NSData dataWithContentsOfFile:backupPath];
        id current = currentData ? [NSPropertyListSerialization propertyListWithData:currentData options:0 format:NULL error:nil] : nil;
        id saved = backupData ? [NSPropertyListSerialization propertyListWithData:backupData options:0 format:NULL error:nil] : nil;
        if (![current isKindOfClass:NSDictionary.class] || ![saved isKindOfClass:NSDictionary.class]) {
            status = NSLocalizedString(@"Info.plist recovery skipped: the current file or backup is unreadable or invalid. No files were changed.", nil);
        } else if ([currentData isEqualToData:backupData]) {
            skipped = NO;
            status = NSLocalizedString(@"Info.plist matches its backup. Nothing to restore; the backup was kept.", nil);
        } else {
            // Legacy backups do not prove where a difference came from, even for the same build.
            status = NSLocalizedString(@"Info.plist recovery skipped: the differences from the backup cannot be verified. Both files were kept.", nil);
        }
    }
    NSString *message = [NSString stringWithFormat:@"%@: %@", appPath.lastPathComponent, status];
    NSLog(@"[InfoPlistRecovery] %@", message);
    dispatch_async(dispatch_get_main_queue(), ^{
        [[DOUIManager sharedInstance] sendLog:message debug:NO];
    });
    return skipped ? message : nil;
}

- (void)hideJailbreakURLSchemes
{
    NSDictionary<NSString *, NSArray<NSString *> *> *targets = @{
        @"Reveil.app":     @[@"reveil", @"82flex"],
        @"PostBox.app":    @[@"postbox"],
        @"Santander.app":  @[@"santander"],
        @"Cowabunga.app":  @[@"cowabunga"],
        @"misaka.app":     @[@"misaka"],
    };

    NSMutableArray<NSString *> *touchedApps = [NSMutableArray array];

    for (NSString *appName in targets) {
        NSString *appPath = [self findAppPathForBundleName:appName];
        if (!appPath) {
            NSLog(@"[HideURLScheme] App not found: %@", appName);
            continue;
        }
        BOOL anyModified = NO;
        for (NSString *scheme in targets[appName]) {
            if ([self hideURLScheme:scheme forAppAtPath:appPath]) {
                anyModified = YES;
            }
        }
        if (anyModified) {
            [touchedApps addObject:appPath];
        }
    }

    if (touchedApps.count == 0) {
        NSLog(@"[HideURLScheme] nothing changed, skip refresh");
        return;
    }

    [self runAsRoot:^{
        [self runUnsandboxed:^{
            for (NSString *appPath in touchedApps) {
                exec_cmd(JBROOT_PATH("/usr/bin/uicache"), "-p", appPath.fileSystemRepresentation, NULL);
            }
        }];
    }];
}

- (void)collectJailbreakURLRecoveryWarnings:(NSMutableArray<NSString *> *)warnings
{
    NSArray<NSString *> *appNames = @[@"Reveil.app", @"PostBox.app", @"Santander.app", @"Cowabunga.app", @"Misaka.app"];
    for (NSString *appName in appNames) {
        NSString *appPath = [self findAppPathForBundleName:appName];
        if (!appPath) continue;
        NSString *warning = [self reportInfoPlistRecoveryAtAppPath:appPath];
        if (warning) [warnings addObject:warning];
    }
}

#pragma mark - Library Audit

- (void)runJailbreakLibraryAudit
{
    NSString *libraryRoot = @"/var/mobile/Library";
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:libraryRoot]) {
        NSLog(@"[HideJailbreak Audit] %@ is not accessible", libraryRoot);
        return;
    }

    NSDictionary<NSString *, NSDictionary *> *rules = @{
        @"/var/mobile/Library": @{
            @"whitelist": @[@"Accessibility", @"CoreBrightness", @"Keyboard", @"Preferences", @"Voicemail", @"Accounts", @"CoreDuet", @"KeyboardServices", @"PrivacyAccounting", @"WatchConnectivity", @"AddressBook", @"CoreFollowUp", @"LASD", @"Recents", @"Weather", @"AggregateDictionary", @"CountryModeling", @"Reminders", @"WebClips", @"CrashReporter", @"Logs", @"ReplayKit", @"WebKit", @"Application Support", @"MediaRemote", @"Safari", @"Caches", @"SplashBoard", @"MobileInstallation", @"SoftwareUpdate", @"BulletinBoard", @"MobileContainerManager", @"TCC", @"Settings", @"Cookies", @"Passes", @"UserNotifications", @"ApplicationSync", @"DataDeliveryServices", @"MediaStream", @"SafeHarbor", @"Wallet", @"Maps", @"Phone"],
            @"blacklist": @[@"Sileo", @"Filza", @"Flex3", @"SBSettings", @"iCleaner"]
        },
        @"/var/mobile/Library/Preferences": @{
            @"default": @"blacklist",
            @"whitelistRegex": @[@"^com\\.apple\\.", @"^systemgroup\\.com\\.apple\\."],
            @"whitelist": @[@".GlobalPreferences.plist", @".GlobalPreferences_m.plist", @"bluetoothaudiod.plist", @"NetworkInterfaces.plist", @"OSThermalStatus.plist", @"preferences.plist", @"osanalyticshelper.plist", @"UserEventAgent.plist", @"wifid.plist", @"dprivacyd.plist", @"silhouette.plist", @"nfcd.plist", @"ptpcamerad.plist", @"mobile_storage_proxy.plist", @"splashboardd.plist", @"UITextInputContextIdentifiers.plist", @".DopamineAppHideRules.plist", @".DopamineInjectionRules.plist", @".DopamineHideState.plist"],
            @"blacklist": @[@"com.roothide.manager.plist", @"com.opa334.Dopamine.roothide.plist", @"com.opa334.Dopamine.plist", @"com.tigisoftware.Filza.plist", @"com.xina.jailbreak.plist", @"org.coolstar.SileoStore.plist", @"ru.domo.cocoatop64.plist", @"ws.hbang.Terminal.plist", @"xyz.willy.Zebra.plist", @"com.apple.terminal.plist"]
        },
        @"/var/mobile/Library/Application Support": @{
            @"blacklist": @[@"xyz.willy.Zebra"]
        },
        @"/var/mobile/Library/Application Support/Containers": @{
            @"default": @"blacklist",
            @"blacklist": @[@"xyz.willy.Zebra", @"com.tigisoftware.Filza", @"org.coolstar.SileoStore", @"com.apple.Terminal"]
        },
        @"/var/mobile/Library/UserConfigurationProfiles/PublicInfo": @{
            @"blacklist": @[@"Flex3Patches.plist"]
        },
        @"/var/mobile/Library/SplashBoard/Snapshots": @{
            @"default": @"blacklist",
            @"whitelistRegex": @[@"^com\\.apple\\."],
            @"blacklist": @[@"com.roothide.manager", @"com.opa334.Dopamine.roothide", @"com.opa334.Dopamine", @"com.tigisoftware.Filza", @"org.coolstar.SileoStore", @"ru.domo.cocoatop64", @"ws.hbang.Terminal", @"xyz.willy.Zebra", @"com.apple.Terminal"]
        },
        @"/var/mobile/Library/Caches": @{
            @"default": @"blacklist",
            @"whitelistRegex": @[@"^com\\.apple\\.", @"^TelephonyUI-\\d+$", @"^FamilyMarquee.*Mode-.*\\.png$"],
            @"whitelist": @[@"CloudKit", @"GameKit", @"GeoServices", @"FamilyCircle", @"PassKit", @"VoiceServices", @"VoiceTrigger", @"Backup", @"ssu"],
            @"blacklist": @[@"com.opa334.Dopamine", @"com.tigisoftware.Filza", @"org.coolstar.SileoStore", @"ws.hbang.Terminal", @"xyz.willy.Zebra", @"Cephei", @"com.apple.Terminal", @"GDFileManagerCache.sqlite", @"GDFileManagerCache.sqlite-shm", @"GDFileManagerCache.sqlite-wal", @"ImageTables", @"SentryCrash", @"io.sentry", @"com.hackemist.SDImageCache"]
        },
        @"/var/mobile/Library/Saved Application State": @{
            @"default": @"blacklist",
            @"whitelistRegex": @[@"^com\\.apple\\."],
            @"blacklist": @[@"com.opa334.Dopamine.savedState", @"com.tigisoftware.Filza.savedState", @"org.coolstar.SileoStore.savedState", @"ws.hbang.Terminal.savedState", @"xyz.willy.Zebra.savedState", @"ru.domo.cocoatop64.savedState", @"com.apple.Terminal.savedState"]
        },
        @"/var/mobile/Library/WebKit": @{
            @"whitelist": @[@"Databases", @"LocalStorage"],
            @"whitelistRegex": @[@"^com\\.apple\\."],
            @"blacklist": @[@"xyz.willy.Zebra"]
        },
        @"/var/mobile/Library/Cookies": @{
            @"default": @"blacklist",
            @"whitelistRegex": @[@"^com\\.apple\\."],
            @"whitelist": @[@"Cookies.binarycookies"],
            @"blacklist": @[@"com.johncoates.Flex.binarycookies"]
        },
        @"/var/mobile/Library/HTTPStorages": @{
            @"default": @"blacklist",
            @"whitelistRegex": @[@"^com\\.apple\\."],
            @"blacklist": @[@"com.opa334.Dopamine", @"com.tigisoftware.Filza", @"org.coolstar.SileoStore", @"ws.hbang.Terminal", @"xyz.willy.Zebra"]
        },
        @"/var/mobile/Documents": @{
            @"blacklist": @[@"DumpDecrypter", @"Dumplpa"]
        },
        @"/var/mobile": @{
            @"blacklist": @[
                @".DO-NOT-DELETE-Cowabunga",
                @".Derootifier",
                @"Helix",
                @".ssh",
                @".cache"
            ]
        }
    };

    NSLog(@"[HideJailbreak Audit] begin %@", libraryRoot);

    NSArray<NSString *> *paths = [rules.allKeys sortedArrayUsingSelector:@selector(compare:)];
    for (NSString *path in paths) {
        if (![fm fileExistsAtPath:path]) continue;

        NSDictionary *rule = rules[path];
        NSString *defaultAction = rule[@"default"];
        NSArray *whitelist = rule[@"whitelist"] ?: @[];
        NSArray *blacklist = rule[@"blacklist"] ?: @[];
        NSArray *whitelistRegex = rule[@"whitelistRegex"] ?: @[];
        NSArray<NSString *> *children = [fm contentsOfDirectoryAtPath:path error:nil];

        NSLog(@"[HideJailbreak Audit] rule %@ default=%@ entries=%lu", path, defaultAction ?: @"none", (unsigned long)children.count);

        for (NSString *name in children) {
            BOOL white = [self doAuditName:name matchesExact:whitelist regex:whitelistRegex];
            BOOL black = [blacklist containsObject:name];
            NSString *result = nil;
            if (black) result = @"BLACKLIST";
            else if (white) result = @"WHITELIST";
            else if (defaultAction) result = [defaultAction isEqualToString:@"blacklist"] ? @"DEFAULT-BLACKLIST" : @"DEFAULT-WHITELIST";
            else result = @"UNMATCHED";

            NSString *fullPath = [path stringByAppendingPathComponent:name];

            BOOL shouldHide = [result isEqualToString:@"BLACKLIST"] ||
                              [result isEqualToString:@"DEFAULT-BLACKLIST"];

            if (shouldHide) {
                [self hideItemAtPath:fullPath];
            } else {
                NSLog(@"[HideJailbreak] keep %@ -> %@", fullPath, result);
            }
        }
    }

    NSString *docsPath = @"/var/mobile/Documents";
    NSArray<NSString *> *hiddenDocs = @[@".misaka"];
    for (NSString *name in hiddenDocs) {
        NSString *fullPath = [docsPath stringByAppendingPathComponent:name];
        if ([fm fileExistsAtPath:fullPath]) {
            [self hideItemAtPath:fullPath];
        }
    }

    NSLog(@"[HideJailbreak Audit] end");
}

- (BOOL)isJailbreakHidden
{
    return ![[NSFileManager defaultManager] fileExistsAtPath:@"/var/jb"];
}

// Records that the user asked for the jailbreak to be hidden.
//
// This is a *separate* file from the ones the hide itself touches, on purpose.

- (void)setJailbreakHidden:(BOOL)hidden
{
    (void)[self setJailbreakHiddenAndCollectRecoveryWarnings:hidden];
}

- (NSArray<NSString *> *)setJailbreakHiddenAndCollectRecoveryWarnings:(BOOL)hidden
{
    if (hidden && ![self isJailbroken] && geteuid() != 0) {
        [self runTrollStoreAction:@"hide-jailbreak"];
        return @[];
    }

    NSMutableArray<NSString *> *warnings = [NSMutableArray array];
    void (^actionBlock)(void) = ^{
        BOOL alreadyHidden = [self isJailbreakHidden];
        if (hidden != alreadyHidden) {
            if (hidden) {
                // Record the intent *first*, before touching anything. If this
                // hide dies halfway — a reboot, a crash, a jbctl call that never
                // returns — the marker is still there, and the post-jailbreak check
                // can tell a half-finished hide from "the user never hid it" and
                // finish the job. Written last it would be lost in exactly the case
                // it exists to cover.
                [self setHideRequested:YES];

                // 用户手动隐藏：删掉 monitor 标记，防止 monitor 自动恢复
                [[NSFileManager defaultManager] removeItemAtPath:@"/var/mobile/.DopamineMonitorDidHide" error:nil];

                if ([self isJailbroken]) {
                    [[NSData data] writeToFile:@"/var/mobile/.DopamineCrashReporterDisabled" atomically:YES];
                    [self setForkfixEnabled:NO];

                    NSString *safeModePath = JBROOT_PATH(@"/basebin/.safe_mode");
                    [[NSData data] writeToFile:safeModePath atomically:YES];

                    [self unregisterJailbreakApps];
                    [self setPrivatePrebootProtected:NO];
                    [self setFakelibMounted:NO];

                    // RootHide-style: hide security.mac.amfi.developer_mode_status
                    // (1 -> 0, i.e. report "developer mode disabled" like a stock
                    // device). Runs in jbctl (root) because jbctl acquires the
                    // kernel r/w primitives; the app itself has none after the
                    // userspace reboot. Non-fatal: if krw/dev-mode storage is
                    // unavailable it logs and continues.
                    [self spawnJbctlAsRootWithArgs:@[@"internal", @"devmode", @"hide"]];
                }

                [self hideJailbreakURLSchemes];

                [[NSFileManager defaultManager] removeItemAtPath:@"/var/jb" error:nil];

                [self runJailbreakLibraryAudit];

                if ([self isJailbroken]) {
                    jbclient_platform_set_systemwide_domain_enabled(false);
                    jbclient_platform_set_crashreporter_enabled(false);
                }
            }
            else {
                // Clear the intent before restoring, so a failure part-way through
                // the restore does not leave the checker trying to re-hide a
                // jailbreak the user just asked to see.
                [self setHideRequested:NO];

                if ([self isJailbroken]) {
                    jbclient_platform_set_systemwide_domain_enabled(true);
                    jbclient_platform_set_crashreporter_enabled(true);
                    [[NSFileManager defaultManager] removeItemAtPath:@"/var/mobile/.DopamineCrashReporterDisabled" error:nil];
                }

                [self restoreHiddenItems];
                [self collectJailbreakURLRecoveryWarnings:warnings];

                // Remove any existing /var/jb node first. While hidden, an app or
                // a daemon can have created /var/jb as a REAL directory (stray
                // cache writes), and createSymbolicLinkAtPath against an existing
                // path silently fails — leaving the jailbreak permanently
                // unreachable. removeItemAtPath handles both a leftover symlink
                // and a real directory, so the symlink below always lands.
                [[NSFileManager defaultManager] removeItemAtPath:@"/var/jb" error:nil];
                [[NSFileManager defaultManager] createSymbolicLinkAtPath:@"/var/jb"
                                                     withDestinationPath:JBROOT_PATH(@"/")
                                                                   error:nil];

                if ([self isJailbroken]) {
                    NSString *safeModePath = JBROOT_PATH(@"/basebin/.safe_mode");
                    [[NSFileManager defaultManager] removeItemAtPath:safeModePath error:nil];

                    [self setForkfixEnabled:YES];

                    [self setFakelibMounted:YES];
                    [self setPrivatePrebootProtected:YES];
                    [self refreshJailbreakApps];

                    // Restore the real developer-mode state (1) that was hidden
                    // above. Must run AFTER the /var/jb symlink is re-created,
                    // because jbctl lives at /var/jb/basebin/jbctl.
                    [self spawnJbctlAsRootWithArgs:@[@"internal", @"devmode", @"show"]];
                }
            }
        }
        else if (hidden) {
            [self hideJailbreakURLSchemes];
            [self runJailbreakLibraryAudit];
        }
    };
    
    if ([self isJailbroken]) {
        [self runAsRoot:^{
            [self runUnsandboxed:actionBlock];
        }];
    }
    else {
        actionBlock();
    }
    return [warnings copy];
}

- (NSString *)accessibleKernelPath
{
    if ([self isInstalledThroughTrollStore] || getuid() == 0) {
        NSString *kernelcachePath = [[self activePrebootPath] stringByAppendingPathComponent:@"System/Library/Caches/com.apple.kernelcaches/kernelcache"];
        if ([[NSFileManager defaultManager] fileExistsAtPath:kernelcachePath]) {
            return kernelcachePath;
        }
        return @"/System/Library/Caches/com.apple.kernelcaches/kernelcache";
    }
    else {
        NSString *kernelInApp = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"kernelcache"];
        if ([[NSFileManager defaultManager] fileExistsAtPath:kernelInApp]) {
            return kernelInApp;
        }

        [[DOUIManager sharedInstance] sendLog:@"Downloading Kernel" debug:NO];
        NSString *kernelcachePath = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/kernelcache"];

        // Re-download whenever the cached file is missing or unusable. A previous
        // attempt can leave a truncated/empty file behind (interrupted download,
        // or a build that was not available), and trusting that leftover made the
        // exploit fail later with a confusing "kernelcache" error instead of
        // retrying the download.
        NSDictionary *attrs = [[NSFileManager defaultManager] attributesOfItemAtPath:kernelcachePath error:nil];
        unsigned long long size = [attrs fileSize];
        if (size < 1024) {
            [[NSFileManager defaultManager] removeItemAtPath:kernelcachePath error:nil];
            if (grab_images([NSHomeDirectory() stringByAppendingPathComponent:@"Documents"]) == false) return nil;
        }

        // Verify the download actually produced a usable file before handing the
        // path to the exploit.
        attrs = [[NSFileManager defaultManager] attributesOfItemAtPath:kernelcachePath error:nil];
        if ([attrs fileSize] < 1024) {
            NSLog(@"[Kernel] kernelcache download produced no usable file");
            return nil;
        }
        return kernelcachePath;
    }
}

- (NSString *)accessibleSPTMPath
{
    NSString *sptmInAppPath = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"sptm.img4"];
    if ([[NSFileManager defaultManager] fileExistsAtPath:sptmInAppPath]) {
        return sptmInAppPath;
    }
    
    NSString *sptmInDocsPath = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/sptm.img4"];
    if ([[NSFileManager defaultManager] fileExistsAtPath:sptmInDocsPath]) {
        return sptmInDocsPath;
    }
    
    sptmInDocsPath = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/sptm.im4p"];
    if ([[NSFileManager defaultManager] fileExistsAtPath:sptmInDocsPath]) {
        return sptmInDocsPath;
    }

    if ([self isInstalledThroughTrollStore] || getuid() == 0) {
        NSString *sptmPath = [[self activePrebootPath] stringByAppendingPathComponent:@"/usr/standalone/firmware/FUD/Ap,SecurePageTableMonitor.img4"];
        if ([[NSFileManager defaultManager] fileExistsAtPath:sptmPath]) {
            return sptmPath;
        }
    }

    return nil;
}

- (NSString *)accessibleTXMPath
{
    NSString *txmInAppPath = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"txm.img4"];
    if ([[NSFileManager defaultManager] fileExistsAtPath:txmInAppPath]) {
        return txmInAppPath;
    }
    
    NSString *txmInDocsPath = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/txm.img4"];
    if ([[NSFileManager defaultManager] fileExistsAtPath:txmInDocsPath]) {
        return txmInDocsPath;
    }
    
    txmInDocsPath = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/txm.im4p"];
    if ([[NSFileManager defaultManager] fileExistsAtPath:txmInDocsPath]) {
        return txmInDocsPath;
    }

    if ([self isInstalledThroughTrollStore] || getuid() == 0) {
        NSString *txmPath = [[self activePrebootPath] stringByAppendingPathComponent:@"/usr/standalone/firmware/FUD/Ap,TrustedExecutionMonitor.img4"];
        if ([[NSFileManager defaultManager] fileExistsAtPath:txmPath]) {
            return txmPath;
        }
    }

    return nil;
}


- (BOOL)isPACBypassRequired
{
    if (![self isArm64e]) return NO;
    
    if (@available(iOS 15.2, *)) {
        return NO;
    }
    return YES;
}

- (BOOL)isPPLBypassRequired
{
    return [self isArm64e];
}

- (BOOL)isSupported
{
    DOExploitManager *exploitManager = [DOExploitManager sharedManager];
    if ([exploitManager availableExploitsForType:EXPLOIT_TYPE_KERNEL].count) {
        if (![self isPACBypassRequired] || [exploitManager availableExploitsForType:EXPLOIT_TYPE_PAC].count) {
            if (![self isPPLBypassRequired] || [exploitManager availableExploitsForType:EXPLOIT_TYPE_PPL].count) {
                return true;
            }
        }
    }
    
    return false;
}

- (BOOL)deviceSupportsFaceID
{
    if (![LAContext class]) return NO;

    LAContext *myContext = [[LAContext alloc] init];
    NSError *authError = nil;
    if (![myContext canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&authError]) {
        NSLog(@"%@", [authError localizedDescription]);
        return NO;
    }

    return myContext.biometryType == LABiometryTypeFaceID;
}

- (BOOL)deviceSupportsLandscapeBootLogo
{
    struct utsname u;
    uname(&u);
    const char *ipadString = "iPad";

    bool isPad = strncmp(u.machine, ipadString, strlen(ipadString)) == 0;
    return isPad && [self deviceSupportsFaceID];
}

- (NSError *)prepareBootstrap
{
    __block NSError *errOut;
    dispatch_semaphore_t sema = dispatch_semaphore_create(0);
    [_bootstrapper prepareBootstrapWithCompletion:^(NSError *error) {
        errOut = error;
        dispatch_semaphore_signal(sema);
    }];
    dispatch_semaphore_wait(sema, DISPATCH_TIME_FOREVER);
    return errOut;
}

- (NSError *)finalizeBootstrap
{
    return [_bootstrapper finalizeBootstrap];
}

- (NSError *)deleteBootstrap
{
    if (![self isJailbroken] && getuid() != 0) {
        int r = [self runTrollStoreAction:@"delete-bootstrap"];
        if (r != 0) {
        }
        return nil;
    }
    else if ([self isJailbroken]) {
        __block NSError *error;
        [self runAsRoot:^{
            [self runUnsandboxed:^{
                error = [self->_bootstrapper deleteBootstrap];
            }];
        }];
        return error;
    }
    else {
        return [_bootstrapper deleteBootstrap];
    }
}

- (NSError *)reinstallPackageManagers
{
    __block NSError *error;
    [self runAsRoot:^{
        [self runUnsandboxed:^{
            error = [self->_bootstrapper installPackageManagers];
        }];
    }];
    return error;
}

- (NSError *)updateBootLogo
{
    const char *bootLogoPath = JBROOT_PATH("/basebin/bootlogo.jp2");
    if ([[DOPreferenceManager sharedManager] boolPreferenceValueForKey:@"bootlogoEnabled" fallback:YES]) {
        UIImage *bootLogoImage;

        if ([[DOPreferenceManager sharedManager] boolPreferenceValueForKey:@"customBootlogoEnabled" fallback:NO]) {
            bootLogoImage = [NSClassFromString(@"UIImage") imageWithContentsOfFile:[DOUIManager sharedInstance].bootlogoPath];
        }

        if (!bootLogoImage) {
            bootLogoImage = [[DOUIManager sharedInstance] renderBootLogo];
        }

        [self runAsRoot:^{
            [self runUnsandboxed:^{
                unlink(bootLogoPath);
                [[bootLogoImage jp2DataWithCompressionQuality:0.9] writeToFile:[NSString stringWithUTF8String:bootLogoPath] atomically:NO];
            }];
        }];

        return nil;
    }
    else {
        [self runAsRoot:^{
            [self runUnsandboxed:^{
                unlink(bootLogoPath);
            }];
        }];
        return nil;
    }
}
#pragma mark - URL Scheme Hiding

- (NSDictionary *)jbURLTargets
{
    return @{
        @"Sileo.app":     @[@"sileo"],
        @"Saily.app":     @[@"apt-repo"],
        @"chromatic.app": @[@"apt-repo"],
        @"Filza.app":     @[
            @"filza",
            @"db-lmvo0l08204d0a0",
            @"boxsdk-810yk37nbrpwaee5907xc4iz8c1ay3my",
            @"com.googleusercontent.apps.802910049260-0hf6uv6nsj21itl94v66tphcqnfl172r",
        ],
        @"iCleaner.app":  @[@"icleaner"],
    };
}

- (NSDictionary *)thirdPartyURLTargets
{
    return @{
        @"PostBox.app":    @[@"postbox"],
        @"Santander.app":  @[@"santander"],
        @"Reveil.app":     @[@"reveil", @"82flex"],
        @"Cowabunga.app":  @[@"cowabunga"],
        @"misaka.app":     @[@"misaka"],
    };
}

- (NSString *)findJbAppPath:(NSString *)appName
{
    NSString *jbroot = [NSString stringWithUTF8String:JBROOT_PATH("/")];
    NSString *full = [[jbroot stringByAppendingPathComponent:@"Applications"]
                      stringByAppendingPathComponent:appName];
    BOOL isDir = NO;
    if ([[NSFileManager defaultManager] fileExistsAtPath:full isDirectory:&isDir] && isDir) {
        return full;
    }
    return nil;
}

- (NSString *)findSysAppPath:(NSString *)appName
{
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray *roots = @[@"/var/containers/Bundle/Application", @"/Applications"];
    for (NSString *root in roots) {
        for (NSString *uuid in [fm contentsOfDirectoryAtPath:root error:nil]) {
            NSString *uuidPath = [root stringByAppendingPathComponent:uuid];
            for (NSString *item in [fm contentsOfDirectoryAtPath:uuidPath error:nil]) {
                if ([item isEqualToString:appName]) {
                    NSString *full = [uuidPath stringByAppendingPathComponent:item];
                    BOOL isDir = NO;
                    if ([fm fileExistsAtPath:full isDirectory:&isDir] && isDir) return full;
                }
            }
        }
    }
    return nil;
}

- (BOOL)hideURLSchemeInPlist:(NSString *)infoPath scheme:(NSString *)scheme
{
    NSData *data = [NSData dataWithContentsOfFile:infoPath];
    if (!data) return NO;

    NSMutableDictionary *plist = [NSPropertyListSerialization
        propertyListWithData:data options:NSPropertyListMutableContainersAndLeaves
        format:NULL error:nil];
    if (!plist) return NO;

    BOOL modified = NO;

    NSArray *urlTypes = plist[@"CFBundleURLTypes"];
    if ([urlTypes isKindOfClass:[NSArray class]]) {
        NSMutableArray *newTypes = [NSMutableArray array];
        for (NSDictionary *t in urlTypes) {
            NSArray *schemes = t[@"CFBundleURLSchemes"];
            if ([schemes isKindOfClass:[NSArray class]] && [schemes containsObject:scheme]) {
                NSMutableDictionary *nt = [t mutableCopy];
                NSMutableArray *ns = [schemes mutableCopy];
                [ns removeObject:scheme];
                if (ns.count) {
                    nt[@"CFBundleURLSchemes"] = ns;
                    [newTypes addObject:nt];
                }
                modified = YES;
            } else {
                [newTypes addObject:t];
            }
        }
        if (modified) plist[@"CFBundleURLTypes"] = newTypes;
    }

    NSArray *queries = plist[@"LSApplicationQueriesSchemes"];
    if ([queries isKindOfClass:[NSArray class]] && [queries containsObject:scheme]) {
        NSMutableArray *nq = [queries mutableCopy];
        [nq removeObject:scheme];
        plist[@"LSApplicationQueriesSchemes"] = nq;
        modified = YES;
    }

    if (!modified) return NO;

    NSString *backup = [infoPath stringByAppendingString:@".hideurl_backup"];
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:backup]) {
        [fm copyItemAtPath:infoPath toPath:backup error:nil];
    }

    NSData *out = [NSPropertyListSerialization dataWithPropertyList:plist
        format:NSPropertyListXMLFormat_v1_0 options:0 error:nil];
    return [out writeToFile:infoPath atomically:YES];
}

- (void)refreshLaunchServicesForPaths:(NSArray<NSString *> *)appPaths
{
    if (appPaths.count == 0) return;
    NSString *uicache = [NSString stringWithUTF8String:JBROOT_PATH("/usr/bin/uicache")];
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:uicache]) return;

    for (NSString *appPath in appPaths) {
        exec_cmd(uicache.fileSystemRepresentation, "-u", appPath.fileSystemRepresentation, NULL);
        exec_cmd(uicache.fileSystemRepresentation, "-p", appPath.fileSystemRepresentation, NULL);
    }
}

- (void)applyURLSchemeHiding:(NSDictionary *)targets useJbPath:(BOOL)useJb hide:(BOOL)hide
{
    [self runAsRoot:^{
        [self runUnsandboxed:^{
            NSMutableArray<NSString *> *modified = [NSMutableArray array];
            NSFileManager *fm = [NSFileManager defaultManager];

            NSLog(@"[URLHide] start apply hide=%d useJb=%d targets=%lu",
                  hide, useJb, (unsigned long)targets.count);

            for (NSString *appName in targets) {
                NSString *appPath = useJb ? [self findJbAppPath:appName]
                                           : [self findSysAppPath:appName];
                if (!appPath) {
                    NSLog(@"[URLHide] app not found: %@", appName);
                    continue;
                }

                if (!hide) {
                    [self reportInfoPlistRecoveryAtAppPath:appPath];
                    continue;
                }

                NSString *infoPath = [appPath stringByAppendingPathComponent:@"Info.plist"];
                if (![fm fileExistsAtPath:infoPath]) {
                    NSLog(@"[URLHide] Info.plist not found: %@", infoPath);
                    continue;
                }

                BOOL any = NO;
                for (NSString *scheme in targets[appName]) {
                    if ([self hideURLSchemeInPlist:infoPath scheme:scheme]) {
                        NSLog(@"[URLHide] hid %@ in %@", scheme, appPath);
                        any = YES;
                    } else {
                        NSLog(@"[URLHide] failed to hide %@ in %@", scheme, appPath);
                    }
                }

                if (any) [modified addObject:appPath];
            }

            if (modified.count == 0) {
                NSLog(@"[URLHide] nothing modified");
                return;
            }

            [self refreshLaunchServicesForPaths:modified];
            NSLog(@"[URLHide] refreshed %lu apps", (unsigned long)modified.count);
        }];
    }];
}

static NSError *DOMountError(NSInteger code, NSString *description, NSError *underlying)
{
    NSMutableDictionary *info = [@{NSLocalizedDescriptionKey: description} mutableCopy];
    if (underlying) info[NSUnderlyingErrorKey] = underlying;
    return [NSError errorWithDomain:@"DOMountRecords" code:code userInfo:info];
}

static BOOL DOIsRecordedMountPath(NSString *path)
{
    return [path isKindOfClass:NSString.class] && path.length > 1 && path.isAbsolutePath &&
           [path isEqualToString:path.stringByStandardizingPath] &&
           [path rangeOfString:[NSString stringWithFormat:@"%C", (unichar)0]].location == NSNotFound;
}

static NSDictionary *DOReadMountRecords(NSString *path, NSError **error)
{
    NSDictionary *records = DOReadSettingsDictionary(path, error);
    if (!records) return nil;
    id paths = records[@"path"] ?: @[];
    if (![paths isKindOfClass:NSArray.class]) {
        if (error) *error = DOMountError(1, NSLocalizedString(@"The mount list is invalid and was not changed.", nil), nil);
        return nil;
    }
    for (id entry in paths) {
        if (![entry isKindOfClass:NSString.class] || [entry length] == 0) {
            if (error) *error = DOMountError(1, NSLocalizedString(@"The mount list contains an invalid path and was not changed.", nil), nil);
            return nil;
        }
    }
    return records;
}

- (NSArray<NSString *> *)recordedMountPathsWithError:(NSError **)error
{
    __block NSArray *paths = nil;
    __block NSError *failure = nil;
    [self runAsRoot:^{
        [self runUnsandboxed:^{
            NSError *readError = nil;
            NSDictionary *records = DOReadMountRecords(JBROOT_PATH(@"/mnt/newFakePath.plist"), &readError);
            failure = readError;
            if (records) paths = records[@"path"] ?: @[];
        }];
    }];
    if (!paths && error) *error = failure ?: DOMountError(1, NSLocalizedString(@"The mount list could not be read.", nil), nil);
    return paths;
}

// The existing mount command is unchanged; only its exit status is consumed.
- (int)performMountOperationAtPath:(NSString *)path unmount:(BOOL)unmount
{
    return unmount ? exec_cmd(JBROOT_PATH("/basebin/jbctl"), "internal", "unmount", path.fileSystemRepresentation, NULL)
                   : exec_cmd(JBROOT_PATH("/basebin/jbctl"), "internal", "mount", path.fileSystemRepresentation, NULL);
}

- (BOOL)cleanUnmountedPath:(NSString *)path error:(NSError **)error
{
    NSString *root = JBROOT_PATH(@"/mnt");
    NSString *target = [root stringByAppendingString:path];
    NSString *parent = target.stringByDeletingLastPathComponent.stringByResolvingSymlinksInPath;
    NSString *resolvedRoot = root.stringByResolvingSymlinksInPath;
    if (!DOIsRecordedMountPath(path) || (![parent isEqual:resolvedRoot] &&
        ![parent hasPrefix:[resolvedRoot stringByAppendingString:@"/"]])) {
        if (error) *error = DOMountError(4, NSLocalizedString(@"The cleanup path is outside the mount directory.", nil), nil);
        return NO;
    }
    if (rmdir(target.fileSystemRepresentation) == 0) return YES;
    int code = errno;
    if (code == ENOENT) return YES;
    if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:code userInfo:nil];
    return NO;
}

- (BOOL)updateRecordedMountAtPath:(NSString *)path removing:(BOOL)removing recordOnly:(BOOL)recordOnly error:(NSError **)error
{
    if (![path isKindOfClass:NSString.class] || path.length == 0 || (!recordOnly && !DOIsRecordedMountPath(path))) {
        if (error) *error = DOMountError(1, NSLocalizedString(@"Invalid mount path. Legacy records can be removed using Delete Record Only.", nil), nil);
        return NO;
    }
    __block BOOL success = NO;
    __block NSError *failure = nil;
    [self runAsRoot:^{
        [self runUnsandboxed:^{
            NSString *listPath = JBROOT_PATH(@"/mnt/newFakePath.plist");
            NSError *readError = nil;
            NSMutableDictionary *records = [DOReadMountRecords(listPath, &readError) mutableCopy];
            if (!records) {
                failure = readError;
                return;
            }
            NSMutableArray *paths = [records[@"path"] mutableCopy] ?: [NSMutableArray array];
            BOOL existed = [paths containsObject:path];
            if (removing && !existed) {
                failure = DOMountError(1, NSLocalizedString(@"The mount record no longer exists. Open the list again.", nil), nil);
                return;
            }
            if (!recordOnly) {
                int status = [self performMountOperationAtPath:path unmount:removing];
                if (status != 0) {
                    failure = DOMountError(2, [NSString stringWithFormat:NSLocalizedString(@"The mount command failed (status %d); the list was not changed.", nil), status], nil);
                    return;
                }
            }
            if (removing) [paths removeObject:path];
            else if (!existed) [paths addObject:path];
            BOOL needsWrite = removing || !existed;
            if (needsWrite) {
                records[@"path"] = paths;
                NSError *writeError = nil;
                NSData *data = [NSPropertyListSerialization dataWithPropertyList:records format:NSPropertyListXMLFormat_v1_0 options:0 error:&writeError];
                if (!data || ![data writeToFile:listPath options:NSDataWritingAtomic error:&writeError]) {
                    NSString *message = recordOnly ? NSLocalizedString(@"The mount record could not be saved.", nil)
                        : NSLocalizedString(@"The operation succeeded, but the mount list could not be saved. No cleanup was attempted.", nil);
                    failure = DOMountError(3, message, writeError);
                    return;
                }
            }
            NSError *cleanupError = nil;
            if (removing && !recordOnly) {
                NSString *target = path.stringByStandardizingPath;
                NSString *prefix = [target stringByAppendingString:@"/"];
                for (NSString *entry in paths) {
                    NSString *remaining = entry.stringByStandardizingPath;
                    if ([remaining isEqualToString:target] || [remaining hasPrefix:prefix] ||
                        [target hasPrefix:[remaining stringByAppendingString:@"/"]]) {
                        failure = DOMountError(4, NSLocalizedString(@"Unmounted and updated the list, but skipped cleanup because another record overlaps this directory.", nil), nil);
                        return;
                    }
                }
                if (![self cleanUnmountedPath:path error:&cleanupError]) {
                    failure = DOMountError(4, NSLocalizedString(@"Unmounted and updated the list, but directory cleanup failed.", nil), cleanupError);
                    return;
                }
            }
            success = YES;
        }];
    }];
    if (!success && error) *error = failure ?: DOMountError(2, NSLocalizedString(@"The operation could not be completed.", nil), nil);
    return success;
}

- (BOOL)addRecordedMountAtPath:(NSString *)path error:(NSError **)error
{
    return [self updateRecordedMountAtPath:path removing:NO recordOnly:NO error:error];
}

- (BOOL)removeRecordedMountAtPath:(NSString *)path recordOnly:(BOOL)recordOnly error:(NSError **)error
{
    return [self updateRecordedMountAtPath:path removing:YES recordOnly:recordOnly error:error];
}

- (BOOL)fakeMount:(NSString *)path unmount:(BOOL)unmount shouldDeleteMntFiles:(BOOL)shouldDeleteMntFiles
{
    __block BOOL success = NO;
    [self runAsRoot:^{
        [self runUnsandboxed:^{
            int status = [self performMountOperationAtPath:path unmount:unmount];
            if (status != 0) {
                NSLog(@"[Mount] Command failed for %@ (status %d)", path, status);
                return;
            }
            NSError *cleanupError = nil;
            success = !unmount || !shouldDeleteMntFiles || [self cleanUnmountedPath:path error:&cleanupError];
            if (!success) NSLog(@"[Mount] Unmounted %@; cleanup failed: %@", path, cleanupError);
        }];
    }];
    return success;
}

@end
