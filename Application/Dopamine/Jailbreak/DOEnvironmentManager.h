//
//  EnvironmentManager.h
//  Dopamine
//
//  Created by Lars Fröder on 10.01.24.
//

#import <Foundation/Foundation.h>
#import "DOBootstrapper.h"

NS_ASSUME_NONNULL_BEGIN

@interface DOEnvironmentManager : NSObject
{
    DOBootstrapper *_bootstrapper;
    BOOL _isJailbroken;
    NSString *_jailbrokenVersion;
    BOOL _bootstrapNeedsMigration;
}

+ (instancetype)sharedManager;

// Internal cache management for the Hide-for-App and injection-block rule files.
// Both live in cfprefsd's directory and are only reachable after dropping root
// and swapping the sandbox label, so they are read once and cached; the writer
// drops and repopulates the cache around its own change.
+ (void)invalidateAppHideRulesCache;
+ (void)updateAppHideRulesCache:(NSDictionary *)rules;
+ (void)invalidateInjectionRulesCache;
+ (void)updateInjectionRulesCache:(NSDictionary *)rules;

- (NSString *)appVersion;
- (NSString *)appVersionDisplayString;
- (NSString *)nightlyHash;

- (NSString *)privatePrebootPath;
- (NSString *)activePrebootPath;

- (BOOL)isInstalledThroughTrollStore;
- (BOOL)isJailbroken;
- (BOOL)isJailbrokenWithOtherJailbreak;
- (BOOL)isBootstrapped;
- (NSString *)jailbrokenVersion;
- (NSString *)systemVersion;

- (BOOL)isSupported;
- (BOOL)isArm64e;
- (BOOL)isSPTM;
- (NSString *)versionSupportString;
- (NSString *)accessibleKernelPath;
- (NSString *)accessibleSPTMPath;
- (NSString *)accessibleTXMPath;
- (void)locateJailbreakRoot;
- (NSError *)ensureJailbreakRootExists;

- (void)setJailbroken:(BOOL)jailbroken withVersion:(NSString *)version;


- (void)runUnsandboxed:(void (^)(void))unsandboxBlock;
- (void)runAsRoot:(void (^)(void))rootBlock;

- (void)respring;
- (void)rebootUserspace;
- (void)rebootUserspaceAfterJailbreak;

// Finish a jailbreak hide that was requested but never completed (interrupted by
// a reboot, a logout or a crash). Safe to call unconditionally: it no-ops unless
// the hide-intent marker is present, which is only written when the user actually
// asked for the jailbreak to be hidden.
- (void)verifyAndCompleteHiddenStateOnLaunch;
- (void)verifyAndCompleteHiddenState;
- (void)rebuildIconCache;
- (void)refreshJailbreakApps;
- (void)reboot;
- (void)changeMobilePassword:(NSString *)newPassword;
- (NSError*)updateEnvironment;
- (void)updateJailbreakFromTIPA:(NSString *)tipaPath;

- (BOOL)isTweakInjectionEnabled;
- (void)setTweakInjectionEnabled:(BOOL)enabled;
- (BOOL)isIDownloadEnabled;
- (void)setIDownloadEnabled:(BOOL)enabled needsUnsandbox:(BOOL)needsUnsandbox;
- (void)setIDownloadLoaded:(BOOL)loaded needsUnsandbox:(BOOL)needsUnsandbox;
- (BOOL)isFakelibMounted;
- (int)setFakelibMounted:(BOOL)mounted;
- (int)setPrivatePrebootProtected:(BOOL)protected;
- (BOOL)isJailbreakHidden;
- (void)setJailbreakHidden:(BOOL)hidden;
// Returns only backup-check warnings from this call, not the result of changing the hidden state.
- (NSArray<NSString *> *)setJailbreakHiddenAndCollectRecoveryWarnings:(BOOL)hidden;

- (NSString *)injectionRulesPath;
- (NSDictionary *)injectionRules;
- (BOOL)isInjectionBlockedForBundleID:(NSString *)bundleID;
- (BOOL)setInjectionBlocked:(BOOL)blocked forBundleID:(NSString *)bundleID;
- (NSArray<NSString *> *)allInjectionBlockedBundleIDs;

- (BOOL)isPACBypassRequired;
- (BOOL)isPPLBypassRequired;

- (NSError *)prepareBootstrap;
- (NSError *)finalizeBootstrap;
- (NSError *)deleteBootstrap;
- (NSError *)reinstallPackageManagers;
- (NSError *)updateBootLogo;

- (NSString *)forkfixPath;
- (NSString *)forkfixDisabledPath;
- (void)setForkfixEnabled:(BOOL)enabled;
- (NSString *)appHideRulesPath;
- (NSDictionary *)appHideRules;
- (BOOL)isEnvironmentHiddenForBundleID:(NSString *)bundleID;
- (BOOL)setEnvironmentHidden:(BOOL)hidden forBundleID:(NSString *)bundleID;
- (BOOL)isEnvironmentNoInjectForBundleID:(NSString *)bundleID;
- (BOOL)setEnvironmentNoInject:(BOOL)noInject forBundleID:(NSString *)bundleID;
- (NSArray<NSString *> *)allEnvironmentHiddenBundleIDs;

// Hide Manager: unified per-app level derived from the original rule files.
// 0 = Off, 1 = Low (block injection), 2 = High (hook hide), 3 = Max (no-inject).
- (NSInteger)hideLevelForBundleID:(NSString *)bundleID;
// Read-only status for the settings UI; -1 means the on-disk state is unknown.
- (NSInteger)readPersistedHideLevelForBundleID:(NSString *)bundleID;
- (BOOL)setHideLevel:(NSInteger)level forBundleID:(NSString *)bundleID;

- (nullable NSArray<NSString *> *)recordedMountPathsWithError:(NSError **)error;
// NO requires showing the error; a completed operation or list update is not rolled back.
- (BOOL)addRecordedMountAtPath:(NSString *)path error:(NSError **)error;
- (BOOL)removeRecordedMountAtPath:(NSString *)path recordOnly:(BOOL)recordOnly error:(NSError **)error;
- (BOOL)fakeMount:(NSString *)path unmount:(BOOL)unmount shouldDeleteMntFiles:(BOOL)shouldDeleteMntFiles;
@end

NS_ASSUME_NONNULL_END
