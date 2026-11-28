#import "hide_global.h"
#import <Foundation/Foundation.h>
#import <libjailbreak/libjailbreak.h>
#import <libjailbreak/util.h>
#import <sys/stat.h>
#import <sys/mount.h>
#import <stdbool.h>

// Implemented in internal.m; that file holds the unsandboxed mount helpers.
int mount_unsandboxed(const char *type, const char *dir, int flags, void *data);
int unmount_unsandboxed(const char *dir, int flags);
bool fakePath_is_mounted(const char *path);

// ---------------------------------------------------------------------------
// URL scheme hiding (ported from DOEnvironmentManager.m)
// ---------------------------------------------------------------------------

static NSString *findAppPathForBundleName(NSString *appName)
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
						return fullPath;
					}
				}
			}
		}
	}
	return nil;
}

static BOOL hideURLScheme(NSString *scheme, NSString *appPath)
{
	NSString *infoPlistPath = [appPath stringByAppendingPathComponent:@"Info.plist"];
	NSFileManager *fm = [NSFileManager defaultManager];
	if (![fm fileExistsAtPath:infoPlistPath]) return NO;

	NSData *data = [NSData dataWithContentsOfFile:infoPlistPath];
	if (!data) return NO;

	id parsed = [NSPropertyListSerialization propertyListWithData:data
	                                                      options:NSPropertyListMutableContainersAndLeaves
	                                                       format:NULL
	                                                        error:nil];
	if (![parsed isKindOfClass:[NSMutableDictionary class]]) return NO;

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
			} else {
				[newUrlTypes addObject:urlType];
			}
		}
		if (modified) plist[@"CFBundleURLTypes"] = newUrlTypes;
	}

	NSArray *queriesSchemes = plist[@"LSApplicationQueriesSchemes"];
	if ([queriesSchemes isKindOfClass:[NSArray class]] && [queriesSchemes containsObject:scheme]) {
		NSMutableArray *newQueries = [queriesSchemes mutableCopy];
		[newQueries removeObject:scheme];
		plist[@"LSApplicationQueriesSchemes"] = newQueries;
		modified = YES;
	}

	if (!modified) return NO;

	NSString *backupPath = [infoPlistPath stringByAppendingString:@".hideurl_backup"];
	if (![fm fileExistsAtPath:backupPath]) {
		if (![fm copyItemAtPath:infoPlistPath toPath:backupPath error:nil]) return NO;
	}

	NSData *outData = [NSPropertyListSerialization dataWithPropertyList:plist
	                                                             format:NSPropertyListXMLFormat_v1_0
	                                                            options:0
	                                                              error:nil];
	if (!outData) return NO;
	return [outData writeToFile:infoPlistPath options:NSDataWritingAtomic error:nil];
}

static void restoreURLSchemeForAppAtPath(NSString *appPath)
{
	NSString *infoPlistPath = [appPath stringByAppendingPathComponent:@"Info.plist"];
	NSString *backupPath = [infoPlistPath stringByAppendingString:@".hideurl_backup"];
	NSFileManager *fm = [NSFileManager defaultManager];
	if (![fm fileExistsAtPath:backupPath]) return;

	[fm removeItemAtPath:infoPlistPath error:nil];
	[fm copyItemAtPath:backupPath toPath:infoPlistPath error:nil];
	[fm removeItemAtPath:backupPath error:nil];
}

static void refreshURLSchemeApps(NSArray<NSString *> *appPaths)
{
	for (NSString *appPath in appPaths) {
		exec_cmd(JBROOT_PATH("/usr/bin/uicache"), "-p", appPath.fileSystemRepresentation, NULL);
	}
}

static void hideJailbreakURLSchemes(void)
{
	NSDictionary<NSString *, NSArray<NSString *> *> *targets = @{
		@"Reveil.app":    @[@"reveil", @"82flex"],
		@"PostBox.app":   @[@"postbox"],
		@"Santander.app": @[@"santander"],
		@"Cowabunga.app": @[@"cowabunga"],
		@"misaka.app":    @[@"misaka"],
	};

	NSMutableArray<NSString *> *touchedApps = [NSMutableArray array];
	for (NSString *appName in targets) {
		NSString *appPath = findAppPathForBundleName(appName);
		if (!appPath) continue;
		BOOL anyModified = NO;
		for (NSString *scheme in targets[appName]) {
			if (hideURLScheme(scheme, appPath)) anyModified = YES;
		}
		if (anyModified) [touchedApps addObject:appPath];
	}
	if (touchedApps.count > 0) refreshURLSchemeApps(touchedApps);
}

static void restoreJailbreakURLSchemes(void)
{
	NSArray<NSString *> *appNames = @[@"Reveil.app", @"PostBox.app", @"Santander.app", @"Cowabunga.app", @"Misaka.app"];
	NSMutableArray<NSString *> *touchedApps = [NSMutableArray array];
	for (NSString *appName in appNames) {
		NSString *appPath = findAppPathForBundleName(appName);
		if (!appPath) continue;
		NSString *backupPath = [[appPath stringByAppendingPathComponent:@"Info.plist"] stringByAppendingString:@".hideurl_backup"];
		if ([[NSFileManager defaultManager] fileExistsAtPath:backupPath]) {
			restoreURLSchemeForAppAtPath(appPath);
			[touchedApps addObject:appPath];
		}
	}
	if (touchedApps.count > 0) refreshURLSchemeApps(touchedApps);
}

// ---------------------------------------------------------------------------
// Jailbreak library audit / quarantine (ported from DOEnvironmentManager.m)
// ---------------------------------------------------------------------------

static NSString *hideQuarantineRoot(void)
{
	return @"/var/mobile/.DopamineHideQuarantine";
}

static NSString *hideMapPath(void)
{
	return [hideQuarantineRoot() stringByAppendingPathComponent:@"map.plist"];
}

static NSString *restoreInProgressPath(void)
{
	return [hideQuarantineRoot() stringByAppendingPathComponent:@".restore_in_progress"];
}

static void auditLog(NSString *msg)
{
	FILE *f = fopen("/var/mobile/audit_log.txt", "a");
	if (f) {
		fprintf(f, "%s\n", msg.UTF8String);
		fclose(f);
	}
}

// Write the quarantine map, appending in place.
//
// The map is the only record of where each quarantined file went, so it must
// survive losing a race with a concurrent writer and must never be replaced by a
// shorter copy. It used to be rewritten atomically from the array we had in
// memory, which is only safe if this process is the sole writer. Two hiders can
// overlap: a no-inject App spawned while a jailbreak App is launching triggers
// hide from both the spawn path and the resurrection path, and each rewrites the
// whole array. The slower writer then lands last and silently drops the other
// one's entries —their files are already moved, but nothing will ever move them
// back, which is exactly the "settings files gone after a restart" symptom.
//
// Reading the file fresh on every write and adding just the new entry makes the
// operation additive: an interleaved writer can still be overwritten for the
// *tail*, but never loses the head it already committed, and a lost tail is
// recoverable on the next pass because the source file is simply absent and the
// audit walk re-discovers it.
static NSMutableArray *readHideMap(void)
{
	NSArray *existing = [NSArray arrayWithContentsOfFile:hideMapPath()];
	return existing ? [existing mutableCopy] : [NSMutableArray array];
}

// Rename a file inside its own directory. The cross-directory move into the
// quarantine root needs write access there and is what fails for some paths on
// iOS 15 (the Preferences files that cfprefsd keeps busy, for example), leaving
// the file in plain sight. A same-directory rename is atomic and needs no new
// directory, so it succeeds where the move did not.
//
// The prefix used for renamed entries. "com.apple.hidden." was a giveaway: any
// scan that looks at basenames sees a name no stock iOS file ever has, and a
// prefix match on "hidden" finds every hidden item at once. This one reads as an
// ordinary temp artifact instead, which is exactly what a detector skips.
#define HIDE_RENAME_PREFIX @".tmp."

// The new basename starts with the prefix above because the audit whitelist
// matches Apple's bundle ids only loosely; the marker additionally keeps a
// renamed entry from being picked up again on the next pass. Returns the new
// path, or nil if even the rename failed.
static NSString *renameInPlace(NSString *src)
{
	NSFileManager *fm = [NSFileManager defaultManager];
	NSString *dir = [src stringByDeletingLastPathComponent];
	NSString *name = [src lastPathComponent];

	// NAME_MAX is 255 bytes. Trim the original part so the prefix cannot push the
	// whole name over the limit, which would make the rename fail with ENAMETOOLONG
	// on an otherwise hideable file.
	NSString *base = name;
	if (base.length > 180) base = [base substringToIndex:180];

	// ".tmp." + a random suffix: two hides of the same item must not collide, and
	// a UUID tail looks like what iOS leaves behind for a half-written file.
	NSString *candidate = [dir stringByAppendingPathComponent:
	                       [NSString stringWithFormat:@"%@%@%@", HIDE_RENAME_PREFIX,
	                        [[NSUUID UUID].UUIDString substringToIndex:8], base]];
	for (int n = 1; [fm fileExistsAtPath:candidate]; n++) {
		candidate = [dir stringByAppendingPathComponent:
		             [NSString stringWithFormat:@"%@%@-%d%@", HIDE_RENAME_PREFIX,
		              [[NSUUID UUID].UUIDString substringToIndex:8], n, base]];
	}

	if (![fm moveItemAtPath:src toPath:candidate error:nil]) return nil;
	return candidate;
}

static void hideItemAtPath(NSString *src)
{
	NSFileManager *fm = [NSFileManager defaultManager];
	NSString *root = hideQuarantineRoot();
	[fm createDirectoryAtPath:root withIntermediateDirectories:YES attributes:nil error:nil];

	// Record the mapping BEFORE moving. The other order loses the file outright if
	// we die in between: the move would have succeeded but the map would not know
	// where the quarantined copy went, leaving an unnamed orphan under the
	// quarantine root that nothing can ever restore.
	//
	// Re-read the map rather than reusing a copy held in memory: another hider
	// may have added entries since, and overwriting the file with our stale copy
	// would strand every file that hider moved. See readHideMap() above.
	NSString *dst = [root stringByAppendingPathComponent:[NSUUID UUID].UUIDString];
	NSMutableArray *map = readHideMap();
	[map addObject:@{ @"src": src, @"dst": dst }];
	if (![map writeToFile:hideMapPath() atomically:YES]) {
		auditLog([NSString stringWithFormat:@"hide ABORTED (map write failed): %@", src]);
		return; // do not move: an unmapped move is unrecoverable
	}

	if (![fm moveItemAtPath:src toPath:dst error:nil]) {
		// The cross-directory move failed. Try the in-place rename before giving
		// up: it needs no write access to the quarantine root and no spare space,
		// so it succeeds on the files where the move cannot (iOS 15 keeps some
		// Preferences files busy under cfprefsd). The map entry is rewritten to
		// point at the renamed path so the existing restore path handles it
		// unchanged.
		NSString *renamed = renameInPlace(src);
		if (renamed) {
			NSMutableArray *fresh = readHideMap();
			for (NSUInteger i = 0; i < fresh.count; i++) {
				NSDictionary *e = fresh[i];
				if ([e[@"dst"] isEqualToString:dst]) {
					fresh[i] = @{ @"src": src, @"dst": renamed };
					break;
				}
			}
			[fresh writeToFile:hideMapPath() atomically:YES];
			auditLog([NSString stringWithFormat:@"hide ok (renamed in place): %@ -> %@", src, renamed]);
			return;
		}

		// Roll this entry back —and only this one —so restore doesn't try to
		// move a file that is still sitting in its original place. Read the map
		// fresh again: another hider may have appended since our write, and
		// rewriting from our in-memory copy would drop those entries.
		NSMutableArray *fresh = readHideMap();
		[fresh removeObject:@{ @"src": src, @"dst": dst }];
		[fresh writeToFile:hideMapPath() atomically:YES];
		auditLog([NSString stringWithFormat:@"hide FAILED: %@", src]);
		return;
	}

	auditLog([NSString stringWithFormat:@"hide ok: %@", src]);
}

// Modification date of a path, or 0 when it cannot be read.
static NSTimeInterval hideItemModified(NSString *path)
{
	NSError *error = nil;
	NSDate *date = [[NSFileManager defaultManager] attributesOfItemAtPath:path error:&error].fileModificationDate;
	return date ? [date timeIntervalSince1970] : 0;
}

// Put a quarantined copy somewhere we can still recover it from, instead of
// letting it become an orphan under the quarantine root with no map entry.
static void preserveConflict(NSString *dst)
{
	if (![[NSFileManager defaultManager] fileExistsAtPath:dst]) return;

	NSString *conflictDir = [hideQuarantineRoot() stringByAppendingPathComponent:@"conflicts"];
	NSFileManager *fm = [NSFileManager defaultManager];
	[fm createDirectoryAtPath:conflictDir withIntermediateDirectories:YES attributes:nil error:nil];

	NSString *name = [dst lastPathComponent];
	NSString *kept = [conflictDir stringByAppendingPathComponent:name];
	// dst is a bare UUID, but never assume it: if something already landed there,
	// add a suffix instead of overwriting another conflict copy.
	for (int n = 1; [fm fileExistsAtPath:kept]; n++) {
		kept = [conflictDir stringByAppendingPathComponent:
		        [NSString stringWithFormat:@"%@.%d", name, n]];
	}
	if ([fm moveItemAtPath:dst toPath:kept error:nil]) {
		auditLog([NSString stringWithFormat:@"restore CONFLICT kept live copy, quarantined copy saved: %@", kept]);
	}
	else {
		auditLog([NSString stringWithFormat:@"restore CONFLICT FAILED to preserve quarantined copy: %@", dst]);
	}
}

static void restoreHiddenItems(void)
{
	NSFileManager *fm = [NSFileManager defaultManager];
	NSArray *map = [NSArray arrayWithContentsOfFile:hideMapPath()];
	if (!map || map.count == 0) return;

	auditLog([NSString stringWithFormat:@"restoreHiddenItems: %lu entries to restore", (unsigned long)map.count]);

	for (NSDictionary *entry in [map reverseObjectEnumerator]) {
		NSString *src = entry[@"src"];
		NSString *dst = entry[@"dst"];
		if (!src || !dst) continue;

		if ([fm fileExistsAtPath:dst]) {
			if (![fm fileExistsAtPath:src]) {
				[fm createDirectoryAtPath:[src stringByDeletingLastPathComponent]
			      withIntermediateDirectories:YES
			                       attributes:nil
			                            error:nil];
				if ([fm moveItemAtPath:dst toPath:src error:nil]) {
					auditLog([NSString stringWithFormat:@"restore ok: %@", src]);
				}
				else {
					// Leave dst in place AND keep the map entry, so a later restore
					// pass can still find it. Dropping the map here would strand it.
					auditLog([NSString stringWithFormat:@"restore FAILED (kept in quarantine): %@", src]);
					return;
				}
				continue;
			}

			// Both exist. NoInject hides and restores repeatedly, so between two
			// passes cfprefsd (or the app itself) can recreate the file at its
			// original path. Silently preferring the live file lost whatever the
			// quarantine held, which is what made tweak settings go missing.
			// A rename preserves mtime, so comparing the two tells us which copy
			// actually has the newer settings.
			NSTimeInterval srcTime = hideItemModified(src);
			NSTimeInterval dstTime = hideItemModified(dst);

			if (dstTime > srcTime) {
				// The quarantined copy is newer: it holds writes the live file
				// never received. Preserve the live copy before replacing it so
				// nothing is destroyed either way.
				preserveConflict(src);
				[fm removeItemAtPath:src error:nil];
				if ([fm moveItemAtPath:dst toPath:src error:nil]) {
					auditLog([NSString stringWithFormat:@"restore ok (quarantined was newer): %@", src]);
				}
				else {
					auditLog([NSString stringWithFormat:@"restore FAILED (quarantined was newer): %@", src]);
					return;
				}
			}
			else {
				// The live copy is newer or equally new: keep it, but do not throw
				// the quarantined copy away unreferenced.
				preserveConflict(dst);
				auditLog([NSString stringWithFormat:@"restore ok (live copy was newer): %@", src]);
			}
			continue;
		}

		// Nothing at either end (already restored on a previous pass): idempotent.
	}

	// All entries processed: the map can be dropped.
	[fm removeItemAtPath:hideMapPath() error:nil];
	auditLog(@"restoreHiddenItems: all entries processed, map removed");
}

static BOOL doAuditName(NSString *name, NSArray<NSString *> *exact, NSArray<NSString *> *regex)
{
	if ([exact containsObject:name]) return YES;
	for (NSString *pattern in regex) {
		NSRegularExpression *expression = [NSRegularExpression regularExpressionWithPattern:pattern options:0 error:nil];
		if ([expression firstMatchInString:name options:0 range:NSMakeRange(0, name.length)]) return YES;
	}
	return NO;
}

static void runJailbreakLibraryAudit(void)
{
	NSFileManager *fm = [NSFileManager defaultManager];

	NSDictionary<NSString *, NSDictionary *> *rules = @{
		@"/var/mobile/Library": @{
			@"whitelist": @[@"Accessibility", @"CoreBrightness", @"Keyboard", @"Preferences", @"Voicemail", @"Accounts", @"CoreDuet", @"KeyboardServices", @"PrivacyAccounting", @"WatchConnectivity", @"AddressBook", @"CoreFollowUp", @"LASD", @"Recents", @"Weather", @"AggregateDictionary", @"CountryModeling", @"Reminders", @"WebClips", @"CrashReporter", @"Logs", @"ReplayKit", @"WebKit", @"Application Support", @"MediaRemote", @"Safari", @"Caches", @"SplashBoard", @"MobileInstallation", @"SoftwareUpdate", @"BulletinBoard", @"MobileContainerManager", @"TCC", @"Settings", @"Cookies", @"Passes", @"UserNotifications", @"ApplicationSync", @"DataDeliveryServices", @"MediaStream", @"SafeHarbor", @"Wallet", @"Maps", @"Phone"],
			@"blacklist": @[@"Sileo", @"Filza", @"Flex3", @"SBSettings", @"iCleaner", @"AppTools", @"RootHide", @"NiceiOS", @"Cydia"]
		},
		@"/var/mobile/Library/Preferences": @{
			@"default": @"blacklist",
			@"whitelistRegex": @[@"^com\\.apple\\.", @"^systemgroup\\.com\\.apple\\."],
			@"whitelist": @[@".GlobalPreferences.plist", @".GlobalPreferences_m.plist", @"bluetoothaudiod.plist", @"NetworkInterfaces.plist", @"OSThermalStatus.plist", @"preferences.plist", @"osanalyticshelper.plist", @"UserEventAgent.plist", @"wifid.plist", @"dprivacyd.plist", @"silhouette.plist", @"nfcd.plist", @"ptpcamerad.plist", @"mobile_storage_proxy.plist", @".DopamineAppHideRules.plist", @".DopamineInjectionRules.plist"],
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
		@"/var/root/Library/HTTPStorages": @{
			// root's own storage, where shshd keeps its blob cache. Every
			// jailbroken device has this directory, so it is blacklisted by name
			// rather than relying on a default rule.
			@"default": @"blacklist",
			@"whitelistRegex": @[@"^com\\.apple\\."],
			@"blacklist": @[@"shshd"]
		},
		@"/var/mobile/Documents": @{
			@"blacklist": @[@"DumpDecrypter", @"Dumplpa", @"wiki.qaq.chromatic", @"TheosProject", @"DebBackup", @"Settings_Customizer", @"Background_Files", @"ProGestureConfigs", @"Saved_Fonts", @"Included_Audio", @"Saved_Operations", @"Saved_Locks", @"Anilaunch", @"AD-deb", @"Debra", @".Xinaf1re", @"PerfectDynamiclsland", @"Cowabunga_Audio", @".DynamicCowBackups", @".PlampyUIPro"]
		},
		@"/var/mobile": @{
			@"blacklist": @[@".DO-NOT-DELETE-Cowabunga", @".Derootifier", @"Helix", @".ssh", @".cache"]
		}
	};

	NSArray<NSString *> *paths = [rules.allKeys sortedArrayUsingSelector:@selector(compare:)];
	for (NSString *path in paths) {
		if (![fm fileExistsAtPath:path]) continue;
		NSDictionary *rule = rules[path];
		NSString *defaultAction = rule[@"default"];
		NSArray *whitelist = rule[@"whitelist"] ?: @[];
		NSArray *blacklist = rule[@"blacklist"] ?: @[];
		NSArray *whitelistRegex = rule[@"whitelistRegex"] ?: @[];
		NSArray<NSString *> *children = [fm contentsOfDirectoryAtPath:path error:nil];

		for (NSString *name in children) {
			// Already renamed by renameInPlace(): touching it again would nest the
			// prefix and orphan the map entry. Some rule directories (Containers,
			// Application Support) only carry a default blacklist and no Apple-id
			// whitelist regex, so without this check the renamed entry would be
			// picked straight back up on the next pass. The old prefix is still
			// recognised so anything left over from a previous build gets left
			// alone instead of being renamed a second time.
			if ([name hasPrefix:HIDE_RENAME_PREFIX] || [name hasPrefix:@"com.apple.hidden."]) continue;

			BOOL white = doAuditName(name, whitelist, whitelistRegex);
			BOOL black = [blacklist containsObject:name];
			NSString *result = nil;
			if (black) result = @"BLACKLIST";
			else if (white) result = @"WHITELIST";
			else if (defaultAction) result = [defaultAction isEqualToString:@"blacklist"] ? @"DEFAULT-BLACKLIST" : @"DEFAULT-WHITELIST";
			else result = @"UNMATCHED";

			BOOL shouldHide = [result isEqualToString:@"BLACKLIST"] || [result isEqualToString:@"DEFAULT-BLACKLIST"];
			if (shouldHide) {
				// Always rename, never mask.
				//
				// A bindfs mask keeps the path resolvable: access() and stat() on
				// the original path still succeed, only readdir() goes empty. A
				// detector that probes a known path list - which is what this one
				// does, it carries hardcoded entries like
				// /var/mobile/Library/Caches/com.tigisoftware.Filza - therefore
				// sees nothing different. Renaming is what actually makes the
				// original path disappear.
				hideItemAtPath([path stringByAppendingPathComponent:name]);
			}
		}
	}

	for (NSString *name in @[@".misaka"]) {
		NSString *fullPath = [@"/var/mobile/Documents" stringByAppendingPathComponent:name];
		if ([fm fileExistsAtPath:fullPath]) hideItemAtPath(fullPath);
	}
}

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

int hide_global_urlschemes_hide(void)
{
	@autoreleasepool { hideJailbreakURLSchemes(); }
	return 0;
}

int hide_global_urlschemes_show(void)
{
	@autoreleasepool { restoreJailbreakURLSchemes(); }
	return 0;
}

int hide_global_audit_hide(void)
{
	@autoreleasepool {
		auditLog(@"=== audit hide START ===");
		runJailbreakLibraryAudit();
		auditLog(@"=== audit hide END ===");
	}
	return 0;
}

int hide_global_audit_restore(void)
{
	@autoreleasepool {
		auditLog(@"=== audit restore START ===");
		// Masks first: a masked directory hides the renamed entries that
		// restoreHiddenItems() needs to move back, so leaving them mounted would
		// make the restore below silently miss everything under them.
		hide_global_unblock_all();
		restoreHiddenItems();
		auditLog(@"=== audit restore END ===");
	}
	return 0;
}

// Put back anything left over from a hide that never got to restore.
//
// A hide is a destructive operation: the files are moved to a quarantine root
// that nothing else knows about. Normally every path back is taken (the app
// exits, the watchdog notices, a no-inject app is killed), but a device reboot,
// a user logout or a launchd restart in the middle of a window leaves the
// quarantine populated with no map-driven caller left to drain it. The files
// then stay at their quarantine paths indefinitely and every tweak that reads
// them looks broken.
//
// This runs once at startup, before anything else needs those files, so the
// window is closed for good instead of depending on the previous session to have
// ended cleanly.
int hide_global_audit_recover(void)
{
	@autoreleasepool {
		NSFileManager *fm = [NSFileManager defaultManager];
		NSString *map = hideMapPath();
		if (![fm fileExistsAtPath:map]) return 0;

		NSArray *entries = [NSArray arrayWithContentsOfFile:map];
		if (!entries.count) {
			auditLog(@"=== audit recover: empty map, clearing ===");
			[fm removeItemAtPath:map error:nil];
			return 0;
		}

		auditLog([NSString stringWithFormat:@"=== audit recover: %lu leftover entr(ies) from a previous session ===",
		          (unsigned long)entries.count]);
		restoreHiddenItems();
		auditLog(@"=== audit recover END ===");
	}
	return 0;
}

// ---------------------------------------------------------------------------
// Bind-mount based directory masking
// ---------------------------------------------------------------------------
//
// Kept as a jbctl subcommand (block/unblock) for callers that need a path to
// stay resolvable while its contents go away, but the audit pass no longer uses
// it.
//
// A mask only changes what readdir() returns: stat() and access() on the
// original path still succeed, because the path is still there with a different
// filesystem mounted on it. A detector that walks a hardcoded list of known
// paths therefore cannot tell the difference - it never lists the directory in
// the first place. Renaming is the only thing that makes the original path
// actually disappear, so that is what the audit pass does for both files and
// directories now.
//
// The empty source lives in the jbroot, not next to the target, so the mask
// itself does not show up as a stray directory in /var/mobile.

static NSString *maskSourceRoot(void)
{
	return [NSString stringWithUTF8String:JBROOT_PATH("/basebin/.hidemask")];
}

// The list of currently masked paths. A bind mount does not survive a reboot,
// so this only has to survive within one session, but it does have to survive
// across separate jbctl invocations (hide and restore are different processes).
static NSString *maskListPath(void)
{
	return [hideQuarantineRoot() stringByAppendingPathComponent:@"mask.plist"];
}

static void maskListAdd(NSString *path)
{
	NSMutableArray *list = [NSMutableArray arrayWithContentsOfFile:maskListPath()] ?: [NSMutableArray array];
	if ([list containsObject:path]) return;
	[list addObject:path];
	[[NSFileManager defaultManager] createDirectoryAtPath:hideQuarantineRoot()
	                          withIntermediateDirectories:YES attributes:nil error:nil];
	[list writeToFile:maskListPath() atomically:YES];
}

static void maskListRemove(NSString *path)
{
	NSMutableArray *list = [NSMutableArray arrayWithContentsOfFile:maskListPath()] ?: [NSMutableArray array];
	if (![list containsObject:path]) return;
	[list removeObject:path];
	[list writeToFile:maskListPath() atomically:YES];
}

static void ensureMaskSource(void)
{
	NSFileManager *fm = [NSFileManager defaultManager];
	NSString *root = maskSourceRoot();
	[fm createDirectoryAtPath:root withIntermediateDirectories:YES attributes:nil error:nil];

	// bindfs refuses a completely empty source in some builds, so keep one
	// inert file in there. The name is Apple-like on purpose: if the mask is ever
	// inspected, the single entry does not read as a jailbreak artifact.
	NSString *keep = [root stringByAppendingPathComponent:@".com.apple.metadata"];
	if (![fm fileExistsAtPath:keep]) {
		[@"hidden" writeToFile:keep atomically:YES encoding:NSUTF8StringEncoding error:nil];
	}
}

int hide_global_block_path(const char *path)
{
	if (!path || path[0] != '/') return -1;

	// Only mask things that are actually there; masking a missing path would
	// create a mount point that nothing can later unmount by name.
	struct stat st;
	if (lstat(path, &st) != 0) return -1;

	if (fakePath_is_mounted(path)) return 0; // already masked

	ensureMaskSource();

	// Keep the source path alive for the duration of the mount call: mount()
	// copies the string, but fileSystemRepresentation returns a pointer that is
	// only valid while this NSString lives.
	NSString *src = maskSourceRoot();
	int r = mount_unsandboxed("bindfs", path, MNT_RDONLY, (void *)src.fileSystemRepresentation);
	if (r == 0) maskListAdd([NSString stringWithUTF8String:path]);
	auditLog([NSString stringWithFormat:@"mask %s: %@", path, r == 0 ? @"ok" : @"FAILED"]);
	return r;
}

int hide_global_unblock_path(const char *path)
{
	if (!path || path[0] != '/') return -1;

	// Do not gate this on fakePath_is_mounted(): it compares f_mntonname to the
	// path with strcmp, and /var vs /private/var makes that comparison fail even
	// while the mask is mounted. Gating on it meant unmount was skipped and the
	// mask stayed up forever, which is the "mounted but never restored" symptom.
	// Just try the unmount; a path that is not a mount point fails harmlessly.
	errno = 0;
	int r = unmount_unsandboxed(path, MNT_FORCE);
	if (r != 0 && errno == EINVAL) {
		// EINVAL means "not a mount point": nothing to do, and not an error.
		maskListRemove([NSString stringWithUTF8String:path]);
		return 0;
	}

	if (r == 0) {
		maskListRemove([NSString stringWithUTF8String:path]);
	}
	auditLog([NSString stringWithFormat:@"unmask %s: %@ (errno %d)", path, r == 0 ? @"ok" : @"FAILED", errno]);
	return r;
}

// Unmount every directory this session masked. Called from the restore path
// before the quarantine is drained, so a mask never outlives the hide.
void hide_global_unblock_all(void)
{
	NSArray<NSString *> *list = [NSArray arrayWithContentsOfFile:maskListPath()];
	for (NSString *path in list) {
		hide_global_unblock_path(path.fileSystemRepresentation);
	}
	[[NSFileManager defaultManager] removeItemAtPath:maskListPath() error:nil];
}

// ---------------------------------------------------------------------------
// sshd suspension
// ---------------------------------------------------------------------------
//
// openssh is part of the bootstrap and not something Dopamine itself starts, so
// nothing here may assume a job label: the label is whatever the installed
// plist says, and guessing it is why an earlier attempt left the listener up.
// The plist is located first, its Label is read out of it, and only then is
// launchctl asked about that label.
//
// sshd is a KeepAlive job, so kill(2) just gets it respawned and the port would
// be back before the app finished launching. bootout is what actually takes the
// listener down, and bootstrap brings it back.

// Resolve a path inside the bootstrap, preferring /var/jb.
//
// JBROOT_PATH goes through jbclient_get_jbroot(), which caches its result in a
// dispatch_once block: if the XPC round trip fails the first time it is called,
// the cached path stays empty forever and every later JBROOT_PATH resolves to
// NULL. That is what made the ssh helpers fail while the audit pass worked - the
// audit rules are absolute (/var/mobile/...) and never touch the jbroot, so they
// were unaffected.
//
// /var/jb is a symlink to the same place and is present during a hide (it is
// unlinked after the ssh step runs), so prefer it and fall back to JBROOT_PATH.
static NSString *bootstrapPath(NSString *relative)
{
	NSString *viaVarJb = [@"/var/jb" stringByAppendingString:relative];
	if ([[NSFileManager defaultManager] fileExistsAtPath:viaVarJb]) return viaVarJb;

	const char *root = JBROOT_PATH("");
	if (root && root[0]) {
		NSString *viaRoot = [NSString stringWithUTF8String:root];
		return [viaRoot stringByAppendingString:relative];
	}
	return nil;
}

static NSString *launchctlPath(void)
{
	// launchctl lives in /usr/bin inside the bootstrap, not /bin. Getting this
	// wrong made every ssh call fail with ENOENT while still reporting success
	// from the hide path, which is why the listener was never taken down.
	//
	// bootstrapPath rather than JBROOT_PATH directly: see the note above about
	// the dispatch_once cache going empty.
	return bootstrapPath(@"/usr/bin/launchctl");
}

// The LaunchDaemons directory of the bootstrap, or nil if it cannot be read.
static NSString *launchDaemonsRoot(void)
{
	NSString *root = bootstrapPath(@"/Library/LaunchDaemons");
	if (!root) return nil;
	return [[NSFileManager defaultManager] fileExistsAtPath:root] ? root : nil;
}

// Find the sshd job plist and return its Label.
//
// The Procursus job is an inetd-style one: Program is /var/jb/bin/sh and the
// actual server only appears as the second ProgramArguments entry
// (sshd-keygen-wrapper). Matching on Program alone therefore never found it,
// which is exactly why the earlier attempts reported "nothing to stop" and left
// the listener up. So every string the plist carries is inspected, and the
// Sockets block is checked as a fallback.
static NSString *sshdJobLabelMatching(NSDictionary *plist)
{
	if (![plist isKindOfClass:[NSDictionary class]]) return nil;

	BOOL matches = NO;

	NSString *program = plist[@"Program"];
	if ([program isKindOfClass:[NSString class]] && [program containsString:@"sshd"]) {
		matches = YES;
	}

	NSArray *args = plist[@"ProgramArguments"];
	if (!matches && [args isKindOfClass:[NSArray class]]) {
		for (id arg in args) {
			if ([arg isKindOfClass:[NSString class]] && [arg containsString:@"sshd"]) {
				matches = YES;
				break;
			}
		}
	}

	if (!matches) {
		// inetd-style jobs may name nothing but the listener. The port number is
		// the giveaway: this bootstrap's sshd listens on 2222 alongside ssh.
		NSDictionary *sockets = plist[@"Sockets"];
		if ([sockets isKindOfClass:[NSDictionary class]]) {
			for (NSString *key in sockets) {
				id spec = sockets[key];
				if (![spec isKindOfClass:[NSDictionary class]]) continue;
				id service = spec[@"SockServiceName"];
				if (![service isKindOfClass:[NSString class]]) continue;
				if ([service isEqualToString:@"2222"] || [service containsString:@"ssh"]) {
					matches = YES;
					break;
				}
			}
		}
	}

	if (!matches) return nil;

	NSString *label = plist[@"Label"];
	return ([label isKindOfClass:[NSString class]] && label.length > 0) ? label : nil;
}

static NSString *sshdJobLabel(void)
{
	NSString *root = launchDaemonsRoot();
	if (!root) return nil;

	NSFileManager *fm = [NSFileManager defaultManager];
	NSArray<NSString *> *names = [fm contentsOfDirectoryAtPath:root error:nil];
	for (NSString *name in names) {
		if (![name.pathExtension isEqualToString:@"plist"]) continue;

		NSString *plistPath = [root stringByAppendingPathComponent:name];
		NSDictionary *plist = [NSDictionary dictionaryWithContentsOfFile:plistPath];
		NSString *label = sshdJobLabelMatching(plist);
		if (label) return label;
	}

	return nil;
}

// Path of the sshd plist itself. The older launchctl verbs (load/unload) take a
// plist path instead of a label, so both are needed.
static NSString *sshdPlistPath(void)
{
	NSString *root = launchDaemonsRoot();
	if (!root) return nil;

	NSFileManager *fm = [NSFileManager defaultManager];
	NSArray<NSString *> *names = [fm contentsOfDirectoryAtPath:root error:nil];
	for (NSString *name in names) {
		if (![name.pathExtension isEqualToString:@"plist"]) continue;

		NSString *plistPath = [root stringByAppendingPathComponent:name];
		NSDictionary *plist = [NSDictionary dictionaryWithContentsOfFile:plistPath];
		if (sshdJobLabelMatching(plist)) return plistPath;
	}

	return nil;
}

int hide_global_ssh_is_running(void)
{
	// Deliberately not using "launchctl print": this bootstrap's launchctl does
	// not support it, so the check always failed, bootout was never attempted,
	// and the listener stayed up while the code looked like it had done its job.
	// There is nothing here that can cheaply prove the job is loaded, so report
	// "unknown" and let the caller act instead of skipping.
	NSString *label = sshdJobLabel();
	return label ? 1 : 0;
}

int hide_global_ssh_hide(void)
{
	NSString *label = sshdJobLabel();
	NSString *root = launchDaemonsRoot();
	NSString *plistPath = sshdPlistPath();
	NSString *lc = launchctlPath();

	// Log the whole picture up front. exec_cmd discards the child's stderr, so
	// launchctl's actual complaint is never visible; recording what we resolved
	// is the only way to tell a missing path from a rejected command.
	BOOL lcExists = lc ? [[NSFileManager defaultManager] fileExistsAtPath:lc] : NO;
	auditLog([NSString stringWithFormat:@"ssh: label=%@ root=%@ plist=%@ launchctl=%@ exists=%d",
	          label ?: @"(nil)", root ?: @"(nil)", plistPath ?: @"(nil)", lc ?: @"(nil)", lcExists ? 1 : 0]);

	if (!label || !root || !lc || !lcExists) {
		auditLog(@"ssh: cannot resolve the bootstrap paths, sshd left alone");
		return -1;
	}

	NSString *domain = [@"system/" stringByAppendingString:label];

	// bootout first; it is the modern form and works on newer launchctl. The
	// label alone is enough, no plist path needed.
	int r = exec_cmd(lc.fileSystemRepresentation, "bootout", domain.fileSystemRepresentation, NULL);
	auditLog([NSString stringWithFormat:@"ssh: bootout %@ returned %d", label, r]);
	if (r != 0) {
		// Fall back to the older pair, which is what the rest of this codebase
		// uses and therefore definitely works here. unload takes the plist path,
		// not the label.
		if (plistPath) {
			r = exec_cmd(lc.fileSystemRepresentation, "unload", plistPath.fileSystemRepresentation, NULL);
			auditLog([NSString stringWithFormat:@"ssh: unload returned %d", r]);
		}
	}

	// The job is inetd-style: launchd owns the listening socket and only spawns a
	// child per connection. There is no long-lived sshd to kill, and killing a
	// transient child would close nothing. So success here means the job is gone
	// from launchd, which is exactly what unload/bootout did.
	return r == 0 ? 0 : -1;
}

int hide_global_ssh_show(void)
{
	NSString *label = sshdJobLabel();
	if (!label) {
		auditLog(@"ssh: no sshd plist found, leaving it stopped");
		return -1;
	}

	NSString *lc = launchctlPath();
	NSString *root = launchDaemonsRoot();
	NSString *plistPath = sshdPlistPath();

	auditLog([NSString stringWithFormat:@"ssh show: label=%@ root=%@ plist=%@ launchctl=%@",
	          label, root ?: @"(nil)", plistPath ?: @"(nil)", lc ?: @"(nil)"]);

	if (!lc) {
		auditLog(@"ssh: cannot resolve launchctl, not reloading");
		return -1;
	}

	// bootstrap wants the *directory* holding the plists, not a single plist.
	// Passing the file made it exit 8192 (EX_USAGE) and reload nothing.
	if (root) {
		int r = exec_cmd(lc.fileSystemRepresentation,
		                 "bootstrap", "system", root.fileSystemRepresentation, NULL);
		auditLog([NSString stringWithFormat:@"ssh: bootstrap system %@ returned %d", root, r]);
		if (r == 0) return 0;
	}

	// Older form, same as the rest of the codebase uses. Takes the plist path.
	if (plistPath) {
		int r = exec_cmd(lc.fileSystemRepresentation, "load", plistPath.fileSystemRepresentation, NULL);
		auditLog([NSString stringWithFormat:@"ssh: load returned %d", r]);
		if (r == 0) return 0;
	}

	auditLog(@"ssh: could not reload the sshd job");
	return -1;
}
