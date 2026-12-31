#include "jbsettings.h"
#include <libjailbreak/info.h>
#include <libjailbreak/jbroot.h>
#include <CoreFoundation/CoreFoundation.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>
#include <errno.h>
#include <stdlib.h>
#include <unistd.h>
#include <dispatch/dispatch.h>

// The jailbreak settings live in gSystemInfo, which is plain in-memory state and
// resets to zero whenever launchd restarts (userspace reboot, re-jailbreak).
// Without a copy on disk the UI reads them back as "off" even though the user
// turned them on, which is what made the toggle appear to switch itself off.

// They must live somewhere a re-jailbreak does not wipe. The old location was
// <jbroot>/basebin, which is rebuilt from scratch on every jailbreak — that is
// why the file was reported missing right after each one. /var/mobile/Library is
// user data and survives, the same place the hide rules already live.
#define JBSETTINGS_PLIST_NEW "/var/mobile/Library/Preferences/.DopamineJBSettings.plist"
#define JBSETTINGS_PLIST_OLD "/basebin/.jbsettings.plist"

// NOTE: JBROOT_PATH allocates its buffer with alloca() in the *caller's* stack
// frame, so it must never be returned from a function — the pointer dangles the
// moment that frame dies. That is exactly what made this flaky: fopen() below
// sometimes opened a path built from clobbered stack bytes, failed, and left the
// settings at their zeroed defaults, which looked like the toggle turning itself
// off. Build the path into a static buffer instead.
static const char *jbsettings_path(void)
{
	static char path[PATH_MAX];
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		strlcpy(path, JBSETTINGS_PLIST_NEW, sizeof(path));
	});
	return path;
}

// Previous location, read only to migrate a value written before the move.
static const char *jbsettings_legacyPath(void)
{
	static char path[PATH_MAX];
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		path[0] = '\0';
		const char *jbroot = get_jbroot();
		if (!jbroot) return;
		strlcpy(path, jbroot, sizeof(path));
		strlcat(path, JBSETTINGS_PLIST_OLD, sizeof(path));
	});
	return path[0] ? path : NULL;
}

// Guards the one-shot load and lets read access repair a reset gSystemInfo.
// Boomerang serialises the whole struct across a userspace reboot, and any code
// that zeroes it (or an older boomerang that predates a new field) would leave
// the settings at their defaults for the rest of the session. Reloading on read
// makes that self-healing instead of permanent.
static bool gJBSettingsLoaded = false;

static bool jbsettings_save(const char *key, CFTypeRef value);
static bool jbsettings_write(CFDictionaryRef dict, bool migrating);

typedef enum {
	JBSettingsReadOK,
	JBSettingsReadMissing,
	JBSettingsReadInvalid,
	JBSettingsReadFailed,
} JBSettingsReadResult;

static bool jbsettings_memoryIsZeroed(void)
{
	return !jbsetting(markAppsAsDebugged)
	    && jbsetting(jetsamMultiplier) == 0
	    && jbsetting(noInjectRestoreMultiplier) == 0
	    && !jbsetting(spinlockFixEnhanced);
}

static JBSettingsReadResult jbsettings_read(const char *path, CFDictionaryRef *out)
{
	if (!path) return JBSettingsReadFailed;

	FILE *f = fopen(path, "rb");
	if (!f) return errno == ENOENT ? JBSettingsReadMissing : JBSettingsReadFailed;

	unsigned char buf[4097];
	size_t got = fread(buf, 1, sizeof(buf), f);
	bool readFailed = ferror(f);
	if (fclose(f) != 0 || readFailed) return JBSettingsReadFailed;
	if (got == 0 || got == sizeof(buf)) return JBSettingsReadInvalid;

	CFDataRef data = CFDataCreate(kCFAllocatorDefault, buf, (CFIndex)got);
	if (!data) return JBSettingsReadFailed;
	CFPropertyListRef plist = CFPropertyListCreateWithData(kCFAllocatorDefault, data, kCFPropertyListImmutable, NULL, NULL);
	CFRelease(data);
	if (!plist || CFGetTypeID(plist) != CFDictionaryGetTypeID()) {
		if (plist) CFRelease(plist);
		return JBSettingsReadInvalid;
	}
	*out = (CFDictionaryRef)plist;
	return JBSettingsReadOK;
}

static void jbsettings_apply(CFDictionaryRef dict, const char *path)
{

	CFBooleanRef boolValue = CFDictionaryGetValue(dict, CFSTR("markAppsAsDebugged"));
	if (boolValue && CFGetTypeID(boolValue) == CFBooleanGetTypeID()) {
		gSystemInfo.jailbreakSettings.markAppsAsDebugged = CFBooleanGetValue(boolValue);
	}

	CFNumberRef numValue = CFDictionaryGetValue(dict, CFSTR("jetsamMultiplier"));
	if (numValue && CFGetTypeID(numValue) == CFNumberGetTypeID()) {
		double d = 0;
		if (CFNumberGetValue(numValue, kCFNumberDoubleType, &d)) {
			gSystemInfo.jailbreakSettings.jetsamMultiplier = d;
		}
	}

	numValue = CFDictionaryGetValue(dict, CFSTR("noInjectRestoreMultiplier"));
	if (numValue && CFGetTypeID(numValue) == CFNumberGetTypeID()) {
		double d = 0;
		if (CFNumberGetValue(numValue, kCFNumberDoubleType, &d)) {
			gSystemInfo.jailbreakSettings.noInjectRestoreMultiplier = d;
		}
	}

	boolValue = CFDictionaryGetValue(dict, CFSTR("spinlockFixEnhanced"));
	if (boolValue && CFGetTypeID(boolValue) == CFBooleanGetTypeID()) {
		gSystemInfo.jailbreakSettings.spinlockFixEnhanced = CFBooleanGetValue(boolValue);
	}

	// Diagnostic: what was actually restored, so a "toggle turned itself off" or
	// "hide did nothing" report can be tied to a missing/zeroed value.
	FILE *log = fopen("/var/mobile/Documents/noinject_log.txt", "a");
	if (log) {
		fprintf(log, "jbsettings_load: OK from %s spinlock=%d jetsam=%.2f restoreMult=%.2f debugged=%d\n",
				path,
				(int)jbsetting(spinlockFixEnhanced),
				jbsetting(jetsamMultiplier),
				jbsetting(noInjectRestoreMultiplier),
				(int)jbsetting(markAppsAsDebugged));
		fclose(log);
	}
}

static void jbsettings_logResult(const char *message, const char *path, int result)
{
	FILE *log = fopen("/var/mobile/Documents/noinject_log.txt", "a");
	if (log) {
		fprintf(log, "jbsettings: %s at %s (result %d)\n", message, path, result);
		fclose(log);
	}
}

void jbsettings_load(void)
{
	if (gJBSettingsLoaded) return;

	const char *path = jbsettings_path();
	CFDictionaryRef dict = NULL;
	JBSettingsReadResult result = jbsettings_read(path, &dict);
	if (result == JBSettingsReadOK) {
		jbsettings_apply(dict, path);
		CFRelease(dict);
	} else if (result == JBSettingsReadMissing) {
		const char *legacy = jbsettings_legacyPath();
		if (legacy) {
			result = jbsettings_read(legacy, &dict);
			if (result == JBSettingsReadOK) {
				jbsettings_apply(dict, legacy);
				CFDictionaryRef saved = NULL;
				CFDictionaryRef old = NULL;
				bool migrated = jbsettings_write(dict, true) &&
					jbsettings_read(path, &saved) == JBSettingsReadOK && CFEqual(dict, saved) &&
					jbsettings_read(legacy, &old) == JBSettingsReadOK && CFEqual(dict, old);
				if (saved) CFRelease(saved);
				if (old) CFRelease(old);
				if (!migrated) {
					jbsettings_logResult("migration not verified; legacy retained", legacy, 0);
				} else if (unlink(legacy) != 0) {
					jbsettings_logResult("migration verified; legacy cleanup failed", legacy, errno);
				}
				CFRelease(dict);
			} else if (result != JBSettingsReadMissing) {
				jbsettings_logResult("legacy read failed", legacy, result);
				return;
			}
		}
	} else {
		jbsettings_logResult("read failed; not migrating over existing file", path, result);
		return;
	}
	gJBSettingsLoaded = true;
}

static bool jbsettings_save(const char *key, CFTypeRef value)
{
	CFDictionaryRef existing = NULL;
	JBSettingsReadResult result = jbsettings_read(jbsettings_path(), &existing);
	if (result == JBSettingsReadMissing) {
		const char *legacy = jbsettings_legacyPath();
		if (legacy) result = jbsettings_read(legacy, &existing);
		// Do not replace the only durable source with a partial settings snapshot.
		if (existing) CFRelease(existing);
		if (result != JBSettingsReadMissing) return false;
	} else if (result != JBSettingsReadOK) {
		return false;
	}

	// Keep keys this version does not own, including ones kept by migration.
	CFMutableDictionaryRef dict = existing ? CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, existing) :
		CFDictionaryCreateMutable(kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	if (existing) CFRelease(existing);
	if (!dict) return false;

	CFStringRef settingKey = CFStringCreateWithCString(kCFAllocatorDefault, key, kCFStringEncodingUTF8);
	if (!settingKey) {
		CFRelease(dict);
		return false;
	}
	CFDictionarySetValue(dict, settingKey, value);
	CFRelease(settingKey);

	bool saved = jbsettings_write(dict, result == JBSettingsReadMissing);
	if (saved) {
		jbsettings_apply(dict, jbsettings_path());
		gJBSettingsLoaded = true;
	}
	CFRelease(dict);
	return saved;
}

static bool jbsettings_write(CFDictionaryRef dict, bool migrating)
{
	const char *path = jbsettings_path();
	CFDataRef data = CFPropertyListCreateData(kCFAllocatorDefault, dict,
		kCFPropertyListBinaryFormat_v1_0, 0, NULL);
	if (!data) return false;

	char tmpPath[PATH_MAX];
	int length = snprintf(tmpPath, sizeof(tmpPath), "%s.tmp.XXXXXX", path);
	int fd = length > 0 && (size_t)length < sizeof(tmpPath) ? mkstemp(tmpPath) : -1;
	bool saved = false;
	if (fd >= 0) {
		FILE *f = fdopen(fd, "wb");
		if (f) {
			size_t len = (size_t)CFDataGetLength(data);
			bool written = len <= 4096 && fwrite(CFDataGetBytePtr(data), 1, len, f) == len;
			bool flushed = written && fflush(f) == 0 && fsync(fd) == 0;
			bool closed = fclose(f) == 0;
			if (flushed && closed) {
				// A migration must not replace a new file created since the read.
				saved = migrating ? renamex_np(tmpPath, path, RENAME_EXCL) == 0 : rename(tmpPath, path) == 0;
			}
		} else {
			close(fd);
		}
		if (!saved) unlink(tmpPath);
	}
	CFRelease(data);
	return saved;
}

int jbsettings_get(const char *key, xpc_object_t *valueOut)
{
	if (!key || !valueOut) return -1;

	// Self-heal: if the in-memory copy looks zeroed, try the disk again. A
	// boomerang round trip across a userspace reboot can hand back a struct
	// without these fields, and without this the UI would read defaults forever.
	if (!gJBSettingsLoaded || jbsettings_memoryIsZeroed()) {
		gJBSettingsLoaded = false;
		jbsettings_load();
		if (!gJBSettingsLoaded) return -1;
	}

	if (!strcmp(key, "markAppsAsDebugged")) {
		*valueOut = xpc_bool_create(jbsetting(markAppsAsDebugged));
		return 0;
	}
	else if (!strcmp(key, "jetsamMultiplier")) {
		*valueOut = xpc_double_create(jbsetting(jetsamMultiplier));
		return 0;
	}
	else if (!strcmp(key, "spinlockFixEnhanced")) {
		*valueOut = xpc_bool_create(jbsetting(spinlockFixEnhanced));
		return 0;
	}
	else if (!strcmp(key, "noInjectRestoreMultiplier")) {
		*valueOut = xpc_double_create(jbsetting(noInjectRestoreMultiplier));
		return 0;
	}
	return -1;
}

int jbsettings_set(const char *key, xpc_object_t value)
{
	if (!key || !value) return -1;

	xpc_type_t type = xpc_get_type(value);
	if (type == XPC_TYPE_BOOL &&
		(!strcmp(key, "markAppsAsDebugged") || !strcmp(key, "spinlockFixEnhanced"))) {
		return jbsettings_save(key, xpc_bool_get_value(value) ? kCFBooleanTrue : kCFBooleanFalse) ? 0 : -1;
	}
	if (type == XPC_TYPE_DOUBLE &&
		(!strcmp(key, "jetsamMultiplier") || !strcmp(key, "noInjectRestoreMultiplier"))) {
		double number = xpc_double_get_value(value);
		CFNumberRef plistValue = CFNumberCreate(kCFAllocatorDefault, kCFNumberDoubleType, &number);
		if (!plistValue) return -1;
		bool saved = jbsettings_save(key, plistValue);
		CFRelease(plistValue);
		return saved ? 0 : -1;
	}
	return -1;
}
