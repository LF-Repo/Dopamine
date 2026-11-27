// app_hide.m — RootHide-style jailbreak-level process hiding for "Hide for App".
//
// Ported from RootHide's libjailbreak/src/roothider/xpc_hook.m + blacklist.cpp.
// launchd hooks xpc_dictionary_create_reply / xpc_pipe_routine_reply and, for any
// request coming from a "hidden" (blacklisted) app, strips jailbreak coalitions
// out of the reply so the app cannot enumerate them.
//
// This runs entirely inside launchd — no app binary is modified. It complements
// the in-process hidejb hooks (which hide /var/jb etc. inside the injected app).

#import <Foundation/Foundation.h>

#include <libproc.h>
#include <sys/proc_info.h>
#include <mach/mach.h>
#include <mach/task_policy.h>
#include <bsm/audit.h>
#include <bsm/libbsm.h>
#include <pthread.h>
#include <xpc/xpc.h>
#include <errno.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <litehook.h>
#include <unistd.h>
#include <limits.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/stat.h>

#include <libjailbreak/libjailbreak.h>
#include <xpc_private.h>
#include <libjailbreak/codesign.h>
#include <libjailbreak/util.h>
#include "jbserver/jbserver_local.h"
#include "app_hide.h"

extern void systemwide_domain_set_enabled(bool enabled);

// Not exposed by the public SDK; same value RootHide uses in common.m.
#define PROC_PIDUNIQIDENTIFIERINFO 17

// Same path spawn_hook.m reads; kept here so this file does not depend on it.
#define APP_HIDE_RULES_PATH "/var/mobile/Library/Preferences/.DopamineAppHideRules.plist"

// string_has_prefix is defined in systemhook/src/common/common.c, which is
// compiled into launchdhook as well.
bool string_has_prefix(const char *str, const char *prefix);

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

static int proc_get_pidversion(pid_t pid)
{
	struct {
		uint8_t  p_uuid[16];
		uint64_t p_uniqueid;
		uint64_t p_puniqueid;
		int32_t  p_idversion;
		uint32_t p_reserve2;
		uint64_t p_reserve3;
		uint64_t p_reserve4;
	} uniqidinfo = {0};
	if (proc_pidinfo(pid, PROC_PIDUNIQIDENTIFIERINFO, 0, &uniqidinfo, sizeof(uniqidinfo)) <= 0) return 0;
	return uniqidinfo.p_idversion;
}

static bool proc_get_identifier(pid_t pid, char *out, size_t outSize)
{
	struct { uint32_t magic; uint32_t length; } header = {0};
	if (csops(pid, CS_OPS_IDENTITY, &header, sizeof(header)) != 0 && errno != ERANGE) return false;
	uint32_t len = ntohl(header.length);
	if (len == 0 || len > 4096) return false;
	char *buf = malloc(len);
	if (!buf) return false;
	bool ok = (csops(pid, CS_OPS_IDENTITY, buf, len) == 0);
	if (ok) strlcpy(out, buf + sizeof(header), outSize);
	free(buf);
	return ok;
}

// Simplified App Store detection: Apple system identifiers are "safe" (never
// hidden). RootHide additionally whitelists every installed App Store app via
// StoredAppIdentifiers; that is a follow-up. For now this means a hidden app also
// loses sight of other third-party coalitions, which is the safer direction for a
// detection-focused app.
static bool is_safe_bundle_identifier(const char *identifier)
{
	if (!identifier || !identifier[0]) return false;
	if (string_has_prefix(identifier, "com.apple.")) return true;
	return false;
}

// ---------------------------------------------------------------------------
// blacklisted (hidden) process tracking
// ---------------------------------------------------------------------------

static NSMutableDictionary<NSNumber *, NSNumber *> *gBlacklistedState = nil; // pid -> pidversion
static pthread_rwlock_t gStateLock = PTHREAD_RWLOCK_INITIALIZER;

static void state_init(void)
{
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		gBlacklistedState = [NSMutableDictionary dictionary];
	});
}

static bool is_blacklisted_token(audit_token_t *token)
{
	pid_t pid = audit_token_to_pid(*token);
	if (pid <= 0) return false;
	state_init();

	__block bool blacklisted = false;
	pthread_rwlock_rdlock(&gStateLock);
	NSNumber *cachedVersion = gBlacklistedState[@(pid)];
	if (cachedVersion && cachedVersion.intValue == proc_get_pidversion(pid)) {
		blacklisted = true;
	}
	pthread_rwlock_unlock(&gStateLock);
	return blacklisted;
}

void *app_hide_alloc_pid(void)
{
	pid_t *pidp = (pid_t *)malloc(sizeof(pid_t));
	*pidp = 0;
	return pidp;
}

// Drop entries whose process is gone or whose pid was reused. Caller must hold
// the write lock. Without this the dictionary only ever grew: the log showed
// "blacklist size" climbing 15 -> 24 and never coming back down, because
// commit stores an entry for every spawn and only the exit path removes one.
static void app_hide_prune_dead_entries_locked(void)
{
	if (!gBlacklistedState.count) return;

	NSMutableArray<NSNumber *> *dead = nil;
	for (NSNumber *pidNum in gBlacklistedState) {
		pid_t pid = pidNum.intValue;
		// A pid that no longer exists, or one whose pidversion changed (the pid
		// was recycled by a different process), must not stay "blacklisted".
		if (pid <= 1 || kill(pid, 0) != 0 || proc_get_pidversion(pid) != gBlacklistedState[pidNum].intValue) {
			if (!dead) dead = [NSMutableArray array];
			[dead addObject:pidNum];
		}
	}
	for (NSNumber *pidNum in dead) {
		[gBlacklistedState removeObjectForKey:pidNum];
	}
}

static void app_hide_log(NSString *msg);

void app_hide_commit_pid(void *pidp)
{
	if (!pidp) return;
	pid_t pid = *(pid_t *)pidp;
	if (pid > 0) {
		state_init();
		int pidversion = proc_get_pidversion(pid);
		pthread_rwlock_wrlock(&gStateLock);
		app_hide_prune_dead_entries_locked();
		gBlacklistedState[@(pid)] = @(pidversion);
		NSUInteger size = gBlacklistedState.count;
		pthread_rwlock_unlock(&gStateLock);
		// Format outside the lock: building an NSString while holding the write
		// rwlock adds an allocation on the hot spawn path and can block readers.
		app_hide_log([NSString stringWithFormat:@"commit pid %d (version %d), blacklist size %lu", pid, pidversion, (unsigned long)size]);
	}
	free(pidp);
}

bool app_hide_is_blacklisted_pid(pid_t pid)
{
	if (pid <= 0) return false;
	state_init();

	bool blacklisted = false;
	pthread_rwlock_rdlock(&gStateLock);
	NSNumber *cachedVersion = gBlacklistedState[@(pid)];
	if (cachedVersion && cachedVersion.intValue == proc_get_pidversion(pid)) {
		blacklisted = true;
	}
	pthread_rwlock_unlock(&gStateLock);
	return blacklisted;
}

static void app_hide_remove_pid(pid_t pid)
{
	if (pid <= 0) return;
	state_init();
	pthread_rwlock_wrlock(&gStateLock);
	[gBlacklistedState removeObjectForKey:@(pid)];
	pthread_rwlock_unlock(&gStateLock);
}

// ---------------------------------------------------------------------------
// bind() hook (RootHide roothider.m new_bind) — force auto-assigned (port 0)
// sockets into the ephemeral range so jailbreak sockets don't land on a
// suspicious fixed port. Hooks launchd itself; applied via GOT rebind (no
// instruction replacement, which would panic launchd on arm64).
// ---------------------------------------------------------------------------

static int (*orig_bind)(int, const struct sockaddr *, socklen_t);

static int new_bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen)
{
	if (addr && addr->sa_family == AF_INET && addrlen >= sizeof(struct sockaddr_in)) {
		struct sockaddr_in addr_in = *(struct sockaddr_in *)addr;
		in_port_t port = ntohs(addr_in.sin_port);
		if (port == 0) {
			int ret = -1;
			for (port = IPPORT_HIFIRSTAUTO; port <= IPPORT_HILASTAUTO; port++) {
				addr_in.sin_port = htons(port);
				ret = orig_bind(sockfd, (struct sockaddr *)&addr_in, addrlen);
				if (ret == 0 || errno != EADDRINUSE) break;
			}
			return ret;
		}
	}
	else if (addr && addr->sa_family == AF_INET6 && addrlen >= sizeof(struct sockaddr_in6)) {
		struct sockaddr_in6 addr_in6 = *(struct sockaddr_in6 *)addr;
		in_port_t port = ntohs(addr_in6.sin6_port);
		if (port == 0) {
			int ret = -1;
			for (port = IPPORT_HIFIRSTAUTO; port <= IPPORT_HILASTAUTO; port++) {
				addr_in6.sin6_port = htons(port);
				ret = orig_bind(sockfd, (struct sockaddr *)&addr_in6, addrlen);
				if (ret == 0 || errno != EADDRINUSE) break;
			}
			return ret;
		}
	}
	return orig_bind(sockfd, addr, addrlen);
}

// Cap the diagnostic log. Both the spawn hook (twice per spawn) and the 5s
// watchdog write here, and the watchdog in particular would otherwise grow the
// file for as long as any app stays hidden — this is an append-only log on the
// user's data volume, so it needs a ceiling the way DopamineAppHide.log already
// has one. APP_HIDE_LOG_PATH itself lives in app_hide.h, shared with spawn_hook.
#define APP_HIDE_LOG_MAX_SIZE (512 * 1024)

static void app_hide_log(NSString *msg)
{
	FILE *f = fopen(APP_HIDE_LOG_PATH, "a");
	if (!f) return;
	fprintf(f, "%s\n", msg.UTF8String);
	fclose(f);

	// Truncate in place once the file crosses the cap. Keeping the most recent
	// entries is the useful direction: the watchdog's repeated lines are the bulk
	// of the growth, and the state transitions that matter are the newest ones.
	struct stat st;
	if (stat(APP_HIDE_LOG_PATH, &st) == 0 && st.st_size > APP_HIDE_LOG_MAX_SIZE) {
		// Truncate to zero rather than seeking: a partial tail from a large write
		// is not worth preserving, and starting clean avoids shipping a helper to
		// copy the tail out.
		truncate(APP_HIDE_LOG_PATH, 0);
	}
}

// ---------------------------------------------------------------------------
// XPC reply hooks (RootHide xpc_hook.m)
// ---------------------------------------------------------------------------

static xpc_object_t (*orig_xpc_dictionary_create_reply)(xpc_object_t original);
static int (*orig_xpc_pipe_routine_reply)(xpc_object_t reply);

static xpc_object_t new_xpc_dictionary_create_reply(xpc_object_t original)
{
	xpc_object_t reply = orig_xpc_dictionary_create_reply(original);
	if (reply) {
		audit_token_t clientToken = {0};
		xpc_dictionary_get_audit_token(original, &clientToken);
		if (is_blacklisted_token(&clientToken)) {
			xpc_dictionary_set_value(reply, "roothide-blacklisted-process-request", original);
		}
	}
	return reply;
}

static int new_xpc_pipe_routine_reply(xpc_object_t reply)
{
	if (xpc_get_type(reply) == XPC_TYPE_DICTIONARY) {
		xpc_object_t original = xpc_dictionary_get_value(reply, "roothide-blacklisted-process-request");
		if (original) {
			xpc_dictionary_set_value(reply, "roothide-blacklisted-process-request", NULL);

			audit_token_t clientToken = {0};
			xpc_dictionary_get_audit_token(original, &clientToken);

			uint64_t routine = xpc_dictionary_get_uint64(original, "routine");
			uint64_t subsystem = xpc_dictionary_get_uint64(original, "subsystem");

			if (subsystem == 3 && routine == 829) {
				// coalition query: hide the coalition unless it is the app itself
				// or an Apple/App Store bundle.
				int64_t error = xpc_dictionary_get_int64(reply, "error");
				const char *name = xpc_dictionary_get_string(reply, "name");
				const char *bundle_identifier = xpc_dictionary_get_string(reply, "bundle_identifier");
				const char *bundle = bundle_identifier ? bundle_identifier : (name ? name : "");

				char client_identifier[255] = {0};
				proc_get_identifier(audit_token_to_pid(clientToken), client_identifier, sizeof(client_identifier));

				bool isSafe = is_safe_bundle_identifier(bundle);
				bool isSelf = client_identifier[0] && string_has_prefix(bundle, client_identifier);

				if (error == 0 && !isSelf && !isSafe) {
					xpc_dictionary_set_value(reply, "cid", NULL);
					xpc_dictionary_set_value(reply, "name", NULL);
					xpc_dictionary_set_value(reply, "bundle_identifier", NULL);
					xpc_dictionary_set_value(reply, "resource-usage-blob", NULL);
					xpc_dictionary_set_int64(reply, "error", 3);
				}
			}
		}
	}
	return orig_xpc_pipe_routine_reply(reply);
}

// The watchdog that re-derives the hide state (defined near the bottom of this
// file). app_hide_init() starts it; declared here because that call site comes
// first.
static void app_hide_start_watchdog(void);

void app_hide_init(void)
{
	// Save the originals, then GOT-rebind (NOT instruction-replace). Instruction
	// replacement clears CS_VALID on arm64 and panics launchd (pid 1) during the
	// jailbreak "protection" stage; the existing initXPCHooks() uses GOT rebind for
	// exactly this reason.
	orig_xpc_dictionary_create_reply = (xpc_object_t (*)(xpc_object_t))xpc_dictionary_create_reply;
	orig_xpc_pipe_routine_reply = (int (*)(xpc_object_t))xpc_pipe_routine_reply;
	orig_bind = bind;
	litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)xpc_dictionary_create_reply, (void *)new_xpc_dictionary_create_reply, NULL);
	litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)xpc_pipe_routine_reply, (void *)new_xpc_pipe_routine_reply, NULL);
	litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)bind, (void *)new_bind, NULL);

	// Start the hide watchdog unconditionally, not only once a no-inject app has
	// been launched. Its reverse check ("/var/jb is missing but nothing needs the
	// hide") is the only thing that can repair a jailbreak stranded by a previous
	// boot or a crashed app, and that damage is already present before any app is
	// spawned — so waiting for the first spawn would leave a stuck device stuck.
	// The timer early-outs unless something is actually wrong, and dispatch_once
	// makes the later per-spawn starts no-ops.
	//
	// Deferred briefly so the first tick does not race launchd's own startup work
	// at this point in the boot sequence.
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC),
		dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
			app_hide_start_watchdog();
		});
}

// ---------------------------------------------------------------------------
// RootHide-style "no-injection" mode: temporary global hide + bare spawn
// ---------------------------------------------------------------------------

// Forward declarations: app_hide_restore_after_timeout() below calls both of
// them, but their definitions sit further down next to the other jbctl wrappers.
static int app_hide_run_jbctl(const char *command, const char *arg);
static void app_hide_do_restore(void);

// The set of no-inject app pids that are currently running, which is what the
// hide state must actually follow. This used to be a bare int refcount, but the
// count and the real world drifted apart in ways that left the jailbreak stuck
// hidden with nothing left to restore it (see app_hide_should_stay_hidden_locked
// below).
//
// The sets are plain ints (pids, not NSNumber) so that every decision below can
// be made under a single plain mutex, with no Objective-C runtime calls while
// the lock is held. That matters: this code runs inside launchd (pid 1), where a
// deadlock is a full userspace hang.
static pid_t *gNoInjectPids = NULL;
static size_t gNoInjectPidCount = 0;
static size_t gNoInjectPidCapacity = 0;
static bool gNoInjectActive = false;
// Number of hides that have started but whose app pid isn't known yet. The hide
// must be in effect *before* the app is bare-spawned, so there is an unavoidable
// window where the state is "hidden" while the tracked set is still empty. Without
// this counter the watchdog reads that window as "hidden with nothing running" and
// restores on top of the hide that is still executing.
static int gNoInjectHidePending = 0;
// Set when a jailbreak app forced a resurrection while no-inject apps were still
// running. The jailbreak is visible again, but we still owe it a re-hide once the
// last no-inject app exits.
//
// This exists because clearing gNoInjectActive in the resurrection path broke the
// invariant the whole design rests on: reconcile() treats "not active" as "nothing
// to restore, ever". So after a resurrection the next no-inject app exit returned
// early, and the jailbreak was left permanently visible — and, worse, permanently
// un-hideable. Tracking the debt separately keeps both statements true at once.
static bool gNoInjectSuspended = false;
static pthread_mutex_t gNoInjectLock = PTHREAD_MUTEX_INITIALIZER;

// Serialises the hide/restore bodies themselves. They rename files, unmount and
// remount /usr/lib and block on jbctl, so two of them must never interleave —
// that would leave files half-quarantined and fakelib in the wrong state.
static pthread_mutex_t gNoInjectActionLock = PTHREAD_MUTEX_INITIALIZER;

// Guarded by gNoInjectLock. Callers must have validated the pid > 0.
static bool app_hide_pid_in_set(const pid_t *pids, size_t count, pid_t pid)
{
	for (size_t i = 0; i < count; i++) {
		if (pids[i] == pid) return true;
	}
	return false;
}

static void app_hide_set_insert(pid_t pid)
{
	if (app_hide_pid_in_set(gNoInjectPids, gNoInjectPidCount, pid)) return;
	if (gNoInjectPidCount == gNoInjectPidCapacity) {
		size_t newCapacity = gNoInjectPidCapacity ? gNoInjectPidCapacity * 2 : 8;
		pid_t *newPids = realloc(gNoInjectPids, newCapacity * sizeof(pid_t));
		if (!newPids) return; // out of memory: lose the bookkeeping, not launchd
		gNoInjectPids = newPids;
		gNoInjectPidCapacity = newCapacity;
	}
	gNoInjectPids[gNoInjectPidCount++] = pid;
}

// Returns true if the pid was tracked.
static bool app_hide_set_remove(pid_t pid)
{
	for (size_t i = 0; i < gNoInjectPidCount; i++) {
		if (gNoInjectPids[i] != pid) continue;
		gNoInjectPids[i] = gNoInjectPids[gNoInjectPidCount - 1];
		gNoInjectPidCount--;
		return true;
	}
	return false;
}

// Time after which the hide is lifted entirely, whatever the app is doing.
//
// This is a full restore — /var/jb back, fakelib remounted, every quarantined
// file returned — not just a file hand-back. Restoring only the files would not
// make tweaks work again: the whole point of the hide is that /var/jb is gone,
// and with it every tweak's PreferenceBundle and settings plist. Those files are
// reachable again the moment the symlink is back, so the symlink is what has to
// be restored, and restoring anything less leaves the app looking broken.
//
// The reason to do this at all is that NoInject is at its weakest early: the app
// is being launched and scanned, and the hide only has to survive that. After the
// app has settled there is nothing left to protect against, so the stealth is
// given back in exchange for the device behaving normally.
#define APP_HIDE_RESTORE_DELAY_SEC 30

// Raw multiplier as configured. Negative means "never auto-close" — the hide
// lasts until the app exits. Zero means the setting was never written, which
// falls back to 1x so a fresh device keeps the historical 30s behaviour.
#define APP_HIDE_RESTORE_MULTIPLIER_NEVER (-1.0)

static double app_hide_restore_multiplier(void)
{
	double multiplier = jbsetting(noInjectRestoreMultiplier);
	// Never: negative sentinel or anything out of the supported upper range.
	if (multiplier < 0) return APP_HIDE_RESTORE_MULTIPLIER_NEVER;
	if (multiplier == 0 || multiplier > 16) return 1;
	return multiplier;
}

// The delay actually used, in seconds. Returns 0 for "never", which the scheduler
// checks before arming anything.
static int app_hide_restore_delay_seconds(void)
{
	double multiplier = app_hide_restore_multiplier();
	if (multiplier <= 0) return 0;

	int seconds = (int)(APP_HIDE_RESTORE_DELAY_SEC * multiplier);
	// Never allow a sub-second window: a truncated or corrupt multiplier (an
	// unexpected 0.01, say) would otherwise schedule the restore immediately,
	// which looks exactly like "the hide did nothing". Half the baseline is still
	// a valid, short-but-not-instant delay.
	if (seconds < APP_HIDE_RESTORE_DELAY_SEC / 2) seconds = APP_HIDE_RESTORE_DELAY_SEC / 2;
	return seconds;
}

// True once the delayed restore has run, so a long-running window does not re-arm
// the timer on every spawn. It does NOT mean the jailbreak is visible: the tracked
// app set can still be non-empty, and that app will keep us hidden on its exit.
static bool gNoInjectRestoreFired = false;

// Latch for the watchdog's idle /var/jb check: has it already tried to restore a
// jailbreak that nothing was asking to be hidden? See the watchdog for why an
// unbounded retry is not safe. Re-armed by app_hide_global_hide().
static bool gIdleRestoreAttempted = false;

// Put the quarantined files back but leave the jailbreak hidden.
//
// Runs on a timer rather than on the spawn path, so its ordering with respect to
// do_hide()/do_restore() is decided by gNoInjectActionLock like every other state
// change. Idempotent.
// Delay that was actually armed, for the log line below. Kept as a plain int so
// the message reports what was scheduled rather than re-deriving it at fire time
// (the two could disagree, which is how "after 0s" appeared in a log while the
// hide had really been armed for 30).
static int gNoInjectArmedDelaySec = 0;

static void app_hide_restore_after_timeout(void)
{
	pthread_mutex_lock(&gNoInjectActionLock);
	// Re-check under the action lock: every tracked app may have exited while we
	// were queued behind another hide/restore, in which case do_restore() already
	// ran and this would be redundant work.
	pthread_mutex_lock(&gNoInjectLock);
	bool wanted = gNoInjectActive || gNoInjectSuspended;
	pthread_mutex_unlock(&gNoInjectLock);
	if (!wanted) {
		app_hide_log([NSString stringWithFormat:@"timeout: skipped restore, already restored (active=%d suspended=%d)", gNoInjectActive, gNoInjectSuspended]);
		pthread_mutex_unlock(&gNoInjectActionLock);
		return;
	}

	app_hide_log([NSString stringWithFormat:@"timeout: lifting the hide after %ds, jailbreak stays visible from here on",
				  gNoInjectArmedDelaySec]);

	// Full restore, exactly what exiting the last no-inject app would have done:
	// rebuild /var/jb, remount fakelib, move the quarantined config files back.
	app_hide_do_restore();

	pthread_mutex_lock(&gNoInjectLock);
	gNoInjectRestoreFired = true;
	// Cleared so the app exiting later does not hide again: the window this pids
	// set belonged to is over, and hiding on their exit would undo what we just
	// did. This is the difference between "restore" and "keep hiding".
	gNoInjectActive = false;
	gNoInjectSuspended = false;
	gNoInjectPidCount = 0;
	gNoInjectHidePending = 0;
	pthread_mutex_unlock(&gNoInjectLock);

	pthread_mutex_unlock(&gNoInjectActionLock);
}

// Timer for the delayed restore.
//
// This must be a single cancellable timer, not a dispatch_after per call.
// app_hide_global_hide() runs on every no-inject spawn, and an uncancelled
// dispatch_after would queue one blocking restore — which walks and moves every
// quarantined file and remounts fakelib — for every one of those spawns. A user
// flicking between apps then piles up dozens of them on launchd's utility queue,
// each contending for gNoInjectActionLock against real hide/restore work. That
// showed up as whole-device lag, worst on the Home screen where SpringBoard
// churns spawns.
static dispatch_source_t gNoInjectRestoreTimer = nil;

static void app_hide_cancel_restore_timer(void)
{
	if (!gNoInjectRestoreTimer) return;
	dispatch_source_cancel(gNoInjectRestoreTimer);
	gNoInjectRestoreTimer = nil;
}

static void app_hide_schedule_restore_timeout(void)
{
	// Fire once per hide. Re-arming would keep pushing the timer out while a user
	// flicks between apps, and the point is to lift the hide soon after the window
	// opens.
	pthread_mutex_lock(&gNoInjectLock);
	bool alreadyFired = gNoInjectRestoreFired;
	pthread_mutex_unlock(&gNoInjectLock);
	if (alreadyFired) return;

	// A timer is already armed (a second spawn inside the same window): leave it
	// running so the deadline stays anchored to when the window opened.
	if (gNoInjectRestoreTimer) return;

	// A multiplier of 0 (or anything non-positive) means "never": the user asked
	// for the hide to stay until the app itself exits, so no timer is armed at all.
	if (app_hide_restore_multiplier() <= 0) return;

	int delaySec = app_hide_restore_delay_seconds();
	gNoInjectArmedDelaySec = delaySec;
	gNoInjectRestoreTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0,
		dispatch_get_global_queue(QOS_CLASS_UTILITY, 0));
	dispatch_source_set_timer(gNoInjectRestoreTimer,
		dispatch_time(DISPATCH_TIME_NOW, (uint64_t)delaySec * NSEC_PER_SEC),
		DISPATCH_TIME_FOREVER, 1 * NSEC_PER_SEC);
	dispatch_source_set_event_handler(gNoInjectRestoreTimer, ^{
		// launchd's dispatch workers carry no autorelease pool of their own.
		@autoreleasepool {
			app_hide_restore_after_timeout();
		}
		// One shot: clear the handle so a later hide can arm a fresh timer.
		dispatch_source_cancel(gNoInjectRestoreTimer);
		gNoInjectRestoreTimer = nil;
	});
	dispatch_resume(gNoInjectRestoreTimer);
}

// Reap pids that have already exited, so a crashed no-inject app cannot leave a
// stale entry pinning the hide on. Caller must hold gNoInjectLock.
static void app_hide_reap_dead_pids_locked(void)
{
	size_t i = 0;
	while (i < gNoInjectPidCount) {
		pid_t pid = gNoInjectPids[i];
		if (pid <= 1 || (kill(pid, 0) != 0 && errno == ESRCH)) {
			gNoInjectPids[i] = gNoInjectPids[gNoInjectPidCount - 1];
			gNoInjectPidCount--;
			continue;
		}
		i++;
	}
}

// The restore condition, evaluated entirely under gNoInjectLock: stay hidden if
// and only if at least one tracked no-inject app is still alive.
//
// This is the invariant the old refcount got wrong. Decrementing a counter on
// exit assumed every hide had exactly one matching restore, but two paths could
// restore out from under it (the jb-app resurrection, and the background-launch
// check), so the count could stay above zero forever with nothing running to
// bring it back down. Asking the process table instead cannot drift.
//
// kill(pid, 0) delivers no signal; it only reports whether the pid still exists.
static bool app_hide_should_stay_hidden_locked(void)
{
	// No tracked pids at all means no no-inject app is running right now. The
	// hide window is over regardless of gNoInjectHidePending — that counter only
	// means "the hide started but we don't know the pid yet", and if no pid was
	// ever recorded the app either failed to spawn or already exited. In either
	// case there is nothing left to hide for, so reconcile() must restore.
	if (gNoInjectPidCount == 0) return false;

	// A hide whose pid isn't known yet is still in progress, so the empty set here
	// is not evidence that anything finished.
	if (gNoInjectHidePending > 0) return true;
	for (size_t i = 0; i < gNoInjectPidCount; i++) {
		pid_t pid = gNoInjectPids[i];
		if (pid <= 1) continue;
		if (kill(pid, 0) != 0 && errno == ESRCH) continue;
		return true;
	}
	return false;
}

// Pids of jailbreak apps running "resurrected" (restored while the jailbreak was
// hidden). Killed before the jailbreak is re-hidden so they don't keep writing
// into the real jbroot after /var/jb is removed.
static NSMutableSet *gJailbreakAppPids = nil;
static pthread_mutex_t gJailbreakAppLock = PTHREAD_MUTEX_INITIALIZER;

static void app_hide_kill_jailbreak_apps(void);

// Rebuild /var/jb as a symlink to jbroot, tolerating the case where /var/jb is a
// REAL directory instead of a symlink.
//
// The hide path removes /var/jb, but while it is gone an app (or a system daemon
// such as cfprefsd) can still mkdir("/var/jb") or create a file under it, which
// auto-creates /var/jb as a real directory. The old code did unlink() + symlink():
// unlink() only removes symlinks/files (EISDIR/EPERM on a directory) and symlink()
// fails with EEXIST if the target already exists, so a real /var/jb directory was
// never replaced and left the jailbreak unreachable — every process resolving
// /var/jb/* hit the empty directory instead of the jbroot.
static void app_hide_rebuild_var_jb(const char *jbroot)
{
	struct stat st;
	if (lstat("/var/jb", &st) == 0) {
		if (S_ISLNK(st.st_mode)) {
			// Already a symlink; drop it so the fresh one below is authoritative.
			unlink("/var/jb");
		}
		else if (S_ISDIR(st.st_mode)) {
			// A real directory (written by a 3rd-party app while hidden). Recursively
			// remove it so symlink() can take the name. Contents are just stray cache
			// files, not the real jbroot (that lives under /private/preboot/...).
			app_hide_log(@"rebuild /var/jb: found a REAL directory, removing it (stray app caches)");
			[[NSFileManager defaultManager] removeItemAtPath:@"/var/jb" error:nil];
		}
		else {
			// Regular file or other node; still must go for symlink() to succeed.
			unlink("/var/jb");
		}
	}

	if (symlink(jbroot, "/var/jb") != 0) {
		app_hide_log([NSString stringWithFormat:@"rebuild /var/jb: symlink(%s) FAILED (errno %d)", jbroot, errno]);
	}
}

static int app_hide_run_jbctl(const char *command, const char *arg)
{
	app_hide_log([NSString stringWithFormat:@"jbctl %s %s START", command, arg]);

	// jbctl carries the bindfs-allow entitlement + root; host a local jbserver so
	// it can talk to us, same pattern as ensure_fakelib_mounted().
	systemwide_domain_set_enabled(true);
	mach_port_t serverPort = jbserver_local_start();
	int r = jbctl_earlyboot(serverPort, "internal", command, arg, NULL);
	jbserver_local_stop();
	if (r != 0) {
		app_hide_log([NSString stringWithFormat:@"jbctl %s %s FAILED (errno %d)", command, arg, errno]);
	} else {
		app_hide_log([NSString stringWithFormat:@"jbctl %s %s DONE", command, arg]);
	}
	return r;
}

// Actual (reversible) hide/restore bodies, shared by the no-inject refcount
// path and the "jailbreak app resurrection" path.

// Returns false when fakelib could not be taken down. The caller must not spawn
// the app in that case: the app would then run with fakelib still mounted AND
// /var/jb removed, i.e. half hidden, and the mismatch between the two views of
// /usr/lib is what corrupts libdispatch state in the child.
static bool app_hide_do_hide(void)
{
	// Kill running jailbreak apps first, so they do not keep writing into the
	// real jbroot after /var/jb is removed below.
	app_hide_kill_jailbreak_apps();

	// Unmount fakelib FIRST so the re-entrant jbctl spawn below runs without
	// systemhook injection (same proven pattern as ensure_fakelib_mounted()).
	//
	// The result matters: on iOS 15 this intermittently fails with EBUSY while a
	// process still holds a vnode under /usr/lib. jbctl then spawns against the
	// mounted fakelib, its audit pass cannot move anything, and the hide ends up
	// doing nothing - one of the ways it silently stopped working.
	errno = 0;
	int unmountRet = unmount("/usr/lib", MNT_FORCE);
	if (unmountRet != 0) {
		app_hide_log([NSString stringWithFormat:@"do_hide: unmount(/usr/lib) FAILED (errno %d)", errno]);
		// One retry after a short settle: the usual cause is a just-released vnode
		// reference that has not dropped yet.
		usleep(100 * 1000);
		errno = 0;
		unmountRet = unmount("/usr/lib", MNT_FORCE);
		app_hide_log([NSString stringWithFormat:@"do_hide: unmount retry %@ (errno %d)",
					  unmountRet == 0 ? @"OK" : @"FAILED", errno]);
	}
	bool fakelibGone = (unmountRet == 0);

	// Quarantine the jailbreak files a bare app can still see (the suspicious
	// files under /var/mobile/Library). Pure file-rename, no uicache.
	int auditRet = app_hide_run_jbctl("audit", "hide");
	if (auditRet != 0) {
		app_hide_log([NSString stringWithFormat:@"do_hide: audit hide returned %d, hide may be incomplete", auditRet]);
	}

	// Take sshd down. File hiding leaves the listener alone, and a detector that
	// probes 127.0.0.1 for the openssh port finds it no matter what the
	// filesystem looks like. This is undone in do_restore.
	int sshRet = app_hide_run_jbctl("ssh", "hide");
	if (sshRet != 0) {
		app_hide_log([NSString stringWithFormat:@"do_hide: ssh hide returned %d", sshRet]);
	}

	// Remove the /var/jb symlink last.
	if (unlink("/var/jb") != 0) {
		app_hide_log([NSString stringWithFormat:@"do_hide: unlink(/var/jb) FAILED (errno %d)", errno]);
	}

	return fakelibGone;
}

static void app_hide_do_restore(void)
{
	app_hide_log([NSString stringWithFormat:@"app_hide_do_restore: starting full restore, active=%d suspended=%d pidCount=%zu",
				  gNoInjectActive, gNoInjectSuspended, gNoInjectPidCount]);

	const char *jbroot = gSystemInfo.jailbreakInfo.rootPath;
	if (jbroot && jbroot[0]) {
		// Handles /var/jb being a real directory (stray app caches), not just a
		// missing symlink. unlink+symlink alone left that state unrecoverable.
		app_hide_rebuild_var_jb(jbroot);
	}

	// Order matters, and it is the reverse of app_hide_do_hide() for a reason.
	//
	// audit restore must run BEFORE fakelib mount. Both spawn jbctl, and jbctl
	// dynamically links against /usr/lib — but once fakelib is mounted, /usr/lib
	// is the read-only fakelib image whose dyld is the patched one, so spawning
	// jbctl at that point fails with ENOENT and the quarantined files are never
	// moved back. That is exactly the "hide works, restore silently does nothing"
	// bug: do_hide() unmounts fakelib first so its own audit-hide jbctl spawn
	// works, and do_restore() must keep the same invariant — spawn the audit
	// jbctl while /usr/lib is still the real directory, then mount fakelib last.
	app_hide_run_jbctl("audit", "restore");
	app_hide_run_jbctl("fakelib", "mount");

	// Bring sshd back. Runs last and after the fakelib mount, so the launchctl
	// binary it uses is the real one from the bootstrap, not the fakelib image.
	int sshRet = app_hide_run_jbctl("ssh", "show");
	if (sshRet != 0) {
		app_hide_log([NSString stringWithFormat:@"do_restore: ssh show returned %d", sshRet]);
	}

	app_hide_log(@"app_hide_do_restore: full restore complete");
}

// Undo a jailbreak-level hide left over from a previous userspace.
//
// Distinct from app_hide_do_restore() above: that one undoes a *temporary*
// no-inject hide and must stay cheap and re-runnable while apps come and go.
// This one runs once, at launchd startup, and has to put back the extra pieces
// the permanent hide does that the temporary one never touched:
//
//   - .safe_mode, which makes every process refuse to load tweaks. Without
//     removing it the device looks jailbroken-but-dead, which is what people
//     report as "the jailbreak turned itself back on".
//   - the fakelib mount, which a userspace reboot always tears down and which
//     the startup path therefore unmounts again.
//   - /var/jb, which the hide deleted and nothing on the launchd side recreates.
//
// Only called when the previous session actually ended hidden, so there is no
// risk of it undoing a hide that is still wanted.
void app_hide_recover_hidden_jailbreak(void)
{
	const char *jbroot = gSystemInfo.jailbreakInfo.rootPath;
	if (!jbroot || !jbroot[0]) {
		app_hide_log(@"recover-hidden: no jailbreak root, nothing to do");
		return;
	}

	app_hide_log(@"recover-hidden: previous session ended hidden, restoring jailbreak");

	// Rebuild /var/jb first so the jailbreak is reachable at all. Deliberately
	// unconditional: the old "only if missing" check skipped a /var/jb that existed
	// as a REAL directory (not a symlink), which left the jailbreak unreachable.
	app_hide_rebuild_var_jb(jbroot);

	// audit restore must run BEFORE the fakelib mount, for the same reason as in
	// app_hide_do_restore(): jbctl dynamically links /usr/lib, so it can only be
	// spawned while /usr/lib is still the real directory. Mounting fakelib first
	// would make the audit jbctl fail with ENOENT and strand the quarantined files.
	app_hide_run_jbctl("audit", "restore");

	// .safe_mode has to go before the fakelib mount, and on its own: it is the
	// one piece that is not a jbctl action, and leaving it behind would keep
	// every tweak disabled no matter how healthy the rest of the jailbreak is.
	NSString *safeModePath = [NSString stringWithFormat:@"%s/basebin/.safe_mode", jbroot];
	if ([[NSFileManager defaultManager] fileExistsAtPath:safeModePath]) {
		if ([[NSFileManager defaultManager] removeItemAtPath:safeModePath error:nil]) {
			app_hide_log(@"recover-hidden: removed .safe_mode (tweaks re-enabled)");
		} else {
			app_hide_log(@"recover-hidden: FAILED to remove .safe_mode");
		}
	}

	// fakelib goes last, now that no more jbctl spawns are needed.
	app_hide_run_jbctl("fakelib", "mount");
}

// Record that a no-inject app was spawned. Called right after the bare spawn, so
// by the time this runs the pid exists and the watchdog can verify it. Also closes
// the pending window opened by app_hide_global_hide().
void app_hide_note_pid(pid_t pid)
{
	if (pid <= 0) return;
	pthread_mutex_lock(&gNoInjectLock);
	app_hide_set_insert(pid);
	if (gNoInjectHidePending > 0) gNoInjectHidePending--;
	pthread_mutex_unlock(&gNoInjectLock);
}

// A no-inject app was launched but never got a pid. Close the pending window so
// the watchdog can restore the jailbreak for an app that does not exist.
void app_hide_abort_pending_hide(void)
{
	pthread_mutex_lock(&gNoInjectLock);
	if (gNoInjectHidePending > 0) gNoInjectHidePending--;
	pthread_mutex_unlock(&gNoInjectLock);
}

// Re-evaluate whether the jailbreak should be hidden right now, and restore it
// if not. This is the single place that decides to un-hide, so the exit watcher,
// the watchdog and the background-launch check can never disagree.
//
// Must not be called with gNoInjectLock held.
static void app_hide_reconcile(const char *reason)
{
	pthread_mutex_lock(&gNoInjectLock);
	if (!gNoInjectActive && !gNoInjectSuspended) {
		pthread_mutex_unlock(&gNoInjectLock);
		app_hide_log([NSString stringWithFormat:@"reconcile(%s): not active or suspended, nothing to do", reason]);
		return;
	}
	app_hide_reap_dead_pids_locked();
	if (app_hide_should_stay_hidden_locked()) {
		int tracked = (int)gNoInjectPidCount;
		bool suspended = gNoInjectSuspended;
		pthread_mutex_unlock(&gNoInjectLock);
		app_hide_log([NSString stringWithFormat:@"reconcile(%s): staying hidden, %d no-inject app(s) alive%@", reason, tracked, suspended ? @" (suspended by jailbreak app)" : @""]);
		return;
	}

	// Nothing is left to hide for. The debt from a resurrection is paid off here:
	// this is the one path that can put the jailbreak back into the hidden state
	// the still-open no-inject window needs.
	bool rehide = gNoInjectSuspended;
	gNoInjectActive = rehide;
	gNoInjectSuspended = false;
	gNoInjectPidCount = 0;
	gNoInjectHidePending = 0;
	// The window reopened: arm the delayed restore again for the same reason
	// app_hide_global_hide() does, so the hide is lifted 30s after the re-hide.
	gNoInjectRestoreFired = false;
	pthread_mutex_unlock(&gNoInjectLock);

	// Take the action lock only after releasing gNoInjectLock: gNoInjectLock is a
	// plain leaf lock, and taking it while waiting for a blocking jbctl call in
	// the other order would serialise every spawn behind the hide.
	pthread_mutex_lock(&gNoInjectActionLock);
	if (rehide) {
		app_hide_log([NSString stringWithFormat:@"reconcile(%s): last no-inject app gone, re-hiding for resumed window", reason]);
		app_hide_do_hide();
		// Schedule after do_hide() so the countdown reflects a window that is
		// actually open, rather than one that queued behind another action.
		app_hide_schedule_restore_timeout();
	} else {
		// Fully restoring: do_restore() already puts everything back, so the timer
		// has nothing left to do. Cancel it rather than let it fire later and run a
		// second, redundant restore while the jailbreak is already visible.
		app_hide_cancel_restore_timer();
		app_hide_log([NSString stringWithFormat:@"reconcile(%s): no no-inject app left, restoring jailbreak", reason]);
		app_hide_do_restore();
	}
	pthread_mutex_unlock(&gNoInjectActionLock);
}

// Returns true when fakelib was successfully taken down (or was already gone).
// False means the hide is only half applied, and the caller must not spawn the
// app: it would run with fakelib mounted while /var/jb is gone, and that mismatch
// between the two views of /usr/lib corrupts libdispatch state in the child
// (observed as a user-space spinlock timeout panic in the hidden app).
bool app_hide_global_hide(void)
{
	pthread_mutex_lock(&gNoInjectLock);
	// "Needs the jailbreak hidden" is active OR suspended: while a jailbreak app is
	// forcing it visible, a newly launched no-inject app still needs its own hide,
	// and treating the suspended state as "already hidden" would bare-spawn it
	// straight into a visible jailbreak.
	bool wasHidden = gNoInjectActive;
	gNoInjectActive = true;
	gNoInjectSuspended = false;
	// A genuinely new hide starts a new window, so the delayed restore has to
	// be armed again. Doing this here (rather than only when !wasHidden) also
	// covers entering from the suspended state, where wasHidden is false anyway.
	gNoInjectRestoreFired = false;
	// Hide before spawning (the app must not see /var/jb), so until its pid is
	// recorded the set is legitimately empty. Mark that so the watchdog waits.
	//
	// Note: entering here while suspended (the jailbreak was resurrected and is
	// therefore currently visible) falls through to do_hide() below, which is
	// exactly what that case needs.
	if (!wasHidden) gNoInjectHidePending++;
	pthread_mutex_unlock(&gNoInjectLock);

	// A new hide is new work: let the watchdog try an idle /var/jb repair again if
	// this hide cycle leaves it missing.
	gIdleRestoreAttempted = false;

	// Arm the timer before doing the hide: do_hide() is the expensive step, and
	// scheduling first means the countdown starts when the window actually opens.
	app_hide_schedule_restore_timeout();

	if (wasHidden) return true;

	pthread_mutex_lock(&gNoInjectActionLock);
	bool ok = app_hide_do_hide();
	pthread_mutex_unlock(&gNoInjectActionLock);
	return ok;
}

void app_hide_global_restore(void)
{
	// Restore once the LAST hidden app is gone. The decision is delegated to the
	// same reconcile path the watchdog uses, so an external restore request and a
	// spontaneous one can't double-decrement or skip.
	app_hide_reconcile("restore");
}

bool app_hide_is_currently_hidden(void)
{
	pthread_mutex_lock(&gNoInjectLock);
	bool hidden = gNoInjectActive;
	pthread_mutex_unlock(&gNoInjectLock);
	return hidden;
}

bool app_hide_has_pending_no_inject_state(void)
{
	pthread_mutex_lock(&gNoInjectLock);
	bool pending = gNoInjectSuspended || gNoInjectHidePending > 0;
	pthread_mutex_unlock(&gNoInjectLock);
	return pending;
}

// App extensions of a hidden app (High/Max) must not run at all. The system
// starts them in their own process, normally while the parent app is in the
// background, and at that point no hide is active — so the extension would see
// a fully visible jailbreak while still carrying the app's identity. Returning
// EPERM from the spawn hook makes the system act as if the extension does not
// exist, which is strictly better than letting it run and report.
//
// Detection is path-shape only (no plist parsing beyond the parent app's
// Info.plist, which the shared rule reader already does), so the normal spawn
// path pays just a couple of strstr calls.
bool app_hide_should_refuse_extension_launch(const char *path)
{
	if (!path) return false;

	// Only extensions are refused, never the app itself. Cover the three
	// directory shapes iOS uses: .appex bundles, PlugIns inside a bundle, and
	// the Extensions directory some system apps keep.
	if (!strstr(path, ".appex/") && !strstr(path, "/PlugIns/") && !strstr(path, "/Extensions/")) {
		return false;
	}

	// Resolve the owning .app and read its bundle id, then apply the same rule
	// table the rest of launchd uses. Extensions live inside their parent
	// bundle, so everything before ".app/" is the app root.
	__block bool refuse = false;
	@autoreleasepool {
		NSString *nsPath = [NSString stringWithUTF8String:path];
		NSRange appRange = [nsPath rangeOfString:@".app/"];
		if (appRange.location != NSNotFound) {
			NSString *appPath = [nsPath substringToIndex:appRange.location + 4];
			NSString *infoPlistPath = [appPath stringByAppendingPathComponent:@"Info.plist"];
			NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:infoPlistPath];
			NSString *bundleID = info[@"CFBundleIdentifier"];
			if (bundleID) {
				NSDictionary *rules = [NSDictionary dictionaryWithContentsOfFile:@APP_HIDE_RULES_PATH];
				NSDictionary *appRule = rules[bundleID];
				// High (HideEnvironment) and Max (HideNoInject) both mean the user
				// asked for this app to be hidden; Low (BlockInjection only) does
				// not, because the app is not hidden from itself and its
				// extensions are expected to keep working.
				if (appRule && ([appRule[@"HideNoInject"] boolValue] ||
				                [appRule[@"HideEnvironment"] boolValue])) {
					refuse = true;
				}
			}
		}
	}
	return refuse;
}
bool app_hide_is_jailbreak_app(const char *path)
{
	// A "jailbreak app" is an app bundle (contains ".app/") installed inside
	// the jailbreak root itself (Sileo, Filza, Terminal, ...). It may be
	// launched via the /var/jb/ symlink OR via the fully-resolved preboot path,
	// so accept both. Requiring ".app/" also excludes jailbreak binaries like
	// jbctl (spawned re-entrantly during hide/restore) from a false resurrect.
	if (!path) return false;
	if (!strstr(path, ".app/")) return false;
	if (strncmp(path, "/var/jb/", 8) == 0) return true;
	const char *jbroot = gSystemInfo.jailbreakInfo.rootPath;
	if (jbroot && jbroot[0]) {
		size_t len = strlen(jbroot);
		if (len > 0 && strncmp(path, jbroot, len) == 0) return true;
	}
	return false;
}

// Read an app bundle's CFBundleIdentifier from its launch path (.../X.app/X).
static NSString *app_hide_bundle_id(const char *path)
{
	if (!path) return nil;
	NSString *result = nil;
	@autoreleasepool {
		NSString *p = [NSString stringWithUTF8String:path];
		NSRange r = [p rangeOfString:@".app/"];
		if (r.location != NSNotFound) {
			NSString *appPath = [p substringToIndex:r.location + 4];
			NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:
			                      [appPath stringByAppendingPathComponent:@"Info.plist"]];
			id bundleID = info[@"CFBundleIdentifier"];
			if ([bundleID isKindOfClass:[NSString class]]) result = [bundleID copy];
		}
	}
	return result;
}

// The Settings app (Preferences.app, stock path /Applications/Preferences.app)
// is effectively a jailbreak app: it is where every tweak's settings bundle is
// listed from (/var/jb/Library/PreferenceBundles + PreferencePanes). While the
// jailbreak is globally hidden it shows NO tweak settings at all, so it has to
// resurrect the jailbreak exactly like Sileo does.
bool app_hide_is_settings_app(const char *path)
{
	if (!path) return false;
	if (!strstr(path, ".app/")) return false;
	// Path-based fallback, in case Info.plist can't be read.
	if (strstr(path, "/Applications/Preferences.app/") != NULL) return true;
	static NSString *settingsBundleID = @"com.apple.Preferences";
	return [app_hide_bundle_id(path) isEqualToString:settingsBundleID];
}

void app_hide_resurrect_for_jb_app(void)
{
	// "Jailbreak app resurrection": a jailbreak app was spawned while the
	// jailbreak was hidden (a no-inject app is running). Restore the jailbreak
	// so the jailbreak app can run.
	//
	// The still-running no-inject apps stay tracked. That matters: if we dropped
	// them here, then when they exited the watchdog would see an empty set and
	// "restore" a jailbreak that was already visible (a harmless extra unmount
	// race), but if we kept a stale count instead, the next restore request would
	// decrement a counter nothing else would ever bring back to zero and the
	// jailbreak would stay hidden forever with no way out. Keeping the pids means
	// one exit re-hides nothing by itself, and the resurrection is the only thing
	// that un-hides until the apps are gone.
	pthread_mutex_lock(&gNoInjectLock);
	bool wasHidden = gNoInjectActive;
	if (wasHidden) {
		// Suspend, don't cancel: we still owe the running no-inject apps their
		// hide. Clearing gNoInjectActive instead made reconcile() return early on
		// their next exit, so the jailbreak was never hidden again for the rest of
		// the session — "hiding mysteriously turned off".
		//
		// The active flag is cleared here rather than under the action lock: it is
		// what tells a concurrent reconcile() that the restore is this thread's job,
		// and clearing it first makes a racing reconcile() bail out instead of
		// queueing a second do_restore() behind ours. Same ordering rule as
		// reconcile() itself — gNoInjectLock is always released before the action
		// lock is taken, so the two can never form a deadlock cycle.
		gNoInjectSuspended = true;
		gNoInjectActive = false;
		gNoInjectHidePending = 0;
	}
	pthread_mutex_unlock(&gNoInjectLock);
	if (!wasHidden) return;
	app_hide_log(@"resurrect: jailbreak app spawned while hidden, restoring jailbreak");

	pthread_mutex_lock(&gNoInjectActionLock);
	// do_restore() below puts every quarantined file back, so the delayed file
	// restore has nothing left to do. Cancel it and record that the files are
	// already home, otherwise it would fire during the visible window and run a
	// second full audit pass for no reason. reconcile() re-arms it from scratch if
	// the window reopens when the last no-inject app exits.
	app_hide_cancel_restore_timer();
	pthread_mutex_lock(&gNoInjectLock);
	gNoInjectRestoreFired = true;
	pthread_mutex_unlock(&gNoInjectLock);

	app_hide_do_restore();
	pthread_mutex_unlock(&gNoInjectActionLock);
}

void app_hide_track_jailbreak_app(pid_t pid)
{
	if (pid <= 0) return;
	pthread_mutex_lock(&gJailbreakAppLock);
	if (!gJailbreakAppPids) gJailbreakAppPids = [NSMutableSet set];
	[gJailbreakAppPids addObject:@(pid)];
	pthread_mutex_unlock(&gJailbreakAppLock);
}

// Kill the "resurrected" apps by scanning the process table, so this does not
// depend on transient pid bookkeeping (pids get reused, and the tracked list is
// cleared on every re-hide, which used to leave a still-running app behind).
//
// Two things must die before /var/jb disappears:
//   1. jailbreak apps (Sileo, Filza, ...): they keep writing into the real
//      jbroot once /var/jb is gone, which is a real corruption risk;
//   2. Settings.app: it caches the (empty) tweak list it read while the jailbreak
//      was hidden, so without a kill it would come back with no tweak settings.
//
// Matching is by real executable path via proc_pidpath(): jailbreak apps live
// under <jbroot>/Applications/*.app, Settings at /Applications/Preferences.app.
// Helper processes (PreferencesAgent, ...) live inside a .app but are not the app
// executable itself — however killing them with the app is harmless and matches
// what the user asked for, so anything whose path is inside a matching .app goes.
static BOOL app_hide_path_is_resurrected_app(const char *path)
{
	if (!path) return NO;
	if (app_hide_is_settings_app(path)) return YES;
	if (!strstr(path, ".app/")) return NO;

	// Any app running from the jailbreak root's Applications folder.
	const char *jbroot = gSystemInfo.jailbreakInfo.rootPath;
	if (jbroot && jbroot[0]) {
		size_t len = strlen(jbroot);
		if (len > 0 && strncmp(path, jbroot, len) == 0 && strstr(path, "/Applications/")) {
			return YES;
		}
	}
	if (strncmp(path, "/var/jb/", 8) == 0 && strstr(path, "/Applications/")) {
		return YES;
	}
	return NO;
}

static void app_hide_kill_resurrected_apps(void)
{
	int byteCount = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
	if (byteCount <= 0) return;

	pid_t *pids = malloc((size_t)byteCount);
	if (!pids) return;
	byteCount = proc_listpids(PROC_ALL_PIDS, 0, pids, byteCount);
	if (byteCount <= 0) {
		free(pids);
		return;
	}

	int n = byteCount / (int)sizeof(pid_t);
	for (int i = 0; i < n; i++) {
		pid_t pid = pids[i];
		if (pid <= 1) continue; // never touch launchd

		char path[4 * MAXPATHLEN] = {0};
		if (proc_pidpath(pid, path, sizeof(path)) <= 0) continue;
		if (!app_hide_path_is_resurrected_app(path)) continue;

		if (kill(pid, SIGKILL) == 0) {
			app_hide_log([NSString stringWithFormat:@"kill resurrected app pid %d (%s)", pid, path]);
		}
	}
	free(pids);
}

static void app_hide_kill_jailbreak_apps(void)
{
	app_hide_kill_resurrected_apps();

	pthread_mutex_lock(&gJailbreakAppLock);
	NSArray *pids = [gJailbreakAppPids allObjects];
	[gJailbreakAppPids removeAllObjects];
	pthread_mutex_unlock(&gJailbreakAppLock);
	for (NSNumber *pidNum in pids) {
		pid_t pid = pidNum.intValue;
		if (pid > 0 && kill(pid, SIGKILL) == 0) {
			app_hide_log([NSString stringWithFormat:@"kill jailbreak app pid %d", pid]);
		}
	}
}

// Query a pid's app state (proc_pidinfo flavor 22 = PROC_PIDT_APPSTATE), a
// direct foreground/background signal that does NOT need the task port (unlike
// task_policy_get, which needs task_for_pid and is denied from launchd).
// Returns the raw app state, or -1 if it can't be queried.
static int app_hide_get_app_state(pid_t pid)
{
	// struct proc_pidappstateinfo is just { uint32_t app_state; }.
	uint32_t app_state = 0;
	if (proc_pidinfo(pid, 22 /* PROC_PIDT_APPSTATE */, 0, &app_state, sizeof(app_state)) != sizeof(app_state)) {
		return -1;
	}
	return (int)app_state;
}

// Watchdog: periodically re-derive the hide state from the set of live no-inject
// apps.
//
// This replaces a one-shot 500 ms post-spawn check that read PROC_PIDT_APPSTATE
// exactly once and restored on anything other than PROC_APPSTATE_ACTIVE. That was
// unreliable in both directions: a normal foreground app legitimately reports
// "inactive"/"nonui" while it is still launching, so a good launch could be torn
// down mid-startup, and a genuinely background app that happened to report ACTIVE
// at that instant was never corrected. Re-asking "is anything tracked still alive"
// cannot misfire that way, and it also repairs a hide that was stranded by a
// missed exit event or a crashed app.
static void app_hide_start_watchdog(void)
{
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0,
			dispatch_get_global_queue(QOS_CLASS_UTILITY, 0));
		// 5s. This was 2s in an attempt to shorten the window in which a *missed*
		// exit event leaves the jailbreak hidden, but that shortened a symptom at
		// the cost of the worst possible place to spend CPU: this runs inside
		// launchd (pid 1), and the check below can invoke a full audit restore —
		// which walks and moves every quarantined file — so a tighter interval
		// multiplies straight onto device-wide latency. A missed event is
		// recoverable; a launchd that spends its time in a blocking jbctl call
		// while userspace waits on it is not.
		dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC),
			5 * NSEC_PER_SEC, 1 * NSEC_PER_SEC);
		dispatch_source_set_event_handler(timer, ^{
			// launchd's GCD worker threads do not maintain a wrapping autorelease
			// pool for their blocks, and this handler runs forever on a 5s timer
			// while creating NSStrings for the log. Without this pool the temporary
			// objects accumulate unboundedly and the process eventually faults inside
			// libobjc — which is exactly where the observed launchd panics died.
			@autoreleasepool {
			// Two independent checks, because a hide can go wrong in two ways:

			// 1. We believe we are hidden but nothing needs us to be. This is the
			//    stranded case: a missed exit event, or a restore that was skipped
			//    because bookkeeping disagreed with reality. Left alone it hides
			//    /var/jb indefinitely, which is exactly "tweaks disappeared".
			//
			//    Also covers the suspended case: reconcile() knows about that state
			//    and re-hides when the last no-inject app is gone. It is deliberately
			//    NOT gated on is_currently_hidden() alone — that flag is false while a
			//    jailbreak app holds the jailbreak visible, and skipping the tick then
			//    would strand the state forever.
			if (app_hide_is_currently_hidden() || app_hide_has_pending_no_inject_state()) {
				app_hide_reconcile("watchdog");
				return;
			}

			// 2. We believe we are visible but the files say otherwise: /var/jb
			//    is gone while no no-inject app is running. Only the watchdog can
			//    notice this, because our own flag was already cleared by whatever
			//    restored it — including a restore that ran before it finished.
			//    Re-running the restore is safe: it is idempotent, and the audit
			//    restore skips any file that is already back in place.
			//
			//    Requires a known jbroot: on a device that was never bootstrapped
			//    (or before the jailbreak is applied) /var/jb is legitimately
			//    absent, and acting on that would spawn jbctl every 5s forever
			//    doing nothing.
			//
			//    The latch matters just as much. This is the only branch that calls
			//    do_restore() with no no-inject app asking for it, so if /var/jb is
			//    still absent after a restore genuinely ran, the cause is outside
			//    our control and retrying only burns launchd on a blocking call
			//    that cannot succeed. Attempt once per hide cycle; the next
			//    app_hide_global_hide() re-arms it, since that is new work.
			const char *jbroot = gSystemInfo.jailbreakInfo.rootPath;
			if (!gIdleRestoreAttempted && jbroot && jbroot[0] && access("/var/jb", F_OK) != 0) {
				gIdleRestoreAttempted = true;
				app_hide_log(@"watchdog: /var/jb missing while not hidden, re-restoring");
				pthread_mutex_lock(&gNoInjectActionLock);
				// Same reasoning as the resurrect path: this restores every
				// quarantined file, so a pending delayed restore is now redundant.
				app_hide_cancel_restore_timer();
				pthread_mutex_lock(&gNoInjectLock);
				gNoInjectRestoreFired = true;
				pthread_mutex_unlock(&gNoInjectLock);

				app_hide_do_restore();
				pthread_mutex_unlock(&gNoInjectActionLock);
			}
			}
		});
		dispatch_resume(timer);
	});
}

// Runtime snapshot of what an anti-tamper check observes in the app: exception
// ports (queried with EXC_MASK_ALL, which is what those checks use) and the
// POSIX signal dispositions. Logged once the app has finished launching, since
// a snapshot taken right after spawn reflects pre-exec state and tells us nothing.
void app_hide_check_role_after_spawn(pid_t pid)
{
	if (pid <= 0) return;
	// Ensure the watchdog exists as soon as the first no-inject app is launched.
	app_hide_start_watchdog();

	// Give the system a moment to assign the app state, then log it for diagnosis.
	// The decision to restore is deliberately NOT made here: a single early
	// sample cannot distinguish "still launching" from "background launch", and
	// guessing wrong is what left the jailbreak stuck hidden. The watchdog owns
	// that decision, using liveness instead of a racy one-shot state read.
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 500 * NSEC_PER_MSEC),
		dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
			@autoreleasepool {
				int appState = app_hide_get_app_state(pid);
				app_hide_log([NSString stringWithFormat:@"appstate_check: pid %d app_state=%d (advisory)", pid, appState]);
			}
		});
}

void app_hide_watch_exit(pid_t pid)
{
	if (pid <= 0) return;

	// Make sure the watchdog is running whenever an app is tracked.
	app_hide_start_watchdog();

	dispatch_source_t source = dispatch_source_create(DISPATCH_SOURCE_TYPE_PROC, (uintptr_t)pid, DISPATCH_PROC_EXIT,
		dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_LOW, 0));
	dispatch_source_set_event_handler(source, ^{
		// Same reason as the watchdog handler: launchd's dispatch workers do not
		// wrap their blocks in an autorelease pool.
		@autoreleasepool {
		app_hide_log([NSString stringWithFormat:@"watch_exit: pid %d exited", pid]);
		app_hide_remove_pid(pid);
		// Drop the pid from the tracked set, then re-derive the hide state. If it
		// was the last live no-inject app this restores; if others are still
		// running, the jailbreak stays hidden and nothing else happens.
		pthread_mutex_lock(&gNoInjectLock);
		app_hide_set_remove(pid);
		pthread_mutex_unlock(&gNoInjectLock);
		app_hide_reconcile("exit");
		}
		dispatch_source_cancel(source);
	});
	dispatch_resume(source);
}
