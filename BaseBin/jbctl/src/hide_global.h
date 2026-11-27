#ifndef HIDE_GLOBAL_H
#define HIDE_GLOBAL_H

// RootHide-style global hiding helpers used by the "Hide for App" no-injection
// mode (and reusable by the app-side global HideJailbreak). These run as root
// inside jbctl and modify the on-disk state that a bare-spawned (uninjected)
// app would otherwise still see: jailbreak apps' URL schemes and jailbreak
// files under /var/mobile/Library.

int hide_global_urlschemes_hide(void);
int hide_global_urlschemes_show(void);
int hide_global_audit_hide(void);
int hide_global_audit_restore(void);
// Drain a quarantine left behind by a hide that never got restored (reboot or
// logout while hidden). Safe to call when there is nothing pending.
int hide_global_audit_recover(void);

// Bind-mount an empty directory over `path`, so the path still resolves and
// stat() succeeds while readdir() returns nothing. Reversible with
// hide_global_unblock_path(). Returns 0 on success.
int hide_global_block_path(const char *path);
int hide_global_unblock_path(const char *path);
// Unmount every path masked in this session. Safe with nothing masked.
void hide_global_unblock_all(void);

// Stop the jailbreak's sshd for the duration of a hide, then bring it back on
// restore. sshd is a launchd job with KeepAlive, so it has to be booted out
// rather than killed. Both are safe to call when sshd is not installed.
int hide_global_ssh_hide(void);
int hide_global_ssh_show(void);
// 0 when the sshd launchd job currently exists, non-zero otherwise.
int hide_global_ssh_is_running(void);

#endif // HIDE_GLOBAL_H
