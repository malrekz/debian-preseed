/* Fixed, private Help state capability; uses the existing native descriptor
 * tree admission and flock implementation, never pathname-based file writes.
 * A hostile process with the same uid is not a security isolation boundary.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "private_state.h"
#include "safe_fs.h"
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <pwd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define LIMIT (64u * 1024u)
#define STATE_DIR ".local/state/labwc-help"
#define SUFFIX "/" STATE_DIR
enum { COMMITTED, UNCHANGED, BUSY, PRECOMMIT, CONFLICT, REJECTED, UNKNOWN };
struct help_store {
    int dir;
    uid_t uid;
    char *path;
    bool observed, present;
    struct stat identity;
};

static bool same(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
        a->st_mode == b->st_mode && a->st_uid == b->st_uid &&
        a->st_gid == b->st_gid && a->st_nlink == b->st_nlink &&
        a->st_size == b->st_size && a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
        a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
        a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
        a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}
static bool private_file(const struct stat *s, uid_t uid) {
    return S_ISREG(s->st_mode) && s->st_uid == uid && s->st_nlink == 1 &&
        (s->st_mode & 07777) == 0600;
}
static bool private_dir(const struct stat *s, uid_t uid) {
    return S_ISDIR(s->st_mode) && s->st_uid == uid &&
        (s->st_mode & 07777) == 0700;
}
static bool root_current(HelpStore *s) {
    int fd = ap_tree_open(s->path, (uint32_t)s->uid, 1);
    if (fd < 0) return false;
    struct stat a, b;
    bool ok = fstat(fd, &a) == 0 && fstat(s->dir, &b) == 0 &&
        private_dir(&a, s->uid) && private_dir(&b, s->uid) &&
        a.st_dev == b.st_dev && a.st_ino == b.st_ino;
    close(fd);
    return ok;
}
int help_state_open(const char *home, HelpStore **out) {
    if (!out) return 3;
    *out = NULL;
    uid_t uid = getuid();
    if (!uid || uid != geteuid() || !home || home[0] != '/') return 3;
    /* Managed admission owns HOME; verify the account binding before using it. */
    struct passwd entry, *account = NULL;
    char account_buffer[16384];
    if (getpwuid_r(uid, &entry, account_buffer, sizeof account_buffer, &account) != 0 ||
        account != &entry || !entry.pw_dir || strcmp(entry.pw_dir, home)) return 3;
    size_t len = strnlen(home, 4097);
    if (len <= 1 || len > 4096 - sizeof SUFFIX || home[len-1] == '/') return 3;
    int anchor = ap_tree_open(home, (uint32_t)uid, 0);
    if (anchor < 0) return 3;
    int rc = ap_tree_mkdir(anchor, (uint32_t)uid, STATE_DIR);
    close(anchor);
    if (rc) return 3;
    HelpStore *s = calloc(1, sizeof *s);
    if (!s) return 3;
    s->dir = -1;
    s->uid = uid;
    if (len > SIZE_MAX - sizeof SUFFIX) goto fail;
    s->path = malloc(len + sizeof SUFFIX);
    if (!s->path) goto fail;
    memcpy(s->path, home, len);
    memcpy(s->path + len, SUFFIX, sizeof SUFFIX);
    s->dir = ap_tree_open(s->path, (uint32_t)uid, 1);
    if (s->dir < 0 || !root_current(s)) goto fail;
    *out = s;
    return 0;
fail:
    help_state_close(s);
    return 3;
}
void help_state_close(HelpStore *s) {
    if (!s) return;
    if (s->dir >= 0) close(s->dir);
    free(s->path);
    free(s);
}
void help_state_free(void *p) { free(p); }

static int acquire(HelpStore *s, int *parent) {
    if (!root_current(s)) return AP_FS_CONFLICT;
    int lock = ap_tree_lock(s->dir, (uint32_t)s->uid, "state.lock", parent);
    if (lock < 0) return lock;
    struct stat info;
    if (fstat(lock, &info) < 0 || !private_file(&info, s->uid)) {
        close(lock); close(*parent); *parent = -1;
        return -EPERM;
    }
    return lock;
}
static bool lock_current(HelpStore *s, int parent, int lock) {
    struct stat info;
    return root_current(s) && fstat(lock, &info) == 0 &&
        private_file(&info, s->uid) &&
        ap_tree_lock_verify_for(s->dir, parent, lock, (uint32_t)s->uid, "state.lock") == 0;
}
/* Reuse the shared descriptor read, retaining Help's exact inode identity. */
static int read_current(HelpStore *s, char **data, size_t *length, struct stat *id) {
    return ap_read_observed(s->dir, (uint32_t)s->uid, "state.json", LIMIT, 0600,
                            data, length, id);
}
int help_state_read(HelpStore *s, char **data, size_t *length) {
    if (!s || !data || !length) return 3;
    *data = NULL; *length = 0; s->observed = false;
    int parent = -1, lock = acquire(s, &parent);
    if (lock < 0) return lock == AP_FS_BUSY ? 2 : 3;
    struct stat id = {0};
    int rc = read_current(s, data, length, &id);
    if ((rc == 0 || rc == 1) && lock_current(s, parent, lock)) {
        s->observed = true; s->present = rc == 0; s->identity = id;
    } else {
        free(*data); *data = NULL; *length = 0; rc = 3;
    }
    close(lock); close(parent);
    return rc;
}
struct state_guard { HelpStore *store; int parent, lock; };
static int check_state_guard(void *context) {
    struct state_guard *guard = context;
    return lock_current(guard->store, guard->parent, guard->lock) ? 0 : AP_FS_CONFLICT;
}
int help_state_commit(HelpStore *s, const char *expected, size_t expected_len,
                      const char *candidate, size_t candidate_len) {
    if (!s || !s->observed || expected_len > LIMIT || !candidate_len ||
        candidate_len > LIMIT || !candidate || (expected_len && !expected))
        return REJECTED;
    int parent = -1, lock = acquire(s, &parent);
    if (lock < 0) {
        if (lock == AP_FS_BUSY) return BUSY;
        s->observed = false;
        return lock == AP_FS_CONFLICT ? CONFLICT : REJECTED;
    }
    int outcome = CONFLICT;
    char *actual = NULL;
    size_t length = 0;
    struct stat current, committed;
    int rc = read_current(s, &actual, &length, &current);
    if (rc < 0 || (rc == 0) != s->present || (s->present &&
        (!same(&s->identity, &current) || length != expected_len ||
         (length && memcmp(actual, expected, length)))) ||
        (!s->present && expected_len) || !lock_current(s, parent, lock)) goto done;
    if (s->present && length == candidate_len && !memcmp(actual, candidate, length)) {
        outcome = UNCHANGED; goto done;
    }
    struct state_guard guard = {s, parent, lock};
    rc = ap_replace_observed(s->dir, (uint32_t)s->uid, "state.json", s->present,
                             &s->identity, candidate, candidate_len, 0600, 0,
                             AP_TEMP_STATE, check_state_guard, &guard, &committed);
    if (rc == 0) {
        s->identity = committed;
        s->present = true;
        outcome = COMMITTED;
    } else if (rc == AP_FS_CONFLICT) outcome = CONFLICT;
    else if (rc == AP_FS_UNCERTAIN) outcome = UNKNOWN;
    else outcome = PRECOMMIT;
done:
    free(actual);
    if (outcome == UNKNOWN || outcome == CONFLICT || outcome == REJECTED)
        s->observed = false;
    close(lock); close(parent);
    return outcome;
}
