/* Account-owned descriptor-relative registry and projection primitives.
 * Filesystem operations never run as root or accept another account UID.
 * The Nim transaction holds one cooperating writer lock; atomic replacement
 * checks the exact displaced object and never silently replaces foreign data. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/openat2.h>
#include <linux/fs.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define WA_LIMIT (160U * 1024U)
#define WA_BLOB_LIMIT (256U * 1024U)
#define WA_MISSING (-2)
#define WA_BUSY (-3)

static int user_ok(uint32_t uid) {
    return uid && uid == getuid() && uid == geteuid();
}
static int leaf_ok(const char *name) {
    if (!name || !*name || strlen(name) > NAME_MAX || !strcmp(name, ".") ||
        !strcmp(name, "..")) return 0;
    for (const unsigned char *p = (const unsigned char *)name; *p; ++p)
        if (*p == '/' || *p < 32 || *p == 127) return 0;
    return 1;
}
static int open_below(int parent, const char *path, uint64_t flags, uint64_t mode, int xdev) {
    struct open_how how = { .flags = flags, .mode = mode,
        .resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS |
                   (xdev ? RESOLVE_NO_XDEV : 0) };
    return (int)syscall(SYS_openat2, parent, path, &how, sizeof how);
}
static int same_inode(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}
static int same_state(const struct stat *a, const struct stat *b) {
    return same_inode(a,b) && a->st_size == b->st_size &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
           a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
           a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}
static int directory_ok(int fd, uint32_t uid, int private_mode) {
    struct stat s;
    return !fstat(fd, &s) && S_ISDIR(s.st_mode) && s.st_uid == uid &&
           !(s.st_mode & 0022) && (!private_mode || (s.st_mode & 07777) == 0700);
}
int webapp_home(const char *home, uint32_t uid) {
    if (!user_ok(uid) || !home || home[0] != '/' || !home[1]) return -1;
    int root = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (root < 0) return -1;
    /* The account home may itself be a mounted filesystem; registry children
     * may not silently cross to another mount. NSS admission is in account.nim. */
    const char *part = home + 1;
    int fd = root;
    while (*part) {
        struct stat parent;
        if (fstat(fd, &parent) || !S_ISDIR(parent.st_mode) ||
            (parent.st_uid != 0 && parent.st_uid != uid) || (parent.st_mode & 0022)) {
            close(fd); return -1;
        }
        const char *slash = strchr(part, '/');
        size_t n = slash ? (size_t)(slash - part) : strlen(part);
        if (!n || n > NAME_MAX) { close(fd); return -1; }
        char name[NAME_MAX + 1];
        memcpy(name, part, n); name[n] = 0;
        if (!leaf_ok(name)) { close(fd); return -1; }
        uint64_t flags = ((slash && slash[1]) ? (uint64_t)O_PATH : (uint64_t)O_RDONLY) |
                         O_DIRECTORY | O_CLOEXEC;
        int next = open_below(fd, name, flags, 0, 0);
        int error = errno;
        close(fd);
        if (next < 0) return error == ENOENT ? WA_MISSING : -1;
        fd = next;
        part += n + (slash != NULL);
    }
    if (!directory_ok(fd, uid, 0)) { close(fd); return -1; }
    return fd;
}
int webapp_runtime_root(const char *path, uint32_t uid) {
    int fd = webapp_home(path, uid);
    if (fd < 0) return fd;
    if (!directory_ok(fd, uid, 1)) { close(fd); return -1; }
    return fd;
}
int webapp_same_directory(int a, int b, uint32_t uid) {
    struct stat s, t;
    return user_ok(uid) && directory_ok(a, uid, 0) && directory_ok(b, uid, 0) &&
        !fstat(a, &s) && !fstat(b, &t) && same_inode(&s, &t);
}
int webapp_dir(int parent, const char *leaf, uint32_t uid, int create, int private_mode) {
    if (!user_ok(uid) || !leaf_ok(leaf) || !directory_ok(parent, uid, 0)) return -1;
    int fd = open_below(parent, leaf, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, 1);
    if (fd < 0 && errno == ENOENT && create) {
        if (mkdirat(parent, leaf, 0700) && errno != EEXIST) return -1;
        if (fsync(parent)) return -1;
        fd = open_below(parent, leaf, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, 1);
    }
    if (fd < 0) return errno == ENOENT ? WA_MISSING : -1;
    struct stat opened, current;
    if (!directory_ok(fd, uid, private_mode) || fstat(fd, &opened) ||
        fstatat(parent, leaf, &current, AT_SYMLINK_NOFOLLOW) ||
        !same_inode(&opened, &current)) { close(fd); return -1; }
    return fd;
}
static int read_owned(int parent, const char *leaf, uint32_t uid, int mode,
                      char *buffer, size_t cap, struct stat *identity) {
    if (!leaf_ok(leaf) || !cap || cap > WA_LIMIT + 1U) return -1;
    int fd = open_below(parent, leaf, O_RDONLY | O_NONBLOCK | O_CLOEXEC, 0, 1);
    if (fd < 0) return errno == ENOENT ? WA_MISSING : -1;
    struct stat before, after, current;
    int result = -1;
    size_t used = 0;
    if (fstat(fd, &before) || !S_ISREG(before.st_mode) || before.st_uid != uid ||
        before.st_nlink != 1 || (before.st_mode & 07777) != (mode_t)mode ||
        before.st_size <= 0 || (uint64_t)before.st_size >= cap) goto done;
    while (used < cap) {
        ssize_t n = read(fd, buffer + used, cap - used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) goto done;
        if (!n) break;
        used += (size_t)n;
    }
    if (used != (size_t)before.st_size || fstat(fd, &after) ||
        fstatat(parent, leaf, &current, AT_SYMLINK_NOFOLLOW) ||
        !same_state(&before, &after) || !same_state(&after, &current)) goto done;
    if (identity) *identity = after;
    result = (int)used;
done:
    close(fd);
    return result;
}
int webapp_read(int parent, const char *leaf, uint32_t uid, int mode,
                char *buffer, size_t cap) {
    if (!user_ok(uid) || !directory_ok(parent, uid, 0)) return -1;
    return read_owned(parent, leaf, uid, mode, buffer, cap, NULL);
}
int webapp_stat_leaf(int parent, const char *leaf, uint32_t uid, int mode,
                     uint64_t meta[5]) {
    if (!user_ok(uid) || !directory_ok(parent, uid, 0) || !leaf_ok(leaf) || !meta)
        return -1;
    struct stat st;
    if (fstatat(parent, leaf, &st, AT_SYMLINK_NOFOLLOW) != 0)
        return errno == ENOENT ? WA_MISSING : -1;
    if (!S_ISREG(st.st_mode) || st.st_uid != uid || st.st_nlink != 1 ||
        (st.st_mode & 07777) != (mode_t)mode || st.st_size < 0)
        return -1;
    meta[0] = (uint64_t)st.st_dev;
    meta[1] = (uint64_t)st.st_ino;
    meta[2] = (uint64_t)st.st_mtim.tv_sec;
    meta[3] = (uint64_t)st.st_mtim.tv_nsec;
    meta[4] = (uint64_t)st.st_size;
    return 0;
}
int webapp_heal_projection_mode(int parent, const char *leaf, uint32_t uid) {
    /* Strictly-scoped 0600 -> 0644 self-healing ONLY for owned, single-link,
     * non-symlink local.webapp.* desktop/icon projection files. Never weakens
     * checks on foreign UIDs, symlinks, hardlinks, or group/world-writable modes. */
    if (!user_ok(uid) || !directory_ok(parent, uid, 0) || !leaf_ok(leaf)) return -1;
    if (strncmp(leaf, "local.webapp.", 13) != 0) return -1;
    size_t n = strlen(leaf);
    int valid_ext = (n > 21 && strcmp(leaf + n - 8, ".desktop") == 0) ||
                    (n > 17 && strcmp(leaf + n - 4, ".png") == 0);
    if (!valid_ext) return -1;
    int fd = open_below(parent, leaf, O_RDONLY | O_NONBLOCK | O_CLOEXEC, 0, 1);
    if (fd < 0) return errno == ENOENT ? 0 : -1;
    struct stat st, named;
    int rc = -1;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != uid ||
        st.st_nlink != 1 || fstatat(parent, leaf, &named, AT_SYMLINK_NOFOLLOW) ||
        !same_inode(&st, &named)) {
        goto done;
    }
    mode_t mode = st.st_mode & 07777;
    if (mode == 0644) {
        rc = 0;
        goto done;
    }
    if (mode == 0600) {
        if (fchmod(fd, 0644) == 0 && fsync(fd) == 0 && fsync(parent) == 0) rc = 0;
        goto done;
    }
done:
    close(fd);
    return rc;
}
static int leaf_state_current(int parent, const char *leaf, const struct stat *observed,
                              int absent) {
    struct stat current;
    if (fstatat(parent, leaf, &current, AT_SYMLINK_NOFOLLOW)) {
        return absent && errno == ENOENT;
    }
    return !absent && same_state(observed, &current);
}
int webapp_read_snapshot(int records, int config, const char *leaf, uint32_t uid,
                         char *record, char *defaults, size_t cap,
                         size_t *record_len, size_t *defaults_len) {
    if (!user_ok(uid) || !directory_ok(records, uid, 1) ||
        !directory_ok(config, uid, 1) || !leaf_ok(leaf) ||
        !cap || cap > 65537U || !record || !defaults || !record_len || !defaults_len)
        return -1;
    struct stat before_record, before_defaults;
    int a = read_owned(records, leaf, uid, 0600, record, cap, &before_record);
    if (a == WA_MISSING) return WA_MISSING;
    if (a <= 0) return -1;
    int b = read_owned(config, "defaults.lua", uid, 0600, defaults, cap, &before_defaults);
    if (b <= 0 && b != WA_MISSING) return -1;
    /* Detect a noncooperating edit between the two individually stable
     * reads. Do not retry an uncertain snapshot or duplicate its parsing. */
    if (!leaf_state_current(records, leaf, &before_record, 0) ||
        !leaf_state_current(config, "defaults.lua", &before_defaults, b == WA_MISSING))
        return -1;
    *record_len = (size_t)a;
    *defaults_len = b == WA_MISSING ? 0U : (size_t)b;
    return 0;
}
static int root_directory(const char *path) {
    if (!path || path[0] != '/' || !path[1]) return -1;
    int fd = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    const char *part = path + 1;
    while (*part) {
        if (!directory_ok(fd, 0, 0)) { close(fd); return -1; }
        const char *slash = strchr(part, '/');
        size_t n = slash ? (size_t)(slash - part) : strlen(part);
        if (!n || n > NAME_MAX) { close(fd); return -1; }
        char name[NAME_MAX + 1];
        memcpy(name, part, n); name[n] = 0;
        if (!leaf_ok(name)) { close(fd); return -1; }
        uint64_t flags = ((slash && slash[1]) ? (uint64_t)O_PATH : (uint64_t)O_RDONLY) |
                         O_DIRECTORY | O_CLOEXEC;
        int next = open_below(fd, name, flags, 0, 0);
        int error = errno;
        close(fd);
        if (next < 0) return error == ENOENT ? WA_MISSING : -1;
        fd = next;
        part += n + (slash != NULL);
    }
    if (!directory_ok(fd, 0, 0)) { close(fd); return -1; }
    return fd;
}
int webapp_policy_read(const char *root, char *defaults, char *policy, size_t cap,
                       size_t *defaults_len, size_t *policy_len) {
    /* Both leaves must be the same root-owned, non-symlink snapshot. Read
     * them twice under one pinned directory; a changing pair is unavailable. */
    if (!root || !defaults || !policy || !defaults_len || !policy_len ||
        !cap || cap > 65537U) return -1;
    int fd = root_directory(root);
    if (fd < 0) return -1;
    char *verify = malloc(cap);
    if (!verify) { close(fd); return -1; }
    struct stat first, second, observed;
    int result = -1;
    int a = read_owned(fd, "defaults.lua", 0, 0644, defaults, cap, &first);
    int b = read_owned(fd, "policy.lua", 0, 0644, policy, cap, &second);
    if (a <= 0 || b <= 0) goto done;
    if (read_owned(fd, "defaults.lua", 0, 0644, verify, cap, &observed) != a ||
        !same_state(&first, &observed) || memcmp(defaults, verify, (size_t)a)) goto done;
    if (read_owned(fd, "policy.lua", 0, 0644, verify, cap, &observed) != b ||
        !same_state(&second, &observed) || memcmp(policy, verify, (size_t)b)) goto done;
    int current = root_directory(root);
    if (current < 0) goto done;
    struct stat s, t;
    int stable = !fstat(fd, &s) && !fstat(current, &t) && same_inode(&s, &t);
    close(current);
    if (!stable) goto done;
    *defaults_len = (size_t)a; *policy_len = (size_t)b; result = 0;
done:
    free(verify);
    close(fd);
    return result;
}
/* Desktop Entry identities replace each subdirectory slash with a hyphen.
 * Explore only actual matching prefixes, not every installed desktop entry.
 * Bound adversarial directory graphs and fail closed on uncertain ownership. */
static int desktop_collision(int dir, const char *leaf, uint32_t owner,
                             unsigned *budget, unsigned depth, int test_leaf) {
    if (!*budget || depth > 16 || !directory_ok(dir, owner, 0) || !leaf_ok(leaf)) return -1;
    --*budget;
    struct stat st;
    if (test_leaf) {
        if (!fstatat(dir, leaf, &st, AT_SYMLINK_NOFOLLOW)) return 1;
        if (errno != ENOENT) return -1;
    }
    for (const char *dash = strchr(leaf, '-'); dash; dash = strchr(dash + 1, '-')) {
        size_t n = (size_t)(dash - leaf);
        if (!n || n > NAME_MAX || !dash[1]) continue;
        char prefix[NAME_MAX + 1];
        memcpy(prefix, leaf, n); prefix[n] = 0;
        if (!leaf_ok(prefix)) continue;
        if (fstatat(dir, prefix, &st, AT_SYMLINK_NOFOLLOW)) {
            if (errno != ENOENT) return -1;
            continue;
        }
        if (S_ISLNK(st.st_mode)) return -1;
        if (!S_ISDIR(st.st_mode)) continue;
        int child = open_below(dir, prefix, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, 1);
        if (child < 0) return -1;
        int result = desktop_collision(child, dash + 1, owner, budget, depth + 1, 1);
        close(child);
        if (result) return result;
    }
    return 0;
}
int webapp_system_collision(const char *root, const char *leaf) {
    if (!leaf_ok(leaf)) return -1;
    int dir = root_directory(root);
    if (dir == WA_MISSING) return 0;
    if (dir < 0) return -1;
    unsigned budget = 256;
    int result = desktop_collision(dir, leaf, 0, &budget, 0, 1);
    close(dir);
    return result;
}
int webapp_local_nested_collision(int dir, const char *leaf, uint32_t uid) {
    if (!user_ok(uid)) return -1;
    unsigned budget = 256;
    return desktop_collision(dir, leaf, uid, &budget, 0, 0);
}
static int current_inode(int parent, const char *leaf, const struct stat *expected) {
    struct stat s;
    return !fstatat(parent, leaf, &s, AT_SYMLINK_NOFOLLOW) && same_inode(&s, expected);
}
int webapp_lock(int parent, uint32_t uid) {
    if (!user_ok(uid) || !directory_ok(parent, uid, 1)) return -1;
    int created = 1;
    int fd = open_below(parent, "registry.lock",
        O_RDWR | O_CREAT | O_EXCL | O_NONBLOCK | O_CLOEXEC, 0600, 1);
    if (fd < 0 && errno == EEXIST) {
        created = 0;
        fd = open_below(parent, "registry.lock", O_RDWR | O_NONBLOCK | O_CLOEXEC, 0, 1);
    }
    if (fd < 0) return -1;
    struct stat s;
    if (fstat(fd, &s) || !S_ISREG(s.st_mode) || s.st_uid != uid ||
        s.st_nlink != 1 || (s.st_mode & 07777) != 0600) { close(fd); return -1; }
    if (flock(fd, LOCK_EX | LOCK_NB)) {
        int error = errno; close(fd);
        return (error == EWOULDBLOCK || error == EAGAIN) ? WA_BUSY : -1;
    }
    if (!current_inode(parent, "registry.lock", &s) || (created && fsync(parent))) {
        close(fd); return -1;
    }
    return fd;
}
int webapp_lock_current(int parent, int fd, uint32_t uid) {
    struct stat s;
    return user_ok(uid) && directory_ok(parent, uid, 1) && !fstat(fd, &s) &&
        S_ISREG(s.st_mode) && s.st_uid == uid && s.st_nlink == 1 &&
        (s.st_mode & 07777) == 0600 && current_inode(parent, "registry.lock", &s);
}
int webapp_list(int parent, uint32_t uid, char *output, size_t cap) {
    if (!user_ok(uid) || !directory_ok(parent, uid, 1) || cap > WA_LIMIT) return -1;
    int duplicate = open_below(parent, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, 1);
    if (duplicate < 0) return -1;
    DIR *dir = fdopendir(duplicate);
    if (!dir) { close(duplicate); return -1; }
    size_t used = 0, seen = 0;
    int rc = -1;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) { if (!errno) rc = (int)used; break; }
        if (++seen > 8192U) break;
        size_t n = strlen(entry->d_name);
        if (n < 5 || strcmp(entry->d_name + n - 4, ".lua")) continue;
        if (!leaf_ok(entry->d_name) || n + 1 > cap - used) break;
        memcpy(output + used, entry->d_name, n + 1);
        used += n + 1;
    }
    closedir(dir);
    return rc;
}
static int temp_leaf(char *name, size_t cap) {
    uint64_t random;
    if (getrandom(&random, sizeof random, GRND_NONBLOCK) != (ssize_t)sizeof random) return -1;
    int n = snprintf(name, cap, ".webapp-write-%016llx", (unsigned long long)random);
    return n > 0 && (size_t)n < cap ? 0 : -1;
}
static int write_all(int fd, const char *data, size_t len) {
    while (len) {
        ssize_t n = write(fd, data, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        data += n; len -= (size_t)n;
    }
    return 0;
}
static int rename_flags(int parent, const char *old, const char *next, unsigned flags) {
    return (int)syscall(SYS_renameat2, parent, old, parent, next, flags);
}
static int matches(int parent, const char *leaf, uint32_t uid, int mode,
                   const char *expected, size_t len, struct stat *identity) {
    char *verify = malloc(WA_LIMIT + 1U);
    if (!verify) return 0;
    int n = read_owned(parent, leaf, uid, mode, verify, WA_LIMIT + 1U, identity);
    int ok = !len ? (n == WA_MISSING) :
        (n >= 0 && (size_t)n == len && !memcmp(verify, expected, len));
    free(verify);
    return ok;
}
int webapp_replace(int parent, const char *leaf, uint32_t uid, int mode,
                   const char *expected, size_t old_len, const char *data, size_t len) {
    if (!user_ok(uid) || !directory_ok(parent, uid, 0) || !leaf_ok(leaf) ||
        (mode != 0600 && mode != 0644) || old_len > WA_LIMIT || len > WA_LIMIT ||
        !len || !data || (old_len && !expected)) return -1;
    struct stat previous, staged, displaced;
    if (!matches(parent, leaf, uid, mode, expected, old_len, &previous)) return -1;
    if (old_len == len && !memcmp(expected, data, len)) return 0;
    char tmp[64];
    if (temp_leaf(tmp, sizeof tmp)) return -1;
    int fd = open_below(parent, tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600, 1);
    if (fd < 0) return -1;
    int rc = -1;
    int made = !fstat(fd, &staged);
    int ready = made && !fchmod(fd, (mode_t)mode) && !write_all(fd, data, len) &&
        !fsync(fd) && !fstat(fd, &staged);
    if (close(fd)) ready = 0;
    if (!ready || !current_inode(parent, tmp, &staged)) goto cleanup;
    if (!old_len) {
        if (rename_flags(parent, tmp, leaf, RENAME_NOREPLACE)) goto cleanup;
        return fsync(parent) || !current_inode(parent, leaf, &staged) ? -1 : 0;
    }
    if (!current_inode(parent, leaf, &previous) ||
        rename_flags(parent, tmp, leaf, RENAME_EXCHANGE)) goto cleanup;
    /* Exchange retains the displaced object; verify it rather than blindly
     * discarding a racing editor's replacement. */
    if (!matches(parent, tmp, uid, mode, expected, old_len, &displaced) ||
        !same_inode(&previous, &displaced)) {
        if (current_inode(parent, leaf, &staged) &&
            !rename_flags(parent, tmp, leaf, RENAME_EXCHANGE)) goto cleanup;
        (void)fsync(parent);
        return -1; /* ambiguous: preserve both objects for recovery */
    }
    if (!current_inode(parent, leaf, &staged) || !current_inode(parent, tmp, &displaced) ||
        unlinkat(parent, tmp, 0) || fsync(parent)) return -1;
    return 0;
cleanup:
    if (made && current_inode(parent, tmp, &staged)) {
        (void)unlinkat(parent, tmp, 0);
        (void)fsync(parent);
    }
    return rc;
}
int webapp_remove(int parent, const char *leaf, uint32_t uid, int mode,
                  const char *expected, size_t len) {
    if (!user_ok(uid) || !directory_ok(parent, uid, 0) || !leaf_ok(leaf) ||
        (mode != 0600 && mode != 0644) || !expected || !len || len > WA_LIMIT) return -1;
    struct stat before, moved;
    if (!matches(parent, leaf, uid, mode, expected, len, &before)) return -1;
    char tmp[64];
    if (temp_leaf(tmp, sizeof tmp) || !current_inode(parent, leaf, &before) ||
        rename_flags(parent, leaf, tmp, RENAME_NOREPLACE)) return -1;
    if (!matches(parent, tmp, uid, mode, expected, len, &moved) ||
        !same_inode(&before, &moved)) {
        (void)rename_flags(parent, tmp, leaf, RENAME_NOREPLACE);
        (void)fsync(parent);
        return -1;
    }
    if (!current_inode(parent, tmp, &moved) || unlinkat(parent, tmp, 0) || fsync(parent)) return -1;
    return 0;
}

/* An explicitly chosen import file is an inert snapshot from the current
 * account. It is never executed, followed through a symlink, or trusted as
 * a registry identity without the ordinary typed parser. */
int webapp_import(int home, const char *relative, uint32_t uid,
                  char *output, size_t cap) {
    if (!user_ok(uid) || !directory_ok(home, uid, 0) || !relative ||
        !*relative || strlen(relative) >= PATH_MAX) return -1;
    int fd = open_below(home, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, 1);
    if (fd < 0) return -1;
    const char *part = relative;
    int rc = -1;
    for (;;) {
        const char *slash = strchr(part, '/');
        size_t n = slash ? (size_t)(slash - part) : strlen(part);
        if (!n || n > NAME_MAX) break;
        char leaf[NAME_MAX + 1];
        memcpy(leaf, part, n); leaf[n] = 0;
        if (!leaf_ok(leaf)) break;
        if (!slash) {
            struct stat s;
            if (fstatat(fd, leaf, &s, AT_SYMLINK_NOFOLLOW) || !S_ISREG(s.st_mode)) break;
            int mode = s.st_mode & 07777;
            if (mode != 0600 && mode != 0644) break;
            rc = read_owned(fd, leaf, uid, mode, output, cap, NULL);
            break;
        }
        int next = webapp_dir(fd, leaf, uid, 0, 0);
        if (next < 0) break;
        close(fd);
        fd = next;
        part = slash + 1;
    }
    close(fd);
    return rc;
}

static int read_owned_bounded(int parent, const char *leaf, uint32_t uid, int mode,
                              char *buffer, size_t cap, size_t limit, struct stat *identity) {
    if (!leaf_ok(leaf) || !cap || cap > limit + 1U) return -1;
    int fd = open_below(parent, leaf, O_RDONLY | O_NONBLOCK | O_CLOEXEC, 0, 1);
    if (fd < 0) return errno == ENOENT ? WA_MISSING : -1;
    struct stat before, after, current;
    int result = -1;
    size_t used = 0;
    if (fstat(fd, &before) || !S_ISREG(before.st_mode) || before.st_uid != uid ||
        before.st_nlink != 1 || (before.st_mode & 07777) != (mode_t)mode ||
        before.st_size <= 0 || (uint64_t)before.st_size >= cap) goto done;
    while (used < cap) {
        ssize_t n = read(fd, buffer + used, cap - used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) goto done;
        if (!n) break;
        used += (size_t)n;
    }
    if (used != (size_t)before.st_size || fstat(fd, &after) ||
        fstatat(parent, leaf, &current, AT_SYMLINK_NOFOLLOW) ||
        !same_state(&before, &after) || !same_state(&after, &current)) goto done;
    if (identity) *identity = after;
    result = (int)used;
done:
    close(fd);
    return result;
}

static int matches_blob(int parent, const char *leaf, uint32_t uid, int mode,
                        const char *expected, size_t len, struct stat *identity) {
    if (len > WA_BLOB_LIMIT) return 0;
    size_t cap = len < WA_BLOB_LIMIT ? len + 2U : WA_BLOB_LIMIT + 1U;
    char *verify = (char *)malloc(cap);
    if (!verify) return 0;
    int n = read_owned_bounded(parent, leaf, uid, mode, verify, cap, WA_BLOB_LIMIT, identity);
    int ok = (!len) ? (n == WA_MISSING) : (n >= 0 && (size_t)n == len && !memcmp(verify, expected, len));
    free(verify);
    return ok;
}

int webapp_blob_read(int parent, const char *leaf, uint32_t uid, int mode,
                     char *buffer, size_t cap) {
    if (!user_ok(uid) || !directory_ok(parent, uid, 0)) return -1;
    return read_owned_bounded(parent, leaf, uid, mode, buffer, cap, WA_BLOB_LIMIT, NULL);
}

int webapp_blob_replace(int parent, const char *leaf, uint32_t uid, int mode,
                        const char *expected, size_t old_len, const char *data, size_t len) {
    if (!user_ok(uid) || !directory_ok(parent, uid, 0) || !leaf_ok(leaf) ||
        (mode != 0600 && mode != 0644) || old_len > WA_BLOB_LIMIT || len > WA_BLOB_LIMIT ||
        !len || !data || (old_len && !expected)) return -1;
    struct stat previous, staged, displaced;
    if (!matches_blob(parent, leaf, uid, mode, expected, old_len, &previous)) return -1;
    if (old_len == len && !memcmp(expected, data, len)) return 0;
    char tmp[64];
    if (temp_leaf(tmp, sizeof tmp)) return -1;
    int fd = open_below(parent, tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600, 1);
    if (fd < 0) return -1;
    int rc = -1;
    int made = !fstat(fd, &staged);
    int ready = made && !fchmod(fd, (mode_t)mode) && !write_all(fd, data, len) &&
        !fsync(fd) && !fstat(fd, &staged);
    if (close(fd)) ready = 0;
    if (!ready || !current_inode(parent, tmp, &staged)) goto cleanup;
    if (!old_len) {
        if (rename_flags(parent, tmp, leaf, RENAME_NOREPLACE)) goto cleanup;
        return fsync(parent) || !current_inode(parent, leaf, &staged) ? -1 : 0;
    }
    if (!current_inode(parent, leaf, &previous) ||
        rename_flags(parent, tmp, leaf, RENAME_EXCHANGE)) goto cleanup;
    if (!matches_blob(parent, tmp, uid, mode, expected, old_len, &displaced) ||
        !same_inode(&previous, &displaced)) {
        if (current_inode(parent, leaf, &staged) &&
            !rename_flags(parent, tmp, leaf, RENAME_EXCHANGE)) goto cleanup;
        (void)fsync(parent);
        return -1;
    }
    if (!current_inode(parent, leaf, &staged) || !current_inode(parent, tmp, &displaced) ||
        unlinkat(parent, tmp, 0) || fsync(parent)) return -1;
    return 0;
cleanup:
    if (made && current_inode(parent, tmp, &staged)) {
        (void)unlinkat(parent, tmp, 0);
        (void)fsync(parent);
    }
    return rc;
}

int webapp_blob_remove(int parent, const char *leaf, uint32_t uid, int mode,
                       const char *expected, size_t len) {
    if (!user_ok(uid) || !directory_ok(parent, uid, 0) || !leaf_ok(leaf) ||
        (mode != 0600 && mode != 0644) || !expected || !len || len > WA_BLOB_LIMIT) return -1;
    struct stat before, moved;
    if (!matches_blob(parent, leaf, uid, mode, expected, len, &before)) return -1;
    char tmp[64];
    if (temp_leaf(tmp, sizeof tmp) || !current_inode(parent, leaf, &before) ||
        rename_flags(parent, leaf, tmp, RENAME_NOREPLACE)) return -1;
    if (!matches_blob(parent, tmp, uid, mode, expected, len, &moved) ||
        !same_inode(&before, &moved)) {
        (void)rename_flags(parent, tmp, leaf, RENAME_NOREPLACE);
        (void)fsync(parent);
        return -1;
    }
    if (!current_inode(parent, tmp, &moved) || unlinkat(parent, tmp, 0) || fsync(parent)) return -1;
    return 0;
}

/* Acquire exclusive non-blocking flock on <state_dir>/<id>/writer.lock if present.
 * Returns >=0 locked fd, WA_MISSING if absent, WA_BUSY if held by a live supervisor, -1 unsafe. */
int webapp_try_writer_lock(int state_dir, const char *id, uint32_t uid) {
    if (!user_ok(uid) || !directory_ok(state_dir, uid, 1) || !leaf_ok(id)) return -1;
    int app_dir = open_below(state_dir, id, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, 1);
    if (app_dir < 0) return errno == ENOENT ? WA_MISSING : -1;
    if (!directory_ok(app_dir, uid, 1)) { close(app_dir); return -1; }
    int fd = open_below(app_dir, "writer.lock", O_RDWR | O_NONBLOCK | O_CLOEXEC, 0, 1);
    if (fd < 0) {
        int err = errno;
        close(app_dir);
        return err == ENOENT ? WA_MISSING : -1;
    }
    struct stat st, cur;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != uid || (st.st_mode & 0077) != 0) {
        close(fd); close(app_dir); return -1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB)) {
        int err = errno;
        close(fd); close(app_dir);
        return (err == EWOULDBLOCK || err == EAGAIN) ? WA_BUSY : -1;
    }
    if (fstatat(app_dir, "writer.lock", &cur, AT_SYMLINK_NOFOLLOW) || !same_inode(&st, &cur)) {
        close(fd); close(app_dir); return -1;
    }
    close(app_dir);
    return fd;
}

static int purge_dir_contents(int dir_fd, uint32_t uid, unsigned depth, unsigned *budget) {
    if (depth > 32U || !directory_ok(dir_fd, uid, 0)) return -1;
    int dup_fd = open_below(dir_fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, 1);
    if (dup_fd < 0) return -1;
    DIR *dir = fdopendir(dup_fd);
    if (!dir) { close(dup_fd); return -1; }
    int rc = 0;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) { if (errno) rc = -1; break; }
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        if (!leaf_ok(entry->d_name) || !*budget) { rc = -1; break; }
        --*budget;
        struct stat st;
        if (fstatat(dir_fd, entry->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno == ENOENT) continue;
            rc = -1; break;
        }
        if (st.st_uid != uid) { rc = -1; break; }
        if (S_ISDIR(st.st_mode)) {
            int child = open_below(dir_fd, entry->d_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, 1);
            if (child < 0) { rc = -1; break; }
            int sub = purge_dir_contents(child, uid, depth + 1U, budget);
            close(child);
            if (sub != 0 || unlinkat(dir_fd, entry->d_name, AT_REMOVEDIR) != 0) {
                rc = -1; break;
            }
        } else {
            if (unlinkat(dir_fd, entry->d_name, 0) != 0 && errno != ENOENT) {
                rc = -1; break;
            }
        }
    }
    closedir(dir);
    if (rc == 0) (void)fsync(dir_fd);
    return rc;
}

/* Safely purge an owned profile directory <parent>/<leaf> using openat2(RESOLVE_BENEATH|NO_SYMLINKS|NO_XDEV). */
int webapp_purge_tree(int parent, const char *leaf, uint32_t uid) {
    if (!user_ok(uid) || !directory_ok(parent, uid, 0) || !leaf_ok(leaf)) return -1;
    int child = open_below(parent, leaf, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, 1);
    if (child < 0) return errno == ENOENT ? 0 : -1;
    struct stat st;
    if (fstat(child, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != uid) {
        close(child);
        return -1;
    }
    unsigned budget = 65536U;
    int rc = purge_dir_contents(child, uid, 0, &budget);
    close(child);
    if (rc != 0) return -1;
    if (unlinkat(parent, leaf, AT_REMOVEDIR) != 0 && errno != ENOENT) return -1;
    (void)fsync(parent);
    return 0;
}

int webapp_purge_tree_exact(const char *parent_path, const char *leaf, uint32_t uid,
                            uint64_t expected_dev, uint64_t expected_ino) {
    if (!parent_path || !leaf_ok(leaf) || !user_ok(uid) || !expected_ino) return -1;
    struct open_how phow = { .flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC,
                             .resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS };
    int pfd = (int)syscall(SYS_openat2, AT_FDCWD, parent_path, &phow, sizeof phow);
    if (pfd < 0) return -1;
    if (!directory_ok(pfd, uid, 0)) {
        close(pfd);
        return -1;
    }
    struct stat cst;
    if (fstatat(pfd, leaf, &cst, AT_SYMLINK_NOFOLLOW) != 0) {
        int saved = errno;
        close(pfd);
        return saved == ENOENT ? 0 : -1;
    }
    if (!S_ISDIR(cst.st_mode) || cst.st_uid != uid ||
        (uint64_t)cst.st_dev != expected_dev || (uint64_t)cst.st_ino != expected_ino) {
        close(pfd);
        return -1;
    }
    int rc = webapp_purge_tree(pfd, leaf, uid);
    close(pfd);
    return rc;
}
