/* Linux descriptor ABI only. Policy and transaction planning live in Nim.
 * No general-purpose command execution, path expansion or privilege change.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "safe_fs.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define MAX_PATH_BYTES 4096
#define MAX_FILE_BYTES (32u * 1024u * 1024u)

static int err(void) { return -errno; }

static bool part_ok(const char *s, size_t len) {
    if (!len || len > NAME_MAX || (len == 1 && s[0] == '.') ||
        (len == 2 && s[0] == '.' && s[1] == '.')) return false;
    for (size_t i = 0; i < len; ++i)
        if ((unsigned char)s[i] < 32 || (unsigned char)s[i] == 127) return false;
    return true;
}

static bool path_ok(const char *path, bool absolute) {
    if (!path) return false;
    const size_t len = strnlen(path, MAX_PATH_BYTES + 1);
    if (!len || len > MAX_PATH_BYTES || (path[0] == '/') != absolute) return false;
    if (absolute && len == 1) return true;
    const char *start = path + (absolute ? 1 : 0);
    for (const char *p = start;; ++p) {
        if (*p != '/' && *p != '\0') continue;
        if (!part_ok(start, (size_t)(p - start))) return false;
        if (!*p) return true;
        start = p + 1;
    }
}

static int directory_ok(int fd, uint32_t uid, bool private_root) {
    struct stat s;
    if (fstat(fd, &s) < 0) return err();
    if (!S_ISDIR(s.st_mode) || s.st_uid != (uid_t)uid ||
        (uid == 0 && s.st_gid != 0) ||
        (s.st_mode & (private_root ? 0077 : 0022))) return -EPERM;
    return 0;
}

static int ancestor_ok(int fd, uint32_t uid) {
    struct stat s;
    if (fstat(fd, &s) < 0) return err();
    if (!S_ISDIR(s.st_mode) || (s.st_uid != 0 && s.st_uid != (uid_t)uid) ||
        (uid == 0 && s.st_gid != 0))
        return -EPERM;
    /* A root-owned sticky directory protects the next owned directory
     * against renaming by an unrelated account (e.g. private guest fixtures).
     * Privileged roots do not accept writable ancestors. */
    if ((s.st_mode & 0022) &&
        !(uid != 0 && s.st_uid == 0 && (s.st_mode & S_ISVTX)))
        return -EPERM;
    return 0;
}

static void component(char out[NAME_MAX + 1], const char *s, size_t len) {
    memcpy(out, s, len);
    out[len] = '\0';
}

int ap_tree_open(const char *absolute, uint32_t uid, int private_root) {
    if (!path_ok(absolute, true)) return -EINVAL;
    int fd = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return err();
    int rc = ancestor_ok(fd, uid);
    if (rc < 0) { close(fd); return rc; }
    const char *start = absolute + 1;
    while (*start) {
        const char *end = strchr(start, '/');
        size_t len = end ? (size_t)(end - start) : strlen(start);
        char name[NAME_MAX + 1];
        component(name, start, len);
        const int next = openat(fd, name, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0) { rc = err(); close(fd); return rc; }
        close(fd);
        fd = next;
        rc = end ? ancestor_ok(fd, uid) : directory_ok(fd, uid, private_root != 0);
        if (rc < 0) { close(fd); return rc; }
        start = end ? end + 1 : start + len;
    }
    const int readable = openat(fd, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (readable < 0) { rc = err(); close(fd); return rc; }
    close(fd);
    rc = directory_ok(readable, uid, private_root != 0);
    if (rc < 0) { close(readable); return rc; }
    return readable;
}

int ap_tree_verify_root(int root, uint32_t uid, int private_root) {
    return directory_ok(root, uid, private_root != 0);
}

/* Exact directory modes for published releases. Do not follow a pathname
 * or change a directory to satisfy admission. */
int ap_tree_verify_mode(int root, uint32_t uid, unsigned mode) {
    if (mode != 0700u && mode != 0755u) return -EINVAL;
    int rc = directory_ok(root, uid, false);
    if (rc < 0) return rc;
    struct stat s;
    if (fstat(root, &s) < 0) return err();
    return (s.st_mode & 07777u) == mode ? 0 : -EPERM;
}

int ap_tree_open_child(int root, uint32_t uid, const char *leaf) {
    if (!path_ok(leaf, false) || strchr(leaf, '/')) return -EINVAL;
    int rc = directory_ok(root, uid, false);
    if (rc < 0) return rc;
    int fd = openat(root, leaf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return err();
    rc = directory_ok(fd, uid, false);
    if (rc < 0) { close(fd); return rc; }
    return fd;
}

static bool may_mutate(uint32_t uid) {
    return getuid() == (uid_t)uid && geteuid() == (uid_t)uid;
}

/* Return a pinned, owned parent and a single validated leaf name.
 * Every created directory is durable before proceeding down it. */
static int parent_open(int root, uint32_t uid, const char *relative,
                       bool create, char leaf[NAME_MAX + 1]) {
    if (!path_ok(relative, false) || (create && !may_mutate(uid))) return -EINVAL;
    int fd = fcntl(root, F_DUPFD_CLOEXEC, 3);
    if (fd < 0) return err();
    int rc = directory_ok(fd, uid, false);
    if (rc < 0) { close(fd); return rc; }
    const char *start = relative;
    for (;;) {
        const char *end = strchr(start, '/');
        if (!end) {
            component(leaf, start, strlen(start));
            return fd;
        }
        char name[NAME_MAX + 1];
        component(name, start, (size_t)(end - start));
        if (create) {
            if (mkdirat(fd, name, 0700) == 0) {
                if (fsync(fd) < 0) { close(fd); return AP_FS_UNCERTAIN; }
            } else if (errno != EEXIST) {
                rc = err(); close(fd); return rc;
            }
        }
        int next = openat(fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0) { rc = err(); close(fd); return rc; }
        rc = directory_ok(next, uid, false);
        close(fd);
        if (rc < 0) { close(next); return rc; }
        fd = next;
        start = end + 1;
    }
}

int ap_tree_mkdir(int root, uint32_t uid, const char *relative) {
    if (!may_mutate(uid) || !path_ok(relative, false)) return -EPERM;
    char leaf[NAME_MAX + 1];
    int parent = parent_open(root, uid, relative, true, leaf);
    if (parent < 0) return parent;
    int rc = 0;
    if (mkdirat(parent, leaf, 0700) == 0) {
        if (fsync(parent) < 0) rc = AP_FS_UNCERTAIN;
    } else if (errno != EEXIST) rc = err();
    if (!rc) {
        int fd = openat(parent, leaf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) rc = err();
        else { rc = directory_ok(fd, uid, false); close(fd); }
    }
    close(parent);
    return rc;
}

static bool safe_file(const struct stat *s, uint32_t uid) {
    return S_ISREG(s->st_mode) && s->st_uid == (uid_t)uid &&
        (uid != 0 || s->st_gid == 0) && s->st_nlink == 1 &&
        !(s->st_mode & 07022);
}

static bool same_stat(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
        a->st_mode == b->st_mode && a->st_uid == b->st_uid &&
        a->st_gid == b->st_gid && a->st_nlink == b->st_nlink &&
        a->st_size == b->st_size && a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
        a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
        a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
        a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

static int read_at(int parent, uint32_t uid, const char *leaf, size_t limit,
                   unsigned exact_mode, char **data, size_t *length, struct stat *identity) {
    *data = NULL;
    *length = 0;
    if (limit > MAX_FILE_BYTES) return -EINVAL;
    struct stat initial, before, after, named;
    if (fstatat(parent, leaf, &initial, AT_SYMLINK_NOFOLLOW) < 0)
        return errno == ENOENT ? AP_FS_MISSING : err();
    if (exact_mode & ~(0777u | AP_READ_NONEXEC)) return -EINVAL;
    unsigned required_mode = exact_mode & 0777u;
    if (!safe_file(&initial, uid) ||
        (required_mode && (initial.st_mode & 0777) != required_mode) ||
        ((exact_mode & AP_READ_NONEXEC) && (initial.st_mode & 0111))) return -EPERM;
    int fd = openat(parent, leaf, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ? AP_FS_CONFLICT : err();
    int rc = 0;
    char *bytes = NULL;
    if (fstat(fd, &before) < 0) { rc = err(); goto done; }
    if (!same_stat(&initial, &before)) { rc = AP_FS_CONFLICT; goto done; }
    if (!safe_file(&before, uid) || before.st_size < 0 ||
        (uintmax_t)before.st_size > limit) { rc = -EPERM; goto done; }
    size_t size = (size_t)before.st_size;
    if (size >= SIZE_MAX) { rc = -EPERM; goto done; }
    bytes = malloc(size + 1);
    if (!bytes) { rc = -ENOMEM; goto done; }
    size_t offset = 0;
    while (offset <= size) {
        ssize_t n = read(fd, bytes + offset, size + 1 - offset);
        if (n < 0) {
            if (errno == EINTR) continue;
            rc = err(); goto done;
        }
        if (!n) break;
        offset += (size_t)n;
        if (offset > size) { rc = AP_FS_CONFLICT; goto done; }
    }
    if (fstat(fd, &after) < 0) { rc = err(); goto done; }
    if (fstatat(parent, leaf, &named, AT_SYMLINK_NOFOLLOW) < 0) {
        rc = errno == ENOENT ? AP_FS_CONFLICT : err(); goto done;
    }
    if (offset != size || !same_stat(&before, &after) || !same_stat(&after, &named)) {
        rc = AP_FS_CONFLICT; goto done;
    }
    *data = bytes;
    *length = size;
    if (identity) *identity = before;
    bytes = NULL;
done:
    free(bytes);
    close(fd);
    return rc;
}

int ap_read_observed(int parent, uint32_t uid, const char *leaf, size_t limit,
                     unsigned exact_mode, char **data, size_t *length, struct stat *identity) {
    if (!data || !length || !identity || !path_ok(leaf, false) || strchr(leaf, '/'))
        return -EINVAL;
    *data = NULL;
    *length = 0;
    int rc = directory_ok(parent, uid, false);
    if (rc < 0) return rc;
    return read_at(parent, uid, leaf, limit, exact_mode, data, length, identity);
}

int ap_tree_read(int root, uint32_t uid, const char *relative, size_t limit,
                 unsigned exact_mode, char **data, size_t *length) {
    if (!data || !length) return -EINVAL;
    *data = NULL;
    *length = 0;
    char leaf[NAME_MAX + 1];
    int parent = parent_open(root, uid, relative, false, leaf);
    if (parent < 0) return parent == -ENOENT ? AP_FS_MISSING : parent;
    int rc = read_at(parent, uid, leaf, limit, exact_mode, data, length, NULL);
    close(parent);
    return rc;
}

void ap_tree_free(void *data) { free(data); }

/* Metadata-only provider admission. Never open devices for reading or
 * allocate an asset-sized buffer to verify an installed manifest length. */
int ap_tree_probe_size(int root, uint32_t uid, const char *relative,
                       size_t limit, uint64_t *size) {
    if (!size || limit > MAX_FILE_BYTES) return -EINVAL;
    *size = 0;
    char leaf[NAME_MAX + 1];
    int parent = parent_open(root, uid, relative, false, leaf);
    if (parent < 0) return parent == -ENOENT ? AP_FS_MISSING : parent;
    struct stat initial, pinned, named;
    int rc = 0, fd = -1;
    if (fstatat(parent, leaf, &initial, AT_SYMLINK_NOFOLLOW) < 0) {
        rc = errno == ENOENT ? AP_FS_MISSING : err(); goto done;
    }
    if (!safe_file(&initial, uid) || initial.st_size < 0 ||
        (uintmax_t)initial.st_size > limit) { rc = -EPERM; goto done; }
    fd = openat(parent, leaf, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) { rc = err(); goto done; }
    if (fstat(fd, &pinned) < 0 ||
        fstatat(parent, leaf, &named, AT_SYMLINK_NOFOLLOW) < 0) {
        rc = err(); goto done;
    }
    if (!same_stat(&initial, &pinned) || !same_stat(&pinned, &named)) {
        rc = AP_FS_CONFLICT; goto done;
    }
    *size = (uint64_t)pinned.st_size;
done:
    if (fd >= 0) close(fd);
    close(parent);
    return rc;
}

int ap_tree_lock_verify(int parent, int held, uint32_t uid, const char *leaf) {
    if (!path_ok(leaf, false) || strchr(leaf, '/')) return -EINVAL;
    int rc = directory_ok(parent, uid, false);
    if (rc < 0) return rc;
    struct stat file, named;
    if (fstat(held, &file) < 0) return err();
    if (!safe_file(&file, uid) || (file.st_mode & 07077)) return -EPERM;
    if (fstatat(parent, leaf, &named, AT_SYMLINK_NOFOLLOW) < 0)
        return errno == ENOENT ? AP_FS_CONFLICT : err();
    if (!same_stat(&file, &named)) return AP_FS_CONFLICT;
    return 0;
}

int ap_tree_lock_verify_for(int root, int parent, int held, uint32_t uid, const char *relative) {
    char leaf[NAME_MAX + 1];
    int current = parent_open(root, uid, relative, false, leaf);
    if (current < 0) return current;
    struct stat wanted, pinned;
    int rc = 0;
    if (fstat(current, &wanted) < 0 || fstat(parent, &pinned) < 0) rc = err();
    if (!rc && (wanted.st_dev != pinned.st_dev || wanted.st_ino != pinned.st_ino))
        rc = AP_FS_CONFLICT;
    if (!rc) rc = ap_tree_lock_verify(parent, held, uid, leaf);
    close(current);
    return rc;
}

int ap_tree_lock(int root, uint32_t uid, const char *relative, int *parent_out) {
    if (!parent_out || !may_mutate(uid)) return -EPERM;
    *parent_out = -1;
    char leaf[NAME_MAX + 1];
    int parent = parent_open(root, uid, relative, true, leaf);
    if (parent < 0) return parent;
    struct stat initial;
    if (fstatat(parent, leaf, &initial, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!safe_file(&initial, uid) || (initial.st_mode & 07077)) {
            close(parent); return -EPERM;
        }
    } else if (errno != ENOENT) {
        int rc = err(); close(parent); return rc;
    }
    int fd = openat(parent, leaf, O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    if (fd < 0) { int rc = err(); close(parent); return rc; }
    int rc = ap_tree_lock_verify(parent, fd, uid, leaf);
    if (!rc && flock(fd, LOCK_EX | LOCK_NB) < 0)
        rc = errno == EWOULDBLOCK ? AP_FS_BUSY : err();
    if (!rc) rc = ap_tree_lock_verify(parent, fd, uid, leaf);
    if (rc < 0) { close(fd); close(parent); return rc; }
    *parent_out = parent;
    return fd;
}

static int random_temp(int parent, enum ap_temp_namespace names, char name[34]) {
    static const char hex[] = "0123456789abcdef";
    const char *prefix = names == AP_TEMP_MANAGED ? ".managed-" : ".state-";
    const size_t prefix_len = strlen(prefix);
    for (unsigned attempt = 0; attempt < 8; ++attempt) {
        unsigned char random[12];
        size_t received = 0;
        while (received < sizeof random) {
            ssize_t n = getrandom(random + received, sizeof random - received, GRND_NONBLOCK);
            if (n < 0) { if (errno == EINTR) continue; return err(); }
            if (!n) return -EIO;
            received += (size_t)n;
        }
        memcpy(name, prefix, prefix_len);
        for (size_t i = 0; i < sizeof random; ++i) {
            name[prefix_len + 2*i] = hex[random[i] >> 4];
            name[prefix_len + 2*i + 1] = hex[random[i] & 15];
        }
        name[prefix_len + 24] = '\0';
        int fd = openat(parent, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) return fd;
        if (errno != EEXIST) return err();
    }
    return -EEXIST;
}

static int write_all(int fd, const char *data, size_t length) {
    size_t offset = 0;
    while (offset < length) {
        ssize_t n = write(fd, data + offset, length - offset);
        if (n < 0) { if (errno == EINTR) continue; return err(); }
        if (!n) return -EIO;
        offset += (size_t)n;
    }
    return 0;
}

/* Recheck the named destination immediately before replacement. The existing
 * cross-language flock serializes participating writers. No pathname API can
 * atomically compare bytes and rename against an adversarial same-UID peer;
 * a peer with that authority is explicitly not an isolation boundary.
 */
static int check_named(int parent, const char *leaf, bool present, const struct stat *old) {
    struct stat named;
    if (fstatat(parent, leaf, &named, AT_SYMLINK_NOFOLLOW) < 0)
        return errno == ENOENT ? (present ? AP_FS_CONFLICT : 0) : err();
    if (!present || !same_stat(old, &named)) return AP_FS_CONFLICT;
    return 0;
}

/* Shared atomic publication under a pinned directory and existing lease.
 * The caller admits the expected bytes and supplies its observed inode.
 * No parent creation, process launch, or new authority occurs here. */
int ap_replace_observed(int parent, uint32_t uid, const char *leaf,
                        int present, const struct stat *observed,
                        const char *candidate, size_t length, unsigned mode,
                        int preserve_group, enum ap_temp_namespace names,
                        ap_commit_guard guard, void *context, struct stat *committed) {
    if (!may_mutate(uid) || !path_ok(leaf, false) || strchr(leaf, '/') ||
        length > MAX_FILE_BYTES || (length && !candidate) ||
        (mode & ~0777u) || (mode & 0022u) ||
        (names != AP_TEMP_MANAGED && names != AP_TEMP_STATE) ||
        (present && (!observed || !safe_file(observed, uid)))) return -EINVAL;
    int rc = directory_ok(parent, uid, false);
    if (rc < 0) return rc;
    if (guard && guard(context)) return AP_FS_CONFLICT;
    rc = check_named(parent, leaf, present != 0, observed);
    if (rc < 0) return rc;

    char temporary[34];
    int fd = random_temp(parent, names, temporary);
    if (fd < 0) return fd;
    struct stat created, staged, named;
    bool identified = false, published = false;
    if (fstat(fd, &created) < 0) { rc = AP_FS_UNCERTAIN; goto done; }
    identified = true;
    if (preserve_group && present && created.st_gid != observed->st_gid &&
        fchown(fd, (uid_t)-1, observed->st_gid) < 0) { rc = err(); goto done; }
    if (uid == 0 && !present && created.st_gid != 0 &&
        fchown(fd, (uid_t)-1, 0) < 0) { rc = err(); goto done; }
    if (fchmod(fd, mode) < 0) { rc = err(); goto done; }
    rc = write_all(fd, candidate, length);
    if (rc < 0) goto done;
    if (fsync(fd) < 0 || fstat(fd, &staged) < 0) { rc = err(); goto done; }
    if (!safe_file(&staged, uid) || staged.st_size != (off_t)length ||
        (staged.st_mode & 0777u) != mode) { rc = -EPERM; goto done; }
    rc = close(fd); fd = -1;
    if (rc < 0) { rc = err(); goto done; }
    if (guard && guard(context)) { rc = AP_FS_CONFLICT; goto done; }
    rc = check_named(parent, temporary, true, &staged);
    if (rc < 0) goto done;
    rc = check_named(parent, leaf, present != 0, observed);
    if (rc < 0) goto done;
    if (!present) {
        if (renameat2(parent, temporary, parent, leaf, RENAME_NOREPLACE) < 0) {
            rc = errno == EEXIST ? AP_FS_CONFLICT : err(); goto done;
        }
    } else if (renameat(parent, temporary, parent, leaf) < 0) {
        rc = err(); goto done;
    }
    published = true;
    rc = AP_FS_UNCERTAIN;
    /* Publication is not acknowledgement: the directory must be durable
     * and the resulting name and optional caller lease still admitted. */
    if (fsync(parent) < 0 || (guard && guard(context)) ||
        fstatat(parent, leaf, &named, AT_SYMLINK_NOFOLLOW) < 0 ||
        named.st_dev != staged.st_dev || named.st_ino != staged.st_ino ||
        !safe_file(&named, uid) || named.st_size != staged.st_size ||
        named.st_gid != staged.st_gid || named.st_mtim.tv_sec != staged.st_mtim.tv_sec ||
        named.st_mtim.tv_nsec != staged.st_mtim.tv_nsec ||
        (named.st_mode & 0777u) != mode) goto done;
    if (committed) *committed = named;
    rc = 0;
done:
    if (fd >= 0) close(fd);
    if (identified && !published) {
        if (fstatat(parent, temporary, &named, AT_SYMLINK_NOFOLLOW) == 0) {
            if (named.st_dev != created.st_dev || named.st_ino != created.st_ino ||
                unlinkat(parent, temporary, 0) < 0 || fsync(parent) < 0)
                rc = AP_FS_UNCERTAIN;
        } else if (errno != ENOENT) rc = AP_FS_UNCERTAIN;
    }
    return rc;
}

int ap_tree_replace(int root, uint32_t uid, const char *relative,
                    int expected_present, const char *expected, size_t expected_len,
                    int candidate_present, const char *candidate, size_t candidate_len,
                    unsigned mode, int preserve_mode) {
    if (!may_mutate(uid) || expected_len > MAX_FILE_BYTES ||
        candidate_len > MAX_FILE_BYTES || (mode != 0600 && mode != 0644) ||
        (!expected_present && expected_len) || (!candidate_present && candidate_len) ||
        (expected_len && !expected) || (candidate_len && !candidate)) return -EINVAL;

    char leaf[NAME_MAX + 1];
    /* Do not create parents as a side effect of a conflicting expected image.
     * The coordinator explicitly prepares only known state directories. */
    int parent = parent_open(root, uid, relative, false, leaf);
    if (parent < 0) return parent;
    char *actual = NULL;
    size_t length = 0;
    struct stat old;
    int rc = read_at(parent, uid, leaf, MAX_FILE_BYTES, 0, &actual, &length, &old);
    bool present = rc == 0;
    if (rc < 0) goto done;
    if (present != (expected_present != 0) ||
        (present && (length != expected_len || (length && memcmp(actual, expected, length))))) {
        rc = AP_FS_CONFLICT; goto done;
    }
    rc = 0;
    if (!candidate_present) {
        if (!present) goto done;
        rc = check_named(parent, leaf, true, &old);
        if (rc < 0) goto done;
        if (unlinkat(parent, leaf, 0) < 0) { rc = err(); goto done; }
        if (fsync(parent) < 0) rc = AP_FS_UNCERTAIN;
        goto done;
    }
    mode_t final_mode = present && preserve_mode ? old.st_mode & 0777 : (mode_t)mode;
    if (present && length == candidate_len && (!length || !memcmp(actual, candidate, length)) &&
        (old.st_mode & 0777) == final_mode) {
        rc = check_named(parent, leaf, true, &old);
        goto done;
    }

    rc = ap_replace_observed(parent, uid, leaf, present, &old, candidate,
                             candidate_len, final_mode, 1, AP_TEMP_MANAGED, NULL, NULL, NULL);

done:
    free(actual);
    close(parent);
    return rc;
}

int ap_tree_list_leaves(int root, uint32_t uid, size_t limit,
                        char *bytes, size_t capacity, size_t *length) {
    if (!bytes || !length || !limit || limit > 256 ||
        capacity > 256u * (NAME_MAX + 1u)) return -EINVAL;
    *length = 0;
    int rc = directory_ok(root, uid, false);
    if (rc < 0) return rc;
    int fd = openat(root, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return err();
    DIR *stream = fdopendir(fd);
    if (!stream) { rc = err(); close(fd); return rc; }
    size_t entries = 0, used = 0;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(stream);
        if (!entry) { rc = errno ? err() : 0; break; }
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        if (++entries > limit) { rc = -E2BIG; break; }
        size_t size = strlen(entry->d_name);
        if (!part_ok(entry->d_name, size)) { rc = -EINVAL; break; }
        if (size + 1 > capacity - used) { rc = -E2BIG; break; }
        memcpy(bytes + used, entry->d_name, size + 1);
        used += size + 1;
    }
    if (closedir(stream) < 0 && !rc) rc = err();
    if (!rc) *length = used;
    return rc;
}

int ap_random_token(char *bytes, size_t capacity) {
    if (!bytes || capacity != 32) return -EINVAL;
    static const char hex[] = "0123456789abcdef";
    unsigned char random[16];
    size_t received = 0;
    while (received < sizeof random) {
        ssize_t n = getrandom(random + received, sizeof random - received, 0);
        if (n < 0) { if (errno == EINTR) continue; return err(); }
        if (!n) return -EIO;
        received += (size_t)n;
    }
    for (size_t i = 0; i < sizeof random; ++i) {
        bytes[2*i] = hex[random[i] >> 4];
        bytes[2*i+1] = hex[random[i] & 15];
    }
    return 0;
}
