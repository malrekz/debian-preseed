/* Isolated integration fixture. Only the test executable substitutes NSS
 * and injects one failed fsync. Production objects have no test switches.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "private_state.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "state fixture failed at line %d: %s\n", __LINE__, #condition); \
    exit(1); } } while (0)
static char home[PATH_MAX];
static int fail_sync; /* 1: staged regular file, 2: published directory */
int __real_fsync(int fd);
int __wrap_fsync(int fd) {
    struct stat s;
    if (fail_sync && fstat(fd, &s) == 0 &&
        ((fail_sync == 1 && S_ISREG(s.st_mode)) || (fail_sync == 2 && S_ISDIR(s.st_mode)))) {
        fail_sync = 0;
        errno = EIO;
        return -1;
    }
    return __real_fsync(fd);
}
int __wrap_getpwuid_r(uid_t uid, struct passwd *entry, char *buffer,
                     size_t capacity, struct passwd **result) {
    *result = NULL;
    if (uid != getuid() || strlen(home) + 1 > capacity) return ERANGE;
    memset(entry, 0, sizeof(*entry));
    strcpy(buffer, home);
    entry->pw_uid = uid;
    entry->pw_dir = buffer;
    *result = entry;
    return 0;
}
static void read_expect(HelpStore *store, int status, const char *expected) {
    char *bytes = NULL;
    size_t length = 0;
    CHECK(help_state_read(store, &bytes, &length) == status);
    if (status == 0) CHECK(bytes && length == strlen(expected) &&
                          memcmp(bytes, expected, length) == 0);
    else CHECK(bytes == NULL && length == 0);
    help_state_free(bytes);
}
static int commit(HelpStore *s, const char *before, const char *after) {
    return help_state_commit(s, before, strlen(before), after, strlen(after));
}
static void no_temps(int fd) {
    int copy = openat(fd, ".", O_DIRECTORY | O_RDONLY | O_CLOEXEC);
    CHECK(copy >= 0);
    DIR *dir = fdopendir(copy);
    CHECK(dir != NULL);
    struct dirent *entry;
    while ((entry = readdir(dir))) CHECK(strncmp(entry->d_name, ".state-", 7) != 0);
    CHECK(closedir(dir) == 0);
}
int main(void) {
    CHECK(getuid() != 0 && geteuid() == getuid());
    char cwd[PATH_MAX];
    CHECK(getcwd(cwd, sizeof cwd) != NULL);
    int n = snprintf(home, sizeof home, "%s/state-home", cwd);
    CHECK(n > 0 && (size_t)n < sizeof home);
    umask(077);
    HelpStore *one = NULL, *two = NULL;
    CHECK(help_state_open(home, &one) == 0);
    read_expect(one, 1, "");
    CHECK(commit(one, "", "A") == 0);
    read_expect(one, 0, "A");
    CHECK(commit(one, "A", "A") == 1);
    CHECK(help_state_open(home, &two) == 0);
    read_expect(two, 0, "A");
    int dir = open("state-home/.local/state/labwc-help", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    CHECK(dir >= 0);
    int lock = openat(dir, "state.lock", O_RDWR | O_NOFOLLOW);
    CHECK(lock >= 0 && flock(lock, LOCK_EX | LOCK_NB) == 0);
    CHECK(commit(one, "A", "B") == 2);
    CHECK(close(lock) == 0);
    fail_sync = 1;
    CHECK(commit(one, "A", "B") == 3 && fail_sync == 0);
    no_temps(dir);
    read_expect(one, 0, "A");
    CHECK(commit(one, "A", "B") == 0);
    CHECK(commit(two, "A", "C") == 4);
    CHECK(commit(two, "A", "C") == 5);
    read_expect(two, 0, "B");
    fail_sync = 2;
    CHECK(commit(two, "B", "C") == 6 && fail_sync == 0);
    CHECK(commit(two, "B", "D") == 5);
    no_temps(dir);
    read_expect(one, 0, "C");
    CHECK(fchmodat(dir, "state.json", 0644, 0) == 0);
    read_expect(one, 3, "");
    CHECK(fchmodat(dir, "state.json", 0600, 0) == 0);
    CHECK(renameat(dir, "state.json", dir, "saved.json") == 0);
    CHECK(symlinkat("saved.json", dir, "state.json") == 0);
    read_expect(one, 3, "");
    CHECK(commit(one, "C", "D") == 5);
    CHECK(unlinkat(dir, "state.json", 0) == 0);
    CHECK(renameat(dir, "saved.json", dir, "state.json") == 0);
    read_expect(one, 0, "C");
    /* A same-byte replacement has a different inode and is not the
     * previously observed image. Never treat it as an unchanged save. */
    CHECK(renameat(dir, "state.json", dir, "saved.json") == 0);
    int replacement = openat(dir, "state.json", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    CHECK(replacement >= 0 && write(replacement, "C", 1) == 1 && close(replacement) == 0);
    CHECK(commit(one, "C", "C") == 4);
    CHECK(unlinkat(dir, "saved.json", 0) == 0);
    read_expect(one, 0, "C");
    CHECK(commit(one, "C", "D") == 0);
    read_expect(one, 0, "D");
    no_temps(dir);
    help_state_close(two);
    help_state_close(one);
    CHECK(close(dir) == 0);
    return 0;
}
