## Shared owner translation and bounded, no-follow trusted data reads.
{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/stat.h>
#include <unistd.h>
int installer_native_system_owner(const char *anchor, uid_t *uid, gid_t *gid) {
    struct stat s;
    if (lstat(anchor, &s) || !S_ISDIR(s.st_mode) || (s.st_mode & 022))
        return -1;
    *uid = s.st_uid; *gid = s.st_gid;
    return 0;
}
static int mv_owner_uid(const char *anchor, uint32_t *out) {
    uid_t uid; gid_t gid;
    if (installer_native_system_owner(anchor,&uid,&gid)) return -1;
    *out = (uint32_t)uid;
    return 0;
}
static int mv_owner_ids(const char *anchor, uint32_t *out_uid, uint32_t *out_gid) {
    uid_t uid; gid_t gid;
    if (installer_native_system_owner(anchor,&uid,&gid)) return -1;
    *out_uid = (uint32_t)uid;
    *out_gid = (uint32_t)gid;
    return 0;
}
static int mv_read_owned(const char *path, uid_t uid, int exact_mode, char *out, size_t cap) {
    int fd = open(path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ? -2 : -1;
    struct stat before, after, current;
    int result = -1;
    size_t used = 0;
    if (fstat(fd,&before) || !S_ISREG(before.st_mode) || before.st_uid != uid ||
        before.st_nlink != 1 || before.st_mode & 022 ||
        (exact_mode >= 0 && (before.st_mode & 07777) != (mode_t)exact_mode) || before.st_size <= 0 ||
        (uint64_t)before.st_size >= cap) goto done;
    while (used < cap) {
        ssize_t n = read(fd,out+used,cap-used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) goto done;
        if (n == 0) break;
        used += (size_t)n;
    }
    if (used != (size_t)before.st_size || fstat(fd,&after) || lstat(path,&current) ||
        after.st_dev != before.st_dev || after.st_ino != before.st_ino ||
        after.st_size != before.st_size || after.st_mtim.tv_sec != before.st_mtim.tv_sec ||
        after.st_mtim.tv_nsec != before.st_mtim.tv_nsec ||
        after.st_ctim.tv_sec != before.st_ctim.tv_sec ||
        after.st_ctim.tv_nsec != before.st_ctim.tv_nsec ||
        current.st_dev != after.st_dev || current.st_ino != after.st_ino ||
        current.st_ctim.tv_sec != after.st_ctim.tv_sec ||
        current.st_ctim.tv_nsec != after.st_ctim.tv_nsec) goto done;
    result = (int)used;
done:
    close(fd);
    return result;
}
static int mv_read_policy(const char *anchor, const char *path, char *out, size_t cap) {
    uid_t uid; gid_t gid;
    if (installer_native_system_owner(anchor,&uid,&gid)) return -1;
    return mv_read_owned(path,uid,-1,out,cap);
}
static int mv_read_private(const char *path, char *out, size_t cap) {
    return mv_read_owned(path,getuid(),0600,out,cap);
}
""".}
proc readPrivateRaw(path: cstring; output: pointer; cap: csize_t): cint
  {.importc: "mv_read_private", nodecl.}
proc readRaw(anchor, path: cstring; output: pointer; cap: csize_t): cint
  {.importc: "mv_read_policy", nodecl.}

proc readTrustedFile*(anchor, path: string; maximum: int): string =
  if maximum <= 0 or maximum > 1024*1024 or '\0' in anchor or '\0' in path:
    raise newException(ValueError, "invalid trusted data request")
  result = newString(maximum+1)
  let length = readRaw(anchor.cstring, path.cstring, addr result[0], csize_t(result.len))
  if length <= 0: raise newException(ValueError, "unsafe or unavailable trusted data")
  result.setLen(int(length))

proc readOptionalTrustedFile*(anchor, path: string; maximum: int): string =
  ## The caller has already admitted the complete system-owned parent
  ## directory. Only an absent leaf may inherit; symlinks, malformed or
  ## inaccessible existing files must still reject rather than fall back.
  if maximum <= 0 or maximum > 1024*1024 or '\0' in anchor or '\0' in path:
    raise newException(ValueError, "invalid optional trusted data request")
  result = newString(maximum+1)
  let length = readRaw(anchor.cstring, path.cstring, addr result[0], csize_t(result.len))
  if length == -2: return ""
  if length <= 0: raise newException(ValueError, "unsafe optional trusted data")
  result.setLen(int(length))

proc readPrivateFile*(path: string; maximum: int): string =
  if maximum <= 0 or maximum > 1024*1024 or '\0' in path:
    raise newException(ValueError, "invalid private data request")
  result = newString(maximum+1)
  let length = readPrivateRaw(path.cstring, addr result[0], csize_t(result.len))
  if length <= 0: raise newException(ValueError, "unsafe or unavailable private data")
  result.setLen(int(length))

proc ownerUidRaw(anchor: cstring; owner: ptr uint32): cint
  {.importc: "mv_owner_uid", nodecl.}
proc systemOwnerRaw(anchor: cstring; uid, gid: ptr uint32): cint
  {.importc: "mv_owner_ids", nodecl.}

proc systemOwnerUid*(anchor: string): uint32 =
  if anchor.len == 0 or '\0' in anchor or ownerUidRaw(anchor.cstring, addr result) != 0:
    raise newException(ValueError, "unsafe system owner anchor")

proc systemOwnerIds*(anchor: cstring; uid, gid: var uint32): bool =
  anchor != nil and anchor[0] != '\0' and systemOwnerRaw(anchor, addr uid, addr gid) == 0
