## Brokered WPE Web Apps supervisor (Forky desktop only).
## Owns the complete signal-driven lifecycle of one isolated web app instance:
##   1. Re-reads & verifies root web-apps/managed-apps policies + user snapshot.
##   2. Acquires exclusive per-UID/per-app flock writer lock (persistent/maintenance).
##   3. Starts mandatory filtered webapp-session-bus (ALL modes including offline).
##   4. Projects isolated /home/webapp mounts + GPU render node + sealed resolver
##      + sealed FD 3 runtime packet + FD 4 SOCK_SEQPACKET control channel.
##   5. Spawns Bubblewrap blocked -> attaches to MN2 broker -> releases payload_gate.
##   6. Runs ONE zero-polling poll() loop servicing broker channel, signals, child
##      pidfd, proxy lifecycle, runtime FD 4 (consent/status/window-state), and the
##      authenticated session instance control socket.
##   7. Rolls back in exact reverse order with zero FD/lock/process leaks.
when not defined(webappEnabled):
  {.error: "webapp_supervisor requires -d:webappEnabled".}

import std/[json, os, posix, tables]
import native_child_process, native_deadlines, native_descriptors
import native_sandbox_command, native_sandbox_process, native_session_account
import native_trusted_paths, native_app_capabilities, native_app_preferences
import native_dbus_lifecycle, native_dbus_proxy, native_gpu_selection, native_document_portal
import managed_network_workload_ipc
import native_webapp_identity, native_webapp_preferences, native_webapp_registry
import native_webapp_runtime_policy, native_webapp_control_ipc

const
  ownerAnchor = "__INSTALLER_PATH_DIR_USR__"
  managedPolicyRoot = "__INSTALLER_PATH_DIR_ETC__/labwc/managed-apps"
  bwrapBin = "__INSTALLER_PATH_DIR_USR__/bin/bwrap"
  aaExecBin = "__INSTALLER_PATH_DIR_USR__/bin/aa-exec"
  payloadGateBin = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-payload-gate"
  runtimeBin = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-webapp-runtime"
  proxyLauncherBin = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-dbus-proxy-start"
  proxyBin = "__INSTALLER_PATH_DIR_USR__/bin/xdg-dbus-proxy"
  managerBin = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-webapp-manager"
  procRoot = "__INSTALLER_PATH_DIR_PROC__"
  gpuRoots = GpuRoots(dev: "__INSTALLER_PATH_DIR_DEV__", sys: "__INSTALLER_PATH_DIR_SYS__",
    procfs: "__INSTALLER_PATH_DIR_PROC__", egl: "__INSTALLER_PATH_DIR_USR_SHARE__/glvnd/egl_vendor.d",
    vulkanIcd: "__INSTALLER_PATH_DIR_USR_SHARE__/vulkan/icd.d")
  consentTimeoutMs = 60_000'i64

type
  WebAppPlan* = object
    gpuMode*, profileMode*, policyRevision*: string
    appId*, instance*, userRevision*, webRevision*: string
    online*: bool
    requestedProfile*, display*, maintenanceOp*: string
    sessionLang*, sessionTz*: string

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static int ws_ensure_home_subdir(const char *home, const char *rel, uint32_t uid) {
    struct open_how root_how = { .flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC,
                                 .resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS };
    int cur = (int)syscall(SYS_openat2, AT_FDCWD, home, &root_how, sizeof root_how);
    if (cur < 0) return -1;
    struct stat st;
    if (fstat(cur, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != uid) {
        close(cur);
        return -1;
    }
    char copy[512];
    size_t rlen = rel ? strnlen(rel, sizeof copy) : sizeof copy;
    if (!rel || rlen >= sizeof copy) { close(cur); return -1; }
    memcpy(copy, rel, rlen + 1);
    char *save = NULL;
    for (char *part = strtok_r(copy, "/", &save); part; part = strtok_r(NULL, "/", &save)) {
        if (!*part || !strcmp(part, ".") || !strcmp(part, "..")) { close(cur); return -1; }
        if (mkdirat(cur, part, 0700) != 0 && errno != EEXIST) { close(cur); return -1; }
        struct open_how how = { .flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC,
                                .resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV };
        int next = (int)syscall(SYS_openat2, cur, part, &how, sizeof how);
        close(cur);
        if (next < 0) return -1;
        if (fstat(next, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != uid || (st.st_mode & 0077) != 0) {
            close(next);
            return -1;
        }
        cur = next;
    }
    close(cur);
    return 0;
}

static int ws_acquire_writer_lock(const char *state_dir, uint32_t uid, int *would_block) {
    if (would_block) *would_block = 0;
    struct open_how dhow = { .flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC,
                             .resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS };
    int dfd = (int)syscall(SYS_openat2, AT_FDCWD, state_dir, &dhow, sizeof dhow);
    if (dfd < 0) return -1;
    struct stat dst;
    if (fstat(dfd, &dst) != 0 || !S_ISDIR(dst.st_mode) || dst.st_uid != uid || (dst.st_mode & 0077) != 0) {
        close(dfd);
        return -1;
    }
    struct open_how fhow = { .flags = O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW,
                             .mode = 0600,
                             .resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV };
    int fd = (int)syscall(SYS_openat2, dfd, "writer.lock", &fhow, sizeof fhow);
    if (fd < 0) { close(dfd); return -1; }
    struct stat fst, cur;
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) || fst.st_uid != uid || (fst.st_mode & 0077) != 0) {
        close(fd); close(dfd); return -1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        if ((errno == EWOULDBLOCK || errno == EAGAIN) && would_block) *would_block = 1;
        close(fd); close(dfd); return -1;
    }
    if (fstatat(dfd, "writer.lock", &cur, AT_SYMLINK_NOFOLLOW) != 0 ||
        cur.st_dev != fst.st_dev || cur.st_ino != fst.st_ino) {
        close(fd); close(dfd); return -1;
    }
    close(dfd);
    return fd;
}

static int ws_seqpacket_pair(int fds[2]) {
    fds[0] = -1; fds[1] = -1;
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, fds) != 0) return -1;
    int one = 1;
    if (setsockopt(fds[0], SOL_SOCKET, SO_PASSCRED, &one, sizeof one) != 0 ||
        setsockopt(fds[1], SOL_SOCKET, SO_PASSCRED, &one, sizeof one) != 0) {
        close(fds[0]); close(fds[1]);
        fds[0] = -1; fds[1] = -1;
        return -1;
    }
    return 0;
}

static int ws_mkdtemp_0700(char *tmpl, uint32_t uid, uint64_t *dev, uint64_t *ino) {
    if (!mkdtemp(tmpl)) return -1;
    struct stat st;
    if (lstat(tmpl, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != uid || (st.st_mode & 07777) != 0700) {
        (void)rmdir(tmpl);
        return -1;
    }
    *dev = (uint64_t)st.st_dev;
    *ino = (uint64_t)st.st_ino;
    return 0;
}

static int ws_rmdir_exact(const char *path, uint32_t uid, uint64_t dev, uint64_t ino) {
    struct stat st;
    if (!path || !ino || lstat(path, &st) != 0) return -1;
    if (!S_ISDIR(st.st_mode) || st.st_uid != uid ||
        (uint64_t)st.st_dev != dev || (uint64_t)st.st_ino != ino) return -1;
    return rmdir(path);
}

static int ws_is_owned_socket(const char *path, uint32_t uid) {
    struct stat st;
    if (!path || lstat(path, &st) != 0) return -1;
    if (!S_ISSOCK(st.st_mode) || st.st_uid != uid || st.st_nlink != 1 || (st.st_mode & 0077) != 0)
        return -1;
    return 0;
}

static int ws_clear_cloexec(int fd) {
    int f = fcntl(fd, F_GETFD);
    if (f < 0) return -1;
    return fcntl(fd, F_SETFD, f & ~FD_CLOEXEC);
}

static int ws_read_small_file(const char *dir, const char *leaf, uint32_t uid, char *out, size_t cap) {
    struct open_how dhow = { .flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC,
                             .resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS };
    int dfd = (int)syscall(SYS_openat2, AT_FDCWD, dir, &dhow, sizeof dhow);
    if (dfd < 0) return -1;
    struct open_how fhow = { .flags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW,
                             .resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV };
    int fd = (int)syscall(SYS_openat2, dfd, leaf, &fhow, sizeof fhow);
    close(dfd);
    if (fd < 0) return -1;
    struct stat st;
    int rc = -1;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == uid &&
        (st.st_mode & 0077) == 0 && st.st_size > 0 && (size_t)st.st_size < cap) {
        size_t off = 0;
        while (off < (size_t)st.st_size) {
            ssize_t n = read(fd, out + off, (size_t)st.st_size - off);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) goto out;
            off += (size_t)n;
        }
        out[off] = '\0';
        rc = (int)off;
    }
out:
    close(fd);
    return rc;
}

static int ws_write_atomic(const char *dir, const char *leaf, uint32_t uid, const char *data, size_t len) {
    if (!dir || !leaf || !data || len == 0 || len > 65536) return -1;
    struct open_how dhow = { .flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC,
                             .resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS };
    int dfd = (int)syscall(SYS_openat2, AT_FDCWD, dir, &dhow, sizeof dhow);
    if (dfd < 0) return -1;
    struct stat dst;
    int rc = -1, fd = -1, tmp_created = 0;
    char tmp[128] = {0};
    if (fstat(dfd, &dst) != 0 || !S_ISDIR(dst.st_mode) || dst.st_uid != uid || (dst.st_mode & 0077) != 0)
        goto out;
    int n = snprintf(tmp, sizeof tmp, ".%s.tmp.%ld", leaf, (long)getpid());
    if (n <= 0 || (size_t)n >= sizeof tmp) goto out;
    (void)unlinkat(dfd, tmp, 0);
    struct open_how fhow = { .flags = O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                             .mode = 0600,
                             .resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV };
    fd = (int)syscall(SYS_openat2, dfd, tmp, &fhow, sizeof fhow);
    if (fd < 0) goto out;
    tmp_created = 1;
    size_t written = 0;
    while (written < len) {
        ssize_t w = write(fd, data + written, len - written);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) goto out;
        written += (size_t)w;
    }
    if (fsync(fd) != 0) goto out;
    if (close(fd) != 0) { fd = -1; goto out; }
    fd = -1;
    if (renameat(dfd, tmp, dfd, leaf) != 0) goto out;
    tmp_created = 0;
    (void)fsync(dfd);
    rc = 0;
out:
    if (fd >= 0) close(fd);
    if (rc != 0 && tmp_created) (void)unlinkat(dfd, tmp, 0);
    close(dfd);
    return rc;
}
""".}

proc ensureHomeSubdirRaw(home, rel: cstring; uid: uint32): cint {.importc: "ws_ensure_home_subdir", nodecl.}
proc acquireWriterLockRaw(stateDir: cstring; uid: uint32; wouldBlock: ptr cint): cint
  {.importc: "ws_acquire_writer_lock", nodecl.}
proc seqpacketPairRaw(fds: ptr cint): cint {.importc: "ws_seqpacket_pair", nodecl.}
proc mkdtemp0700Raw(tmpl: pointer; uid: uint32; dev, ino: ptr uint64): cint
  {.importc: "ws_mkdtemp_0700", nodecl.}
proc rmdirExactRaw(path: cstring; uid: uint32; dev, ino: uint64): cint
  {.importc: "ws_rmdir_exact", nodecl.}
proc isOwnedSocketRaw(path: cstring; uid: uint32): cint
  {.importc: "ws_is_owned_socket", nodecl.}
proc clearCloexecRaw(fd: cint): cint {.importc: "ws_clear_cloexec", nodecl.}
proc readSmallFileRaw(dir, leaf: cstring; uid: uint32; buf: pointer; cap: csize_t): cint
  {.importc: "ws_read_small_file", nodecl.}
proc writeAtomicRaw(dir, leaf: cstring; uid: uint32; data: cstring; len: csize_t): cint
  {.importc: "ws_write_atomic", nodecl.}

proc reject(msg = "webapp supervisor rejected") {.noreturn.} =
  raise newException(ValueError, msg)

proc validSessionLang*(v: string): bool =
  result = false
  if v.len < 1 or v.len > 64 or v == "C" or v == "POSIX": return
  for ch in v:
    if ch notin {'A'..'Z', 'a'..'z', '0'..'9', '_', '.', '@', '-'}:
      return
  result = true

proc validSessionTz*(v: string): bool =
  result = false
  if v.len < 1 or v.len > 64: return
  let startIdx = if v[0] == ':': 1 else: 0
  if startIdx >= v.len: return
  var prevDot = false
  for i in startIdx ..< v.len:
    let ch = v[i]
    if ch notin {'A'..'Z', 'a'..'z', '0'..'9', '_', '/', '+', '.', '-'}:
      return
    if ch == '.':
      if prevDot: return
      prevDot = true
    else:
      prevDot = false
  result = true

proc parseWebAppSupervisorPlan*(packet: openArray[string]): WebAppPlan =
  if (packet.len != 13 and packet.len != 15) or packet[0] != "named-supervisor-v7" or packet[1] != "webapp":
    reject()
  result.gpuMode = packet[2]
  result.profileMode = packet[3]
  result.policyRevision = packet[4]
  result.appId = packet[5]
  result.instance = packet[6]
  result.userRevision = packet[7]
  result.webRevision = packet[8]
  if packet[9] notin ["0", "1"]: reject()
  result.online = packet[9] == "1"
  result.requestedProfile = packet[10]
  result.display = packet[11]
  result.maintenanceOp = packet[12]
  if packet.len == 15:
    if packet[13].len > 0 and not validSessionLang(packet[13]): reject()
    if packet[14].len > 0 and not validSessionTz(packet[14]): reject()
    result.sessionLang = packet[13]
    result.sessionTz = packet[14]
  if result.gpuMode notin ["launch", "intel", "nvidia"] or
      result.profileMode notin ["persistent", "ephemeral"] or
      not validPolicyRevision(result.policyRevision) or
      not validId(result.appId) or not validWebAppInstance(result.instance) or
      not validPolicyRevision(result.userRevision) or not validPolicyRevision(result.webRevision) or
      result.maintenanceOp notin validMaintenanceOps:
    reject()
  if result.online:
    if result.requestedProfile.len notin 1..64 or
        result.requestedProfile[0] notin {'a'..'z', 'A'..'Z', '0'..'9'}: reject()
    for ch in result.requestedProfile:
      if ch notin {'a'..'z', 'A'..'Z', '0'..'9', '_', '-'}: reject()
  elif result.requestedProfile.len != 0:
    reject()
  if result.maintenanceOp.len == 0:
    if result.display.len == 0 or result.display == "bus" or not validRuntimeName(result.display):
      reject()
  else:
    if result.profileMode != "persistent" or result.online: reject()

proc settingBool(s: Settings; k: WebSetting; def = false): bool =
  if s.hasKey(k) and s[k].kind == boolValue: s[k].enabled else: def

proc settingInt(s: Settings; k: WebSetting; def: int): int =
  if s.hasKey(k) and s[k].kind == intValue: int(s[k].number) else: def

proc settingStr(s: Settings; k: WebSetting; def = ""): string =
  if s.hasKey(k) and s[k].kind in {choiceValue, textValue}: s[k].text else: def

proc settingOrigins(s: Settings; k: WebSetting): seq[string] =
  if s.hasKey(k) and s[k].kind == originsValue: s[k].values else: @[]

proc computeWebPortals(managed: ApplicationPreferences; policy: Policy;
                       eff: Settings; maintenance: bool): set[WebPortal] =
  ## Exact intersection: root web-apps policy ∩ managed-apps webapp.lua ∩ app effective settings.
  if maintenance or managed.dbusGates[dbusPortals] == gateFalse:
    return {}
  if managed.portalServices[portalSettings] != gateFalse:
    result.incl(webSettings)
  # FileChooser & Documents when uploads or downloads are not explicitly denied
  var allowUpload = true
  var allowDownload = true
  var allowNotify = true
  var allowCam = false
  var allowScreen = false
  if eff.hasKey(permissions) and eff[permissions].kind == permissionsValue:
    for p in eff[permissions].grants:
      case p.feature
      of upload: allowUpload = p.decision != deny
      of download: allowDownload = p.decision != deny
      of notifications: allowNotify = p.decision != deny
      of camera: allowCam = p.decision != deny
      of screenCapture: allowScreen = p.decision != deny
      else: discard
  if (allowUpload or allowDownload) and managed.portalServices[portalFileChooser] != gateFalse:
    result.incl(webFileChooser)
    if managed.portalServices[portalDocuments] != gateFalse and
        managed.storage.documentPortal != gateFalse:
      result.incl(webDocuments)
  if policy.allowExternalOpen and settingStr(eff, externalLinks, "deny") != "deny" and
      managed.portalServices[portalOpenUri] != gateFalse:
    result.incl(webOpenUri)
  if allowNotify and notifications notin policy.deniedPermissions and
      managed.portalServices[portalNotification] != gateFalse:
    result.incl(webNotification)
  if allowScreen and screenCapture notin policy.deniedPermissions and
      managed.resources[resScreenCapture] == gateTrue and
      managed.portalServices[portalScreenCast] == gateTrue:
    result.incl(webScreenCast)
  if allowCam and camera notin policy.deniedPermissions and
      managed.resources[resCamera] == gateTrue and
      managed.portalServices[portalCamera] == gateTrue:
    result.incl(webCamera)

proc portalMaskFromSet(s: set[WebPortal]): uint32 =
  if webSettings in s: result = result or portalBitSettings
  if webFileChooser in s: result = result or portalBitFileChooser
  if webDocuments in s: result = result or portalBitDocuments
  if webOpenUri in s: result = result or portalBitOpenUri
  if webNotification in s: result = result or portalBitNotification
  if webScreenCast in s: result = result or portalBitScreenCast
  if webCamera in s: result = result or portalBitCamera

proc loadWindowState(stateDir: string; uid: uint32; width, height: var int; maximized: var bool) =
  var buf = newString(4096)
  let n = readSmallFileRaw(stateDir.cstring, "window.json", uid, addr buf[0], csize_t(buf.len))
  if n <= 0: return
  buf.setLen(int(n))
  try:
    let node = parseJson(buf)
    if node.kind == JObject:
      let w = node.getOrDefault("width").getInt(width)
      let h = node.getOrDefault("height").getInt(height)
      if w in 240..8192: width = w
      if h in 160..8192: height = h
      maximized = node.getOrDefault("maximized").getBool(maximized)
  except CatchableError:
    discard

proc saveWindowState(stateDir: string; uid: uint32; width, height: int; maximized: bool) =
  if width notin 240..8192 or height notin 160..8192: return
  let text = $(%*{"width": width, "height": height, "maximized": maximized}) & "\n"
  discard writeAtomicRaw(stateDir.cstring, "window.json", uid, text.cstring, csize_t(text.len))

proc loadRememberedPermissions(stateDir: string; uid: uint32;
                               policy: Policy): Table[string, Table[string, string]] =
  ## Re-intersect stored origin permissions against live root policy ceiling.
  ## Stored strictly in supervisor-only stateDir (never mounted into sandbox).
  result = initTable[string, Table[string, string]]()
  var buf = newString(32768)
  let n = readSmallFileRaw(stateDir.cstring, "permissions.json", uid, addr buf[0], csize_t(buf.len))
  if n <= 0: return
  buf.setLen(int(n))
  try:
    let node = parseJson(buf)
    if node.kind != JObject or node.len > maxRuntimeOriginPerms: return
    for origin, grants in node.pairs:
      if grants.kind != JObject: continue
      let canonical = exactOrigin(origin & "/")
      if canonical != origin: continue
      var row = initTable[string, string]()
      for feat, dec in grants.pairs:
        if feat notin validPermissionNames or dec.kind != JString: continue
        let d = dec.getStr()
        if d notin ["deny", "allow"]: continue
        let perm = strictEnum[Permission](feat)
        if perm in policy.deniedPermissions:
          row[feat] = "deny"
        else:
          row[feat] = d
      if row.len > 0:
        result[canonical] = row
  except CatchableError:
    result.clear()

proc persistRememberedPermission(stateDir: string; uid: uint32; policy: Policy;
                                 origin, feature, decision: string) =
  if decision notin ["deny", "allow"] or feature notin validPermissionNames: return
  var stored = loadRememberedPermissions(stateDir, uid, policy)
  let canonical = exactOrigin(origin & "/")
  if not stored.hasKey(canonical):
    if stored.len >= maxRuntimeOriginPerms: return
    stored[canonical] = initTable[string, string]()
  stored[canonical][feature] = decision
  var root = newJObject()
  for o, grants in stored.pairs:
    var obj = newJObject()
    for k, v in grants.pairs: obj[k] = %v
    root[o] = obj
  let text = $root & "\n"
  discard writeAtomicRaw(stateDir.cstring, "permissions.json", uid, text.cstring, csize_t(text.len))

proc clearRememberedPermissions(stateDir: string; uid: uint32) =
  let text = "{}\n"
  discard writeAtomicRaw(stateDir.cstring, "permissions.json", uid, text.cstring, csize_t(text.len))

proc buildRuntimeRequest(plan: WebAppPlan; account: DesktopAccount; snap: RegistrySnapshot;
                         eff: EffectiveSettings; portalMask: uint32; gpuEffective: string;
                         videoDec, videoEnc: bool; stateDir: string): RuntimeRequest =
  let e = eff.effective
  var w = settingInt(e, width, 1024)
  var h = settingInt(e, height, 768)
  var maxd = settingBool(e, maximized, false)
  let restore = settingBool(e, restoreWindow, true)
  if plan.profileMode == "persistent" and restore and plan.maintenanceOp.len == 0:
    loadWindowState(stateDir, account.uid, w, h, maxd)
  var perms = initTable[string, string]()
  if e.hasKey(permissions) and e[permissions].kind == permissionsValue:
    for p in e[permissions].grants:
      perms[$p.feature] = if p.feature in snap.root.policy.deniedPermissions: "deny" else: $p.decision
  var policyDenied: seq[string]
  for denied in snap.root.policy.deniedPermissions:
    perms[$denied] = "deny"
    policyDenied.add($denied)
  var originPermsMap = initTable[string, Table[string, string]]()
  if e.hasKey(originPermissions) and e[originPermissions].kind == originPermissionsValue:
    for op in e[originPermissions].byOrigin:
      var row = initTable[string, string]()
      for p in op.requests:
        row[$p.feature] = if p.feature in snap.root.policy.deniedPermissions: "deny" else: $p.decision
      if row.len > 0: originPermsMap[op.origin] = row
  let remember = plan.profileMode == "persistent" and settingBool(e, rememberPermissions, false)
  if remember:
    let persisted = loadRememberedPermissions(stateDir, account.uid, snap.root.policy)
    for orig, grants in persisted.pairs:
      if not originPermsMap.hasKey(orig):
        originPermsMap[orig] = initTable[string, string]()
      for k, v in grants.pairs:
        # Never override an explicit deny ceiling from config
        if originPermsMap[orig].getOrDefault(k, "ask") != "deny":
          originPermsMap[orig][k] = v
  var originPerms: seq[RuntimeOriginPermissions]
  for orig, grants in originPermsMap.pairs:
    if originPerms.len < maxRuntimeOriginPerms:
      originPerms.add(RuntimeOriginPermissions(origin: orig, grants: grants))
  RuntimeRequest(
    uid: account.uid,
    id: plan.appId,
    instance: plan.instance,
    userRevision: snap.userRevision,
    webRevision: snap.root.revision,
    managedRevision: plan.policyRevision,
    name: snap.record.name,
    url: snap.record.url,
    ephemeral: plan.profileMode == "ephemeral",
    allowHttp: settingBool(e, allowHttp, false) and snap.root.policy.allowHttp,
    navigationScope: settingStr(e, navigationScope, "app"),
    externalLinks: (if snap.root.policy.allowExternalOpen: settingStr(e, externalLinks, "deny") else: "deny"),
    popups: settingStr(e, popups, "deny"),
    appearance: settingStr(e, appearance, "system"),
    autoplay: settingStr(e, autoplay, "user-gesture"),
    userAgent: settingStr(e, userAgent, ""),
    javascript: settingBool(e, javascript, true),
    webassembly: settingBool(e, webassembly, true),
    webgl: settingBool(e, webgl, true) and gpuEffective == "opengl",
    webgpu: settingBool(e, webgpu, false),
    webrtc: settingBool(e, webrtc, false),
    siteStorage: settingBool(e, siteStorage, true),
    serviceWorkers: settingBool(e, serviceWorkers, true),
    tracking: settingBool(e, trackingPrevention, true),
    spellcheck: settingBool(e, spellcheck, false),
    audio: settingBool(e, audioOutput, true),
    backgroundAudio: settingBool(e, backgroundAudio, false),
    developerExtras: settingBool(e, developerExtras, false) and snap.root.policy.allowDeveloperExtras,
    maximized: maxd,
    fullscreen: settingBool(e, fullscreen, false),
    resizable: settingBool(e, resizable, true),
    restoreWindow: restore,
    rememberPermissions: remember,
    width: w, height: h,
    zoom: settingInt(e, zoom, 100),
    downloadLimitBytes: snap.root.policy.downloadLimit,
    portalMask: portalMask,
    gpuMode: gpuEffective,
    videoDecode: videoDec,
    videoEncode: videoEnc,
    maintenanceOp: plan.maintenanceOp,
    origins: settingOrigins(e, origins),
    authOrigins: settingOrigins(e, authOrigins),
    permissions: perms,
    policyDeniedPermissions: policyDenied,
    originPermissions: originPerms,
  )

proc superviseWebAppClient*(plan: WebAppPlan; sealedPlanFd: cint): int =
  ## Outer user-session supervisor (inside XDG app unit under labwc-webapp-supervisor).
  ## Transfers the sealed plan to MN2 broker via woWebAppQuery / woWebAppLaunch and waits
  ## reactively via poll() until woExit or stop signal. Zero polling.
  var planFd = sealedPlanFd
  var signalFd = -1.cint
  var channel = -1.cint
  var rights: WorkloadRights
  try:
    signalFd = cancellationFd()
    if signalFd < 3 or planFd < 3: reject()
    let deadline = deadlineAfter(workloadClientHandoffTimeoutMs)
    channel = connectWorkload(deadline, [signalFd])
    sendWorkloadUntil(channel, WorkloadFrame(operation: woWebAppQuery,
      webappId: plan.appId, webappInstance: plan.instance,
      webappProfile: plan.requestedProfile, webappOnline: plan.online),
      [], deadline, [signalFd])
    let generation = awaitWorkload(channel, deadline, [signalFd])
    if generation.operation != woGeneration or generation.identity != "webapp" or
        generation.policyRevision != plan.policyRevision:
      reject("broker generation mismatch")
    sendWorkloadUntil(channel, WorkloadFrame(operation: woWebAppLaunch,
      webappId: plan.appId, webappInstance: plan.instance,
      webappProfile: plan.requestedProfile, webappOnline: plan.online,
      generation: generation.generation, policyRevision: generation.policyRevision),
      [planFd, 0.cint, 1.cint, 2.cint], deadline, [signalFd])
    closeOwned(planFd)
    while true:
      let bits = pollUntil([channel, signalFd], -1)
      if marked(bits, 1):
        let signum = stopSignal(signalFd)
        if signum notin [int(SIGHUP), int(SIGINT), int(SIGTERM)]: reject()
        return 128 + signum
      if not marked(bits, 0): reject()
      var reply: WorkloadFrame
      let state = readWorkload(channel, reply, rights)
      if state == -2: continue
      if state != 1 or rights.count != 0 or reply.operation != woExit: reject()
      return reply.status
  finally:
    closeWorkloadRights(rights)
    closeOwned(channel)
    closeOwned(signalFd)
    closeOwned(planFd)

proc superviseWebAppCore(plan: WebAppPlan; channel: cint; generation: string;
                         brokerOwned: bool): int =
  ## Shared isolated WPE supervisor supporting both MN2 brokered launches
  ## (brokerOwned=true) and direct local offline supervision (brokerOwned=false,
  ## --unshare-all empty netns without app-veth.service).
  result = 1
  if getuid() == 0 or getuid() != geteuid():
    reject("root execution forbidden")
  if brokerOwned:
    if channel < 3 or not verifiedWorkloadChannel(channel):
      reject("verified broker channel required")
  elif plan.online:
    reject("local offline webapp supervision requires online=false")
  requireWebAppSupervisorConfinement()
  let account = discoverDesktopAccount()
  assertSessionOpen(account)
  let uid = account.uid
  let systemOwner = systemOwnerUid(ownerAnchor)
  for exe in [bwrapBin, aaExecBin, payloadGateBin, runtimeBin, proxyLauncherBin]:
    if not trustedExecutable(exe, systemOwner): reject("missing trusted binary")

  var online = false
  var resolverContent = "# Networking is disabled.\n"
  if brokerOwned:
    let prepReceipt = awaitWorkload(channel, deadlineAfter(15000), [])
    if prepReceipt.operation != woPrepare or prepReceipt.identity != "webapp" or
        prepReceipt.generation != generation or prepReceipt.policyRevision != plan.policyRevision:
      reject("invalid broker preparation receipt")
    if prepReceipt.topology == "host":
      reject("host networking is forbidden for WPE web apps")
    online = prepReceipt.topology != "isolated"
    if online != plan.online: reject("broker topology mismatch")
    resolverContent = workloadResolverContents(prepReceipt.dns, prepReceipt.topology, prepReceipt.dnsMode)

  # Re-read and verify root policies + user snapshot independently
  let managedPrefs = applicationPreferences(ownerAnchor, managedPolicyRoot, "webapp")
  if managedPrefs.policyRevision != plan.policyRevision:
    stderr.writeLine("labwc-app: warning: webapp managed policy revision changed; using fresh root-owned policy")
  let reg = openRegistrySnapshot(account)
  let snap = try: registrySnapshot(reg, plan.appId)
    finally: closeRegistry(reg)
  if not snap.root.available or snap.root.revision != plan.webRevision or
      snap.userRevision != plan.userRevision:
    reject("web-apps policy or registration revision drift")
  let eff = resolveSettings(snap.root.defaults, snap.personal, snap.record.settings, snap.root.policy)
  let maintenance = plan.maintenanceOp.len > 0

  # Per-UID/per-app persistent writer lock (never unlinked while live)
  let dataDir = account.home & "/.local/share/labwc/web-apps/" & plan.appId
  let cacheDir = account.home & "/.cache/labwc/web-apps/" & plan.appId
  let stateDir = account.home & "/.local/state/labwc/web-apps/" & plan.appId
  let webkitDataDir = dataDir & "/webkit"
  let webkitCacheDir = cacheDir & "/webkit"
  var writerLock = -1.cint
  var ephemeralDir = ""
  var ephemeralDev, ephemeralIno: uint64
  var proxyDir = ""
  var proxyDev, proxyIno: uint64
  var proxies: seq[OwnedProxy]
  var signalFd = -1.cint
  var infoPipe = [-1.cint, -1.cint]
  var blockPipe = [-1.cint, -1.cint]
  var authPipe = [-1.cint, -1.cint]
  var ctrlPair = [-1.cint, -1.cint]
  var runtimePlanFd = -1.cint
  var resolverFd = -1.cint
  var invocation = BubblewrapInvocation(optionsFd: -1, payloadFd: -1)
  var sandbox = emptyChild()
  var initFd = -1.cint
  var netnsFd = -1.cint
  var instanceListener = -1.cint
  var instanceSockPath = ""
  var instanceSockDev, instanceSockIno: uint64
  var consentChild = emptyChild()
  var consentSock = -1.cint
  var consentNonce = ""
  var consentOrigin = ""
  var consentFeature = ""
  var consentDeadline = 0'i64
  var authorized = false
  var runtimeState = "starting"
  let startedAt = monotonicMillis()

  try:
    signalFd = cancellationFd()
    if signalFd < 3: reject()

    if plan.profileMode == "persistent":
      if ensureHomeSubdirRaw(account.home.cstring, (".local/share/labwc/web-apps/" & plan.appId & "/webkit").cstring, uid) != 0 or
          ensureHomeSubdirRaw(account.home.cstring, (".cache/labwc/web-apps/" & plan.appId & "/webkit").cstring, uid) != 0 or
          ensureHomeSubdirRaw(account.home.cstring, (".local/state/labwc/web-apps/" & plan.appId).cstring, uid) != 0:
        reject("cannot prepare persistent web app directories")
      var wouldBlock: cint = 0
      writerLock = acquireWriterLockRaw(stateDir.cstring, uid, addr wouldBlock)
      if writerLock < 3:
        if wouldBlock != 0 and not maintenance:
          let live = queryLiveInstances(account.runtime, uid, plan.appId)
          for inst in live:
            if inst.profileMode == "persistent":
              discard sendInstanceCommand(inst.socketPath, uid, "focus", timeoutMs = 1500)
          return 0
        reject("cannot acquire persistent web app writer lock")
      if maintenance and plan.maintenanceOp == "reset-permissions":
        clearRememberedPermissions(stateDir, uid)
        return 0
    else:
      if not ensureWebAppRuntimeDirs(account.runtime, uid): reject()
      ephemeralDir = account.runtime & "/labwc/web-apps/eph-XXXXXX"
      if mkdtemp0700Raw(addr ephemeralDir[0], uid, addr ephemeralDev, addr ephemeralIno) != 0:
        ephemeralDir = ""
        reject("cannot create ephemeral runtime home")

    # Mandatory W05 filtered webapp-session-bus in ALL modes (persistent, ephemeral, AND offline)
    let portals = computeWebPortals(managedPrefs, snap.root.policy, eff.effective, maintenance)
    let portalRules = webappPortalRules(portals)
    if webDocuments in portals:
      discard activateDocumentPortal(account, false, systemOwner, signalFd, channel)
    proxyDir = account.runtime & "/labwc/web-apps/bus-XXXXXX"
    if not ensureWebAppRuntimeDirs(account.runtime, uid) or
        mkdtemp0700Raw(addr proxyDir[0], uid, addr proxyDev, addr proxyIno) != 0:
      proxyDir = ""
      reject("cannot allocate filtered bus directory")
    let busPaths = ProxyPaths(binary: proxyBin, ownerAnchor: ownerAnchor,
      sessionSocket: account.runtime & "/bus",
      systemSocket: "__INSTALLER_PATH_DIR_RUN__/dbus/system_bus_socket",
      managedPath: managedPath)
    let busSpec = ProxySpec(root: proxyDir, name: "webapp-session-bus",
      address: "unix:path=" & busPaths.sessionSocket, rules: portalRules)
    let proxyEnv = @["PATH=" & managedPath, "LANG=C.UTF-8", "LC_ALL=C.UTF-8", "TZ=UTC"]
    var proxy = startOwnedProxy(busSpec, busPaths, proxyLauncherBin, proxyEnv)
    let busDeadline = deadlineAfter(5000)
    if brokerOwned:
      let busReady = pollUntil([signalFd, channel, proxy.child.monitor, proxy.lifecycle], busDeadline)
      if marked(busReady, 0) or marked(busReady, 1) or marked(busReady, 2) or not marked(busReady, 3):
        proxies.add(proxy)
        reject("webapp-session-bus readiness interrupted")
    else:
      let busReady = pollUntil([signalFd, proxy.child.monitor, proxy.lifecycle], busDeadline)
      if marked(busReady, 0) or marked(busReady, 1) or not marked(busReady, 2):
        proxies.add(proxy)
        reject("webapp-session-bus readiness interrupted")
    admitReadiness(proxy, uid)
    verifyReady(proxy, uid)
    proxies.add(proxy)

    # GPU selection (software fallback unless gpu_fallback == reject or acceleration == required)
    var gpuSelection = GpuSelection()
    var gpuEffective = "software"
    let accelPref = settingStr(eff.effective, acceleration, "auto")
    let accelAllowed = not maintenance and managedPrefs.accelerationAllowed() and
      accelPref != "disabled" and
      settingStr(eff.effective, renderer, "auto") notin ["software", "cairo"]
    let managedMode =
      if plan.gpuMode == "nvidia": modeNvidia
      elif plan.gpuMode == "intel": modeIntel
      else: modeLaunch
    let managedGfx = managedPrefs.effectiveGraphics("opengl", managedMode)
    let fallbackReject = not maintenance and (
      settingStr(eff.effective, gpuFallback, "software") == "reject" or
      accelPref == "required" or
      not managedGfx.fallbackSoftware)
    if accelAllowed and plan.gpuMode in ["intel", "nvidia"]:
      try:
        gpuSelection = discoverGpu(plan.gpuMode, gpuRoots, systemOwner)
      except ValueError:
        if fallbackReject: reject("required GPU unavailable")
      if gpuSelection.available:
        gpuEffective = "opengl"
      elif fallbackReject:
        reject("required GPU unavailable")
    elif not maintenance and (accelPref == "required" or
        (fallbackReject and plan.gpuMode in ["intel", "nvidia"])):
      reject("required GPU unavailable")
    let videoDec = gpuEffective == "opengl" and settingStr(eff.effective, videoDecode, "auto") != "disabled"
    let videoEnc = gpuEffective == "opengl" and settingStr(eff.effective, videoEncode, "disabled") == "required"

    # Build sealed FD 3 runtime payload + FD 4 SOCK_SEQPACKET control channel
    let rtReq = buildRuntimeRequest(plan, account, snap, eff, portalMaskFromSet(portals),
      gpuEffective, videoDec, videoEnc, stateDir)
    let rtBytes = encodeRuntime(rtReq)
    runtimePlanFd = createSealedData(rtBytes, maxRuntimePacket)
    if runtimePlanFd < 3: reject("cannot seal runtime payload")
    if seqpacketPairRaw(addr ctrlPair[0]) != 0: reject("cannot create runtime control channel")
    if clearCloexecRaw(runtimePlanFd) != 0 or clearCloexecRaw(ctrlPair[1]) != 0:
      reject("cannot clear cloexec on runtime handoff FDs")

    resolverFd = createSealedData(resolverContent, 4096)
    if resolverFd < 3: reject("cannot seal webapp resolver")

    # Bind authenticated instance control socket before releasing payload
    instanceSockPath = instanceSocketPath(account.runtime, plan.appId, plan.instance)
    instanceListener = bindInstanceSocket(account.runtime, plan.appId, plan.instance, uid,
      instanceSockDev, instanceSockIno)

    infoPipe = pipePair()
    blockPipe = pipePair()
    authPipe = pipePair()

    # Build closed Bubblewrap command with isolated /home/webapp and zero host HOME exposure
    let runtimeDest = account.runtime
    var cmd = @[
      "--die-with-parent", "--new-session", "--unshare-all",
      "--uid", $uid, "--gid", $account.gid, "--cap-drop", "ALL", "--clearenv",
      "--hostname", "webapp-" & plan.appId,
      "--ro-bind", "__INSTALLER_PATH_DIR_USR__", "__INSTALLER_PATH_DIR_USR__",
      "--symlink", "usr/lib", "/lib",
      "--symlink", "usr/lib64", "/lib64",
      "--symlink", "usr/bin", "/bin",
      "--symlink", "usr/sbin", "/sbin",
      "--proc", procRoot, "--dev", "__INSTALLER_PATH_DIR_DEV__",
      "--tmpfs", "__INSTALLER_PATH_DIR_TMP__", "--chmod", "1777", "__INSTALLER_PATH_DIR_TMP__",
      "--tmpfs", "__INSTALLER_PATH_DIR_DEV__/shm", "--chmod", "1777", "__INSTALLER_PATH_DIR_DEV__/shm",
      "--dir", "__INSTALLER_PATH_DIR_ETC__",
    ]
    for roEtc in ["ssl", "ca-certificates", "fonts", "alternatives", "ld.so.cache",
                  "ld.so.conf", "ld.so.conf.d", "localtime", "glvnd", "nsswitch.conf", "hosts"]:
      let p = "__INSTALLER_PATH_DIR_ETC__/" & roEtc
      if fileExists(p) or dirExists(p):
        cmd.add(["--ro-bind", p, p])
    cmd.add([
      "--dir", "__INSTALLER_PATH_DIR_RUN__",
      "--dir", "__INSTALLER_PATH_DIR_RUN__/systemd",
      "--dir", "__INSTALLER_PATH_DIR_RUN__/systemd/resolve",
      "--ro-bind-data", $resolverFd, "__INSTALLER_PATH_DIR_RUN__/systemd/resolve/stub-resolv.conf",
      "--symlink", "../run/systemd/resolve/stub-resolv.conf", "__INSTALLER_PATH_DIR_ETC__/resolv.conf",
      "--dir", "/home", "--tmpfs", "/home/webapp", "--chmod", "0700", "/home/webapp",
      "--dir", "/home/webapp/.config", "--chmod", "0700", "/home/webapp/.config",
      "--dir", "/home/webapp/.local", "--chmod", "0700", "/home/webapp/.local",
      "--dir", "/home/webapp/.local/share", "--chmod", "0700", "/home/webapp/.local/share",
      "--dir", "/home/webapp/.local/state", "--chmod", "0700", "/home/webapp/.local/state",
      "--dir", "/home/webapp/.cache", "--chmod", "0700", "/home/webapp/.cache",
    ])
    if plan.profileMode == "persistent":
      # Bind-mount ONLY dedicated WebKit subdirs; stateDir (writer.lock, window.json,
      # permissions.json) stays strictly outside the sandbox on supervisor-only host storage.
      cmd.add([
        "--bind", webkitDataDir, "/home/webapp/.local/share/webkit",
        "--bind", webkitCacheDir, "/home/webapp/.cache/webkit",
      ])
    else:
      cmd.add([
        "--bind", ephemeralDir, "/home/webapp/.local/share/webkit",
      ])
    # Admitted /run/user/<uid> endpoints ONLY: filtered bus, active Wayland display, optional PipeWire/doc
    cmd.add([
      "--dir", "__INSTALLER_PATH_DIR_RUN_USER__",
      "--dir", runtimeDest, "--chmod", "0700", runtimeDest,
      "--bind", endpoint(busSpec), runtimeDest & "/bus",
    ])
    if not maintenance:
      cmd.add(["--bind", account.runtime & "/" & plan.display, runtimeDest & "/" & plan.display])
      if rtReq.audio and isOwnedSocketRaw((account.runtime & "/pipewire-0").cstring, uid) == 0:
        cmd.add(["--bind", account.runtime & "/pipewire-0", runtimeDest & "/pipewire-0"])
        if dirExists("__INSTALLER_PATH_DIR_ETC__/pipewire"):
          cmd.add(["--ro-bind", "__INSTALLER_PATH_DIR_ETC__/pipewire", "__INSTALLER_PATH_DIR_ETC__/pipewire"])
      if webDocuments in portals and dirExists(account.runtime & "/doc"):
        cmd.add(["--bind", account.runtime & "/doc", runtimeDest & "/doc"])
    if gpuEffective == "opengl":
      cmd.add(gpuMountArguments(gpuSelection, gpuRoots.dev))
    cmd.add(["--chdir", "/home/webapp"])
    let envLang = getEnv("LANG")
    let sessionLang =
      if validSessionLang(plan.sessionLang): plan.sessionLang
      elif validSessionLang(envLang): envLang
      else: "C.UTF-8"
    let envTz = getEnv("TZ")
    let sessionTz =
      if validSessionTz(plan.sessionTz): plan.sessionTz
      elif validSessionTz(envTz): envTz
      else: ""

    # Fixed clean environment (zero host HOME, zero DBUS_SYSTEM_BUS_ADDRESS, zero WEBKIT_*/WPE_*)
    var envPairsList = @[
      ("HOME", "/home/webapp"),
      ("USER", "webapp"),
      ("LOGNAME", "webapp"),
      ("XDG_CONFIG_HOME", "/home/webapp/.config"),
      ("XDG_DATA_HOME", "/home/webapp/.local/share"),
      ("XDG_CACHE_HOME", "/home/webapp/.cache"),
      ("XDG_STATE_HOME", "/home/webapp/.local/state"),
      ("XDG_RUNTIME_DIR", runtimeDest),
      ("DBUS_SESSION_BUS_ADDRESS", "unix:path=" & runtimeDest & "/bus"),
      ("LANG", sessionLang),
      ("PATH", "__INSTALLER_PATH_DIR_USR__/bin:/bin"),
      ("GST_REGISTRY_FORK", "no"),
    ]
    if sessionTz.len > 0:
      envPairsList.add(("TZ", sessionTz))
    if not maintenance:
      envPairsList.add(("WAYLAND_DISPLAY", plan.display))
    if gpuEffective == "opengl":
      let vulkanIcd = resolveVulkanIcd(gpuRoots, systemOwner, gpuSelection.vendor)
      for k, v in gpuEnvironment(gpuSelection, gpuRoots.dev, gpuRoots.egl, vulkanIcd = vulkanIcd):
        if not videoDec and k in ["LIBVA_DRIVER_NAME", "NVD_BACKEND"]: continue
        envPairsList.add((k, v.getStr()))
    else:
      envPairsList.add(("LIBGL_ALWAYS_SOFTWARE", "1"))
    for (k, v) in envPairsList:
      cmd.add(["--setenv", k, v])
    cmd.add([
      "--info-fd", $infoPipe[1], "--block-fd", $blockPipe[0],
      "--", payloadGateBin, "--webapp-graceful",
      $authPipe[0], $runtimePlanFd, $ctrlPair[1],
      (if maintenance: plan.maintenanceOp else: "-"),
      "--", runtimeBin
    ])

    assertSessionOpen(account)
    # Enter labwc-webapp-bwrap before Bubblewrap raises no_new_privs; payload-gate
    # then execs labwc-webapp-runtime directly into stacked
    # labwc-webapp-bwrap//&labwc-webapp-runtime confinement.
    invocation = sealBubblewrapInvocation(@[aaExecBin, "--profile=labwc-webapp-bwrap", "--", bwrapBin], cmd)
    let passed = @[invocation.optionsFd, invocation.payloadFd, infoPipe[1],
      blockPipe[0], authPipe[0], resolverFd, runtimePlanFd, ctrlPair[1]]
    sandbox = spawnOwned(invocation.argv, managedEnvironment(), passed, true)
    closeBubblewrapInvocation(invocation)
    closeOwned(infoPipe[1])
    closeOwned(blockPipe[0])
    closeOwned(authPipe[0])
    closeOwned(resolverFd)
    closeOwned(runtimePlanFd)
    closeOwned(ctrlPair[1])

    # Read Bubblewrap PID and pin namespace (attach to MN2 broker only when brokerOwned)
    var infoText = ""
    let infoDeadline = deadlineAfter(5000)
    while remainingMillis(infoDeadline) > 0:
      if brokerOwned:
        let bits = pollUntil([infoPipe[0], sandbox.monitor, signalFd, channel], infoDeadline)
        if marked(bits, 1) or marked(bits, 2) or marked(bits, 3):
          reject("bubblewrap info interrupted")
        if marked(bits, 0):
          let chunk = readChunk(infoPipe[0], 4096)
          if chunk.len == 0: break
          infoText.add(chunk)
      else:
        let bits = pollUntil([infoPipe[0], sandbox.monitor, signalFd], infoDeadline)
        if marked(bits, 1) or marked(bits, 2):
          reject("bubblewrap info interrupted")
        if marked(bits, 0):
          let chunk = readChunk(infoPipe[0], 4096)
          if chunk.len == 0: break
          infoText.add(chunk)
    closeOwned(infoPipe[0])
    let infoJson = parseJson(infoText)
    let childPid = Pid(infoJson["child-pid"].getInt())
    if childPid <= 1: reject("invalid sandbox init pid")
    pinInit(procRoot, childPid, online, initFd, netnsFd, false, retainNetwork = brokerOwned)

    if brokerOwned:
      let attachDeadline = deadlineAfter(15000)
      let cancelFds = @[sandbox.monitor, signalFd, proxies[0].child.monitor, proxies[0].lifecycle]
      sendWorkloadUntil(channel, WorkloadFrame(operation: woAttach,
        generation: generation, policyRevision: plan.policyRevision),
        [initFd, netnsFd], attachDeadline, cancelFds)
      let readyReceipt = awaitWorkload(channel, attachDeadline, cancelFds)
      if readyReceipt.operation != woReady or readyReceipt.generation != generation or
          readyReceipt.policyRevision != plan.policyRevision:
        reject("broker ready receipt invalid")

    verifyReady(proxies[0], uid)
    authorize(blockPipe[1])
    authorize(authPipe[1])
    authorized = true
    closeOwned(blockPipe[1])
    closeOwned(authPipe[1])
    runtimeState = "running"

    # Helper to reply to pending consent cleanly and tear down helper
    proc finishConsent(allowDecision: string; rememberDecision: bool;
                       authUser = ""; authPass = "") =
      if consentNonce.len > 0:
        if plan.profileMode == "persistent" and rememberDecision and
            allowDecision in ["allow", "deny"] and consentFeature != "http_auth" and
            settingBool(eff.effective, rememberPermissions, false):
          persistRememberedPermission(stateDir, uid, snap.root.policy,
            consentOrigin, consentFeature, allowDecision)
        var outFrame = %*{
          "v": 1, "op": "consent-reply", "nonce": consentNonce,
          "decision": (if allowDecision == "allow": "allow" else: "deny"),
          "remember": rememberDecision and plan.profileMode == "persistent" and consentFeature != "http_auth",
        }
        defer:
          wipeJsonField(outFrame, "password")
          wipeJsonField(outFrame, "username")
        if consentFeature == "http_auth" and allowDecision == "allow":
          outFrame["username"] = %authUser
          outFrame["password"] = %authPass
        discard sendControlFrame(ctrlPair[0], outFrame)
      consentNonce = ""
      consentOrigin = ""
      consentFeature = ""
      consentDeadline = 0
      closeOwned(consentSock)
      if consentChild.pid > 1:
        discard signalOwned(consentChild, SIGTERM)
        discard retireChildUntil(consentChild, deadlineAfter(1000))
      closeOwned(consentChild.monitor)
      consentChild = emptyChild()

    # Single signal/event-driven poll() loop — ZERO blocking poll() or sleep-polling!
    type PendingControlPeer = object
      fd: cint
      deadline: int64
      awaitingNonce: string
      awaitingOp: string

    const maxPendingPeers = 8
    var pendingPeers: seq[PendingControlPeer]
    var peerNonceSeq = 0'u64
    var stopRequested = false
    var stopDeadline = 0'i64
    var sandboxExited = false

    proc closePeerAt(idx: int; errMsg = "") =
      if idx < 0 or idx >= pendingPeers.len: return
      if errMsg.len > 0:
        discard sendControlFrame(pendingPeers[idx].fd, %*{"ok": false, "error": errMsg})
      discard posix.close(pendingPeers[idx].fd)
      if idx != pendingPeers.high:
        pendingPeers[idx] = move(pendingPeers[^1])
      pendingPeers.setLen(pendingPeers.len - 1)

    proc handleRuntimeMsg(msg: JsonNode) =
      let op = msg.getOrDefault("op").getStr("")
      case op
      of "ready":
        if not stopRequested: runtimeState = "running"
      of "window-state":
        if plan.profileMode == "persistent" and rtReq.restoreWindow:
          saveWindowState(stateDir, uid,
            msg.getOrDefault("width").getInt(0),
            msg.getOrDefault("height").getInt(0),
            msg.getOrDefault("maximized").getBool(false))
      of "maint-reply", "focus-reply":
        let nonce = msg.getOrDefault("nonce").getStr("")
        let ok = msg.getOrDefault("ok").getBool(false)
        let errStr = msg.getOrDefault("error").getStr("")
        var i = 0
        while i < pendingPeers.len:
          if pendingPeers[i].awaitingNonce == nonce and nonce.len > 0:
            var outNode = %*{"ok": ok}
            if errStr.len > 0: outNode["error"] = %errStr
            discard sendControlFrame(pendingPeers[i].fd, outNode)
            closePeerAt(i)
            break
          inc i
      of "consent-cancel":
        if msg.getOrDefault("nonce").getStr("") == consentNonce:
          finishConsent("deny", false)
      of "consent-request":
        let nonce = msg.getOrDefault("nonce").getStr("")
        let orig = msg.getOrDefault("origin").getStr("")
        let feat = msg.getOrDefault("feature").getStr("")
        let detail = msg.getOrDefault("detail").getStr("")
        # Max 1 outstanding consent per instance; reject malformed or concurrent requests fail-closed
        if stopRequested or consentNonce.len > 0 or nonce.len notin 16..64 or orig.len notin 8..512 or
            feat.len notin 1..64 or not trustedExecutable(managerBin, systemOwner) or maintenance:
          discard sendControlFrame(ctrlPair[0], %*{
            "v": 1, "op": "consent-reply", "nonce": nonce, "decision": "deny", "remember": false
          })
        else:
          var cPair = [-1.cint, -1.cint]
          if seqpacketPairRaw(addr cPair[0]) == 0 and clearCloexecRaw(cPair[1]) == 0:
            consentSock = cPair[0]
            consentNonce = nonce
            consentOrigin = orig
            consentFeature = feat
            consentDeadline = deadlineAfter(consentTimeoutMs)
            let reqFrame = %*{
              "v": 1, "op": "consent-prompt",
              "app_id": plan.appId, "app_name": snap.record.name,
              "origin": orig, "feature": feat, "detail": detail,
              "nonce": nonce,
              "can_remember": plan.profileMode == "persistent" and
                settingBool(eff.effective, rememberPermissions, false) and
                feat notin ["http_auth", "external_link", "popup"],
            }
            discard sendControlFrame(consentSock, reqFrame)
            var mgrEnv = @[
              "PATH=" & managedPath, "HOME=" & account.home,
              "USER=" & account.name, "LOGNAME=" & account.name,
              "XDG_RUNTIME_DIR=" & account.runtime,
              "XDG_SESSION_TYPE=wayland",
              "GDK_BACKEND=wayland",
              "WAYLAND_DISPLAY=" & plan.display,
              "DBUS_SESSION_BUS_ADDRESS=unix:path=" & account.runtime & "/bus",
              "LANG=" & sessionLang,
            ]
            if sessionTz.len > 0:
              mgrEnv.add("TZ=" & sessionTz)
            try:
              consentChild = spawnOwned(@[managerBin, "--consent-fd", $cPair[1]],
                mgrEnv, [cPair[1]], false)
              closeOwned(cPair[1])
            except CatchableError:
              closeOwned(cPair[1])
              finishConsent("deny", false)
          else:
            closeOwned(cPair[0]); closeOwned(cPair[1])
            discard sendControlFrame(ctrlPair[0], %*{
              "v": 1, "op": "consent-reply", "nonce": nonce, "decision": "deny", "remember": false
            })
      else: discard

    proc drainRuntimeNonBlocking() =
      while ctrlPair[0] >= 3:
        var msg: JsonNode
        let st = recvControlFrame(ctrlPair[0], msg)
        if st == 1:
          handleRuntimeMsg(msg)
        elif st == 0:
          break
        else:
          closeOwned(ctrlPair[0])
          break

    defer:
      while pendingPeers.len > 0:
        closePeerAt(pendingPeers.len - 1, "instance stopping")

    var fds = newSeqOfCap[TPollfd](16)
    var peerPollIdx = newSeqOfCap[tuple[peerIdx, pollIdx: int]](maxPendingPeers)
    var toClose = newSeqOfCap[int](maxPendingPeers)

    while true:
      if stopRequested:
        if sandboxExited and ctrlPair[0] < 3: break
        if stopDeadline > 0 and remainingMillis(stopDeadline) <= 0: break

      # Expire any timed-out pending control peers before computing poll timeout
      var pi = pendingPeers.len - 1
      while pi >= 0:
        if remainingMillis(pendingPeers[pi].deadline) <= 0:
          closePeerAt(pi, "timeout")
        dec pi

      fds.setLen(0)
      peerPollIdx.setLen(0)
      toClose.setLen(0)
      let chanIdx = if brokerOwned and not stopRequested: fds.len else: -1
      if brokerOwned and not stopRequested:
        fds.add(TPollfd(fd: channel, events: cshort(POLLIN)))
      let sigIdx = if not stopRequested: fds.len else: -1
      if not stopRequested:
        fds.add(TPollfd(fd: signalFd, events: cshort(POLLIN)))
      let sbIdx = if not sandboxExited and sandbox.monitor >= 3: fds.len else: -1
      if not sandboxExited and sandbox.monitor >= 3:
        fds.add(TPollfd(fd: sandbox.monitor, events: cshort(POLLIN)))
      let proxyMonIdx = if not stopRequested: fds.len else: -1
      if not stopRequested:
        fds.add(TPollfd(fd: proxies[0].child.monitor, events: cshort(POLLIN)))
      let proxyLifeIdx = if not stopRequested: fds.len else: -1
      if not stopRequested:
        fds.add(TPollfd(fd: proxies[0].lifecycle, events: cshort(POLLIN)))
      let listenerIdx = if not stopRequested and instanceListener >= 3: fds.len else: -1
      if not stopRequested and instanceListener >= 3:
        fds.add(TPollfd(fd: instanceListener, events: cshort(POLLIN)))
      let ctrlIdx = if ctrlPair[0] >= 3: fds.len else: -1
      if ctrlPair[0] >= 3:
        fds.add(TPollfd(fd: ctrlPair[0], events: cshort(POLLIN)))
      let consentSockIdx = if not stopRequested and consentSock >= 3: fds.len else: -1
      if not stopRequested and consentSock >= 3:
        fds.add(TPollfd(fd: consentSock, events: cshort(POLLIN)))
      let consentPidIdx = if not stopRequested and consentChild.monitor >= 3: fds.len else: -1
      if not stopRequested and consentChild.monitor >= 3:
        fds.add(TPollfd(fd: consentChild.monitor, events: cshort(POLLIN)))

      if not stopRequested:
        for idx, p in pendingPeers:
          if p.awaitingNonce.len == 0:
            peerPollIdx.add((idx, fds.len))
            fds.add(TPollfd(fd: p.fd, events: cshort(POLLIN)))

      if fds.len == 0: break

      var earliest = 0'i64
      if consentDeadline > 0 and not stopRequested:
        earliest = consentDeadline
      if stopRequested and stopDeadline > 0:
        earliest = if earliest == 0: stopDeadline else: min(earliest, stopDeadline)
      for p in pendingPeers:
        if p.deadline > 0:
          earliest = if earliest == 0: p.deadline else: min(earliest, p.deadline)

      var timeoutMs: cint = -1
      if earliest > 0:
        let rem = remainingMillis(earliest)
        if rem <= 0:
          if consentDeadline > 0 and not stopRequested and remainingMillis(consentDeadline) <= 0:
            finishConsent("deny", false)
          continue
        timeoutMs = cint(min(rem, int64(high(cint))))

      let n = posix.poll(addr fds[0], Tnfds(fds.len), timeoutMs)
      if n < 0:
        if errno == EINTR: continue
        break
      if n == 0:
        if consentDeadline > 0 and not stopRequested and remainingMillis(consentDeadline) <= 0:
          finishConsent("deny", false)
        continue

      # 1. Broker channel loss or signal -> terminal graceful stop with window-state drain
      if chanIdx >= 0 and fds[chanIdx].revents != 0:
        runtimeState = "stopping"
        discard sendControlFrame(ctrlPair[0], %*{"v": 1, "op": "stop"})
        result = 75
        stopRequested = true
        stopDeadline = deadlineAfter(3500)
        finishConsent("deny", false)
        continue
      if sigIdx >= 0 and fds[sigIdx].revents != 0:
        let sig = stopSignal(signalFd)
        runtimeState = "stopping"
        discard sendControlFrame(ctrlPair[0], %*{"v": 1, "op": "stop"})
        result = 128 + sig
        stopRequested = true
        stopDeadline = deadlineAfter(3500)
        finishConsent("deny", false)
        continue
      # 2. Sandbox exit -> drain any queued window-state frames on ctrlPair[0] before exiting
      if sbIdx >= 0 and fds[sbIdx].revents != 0:
        let rc = reapChild(sandbox)
        if not stopRequested:
          result = if rc >= 0: rc else: 1
        sandboxExited = true
        drainRuntimeNonBlocking()
        break
      # 3. Filtered bus death -> fail closed immediately
      if (proxyMonIdx >= 0 and fds[proxyMonIdx].revents != 0) or
          (proxyLifeIdx >= 0 and fds[proxyLifeIdx].revents != 0):
        runtimeState = "failed"
        result = 1
        break
      # 4. Runtime FD 4 control messages (ready, window-state, maint-reply, focus-reply, consent-request)
      if ctrlIdx >= 0 and fds[ctrlIdx].revents != 0:
        var msg: JsonNode
        let st = recvControlFrame(ctrlPair[0], msg)
        if st < 0:
          if (fds[ctrlIdx].revents and (POLLHUP or POLLERR or POLLNVAL)) != 0 or st == -1:
            closeOwned(ctrlPair[0]) # prevent POLLHUP busy-spin while waiting for sandbox pidfd
        elif st == 1:
          handleRuntimeMsg(msg)
      # 5. Active consent UI reply or exit
      if consentSockIdx >= 0 and fds[consentSockIdx].revents != 0 and
          (consentSock >= 3 or consentChild.pid > 1):
        var reply: JsonNode
        let st = recvControlFrame(consentSock, reply)
        defer:
          if st == 1:
            wipeJsonField(reply, "password")
            wipeJsonField(reply, "username")
        if st == 1 and reply.getOrDefault("nonce").getStr("") == consentNonce:
          let dec = reply.getOrDefault("decision").getStr("deny")
          let rem = reply.getOrDefault("remember").getBool(false)
          var u = reply.getOrDefault("username").getStr("")
          var p = reply.getOrDefault("password").getStr("")
          defer:
            wipeString(p)
            wipeString(u)
          finishConsent((if dec == "allow": "allow" else: "deny"), rem, u, p)
        elif st < 0:
          finishConsent("deny", false)
      if consentPidIdx >= 0 and fds[consentPidIdx].revents != 0 and
          (consentSock >= 3 or consentChild.pid > 1):
        finishConsent("deny", false)
      # 6. Service already-accepted control peers non-blockingly (zero blocking poll!)
      for entry in peerPollIdx:
        let rev = fds[entry.pollIdx].revents
        if rev == 0: continue
        let idx = entry.peerIdx
        let pfd = pendingPeers[idx].fd
        var req: JsonNode
        let st = recvControlFrame(pfd, req)
        if st < 0:
          toClose.add(idx)
          continue
        if st == 0: continue
        let verb = req.getOrDefault("op").getStr("")
        case verb
        of "status":
          discard sendControlFrame(pfd, %*{
            "ok": true, "id": plan.appId, "instance": plan.instance,
            "state": runtimeState, "profile_mode": plan.profileMode,
            "network_profile": (if online: plan.requestedProfile else: "offline"),
            "online": online, "gpu_mode": gpuEffective,
            "pid": int(getpid()), "started_at": startedAt,
          })
          toClose.add(idx)
        of "focus":
          inc peerNonceSeq
          let nonce = "f" & $peerNonceSeq & "-" & $getpid()
          var frame = %*{"v": 1, "op": "focus", "nonce": nonce}
          let tok = req.getOrDefault("activation_token").getStr("")
          if tok.len in 1..4096:
            frame["activation_token"] = %tok
          if sendControlFrame(ctrlPair[0], frame):
            pendingPeers[idx].awaitingNonce = nonce
            pendingPeers[idx].awaitingOp = "focus"
            pendingPeers[idx].deadline = deadlineAfter(1500)
          else:
            discard sendControlFrame(pfd, %*{"ok": false, "error": "runtime unavailable"})
            toClose.add(idx)
        of "stop":
          runtimeState = "stopping"
          let ok = sendControlFrame(ctrlPair[0], %*{"v": 1, "op": "stop"})
          discard sendControlFrame(pfd, %*{"ok": ok})
          toClose.add(idx)
          result = 0
          stopRequested = true
          stopDeadline = deadlineAfter(3500)
          finishConsent("deny", false)
        of "clear-cache", "clear-cookies", "clear-site-data", "reset-permissions":
          if verb == "reset-permissions" and plan.profileMode == "persistent":
            clearRememberedPermissions(stateDir, uid)
          inc peerNonceSeq
          let nonce = "m" & $peerNonceSeq & "-" & $getpid()
          if sendControlFrame(ctrlPair[0], %*{"v": 1, "op": verb, "nonce": nonce}):
            pendingPeers[idx].awaitingNonce = nonce
            pendingPeers[idx].awaitingOp = "maint"
            pendingPeers[idx].deadline = deadlineAfter(15_000)
          else:
            discard sendControlFrame(pfd, %*{"ok": false, "error": "runtime unavailable"})
            toClose.add(idx)
        else:
          discard sendControlFrame(pfd, %*{"ok": false, "error": "unsupported verb"})
          toClose.add(idx)
      for i in countdown(toClose.len - 1, 0):
        closePeerAt(toClose[i])
      # 7. Accept up to bounded new authenticated instance control peers
      if listenerIdx >= 0 and fds[listenerIdx].revents != 0 and not stopRequested:
        var accepted = 0
        while accepted < maxPendingPeers and pendingPeers.len < maxPendingPeers:
          var peerPid = 0'u32
          let peerFd = acceptControlPeer(instanceListener, uid, peerPid)
          if peerFd < 3: break
          pendingPeers.add(PendingControlPeer(fd: peerFd, deadline: deadlineAfter(200)))
          inc accepted

    if stopRequested and not sandboxExited and authorized and sandbox.pid > 1:
      discard waitChild(sandbox, deadlineAfter(500))
      drainRuntimeNonBlocking()
    finishConsent("deny", false)
  except CatchableError as exc:
    stderr.writeLine("webapp supervisor failed: " & exc.msg)
    result = 1
  finally:
    # Strict reverse-order teardown
    let teardownDeadline = deadlineAfter(5000)
    closeOwned(consentSock)
    if consentChild.pid > 1:
      discard signalOwned(consentChild, SIGKILL)
      discard retireChildUntil(consentChild, deadlineAfter(500))
    closeOwned(consentChild.monitor)
    if instanceListener >= 3:
      discard posix.close(instanceListener)
      instanceListener = -1
    if instanceSockPath.len > 0 and instanceSockIno != 0:
      discard unlinkInstanceSocket(instanceSockPath, uid, instanceSockDev, instanceSockIno)
    discard killPinned(initFd)
    closeOwned(initFd)
    closeBubblewrapInvocation(invocation)
    for fd in [infoPipe[0], infoPipe[1], blockPipe[0], blockPipe[1], authPipe[0], authPipe[1],
               ctrlPair[0], ctrlPair[1], runtimePlanFd, resolverFd]:
      if fd >= 0: discard posix.close(fd)
    discard retireChildUntil(sandbox, min(teardownDeadline, deadlineAfter(1500)))
    closeOwned(netnsFd)
    discard stopOwnedProxies(proxies, uid, teardownDeadline)
    if proxyDir.len > 0 and proxyIno != 0:
      discard rmdirExactRaw(proxyDir.cstring, uid, proxyDev, proxyIno)
    if ephemeralDir.len > 0 and ephemeralIno != 0:
      discard purgeChildDirExact(account.runtime & "/labwc/web-apps",
        extractFilename(ephemeralDir), uid, ephemeralDev, ephemeralIno)
    closeOwned(writerLock)
    closeOwned(signalFd)

proc superviseBrokerWebApp*(plan: WebAppPlan; channel: cint; generation: string): int =
  superviseWebAppCore(plan, channel, generation, true)

proc superviseLocalOfflineWebApp*(plan: WebAppPlan): int =
  if plan.online:
    reject("local offline webapp supervision requires online=false")
  superviseWebAppCore(plan, -1.cint, "", false)
