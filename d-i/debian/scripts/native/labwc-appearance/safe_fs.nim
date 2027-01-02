## Move-only native directory and lock capabilities for appearance effects.
## No user-supplied path is ever authoritative: callers resolve only the
## fixed installed registry/state paths and independently authenticated roots.
import std/[options, strutils, os]
import posix

{.compile: "safe_fs.c".}
{.push importc, cdecl, header: "\"safe_fs.h\"".}
proc ap_tree_open(path: cstring; uid: uint32; privateRoot: cint): cint
proc ap_tree_verify_root(root: cint; uid: uint32; privateRoot: cint): cint
proc ap_tree_verify_mode(root: cint; uid: uint32; mode: cuint): cint
proc ap_tree_open_child(root: cint; uid: uint32; leaf: cstring): cint
proc ap_tree_read(root: cint; uid: uint32; path: cstring; limit: csize_t;
                  exactMode: cuint; data: ptr cstring; length: ptr csize_t): cint
proc ap_tree_free(data: pointer)
proc ap_tree_probe_size(root: cint; uid: uint32; relative: cstring; limit: csize_t;
                        size: ptr uint64): cint
proc ap_tree_mkdir(root: cint; uid: uint32; path: cstring): cint
proc ap_tree_lock(root: cint; uid: uint32; path: cstring; parentOut: ptr cint): cint
proc ap_tree_lock_verify(parent, held: cint; uid: uint32; leaf: cstring): cint
proc ap_tree_lock_verify_for(root, parent, held: cint; uid: uint32; relative: cstring): cint
proc ap_tree_replace(root: cint; uid: uint32; path: cstring;
  expectedPresent: cint; expected: cstring; expectedLen: csize_t;
  candidatePresent: cint; candidate: cstring; candidateLen: csize_t;
  mode: cuint; preserveMode: cint): cint
proc ap_tree_list_leaves(root: cint; uid: uint32; limit: csize_t;
                         bytes: cstring; capacity: csize_t; length: ptr csize_t): cint
proc ap_random_token(bytes: cstring; capacity: csize_t): cint
{.pop.}

type
  FsFailureKind* = enum fsRejected, fsConflict, fsOutcomeUnknown, fsBusy
  FsFailure* = object of CatchableError
    kind*: FsFailureKind
  Tree* = object
    # Zero is closed even for default-initialized values. Store fd + 1.
    handle: cint
    uid: uint32
    privateRoot: bool
  Lease* = object
    held, parent: cint
    uid: uint32
    leaf: string

const MaxReadBytes* = 32 * 1024 * 1024

proc close*(tree: var Tree) =
  if tree.handle > 0:
    discard posix.close(tree.handle - 1)
    tree.handle = 0

proc close*(lease: var Lease) =
  if lease.held > 0:
    discard posix.close(lease.held - 1)
    lease.held = 0
  if lease.parent > 0:
    discard posix.close(lease.parent - 1)
    lease.parent = 0
  lease.leaf = ""

proc `=destroy`*(tree: Tree) {.raises: [].} =
  if tree.handle > 0:
    discard posix.close(tree.handle - 1)
proc `=copy`*(destination: var Tree; source: Tree) {.error: "Tree capabilities are move-only".}
proc `=destroy`*(lease: Lease) {.raises: [].} =
  if lease.held > 0:
    discard posix.close(lease.held - 1)
  if lease.parent > 0:
    discard posix.close(lease.parent - 1)
  `=destroy`(lease.leaf)
proc `=copy`*(destination: var Lease; source: Lease) {.error: "Lock leases are move-only".}

proc failure(code: cint; operation: string) {.noreturn.} =
  var error = newException(FsFailure, operation)
  case code
  of -4096:
    error.kind = fsConflict
    error.msg &= ": expected file identity or bytes changed"
  of -4097:
    error.kind = fsOutcomeUnknown
    error.msg &= ": durable outcome uncertain; retain recovery evidence"
  of -4098:
    error.kind = fsBusy
    error.msg &= ": another operation is already running"
  else:
    error.kind = fsRejected
    if code < 0: error.msg &= ": " & osErrorMsg(OSErrorCode(-code))
  raise error

proc checkedPath(path: string) =
  if path.len == 0 or path.len > 4096 or path.find('\0') >= 0:
    failure(-22, "invalid appearance path")

proc descriptor(tree: var Tree): cint =
  if tree.handle <= 0: failure(-9, "closed directory capability")
  let fd = tree.handle - 1
  let rc = ap_tree_verify_root(fd, tree.uid, cint(tree.privateRoot))
  if rc != 0: failure(rc, "verify appearance root")
  return fd

proc openTree*(absolute: string; uid: uint32; privateRoot = false): Tree =
  checkedPath(absolute)
  let fd = ap_tree_open(absolute.cstring, uid, cint(privateRoot))
  if fd < 0: failure(fd, "open appearance directory")
  result.handle = fd + 1
  result.uid = uid
  result.privateRoot = privateRoot

proc requireMode*(tree: var Tree; mode: int) =
  if mode notin [0o700, 0o755]: failure(-22, "invalid directory admission mode")
  let rc = ap_tree_verify_mode(descriptor(tree), tree.uid, cuint(mode))
  if rc != 0: failure(rc, "verify exact directory mode")

proc openChild*(tree: var Tree; leaf: string): Tree =
  checkedPath(leaf)
  let fd = ap_tree_open_child(descriptor(tree), tree.uid, leaf.cstring)
  if fd < 0: failure(fd, "open owned child directory")
  result.handle = fd + 1
  result.uid = tree.uid

proc read*(tree: var Tree; relative: string; limit = 8 * 1024 * 1024;
           exactMode = 0; nonExecutable = false): Option[string] =
  checkedPath(relative)
  if limit < 0 or limit > MaxReadBytes: failure(-22, "invalid appearance read limit")
  if exactMode notin [0, 0o600, 0o644]: failure(-22, "invalid expected mode")
  var data: cstring
  var length: csize_t
  let rc = ap_tree_read(descriptor(tree), tree.uid, relative.cstring,
    csize_t(limit), cuint(exactMode or (if nonExecutable: 0o10000 else: 0)), addr data, addr length)
  if rc == 1: return none(string)
  if rc != 0: failure(rc, "read appearance file")
  defer: ap_tree_free(cast[pointer](data))
  if length > csize_t(limit) or data == nil: failure(-5, "invalid read result")
  var bytes = newString(int(length))
  if bytes.len > 0: copyMem(addr bytes[0], cast[pointer](data), bytes.len)
  return some(move(bytes))

proc probeSize*(tree: var Tree; relative: string; limit = 16 * 1024 * 1024): Option[int] =
  checkedPath(relative)
  if limit < 0 or limit > MaxReadBytes: failure(-22, "invalid asset size limit")
  var size: uint64
  let rc = ap_tree_probe_size(descriptor(tree), tree.uid, relative.cstring,
    csize_t(limit), addr size)
  if rc == 1: return none(int)
  if rc != 0: failure(rc, "verify installed appearance asset")
  if size > uint64(limit): failure(-5, "invalid asset metadata size")
  return some(int(size))

proc mkdir*(tree: var Tree; relative: string) =
  checkedPath(relative)
  let rc = ap_tree_mkdir(descriptor(tree), tree.uid, relative.cstring)
  if rc != 0: failure(rc, "prepare owned appearance directory")

proc lock*(tree: var Tree; relative: string): Lease =
  checkedPath(relative)
  var parent: cint
  let fd = ap_tree_lock(descriptor(tree), tree.uid, relative.cstring, addr parent)
  if fd < 0: failure(fd, "acquire appearance lock")
  result.held = fd + 1
  result.parent = parent + 1
  result.uid = tree.uid
  result.leaf = relative[relative.rfind('/') + 1 .. ^1]

proc verify*(lease: var Lease) =
  if lease.held <= 0 or lease.parent <= 0: failure(-9, "closed lock lease")
  let rc = ap_tree_lock_verify(lease.parent - 1, lease.held - 1,
    lease.uid, lease.leaf.cstring)
  if rc != 0: failure(rc, "verify appearance lock")

proc verifyFor*(tree: var Tree; lease: var Lease; relative: string) =
  checkedPath(relative)
  lease.verify()
  if lease.uid != tree.uid or lease.leaf != relative[relative.rfind('/') + 1 .. ^1]:
    failure(-22, "wrong appearance lock scope")
  let rc = ap_tree_lock_verify_for(descriptor(tree), lease.parent - 1, lease.held - 1,
    tree.uid, relative.cstring)
  if rc != 0: failure(rc, "verify scoped appearance lock")

proc replaceExpected*(tree: var Tree; relative: string;
                      expected, candidate: Option[string];
                      mode = 0o600; preserveMode = true) =
  ## Parent directories must already exist. Existing files retain mode and
  ## group by default; state and journal callers select exact private mode.
  checkedPath(relative)
  if mode notin [0o600, 0o644]: failure(-22, "invalid appearance write mode")
  let before = expected.get("")
  let after = candidate.get("")
  if before.len > MaxReadBytes or after.len > MaxReadBytes:
    failure(-22, "appearance image exceeds limit")
  let rc = ap_tree_replace(descriptor(tree), tree.uid, relative.cstring,
    cint(expected.isSome), before.cstring, csize_t(before.len),
    cint(candidate.isSome), after.cstring, csize_t(after.len),
    cuint(mode), cint(preserveMode))
  if rc != 0: failure(rc, "publish expected appearance file")

proc listLeaves*(tree: var Tree; limit = 256): seq[string] =
  if limit < 1 or limit > 256: failure(-22, "invalid directory inventory limit")
  var bytes = newString(limit * 256)
  var size: csize_t
  let rc = ap_tree_list_leaves(descriptor(tree), tree.uid, csize_t(limit),
    cast[cstring](addr bytes[0]), csize_t(bytes.len), addr size)
  if rc != 0: failure(rc, "read bounded appearance directory inventory")
  if size > csize_t(bytes.len): failure(-5, "invalid directory inventory result")
  bytes.setLen(int(size))
  var start = 0
  for i, ch in bytes:
    if ch == '\0':
      if i == start or result.len >= limit:
        failure(-5, "invalid directory inventory leaf")
      result.add(bytes[start ..< i])
      start = i + 1
  if start != bytes.len: failure(-5, "unterminated directory inventory leaf")

proc randomToken*(): string =
  result = newString(32)
  let rc = ap_random_token(cast[cstring](addr result[0]), csize_t(result.len))
  if rc != 0: failure(rc, "generate appearance transaction token")
