# Native unprivileged lease owner. The root broker retains authorization and
# reconciliation; this process owns the socket from request through release.
# Existing inherited-descriptor modes remain for the DevOps parent handoff.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported hardware lease waiter target".}
import std/[json, monotimes, os, posix, sets, strutils]
from std/unicode import validateUtf8

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>

/* The parent descriptor comes from pidfd_open and an independently
 * checked start time in the unprivileged client. This program only polls
 * inherited descriptors; it cannot open, signal or act upon a parent PID.
 * An arbitrary inherited descriptor in parent mode confers no authority. */
static int hardware_lease_wait(int fd, int parent) {
    if (fd < 3 || fcntl(fd, F_GETFD) < 0) return 2;
    if (!parent) {
        int value;
        socklen_t length = sizeof(value);
        struct sockaddr_storage peer;
        socklen_t peer_length = sizeof(peer);
        if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &value, &length) ||
            length != sizeof(value) || value != AF_UNIX) return 2;
        length = sizeof(value);
        if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &value, &length) ||
            length != sizeof(value) || value != SOCK_STREAM ||
            getpeername(fd, (struct sockaddr *)&peer, &peer_length) ||
            peer.ss_family != AF_UNIX) return 2;
    }
    /* Drop everything except diagnostics and the owned lease. Failure
     * releases the connection on process exit; never retain stray FDs. */
    if ((fd > 3 && close_range(3, (unsigned int)fd - 1, 0)) ||
        close_range((unsigned int)fd + 1, UINT_MAX, 0)) return 2;
    struct pollfd watched = {fd, POLLIN, 0};
    int ready;
    do { ready = poll(&watched, 1, -1); } while (ready < 0 && errno == EINTR);
    if (ready <= 0 || (watched.revents & POLLNVAL)) return 2;
    /* Parent exit is normal sidecar completion. Unexpected broker loss
     * remains a failure so systemd reconnects. Normal stop is a signal. */
    if (parent) return watched.revents & (POLLIN | POLLHUP) ? 0 : 2;
    return 1;
}

/* Linux local socket ABI only. Policy, framing and deadlines live in Nim. */
static int hardware_lease_open(const char *path) {
    struct sockaddr_un address = {0};
    address.sun_family = AF_UNIX;
    size_t n = strlen(path);
    if (!n || n >= sizeof(address.sun_path)) return -EINVAL;
    memcpy(address.sun_path, path, n + 1);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -errno;
    struct ucred peer = {0};
    socklen_t len = sizeof(peer);
    if (connect(fd, (struct sockaddr *)&address,
                offsetof(struct sockaddr_un, sun_path) + n + 1) ||
        getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &len) ||
        len != sizeof(peer) || peer.uid != 0) {
        close(fd);
        return -EACCES;
    }
    return fd;
}
static int hardware_lease_poll(int fd, int writing, int ms) {
    struct pollfd watched = {fd, writing ? POLLOUT : POLLIN, 0};
    int ready = poll(&watched, 1, ms);
    if (ready < 0) return -errno;
    if (!ready) return 0;
    if (watched.revents & POLLNVAL) return -EBADF;
    return 1; /* recv/send determines EOF and socket errors */
}
static ssize_t hardware_lease_send(int fd, const void *data, size_t len) {
    ssize_t n = send(fd, data, len, MSG_NOSIGNAL);
    return n < 0 ? -errno : n;
}
static ssize_t hardware_lease_recv(int fd, void *data, size_t len) {
    ssize_t n = recv(fd, data, len, MSG_DONTWAIT);
    return n < 0 ? -errno : n;
}
static int hardware_lease_notify(const char *path, const char *message) {
    struct sockaddr_un address = {0};
    address.sun_family = AF_UNIX;
    size_t n = strlen(path);
    if (!n || n >= sizeof(address.sun_path) ||
        (path[0] != '/' && path[0] != '@')) return -EINVAL;
    memcpy(address.sun_path, path, n + 1);
    socklen_t len = offsetof(struct sockaddr_un, sun_path) + n + 1;
    if (path[0] == '@') { address.sun_path[0] = 0; --len; }
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -errno;
    size_t size = strlen(message);
    ssize_t sent = sendto(fd, message, size, MSG_NOSIGNAL,
                         (struct sockaddr *)&address, len);
    int result = sent == (ssize_t)size ? 0 : -EIO;
    close(fd);
    return result;
}
""".}
proc waitLease(fd, parent: cint): cint {.importc: "hardware_lease_wait", nodecl.}


proc openBroker(path:cstring):cint {.importc:"hardware_lease_open",nodecl.}
proc pollBroker(fd,writing,ms:cint):cint {.importc:"hardware_lease_poll",nodecl.}
proc sendBytes(fd:cint; data:pointer; size:csize_t):int {.importc:"hardware_lease_send",nodecl.}
proc receiveBytes(fd:cint; data:pointer; size:csize_t):int {.importc:"hardware_lease_recv",nodecl.}
proc notifyReady(path,message:cstring):cint {.importc:"hardware_lease_notify",nodecl.}

const
  brokerPath = "__INSTALLER_PATH_DIR_RUN__/hardware-tuning/control.sock"
  maxBytes = 4*1024*1024
  profiles = ["performance","high","balanced","silent"]
  vendors = ["intel","nvidia"]

type
  Parser = object
    data:string
    at,nodes:int
  LeaseRejected = object of CatchableError

proc invalid() {.noreturn.} =
  raise newException(ValueError,"invalid hardware tuning broker contract")

# Strict framing and duplicate-key validation before the typed JSON tree.
# The broker generates JSON from a bounded root-owned control service; no
# executable grammar, unbounded nesting, alternate number syntax or keys
# that differ only by JSON escape spelling are accepted.
proc peek(p:Parser):char {.inline.} =
  result = '\0'
  if p.at >= 0 and p.at < p.data.len:
    result = p.data[p.at]
proc ws(p:var Parser) =
  while p.at<p.data.len and p.data[p.at] in {' ','\t','\r','\n'}: inc p.at
proc expect(p:var Parser; ch:char) =
  if p.at>=p.data.len or p.data[p.at]!=ch: invalid()
  inc p.at
proc quoted(p:var Parser; decode:bool):string =
  let start=p.at
  p.expect('"')
  while p.at<p.data.len:
    let ch=p.data[p.at]
    inc p.at
    if ch=='"':
      if decode: return parseJson(p.data[start..<p.at]).getStr()
      return ""
    if ord(ch)<32: invalid()
    if ch=='\\':
      if p.at >= p.data.len: invalid()
      let escaped=p.data[p.at]
      inc p.at
      if escaped=='u':
        if p.data.len - p.at < 4: invalid()
        let endPos = p.at + 4
        while p.at < endPos:
          if p.data[p.at] notin {'0'..'9','a'..'f','A'..'F'}: invalid()
          inc p.at
      elif escaped notin {'"','\\','/','b','f','n','r','t'}: invalid()
  invalid()
proc number(p:var Parser) =
  if p.peek()=='-': inc p.at
  if p.peek()=='0': inc p.at
  else:
    if p.peek() notin {'1'..'9'}: invalid()
    while p.peek() in {'0'..'9'}: inc p.at
  if p.peek()=='.':
    inc p.at
    if p.peek() notin {'0'..'9'}: invalid()
    while p.peek() in {'0'..'9'}: inc p.at
  if p.peek() in {'e','E'}:
    inc p.at
    if p.peek() in {'+','-'}: inc p.at
    if p.peek() notin {'0'..'9'}: invalid()
    while p.peek() in {'0'..'9'}: inc p.at
proc scan(p:var Parser; depth:int) =
  if depth>64 or p.nodes>=250000: invalid()
  inc p.nodes
  p.ws()
  case p.peek()
  of '{':
    inc p.at
    p.ws()
    var keys=initHashSet[string]()
    if p.peek()!='}':
      while true:
        p.ws()
        let key=p.quoted(true)
        if key in keys: invalid()
        keys.incl(key)
        p.ws();p.expect(':')
        p.scan(depth+1)
        p.ws()
        if p.peek()=='}': break
        p.expect(',')
    p.expect('}')
  of '[':
    inc p.at
    p.ws()
    if p.peek()!=']':
      while true:
        p.scan(depth+1)
        p.ws()
        if p.peek()==']': break
        p.expect(',')
    p.expect(']')
  of '"': discard p.quoted(false)
  of 't':
    for ch in "true": p.expect(ch)
  of 'f':
    for ch in "false": p.expect(ch)
  of 'n':
    for ch in "null": p.expect(ch)
  of '-', '0'..'9': p.number()
  else: invalid()
proc strictJson(data:string):JsonNode =
  if data.len==0 or data.len>maxBytes or validateUtf8(data) != -1: invalid()
  var parser=Parser(data:data)
  parser.scan(0)
  parser.ws()
  if parser.at!=data.len: invalid()
  parseJson(data)

proc nowMs():int64 = getMonoTime().ticks div 1_000_000

proc awaitFd(fd:cint; writing:bool; deadline:int64) =
  let writingFlag = if writing: 1.cint else: 0.cint
  while true:
    let remaining = deadline - nowMs()
    if remaining <= 0:
      raise newException(IOError,"hardware tuning request deadline expired")
    let ready = pollBroker(fd,writingFlag,cint(min(remaining,int64(high(cint)))))
    if ready > 0: return
    if ready == 0:
      raise newException(IOError,"hardware tuning request deadline expired")
    if ready != -EINTR:
      raise newException(IOError,"hardware tuning socket poll failed")

proc exchange(fd:cint; request:string; deadline:int64):JsonNode =
  var sent = 0
  while sent < request.len:
    awaitFd(fd,true,deadline)
    let n = sendBytes(fd,unsafeAddr request[sent],csize_t(request.len-sent))
    if n == -int(EINTR) or n == -int(EAGAIN): continue
    if n <= 0 or n > request.len-sent:
      raise newException(IOError,"hardware tuning request send failed")
    sent += n
  var incoming = newStringOfCap(4096)
  var buffer:array[8192,char]
  while true:
    awaitFd(fd,false,deadline)
    let limit = min(buffer.len,maxBytes+1-incoming.len)
    if limit <= 0: invalid()
    let n = receiveBytes(fd,addr buffer[0],csize_t(limit))
    if n == -int(EINTR) or n == -int(EAGAIN): continue
    if n <= 0: raise newException(IOError,"hardware tuning broker closed before response")
    if n > limit or n > maxBytes-incoming.len: invalid()
    let previous = incoming.len
    incoming.setLen(previous+n)
    copyMem(addr incoming[previous],addr buffer[0],n)
    let newline = incoming.find('\n',previous)
    if newline >= 0:
      if newline != incoming.high: invalid()
      return strictJson(incoming)

proc leaseResult(reply:JsonNode; vendor:string):string =
  if reply.kind != JObject or not reply.hasKey("ok") or reply["ok"].kind != JBool:
    invalid()
  if not reply["ok"].getBool():
    let reason = reply{"error"}
    if reason == nil or reason.kind != JString: invalid()
    raise newException(IOError,"broker rejected request: " & reason.getStr()[0..<min(reason.getStr().len,2048)])
  let state = reply{"result"}
  if state == nil or state.kind != JObject: invalid()
  let faults = state{"faults"}
  let applied = state{"applied"}
  if faults == nil or faults.kind != JObject or applied == nil or
      applied.kind != JObject or not applied.hasKey(vendor): invalid()
  var relevant = newJObject()
  for name,reason in faults.pairs:
    if name notin vendors and name != "policy-owner": invalid()
    if reason.kind != JString: invalid()
    if name == vendor or name == "policy-owner":
      let clean = reason.getStr().splitWhitespace().join(" ")
      relevant[name] = %clean[0..<min(clean.len,2048)]
  if relevant.len > 0:
    raise newException(LeaseRejected,$relevant)
  let value = applied[vendor]
  if value.kind == JNull: return "none"
  if value.kind != JString or value.getStr() notin profiles: invalid()
  value.getStr()

proc runLease(vendor,profile:string):int =
  if vendor notin vendors or profile notin profiles: return 2
  let deadline = nowMs()+360_000
  let fd = openBroker(brokerPath.cstring)
  if fd < 0: raise newException(IOError,"could not connect to root hardware tuning broker")
  defer: discard posix.close(fd)
  let reply = exchange(fd,$(%*{"action":"lease","vendor":vendor,"profile":profile}) & "\n",deadline)
  let applied = leaseResult(reply,vendor)
  let address = getEnv("NOTIFY_SOCKET")
  if address.len > 0:
    let message = "READY=1\nSTATUS=Requested " & vendor & " " & profile & "; applied " & applied
    if notifyReady(address.cstring,message.cstring) != 0:
      raise newException(IOError,"could not notify service readiness")
  # No periodic polling or child process. Closing this exact socket releases
  # the broker lease; an unexpected broker disconnect remains a restartable fault.
  return int(waitLease(fd,0))

proc selfTest() =
  let ok = strictJson("""{"ok":true,"result":{"faults":{"nvidia":"unavailable"},"applied":{"intel":"silent"}}}""")
  doAssert leaseResult(ok,"intel") == "silent"
  let empty = strictJson("""{"ok":true,"result":{"faults":{},"applied":{"intel":null}}}""")
  doAssert leaseResult(empty,"intel") == "none"
  for malformed in ["""{"x":"\u12""", "{\"x\":\"\\", """{"x":0,"\u0078":1}"""]:
    var refused = false
    try: discard strictJson(malformed)
    except ValueError: refused = true
    doAssert refused
  for data in [
      """{"ok":true,"ok":true}""",
      """{"ok":true,"result":{"faults":{},"applied":{"intel":"invalid"}}}""",
      """{"ok":true,"result":{"faults":{"unexpected":"bad"},"applied":{"intel":"high"}}}"""]:
    var rejected = false
    try: discard leaseResult(strictJson(data),"intel")
    except ValueError: rejected = true
    doAssert rejected
  for name in ["intel","policy-owner"]:
    var rejected = false
    try:
      let data = %*{"ok":true,"result":{"faults":{},"applied":{"intel":"high"}}}
      data["result"]["faults"][name] = %"latched fault"
      discard leaseResult(data,"intel")
    except LeaseRejected: rejected = true
    doAssert rejected

if paramCount() == 1 and paramStr(1) == "--installer-self-test":
  selfTest()
  quit(0)
if paramCount() == 3 and paramStr(1) == "lease":
  try:
    quit(runLease(paramStr(2),paramStr(3)))
  except LeaseRejected as exc:
    stderr.writeLine("hardware tuning: lease reconciliation rejected: " & exc.msg)
    quit(78)
  except CatchableError as exc:
    stderr.writeLine("hardware tuning: " & exc.msg)
    quit(1)

let parent = paramCount() == 2 and paramStr(1) == "--parent"
if not parent and paramCount() != 1:
  quit(2)
let value = paramStr(if parent: 2 else: 1)
if value.len == 0 or value.len > 10:
  quit(2)
for ch in value:
  if ch notin {'0'..'9'}:
    quit(2)
try:
  let fd = parseInt(value)
  if fd < 3 or fd > int(high(cint)):
    quit(2)
  let parentFlag = if parent: 1.cint else: 0.cint
  quit(int(waitLease(cint(fd), parentFlag)))
except ValueError:
  quit(2)
