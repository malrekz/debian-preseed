## Managed Codex service lease handoff. The parent owns the exact namespace FD
## and the lifecycle. No privileged operations, path overrides or payload exec.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported managed lease target".}
import std/[os, posix, json]
import native_deadlines, native_descriptors, native_seqpacket
import native_trusted_paths, native_resolver, managed_network_workload_ipc

{.emit: """
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <string.h>
static int managed_codex_domain(void) {
    char label[128];
    const char expected[]="codex-wrapper (enforce)\n";
    int fd=open("__INSTALLER_PATH_DIR_PROC__/self/attr/apparmor/current",O_RDONLY|O_CLOEXEC);
    if(fd<0)return 0;
    ssize_t n=read(fd,label,sizeof label);
    close(fd);
    return n==(ssize_t)(sizeof expected-1)&&!memcmp(label,expected,sizeof expected-1);
}
static int managed_handoff(int pidfd, int ns, int fd) {
    int type = 0, domain = 0;
    socklen_t tlen = sizeof type, dlen = sizeof domain;
    struct sockaddr_un peer;
    socklen_t plen = sizeof peer;
    if (pidfd < 3 || ns < 3 || fd < 3 || pidfd == ns || pidfd == fd || ns == fd ||
        fcntl(pidfd,F_GETFD) < 0 || fcntl(ns,F_GETFD) < 0 ||
        getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&tlen) || type != SOCK_SEQPACKET ||
        getsockopt(fd,SOL_SOCKET,SO_DOMAIN,&domain,&dlen) || domain != AF_UNIX ||
        getpeername(fd,(struct sockaddr*)&peer,&plen) ||
        fcntl(pidfd,F_SETFD,FD_CLOEXEC) || fcntl(ns,F_SETFD,FD_CLOEXEC) ||
        fcntl(fd,F_SETFD,FD_CLOEXEC)) return -1;
    return 0;
}
""".}
proc validateHandoff(pidfd, ns, fd: cint): cint {.importc: "managed_handoff", nodecl.}
proc codexDomain(): cint {.importc: "managed_codex_domain", nodecl.}

proc identityPacket(frame: WorkloadFrame): string =
  $(%*{
    "version": "mn2-service-v2",
    "generation": frame.generation,
    "policyRevision": frame.policyRevision,
    "topology": frame.topology,
    "dns": frame.dns,
    "dnsPort": frame.dnsPort,
    "dnsMode": frame.dnsMode,
  })

proc acquireCodex(pidfd, ns, fd: cint): int =
  if getuid() == 0 or getuid() != geteuid() or codexDomain() != 1 or
      validateHandoff(pidfd, ns, fd) != 0:
    raise newException(ValueError, "invalid managed Codex lease handoff")
  defer:
    discard posix.close(pidfd)
    discard posix.close(ns)
    discard posix.close(fd)
  let deadline = deadlineAfter(workloadClientHandoffTimeoutMs)
  let broker = connectWorkload(deadline, @[])
  var transferred = false
  defer:
    if not transferred and broker >= 3: discard posix.close(broker)
  sendWorkloadUntil(broker, WorkloadFrame(operation: woServiceQuery, identity: "codex"),
    [], deadline, [])
  let genFrame = awaitWorkload(broker, deadline, [])
  if genFrame.operation != woGeneration or genFrame.identity != "codex":
    raise newException(IOError, "Codex service generation query rejected")
  sendWorkloadUntil(broker, WorkloadFrame(operation: woServiceEnroll, identity: "codex",
    generation: genFrame.generation, policyRevision: genFrame.policyRevision),
    [pidfd, ns], deadline, [])
  let readyFrame = awaitWorkload(broker, deadline, [])
  if readyFrame.operation != woReady or readyFrame.generation != genFrame.generation or
      readyFrame.policyRevision != genFrame.policyRevision:
    raise newException(IOError, "Codex service enrollment rejected")
  let packet = identityPacket(readyFrame)
  if sendRight(fd, broker, packet.cstring, csize_t(packet.len), deadline) != 0:
    raise newException(IOError, "managed Codex lease handoff failed")
  transferred = true
  0

proc codexPolicySnapshot(): int =
  ## Read-only preparation in the same fixed Codex domain as lease acquisition.
  ## Queries the native MN2 broker on workload.sock; generation is never DNS proof.
  if getuid() == 0 or getuid() != geteuid() or codexDomain() != 1:
    raise newException(ValueError, "invalid Codex policy request")
  let deadline = deadlineAfter(5000)
  let broker = connectWorkload(deadline, @[])
  defer:
    if broker >= 3: discard posix.close(broker)
  sendWorkloadUntil(broker, WorkloadFrame(operation: woServiceQuery, identity: "codex"),
    [], deadline, [])
  let genFrame = awaitWorkload(broker, deadline, [])
  if genFrame.operation != woGeneration or genFrame.identity != "codex" or
      genFrame.topology notin ["host", "private", "isolated"]:
    raise newException(IOError, "Codex service policy query rejected")
  echo $(%*{
    "version": "codex-network-v2",
    "generation": genFrame.generation,
    "policyRevision": genFrame.policyRevision,
    "topology": genFrame.topology,
  })
  0

proc selfTest(): int =
  for invalid in ["", "2", "03", "-1", "2147483648"]:
    var rejected = false
    try: discard parseDescriptor(invalid)
    except ValueError: rejected = true
    if not rejected: return 1
  if validateHandoff(0, 0, 0) == 0: return 1
  let sample = identityPacket(WorkloadFrame(operation: woReady,
    generation: "a".repeat(64), policyRevision: "b".repeat(64),
    topology: "private", dns: "10.202.0.1", dnsPort: 5354, dnsMode: "private"))
  let parsed = parseJson(sample)
  if parsed["version"].getStr() != "mn2-service-v2" or
      parsed["dnsPort"].getInt() != 5354 or
      parsed["dnsMode"].getStr() != "private":
    return 1
  0

try:
  let args = commandLineParams()
  if args == @["--installer-self-test"]: quit(selfTest())
  if args == @["--codex-policy"]: quit(codexPolicySnapshot())
  # Only the exact supported Codex service scope is accepted; no legacy
  # ordinaryScope or compatibilityScope CLI remains.
  if args.len == 4 and args[0] == "--codex":
    quit(acquireCodex(parseDescriptor(args[1]), parseDescriptor(args[2]), parseDescriptor(args[3])))
  quit(1)
except CatchableError as exc:
  stderr.writeLine("labwc-veth-acquire: " & exc.msg)
  quit(1)
