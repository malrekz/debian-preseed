## Podman-specific MN2 service handoff ABI. Reusable networking code has no launcher CLI.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native lease target".}
import std/[os, posix, json, strutils]
import native_deadlines, native_serialization, native_seqpacket, managed_network_workload_ipc

{.emit: """
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>
static int mv_init(void) {
    int type = 0, domain = 0;
    socklen_t tlen = sizeof type, dlen = sizeof domain;
    struct sockaddr_un peer;
    socklen_t plen = sizeof peer;
    if (fcntl(3, F_GETFD) < 0 ||
        getsockopt(4, SOL_SOCKET, SO_TYPE, &type, &tlen) || type != SOCK_SEQPACKET ||
        getsockopt(4, SOL_SOCKET, SO_DOMAIN, &domain, &dlen) || domain != AF_UNIX ||
        getpeername(4, (struct sockaddr*)&peer, &plen) ||
        fcntl(3, F_SETFD, FD_CLOEXEC) || fcntl(4, F_SETFD, FD_CLOEXEC) ||
        syscall(SYS_close_range, 5, ~0U, 0)) return -1;
    return 0;
}
""".}
proc initHandoff(): cint {.importc: "mv_init", nodecl.}

proc fail() {.noreturn.} =
  raise newException(ValueError, "native network lease rejected")

proc podmanReceiptPacket(frame: WorkloadFrame): string =
  $(%*{
    "version": "mn2-service-v2",
    "generation": frame.generation,
    "policyRevision": frame.policyRevision,
    "topology": frame.topology,
    "dns": frame.dns,
    "dnsPort": frame.dnsPort,
    "dnsMode": frame.dnsMode,
    "interface": "tap0",
  })

proc acquire(): int =
  if initHandoff() != 0: fail()
  defer:
    discard posix.close(3)
    discard posix.close(4)
  let deadline = deadlineAfter(workloadClientHandoffTimeoutMs)
  let broker = connectWorkload(deadline, @[])
  var transferred = false
  defer:
    if not transferred and broker >= 3: discard posix.close(broker)
  sendWorkloadUntil(broker, WorkloadFrame(operation: woServiceQuery, identity: "podman"),
    [], deadline, [])
  let genFrame = awaitWorkload(broker, deadline, [])
  if genFrame.operation != woGeneration or genFrame.identity != "podman": fail()
  sendWorkloadUntil(broker, WorkloadFrame(operation: woServiceEnroll, identity: "podman",
    generation: genFrame.generation, policyRevision: genFrame.policyRevision),
    [3.cint], deadline, [])
  let readyFrame = awaitWorkload(broker, deadline, [])
  if readyFrame.operation != woReady or readyFrame.generation != genFrame.generation or
      readyFrame.policyRevision != genFrame.policyRevision:
    fail()
  let packet = podmanReceiptPacket(readyFrame)
  if sendRight(4, broker, packet.cstring, csize_t(packet.len), deadline) != 0: fail()
  transferred = true
  0

proc selfTest(): int =
  let sample = podmanReceiptPacket(WorkloadFrame(operation: woReady,
    generation: "0".repeat(64), policyRevision: "1".repeat(64),
    topology: "private", dns: "10.202.0.1", dnsPort: 5354, dnsMode: "private"))
  let parsed = parseManagedJson(sample, 4096)
  if parsed["version"].getStr() != "mn2-service-v2" or
      parsed["dns"].getStr() != "10.202.0.1" or
      parsed["interface"].getStr() != "tap0":
    return 1
  for bad in ["{\"a\":1,\"\\u0061\":2}", "[1.0]", "[01]", "[NaN]", "[\"\\uD800\"]",
              repeat("[", 34) & repeat("]", 34)]:
    var rejected = false
    try: discard parseManagedJson(bad, 4096)
    except ValueError: rejected = true
    if not rejected: return 1
  0

try:
  let args = commandLineParams()
  if args == @["--installer-self-test"]: quit(selfTest())
  if args.len notin 0..1: fail()
  quit(acquire())
except CatchableError:
  stderr.writeLine("app-veth-podman-acquire: invalid arguments or lease acquisition failed")
  quit(1)
