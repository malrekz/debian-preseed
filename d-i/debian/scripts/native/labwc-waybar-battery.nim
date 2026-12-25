# Native, read-only Waybar power-supply listener. Keep Linux-specific
# sockaddr, poll and signalfd layouts in the system C headers.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native battery target".}
import std/[algorithm, json, monotimes, os, posix, strutils]

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
static int battery_signal_fd(void) {
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGTERM);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGHUP);
    sigaddset(&mask, SIGPIPE);
    if (sigprocmask(SIG_BLOCK, &mask, NULL)) return -1;
    return signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
}
static int battery_monitor(void) {
    int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
                    NETLINK_KOBJECT_UEVENT);
    if (fd < 0) return -1;
    int size = 131072;
    (void) setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
    struct sockaddr_nl address = {0};
    address.nl_family = AF_NETLINK;
    address.nl_groups = 1;
    if (bind(fd, (struct sockaddr *)&address, sizeof(address))) {
        close(fd);
        return -1;
    }
    return fd;
}
/* 0 drained, 1 relevant/lost event, 2 unrelated, -1 unusable monitor. */
static int battery_receive(int fd) {
    char packet[65536];
    struct sockaddr_nl sender = {0};
    struct iovec vec = { .iov_base = packet, .iov_len = sizeof(packet) };
    struct msghdr msg = { .msg_name = &sender, .msg_namelen = sizeof(sender),
                          .msg_iov = &vec, .msg_iovlen = 1 };
    ssize_t n = recvmsg(fd, &msg, MSG_DONTWAIT);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        if (errno == EINTR) return 2;
        if (errno == ENOBUFS) return 1;
        return -1;
    }
    if (msg.msg_namelen < sizeof(sender) || sender.nl_family != AF_NETLINK ||
        sender.nl_pid != 0) return 2;
    if (msg.msg_flags & MSG_TRUNC) return 1;
    for (size_t i = 0; i < (size_t)n;) {
        const char *end = memchr(packet + i, 0, (size_t)n - i);
        if (!end) break;
        size_t length = (size_t)(end - (packet + i));
        if (length == sizeof("SUBSYSTEM=power_supply") - 1 &&
            !memcmp(packet + i, "SUBSYSTEM=power_supply", length)) return 1;
        i += length + 1;
    }
    return 2;
}
static int battery_wait(int sigfd, int monitor, int timeout) {
    /* A closed consumer must wake the listener even if its status never
     * changes. No POLLOUT interest: a healthy pipe is normally writable. */
    struct pollfd fds[3] = {{sigfd, POLLIN, 0}, {monitor, POLLIN, 0},
                            {STDOUT_FILENO, 0, 0}};
    int result = poll(fds, 3, timeout);
    if (result < 0) return errno == EINTR ? 0 : -1;
    if (fds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) return -1;
    if (fds[0].revents || fds[2].revents) return 1;
    if (fds[1].revents & (POLLHUP | POLLNVAL)) return 3;
    return fds[1].revents ? 2 : 0;
}
static int64_t battery_now_ms(void) {
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC, &value) < 0) return -1;
    return (int64_t)value.tv_sec * 1000 + value.tv_nsec / 1000000;
}
/* Never let an unresponsive consumer indefinitely hold up shutdown. */
static int battery_publish(int sigfd, const char *data, size_t length) {
    int flags = fcntl(STDOUT_FILENO, F_GETFL);
    if (flags < 0 || fcntl(STDOUT_FILENO, F_SETFL, flags | O_NONBLOCK)) return -1;
    int result = 0;
    int64_t start = battery_now_ms();
    if (start < 0) { (void)fcntl(STDOUT_FILENO, F_SETFL, flags); return -1; }
    for (size_t offset = 0; offset < length;) {
        int64_t now = battery_now_ms();
        if (now < 0 || now - start >= 2000) { result = 1; break; }
        struct pollfd signal = {sigfd, POLLIN, 0};
        if (poll(&signal, 1, 0) > 0) { result = 1; break; }
        ssize_t n = write(STDOUT_FILENO, data + offset, length - offset);
        if (n > 0) { offset += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno == EPIPE) { result = 1; break; }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd fds[2] = {{sigfd, POLLIN, 0}, {STDOUT_FILENO, POLLOUT, 0}};
            int rc = poll(fds, 2, (int)(2000 - (now - start)));
            if (rc < 0 && errno == EINTR) continue;
            if (rc > 0 && !fds[0].revents && (fds[1].revents & POLLOUT)) continue;
            result = 1;
            break;
        }
        result = -1;
        break;
    }
    (void)fcntl(STDOUT_FILENO, F_SETFL, flags);
    return result;
}
""".}
proc signalFd(): cint {.importc: "battery_signal_fd", nodecl.}
proc monitorFd(): cint {.importc: "battery_monitor", nodecl.}
proc receiveEvent(fd: cint): cint {.importc: "battery_receive", nodecl.}
proc waitEvent(signalFd, monitorFd, timeout: cint): cint {.importc: "battery_wait", nodecl.}
proc publish(fd: cint, data: cstring, length: csize_t): cint {.importc: "battery_publish", nodecl.}

when not defined(waybarBatteryContractTest):
  const powerRoot = "__INSTALLER_PATH_DIR_SYS__/class/power_supply"
type Battery = object
  name, state: string
  capacity, energyNow, energyFull, full, design, cycles: int64

proc value(device, name: string): string =
  let fd = posix.open((device / name).cstring, O_RDONLY or O_CLOEXEC or O_NONBLOCK)
  if fd < 0: return ""
  defer: discard posix.close(fd)
  var info: Stat
  if fstat(fd, info) != 0 or not S_ISREG(info.st_mode): return ""
  var data: array[65, char]
  var used = 0
  var readRem = 8
  while readRem > 0:
    dec readRem
    if used == data.len: return ""
    let count = posix.read(fd, addr data[used], data.len - used)
    if count < 0:
      if osLastError() == OSErrorCode(EINTR): continue
      return ""
    if count == 0:
      result = newString(used)
      if used > 0: copyMem(addr result[0], addr data[0], used)
      for ch in result:
        if ord(ch) > 127 or ch == '\0': return ""
      return result.strip()
    used += count
  return ""

proc number(device, name: string): int64 =
  let raw = value(device, name)
  if raw.len == 0 or raw.len > 12: return -1
  for ch in raw:
    if ch notin {'0'..'9'}: return -1
  return int64(parseBiggestInt(raw))

proc roundedRatio(numerator, denominator: int64): int64 =
  # Exact nearest integer with ties-to-even, avoiding floating-point drift.
  let quotient = numerator div denominator
  let remainder = numerator mod denominator
  quotient + (if remainder * 2 > denominator or
                  (remainder * 2 == denominator and quotient mod 2 == 1): 1 else: 0)

proc escapeMarkup(value: string): string =
  for ch in value:
    case ch
    of '&': result.add("&amp;")
    of '<': result.add("&lt;")
    of '>': result.add("&gt;")
    of '"': result.add("&quot;")
    of '\'': result.add("&#x27;")
    else: result.add(ch)

proc output(root: string): JsonNode =
  var devices: seq[string]
  try:
    var seen = 0
    for kind, name in walkDir(root, relative = true):
      if seen >= 64: break
      inc seen
      if kind in {pcDir, pcLinkToDir}:
        var safe = true
        for ch in name:
          if ord(ch) < 32 or ord(ch) > 126: safe = false
        if safe: devices.add(name)
    devices.sort()
  except OSError:
    devices.setLen(0)
  var batteries: seq[Battery]
  var acOnline = false
  for name in devices:
    let device = root / name
    let kind = value(device, "type")
    if kind in ["Mains", "USB", "USB_C", "USB_PD"] and number(device, "online") == 1:
      acOnline = true
    if kind != "Battery" or batteries.len >= 16: continue
    let capacity = number(device, "capacity")
    if capacity < 0 or capacity > 100: continue
    var state = value(device, "status")
    if state notin ["Charging", "Discharging", "Full", "Not charging", "Unknown"]:
      state = "Unknown"
    let energyFull = number(device, "energy_full")
    let full = if energyFull > 0: energyFull else: number(device, "charge_full")
    let energyDesign = number(device, "energy_full_design")
    let design = if energyDesign > 0: energyDesign else: number(device, "charge_full_design")
    batteries.add(Battery(name: name, state: state, capacity: capacity,
      energyNow: number(device, "energy_now"), energyFull: energyFull,
      full: full, design: design, cycles: number(device, "cycle_count")))
  if batteries.len == 0:
    return %*{"text": "—", "alt": "default", "class": "unknown", "tooltip": "No battery detected"}
  var weighted = true
  var energy, total, percent: int64
  var charging, discharging, notCharging: bool
  var allFull = true
  var detail: seq[string]
  for battery in batteries:
    if battery.energyNow < 0 or battery.energyFull <= 0: weighted = false
    else:
      energy += battery.energyNow
      total += battery.energyFull
    percent += battery.capacity
    charging = charging or battery.state == "Charging"
    discharging = discharging or battery.state == "Discharging"
    notCharging = notCharging or battery.state == "Not charging"
    allFull = allFull and battery.state == "Full"
    var description = escapeMarkup(battery.name) & ": " & $battery.capacity & "% (" & battery.state & ")"
    if battery.full > 0 and battery.design > 0:
      description.add("  Health " & $min(100'i64, roundedRatio(100 * battery.full, battery.design)) & "%")
    if battery.cycles >= 0: description.add("  Cycles " & $battery.cycles)
    detail.add(description)
  let capacity = if weighted: min(100'i64, roundedRatio(energy * 100, total))
                 else: roundedRatio(percent, int64(batteries.len))
  let state = if charging: "charging" elif discharging: "discharging"
              elif allFull: "full" elif acOnline: "plugged"
              elif notCharging: "not-charging" else: "unknown"
  let level = if capacity <= 15: "critical" elif capacity <= 30: "warning" else: ""
  var classes = @[state]
  var alt: seq[string]
  if state in ["charging", "full", "plugged", "not-charging"]: alt.add(state)
  if level != "":
    classes.add(level)
    alt.add(level)
  return %*{"text": $capacity & "%", "alt": (if alt.len == 0: "default" else: alt.join("-")),
            "class": classes, "tooltip": detail.join("\n")}

proc nowMs(): int64 = getMonoTime().ticks div 1_000_000

proc watch(root: string, monitorEnabled = true): int =
  let sigfd = signalFd()
  if sigfd < 0: return 1
  defer: discard posix.close(sigfd)
  var monitor = -1.cint
  defer:
    if monitor >= 0: discard posix.close(monitor)
  var last = ""
  var lastScan = -1000'i64
  var due = 0'i64
  while true:
    let now = nowMs()
    let next = max(due, lastScan + 1000)
    if now >= next:
      # Subscribe before the snapshot, including after monitor loss, so a
      # change during the read is delivered rather than missed for a minute.
      if monitorEnabled and monitor < 0: monitor = monitorFd()
      let rendered = $output(root) & "\n"
      if rendered != last:
        let published = publish(sigfd, rendered.cstring, csize_t(rendered.len))
        if published != 0: return (if published < 0: 1 else: 0)
        last = rendered
      lastScan = now
      due = now + 60_000
    let timeout = cint(max(0'i64, max(due, lastScan + 1000) - nowMs()))
    case waitEvent(sigfd, monitor, timeout)
    of 1: return 0
    of 2:
      var eventRem = 32
      while eventRem > 0:
        dec eventRem
        let received = receiveEvent(monitor)
        if received == 0: break
        if received == 1: due = 0
        if received < 0:
          discard posix.close(monitor)
          monitor = -1
          due = 0
          break
    of 3:
      if monitor >= 0: discard posix.close(monitor)
      monitor = -1
      due = 0
    of -1: return 1
    else: discard

proc main(): int =
  when defined(waybarBatteryContractTest):
    # Synthetic data only. The test binary never opens a netlink socket.
    if paramCount() == 2 and paramStr(1) == "--watch-fixture":
      return watch(paramStr(2), false)
    if paramCount() != 1: return 2
    echo $output(paramStr(1))
    return 0
  else:
    if getuid() == 0 or geteuid() != getuid(): return 2
    if paramCount() == 0:
      echo $output(powerRoot)
      return 0
    if paramCount() == 1 and paramStr(1) == "--watch": return watch(powerRoot)
    return 2

when isMainModule:
  try:
    quit(main())
  except CatchableError:
    stderr.writeLine("labwc-waybar-battery: unavailable")
    quit(1)
