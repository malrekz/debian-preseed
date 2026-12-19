# Processed udev DRM events, separated from the compositor policy writer.
# Only a readiness marker and a fixed, coalescible refresh notification cross
# the pipe. No device metadata, caller-selected command or modeset authority.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native output monitor target".}
import std/[os, posix]

type
  ConstCString {.importc: "const char*".} = cstring
  UdevText = distinct ConstCString
  Udev {.importc: "struct udev", header: "<libudev.h>", incompleteStruct.} = object
  UdevMonitor {.importc: "struct udev_monitor", header: "<libudev.h>", incompleteStruct.} = object
  UdevDevice {.importc: "struct udev_device", header: "<libudev.h>", incompleteStruct.} = object

{.push importc, header: "<libudev.h>".}
proc udev_new(): ptr Udev
proc udev_unref(context: ptr Udev): ptr Udev
proc udev_monitor_new_from_netlink(context: ptr Udev, name: cstring): ptr UdevMonitor
proc udev_monitor_unref(monitor: ptr UdevMonitor): ptr UdevMonitor
proc udev_monitor_filter_add_match_subsystem_devtype(monitor: ptr UdevMonitor,
    subsystem, devtype: cstring): cint
proc udev_monitor_enable_receiving(monitor: ptr UdevMonitor): cint
proc udev_monitor_get_fd(monitor: ptr UdevMonitor): cint
proc udev_monitor_set_receive_buffer_size(monitor: ptr UdevMonitor, size: cint): cint
proc udev_monitor_receive_device(monitor: ptr UdevMonitor): ptr UdevDevice
proc udev_device_unref(device: ptr UdevDevice): ptr UdevDevice
proc udev_device_get_subsystem(device: ptr UdevDevice): UdevText
proc udev_device_get_devtype(device: ptr UdevDevice): UdevText
proc udev_device_get_action(device: ptr UdevDevice): UdevText
proc udev_device_get_property_value(device: ptr UdevDevice, name: cstring): UdevText
{.pop.}

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <string.h>
#include <sys/signalfd.h>
#include <unistd.h>

static int output_signal_fd(void) {
    /* The only inherited interface is the standard readiness/event pipe.
     * Drop unrelated descriptors before creating the monitor or signalfd. */
    if (close_range(3, ~0U, 0) || fcntl(STDOUT_FILENO, F_GETFD) < 0) return -1;
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGTERM);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGHUP);
    sigaddset(&mask, SIGPIPE);
    if (sigprocmask(SIG_BLOCK, &mask, NULL)) return -1;
    struct sigaction action = {0};
    action.sa_handler = SIG_DFL;
    sigemptyset(&action.sa_mask);
    const int signals[] = {SIGTERM, SIGINT, SIGHUP, SIGPIPE};
    for (unsigned i = 0; i < sizeof(signals)/sizeof(signals[0]); ++i)
        if (sigaction(signals[i], &action, NULL)) return -1;
    return signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
}
static int output_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL);
    return flags < 0 ? -1 : fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}
/* 1 shutdown or pipe closed, 2 DRM socket ready, 0 interrupted, -1 fatal. */
static int output_wait(int sigfd, int monitor) {
    struct pollfd fds[3] = {{sigfd, POLLIN, 0}, {monitor, POLLIN, 0},
                            {STDOUT_FILENO, 0, 0}};
    int result = poll(fds, 3, -1);
    if (result < 0) return errno == EINTR ? 0 : -1;
    if (fds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) return -1;
    if (fds[0].revents || fds[2].revents) return 1;
    if (fds[1].revents & (POLLHUP | POLLNVAL)) return -1;
    return fds[1].revents ? 2 : 0;
}
/* Every write fits PIPE_BUF. A full event pipe already has a pending refresh;
 * coalescing that event is safe, and the listener never blocks on a modeset. */
static int output_message(const char *text, int ready) {
    size_t size = strlen(text);
    ssize_t n;
    do { n = write(STDOUT_FILENO, text, size); } while (n < 0 && errno == EINTR);
    if (n == (ssize_t)size) return 0;
    if (!ready && n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
    return -1;
}
static void output_reset_errno(void) { errno = 0; }
""".}
when isMainModule:
  proc signalFd(): cint {.importc: "output_signal_fd", nodecl.}
proc nonblocking(fd: cint): cint {.importc: "output_nonblocking", nodecl.}
when isMainModule:
  proc waitEvent(signalFd, monitor: cint): cint {.importc: "output_wait", nodecl.}
when isMainModule:
  proc message(text: cstring, ready: cint): cint {.importc: "output_message", nodecl.}
proc resetErrno() {.importc: "output_reset_errno", nodecl.}

proc compareText(value: UdevText; expected: cstring): cint
  {.importc: "strcmp", cdecl, header: "<string.h>".}

proc equal(value: UdevText; expected: cstring): bool {.inline.} =
  cast[pointer](value) != nil and compareText(value,expected)==0

proc relevant(subsystem, devtype, action, hotplug: UdevText, greeter = false): bool =
  if not equal(subsystem, "drm"): return false
  # The greeter historically reconciles every processed DRM add/change/remove
  # event, including drivers that do not publish HOTPLUG or DEVTYPE.
  if greeter:
    return equal(action, "add") or equal(action, "change") or equal(action, "remove")
  equal(hotplug, "1") or
    (equal(devtype, "drm_connector") and
      (equal(action, "add") or equal(action, "remove")))

# Same processed DRM subscription and classifier, exposed to the unified
# event loop. There is no subprocess or alternative text framing in this path.
type DrmMonitor* = object
  context: ptr Udev
  monitor: ptr UdevMonitor
  fd*: cint
  greeter: bool

proc close*(d:var DrmMonitor) =
  if d.monitor!=nil: discard udev_monitor_unref(d.monitor)
  if d.context!=nil: discard udev_unref(d.context)
  d.monitor=nil;d.context=nil;d.fd = -1

proc openDrm*(greeter=false):DrmMonitor =
  result.fd = -1
  result.greeter=greeter
  result.context=udev_new()
  if result.context==nil: raise newException(IOError,"udev context unavailable")
  try:
    result.monitor=udev_monitor_new_from_netlink(result.context,"udev")
    if result.monitor==nil: raise newException(IOError,"udev DRM monitor unavailable")
    if udev_monitor_filter_add_match_subsystem_devtype(result.monitor,"drm",nil)<0:
      raise newException(IOError,"udev DRM filter unavailable")
    discard udev_monitor_set_receive_buffer_size(result.monitor,262144)
    if udev_monitor_enable_receiving(result.monitor)<0:
      raise newException(IOError,"udev DRM subscription failed")
    result.fd=udev_monitor_get_fd(result.monitor)
    if result.fd<0 or nonblocking(result.fd)<0:
      raise newException(IOError,"udev DRM descriptor unavailable")
  except CatchableError:
    result.close()
    raise

proc drain*(d:DrmMonitor):bool =
  if d.monitor==nil: raise newException(IOError,"udev monitor closed")
  var attempts = 0
  while attempts<32:
    inc attempts
    resetErrno()
    let device=udev_monitor_receive_device(d.monitor)
    if device==nil:
      let error=osLastError()
      if error==OSErrorCode(ENOBUFS): result=true
      elif error==OSErrorCode(EINTR): continue
      elif error!=OSErrorCode(0) and error!=OSErrorCode(EAGAIN):
        raiseOSError(error,"udev DRM receive")
      break
    # Classify borrowed udev metadata in place, before releasing the device.
    try:
      if relevant(udev_device_get_subsystem(device),udev_device_get_devtype(device),
          udev_device_get_action(device),udev_device_get_property_value(device,"HOTPLUG"),d.greeter):
        result=true
    finally:
      discard udev_device_unref(device)

when isMainModule and not defined(outputMonitorContractTest):
  proc run(greeter: bool): int =
    let owner = if greeter: "greeter" else: "desktop"
    if getuid() == 0 or geteuid() != getuid() or getEnv("LABWC_SESSION_OWNER") != owner: return 2
    let sigfd = signalFd()
    if sigfd < 0: return 1
    defer: discard posix.close(sigfd)
    var monitor: DrmMonitor
    monitor.fd = -1
    try: monitor = openDrm(greeter)
    except CatchableError: return 1
    defer: monitor.close()
    if nonblocking(1)<0: return 1
    if message("READY\n", 1) != 0: return 1
    while true:
      case waitEvent(sigfd, monitor.fd)
      of 1: return 0
      of -1: return 1
      of 2:
        var refresh = false
        try: refresh = monitor.drain()
        except CatchableError: return 1
        if refresh and message("SUBSYSTEM=drm\nHOTPLUG=1\n\n", 0) != 0: return 0
      else: discard

when isMainModule:
  when defined(outputMonitorContractTest):
    # Synthetic lifecycle and classifier only: no udev, DRM or compositor.
    if paramCount() == 1 and paramStr(1) == "--watch-fixture":
      let sigfd = signalFd()
      if sigfd < 0: quit(1)
      if nonblocking(1) < 0 or message("READY\n", 1) != 0: quit(1)
      while true:
        case waitEvent(sigfd, -1)
        of 1:
          discard posix.close(sigfd)
          quit(0)
        of -1:
          discard posix.close(sigfd)
          quit(1)
        else: discard
    if paramCount() notin 4..5 or (paramCount() == 5 and paramStr(5) != "greeter"): quit(2)
    # Own fixture strings until the synchronous borrowed classification returns.
    let subsystem=paramStr(1)
    let devtype=paramStr(2)
    let action=paramStr(3)
    let hotplug=paramStr(4)
    echo (if relevant(UdevText(subsystem.cstring),UdevText(devtype.cstring),
                      UdevText(action.cstring),UdevText(hotplug.cstring),paramCount()==5): "1" else: "0")
  else:
    if paramCount() == 0: quit(run(false))
    if paramCount() == 1 and paramStr(1) == "--greeter": quit(run(true))
    quit(2)
