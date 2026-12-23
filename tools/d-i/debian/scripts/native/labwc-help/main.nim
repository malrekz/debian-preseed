## Single native application entrypoint. Local options require neither GTK
## nor the session bus. The admitted desktop user owns the primary window.
import std/[os, strutils]
import posix
import contract, application, account, library_audit

# The launcher already admits the managed session, but direct invocation of
# this stable ELF is not an alternate authority. Reuse its kernel/NSS
# validators and bound the pre-GTK identity check.
{.emit: """
#include <signal.h>
#include <sys/prctl.h>
#include <unistd.h>
static int help_admission_arm(unsigned seconds) {
    struct sigaction action = {0};
    sigset_t mask;
    action.sa_handler = SIG_DFL;
    if (sigemptyset(&action.sa_mask) || sigaction(SIGALRM, &action, NULL) ||
        sigemptyset(&mask) || sigaddset(&mask, SIGALRM) ||
        sigprocmask(SIG_UNBLOCK, &mask, NULL)) return -1;
    alarm(seconds);
    return 0;
}
static void help_admission_disarm(void) { alarm(0); }
static int help_harden_process(void) {
    /* The managed payload gate has already performed its AppArmor exec
     * transition. Do not set no_new_privs in the shared launcher: that
     * would also affect unrelated application profile transitions. */
    if (prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL) != 0) return -1;
    return prctl(PR_SET_DUMPABLE, 0UL, 0UL, 0UL, 0UL);
}
""".}
proc armAdmission(seconds: cuint): cint {.importc: "help_admission_arm", nodecl.}
proc disarmAdmission() {.importc: "help_admission_disarm", nodecl.}
proc hardenProcess(): cint {.importc: "help_harden_process", nodecl.}

proc admitSession() =
  if armAdmission(6) != 0: raise newException(ValueError, "session admission unavailable")
  defer: disarmAdmission()
  # The manager marker is intentionally not in the closed final payload
  # environment. Kernel membership, NSS identity and owned local sockets
  # are the authority, not a copied LABWC_SESSION_OWNER value.
  requireManagedSession("help")
  # A loaded policy in complain mode is not confinement. Reject missing,
  # unexpected or non-enforcing AppArmor identity before GTK registration.
  requireHelpConfinement(helpUiDomain)
  let desktop = discoverDesktopAccount()
  if getEnv("HOME") != desktop.home or getEnv("USER") != desktop.name or
      getEnv("LOGNAME") != desktop.name or getEnv("XDG_RUNTIME_DIR") != desktop.runtime or
      getEnv("XDG_SESSION_TYPE") != "wayland":
    raise newException(ValueError, "managed desktop identity mismatch")
  assertSessionOpen(desktop)
  let display = getEnv("WAYLAND_DISPLAY")
  if not display.startsWith("wayland-"): raise newException(ValueError, "invalid Wayland socket")
  discard runtimeSocket(desktop, display)
  validateBusAddress(getEnv("DBUS_SESSION_BUS_ADDRESS"), runtimeSocket(desktop, "bus"))
  assertSessionOpen(desktop)

when isMainModule:
  let args = commandLineParams()
  # Firstboot invokes the existing stable ELF directly, never the public
  # launcher or GApplication. No alternate root, output path, session or
  # privileged action is accepted. Ordinary CLI grammar is unchanged.
  if args == @["--verify-installed-library"] and getuid() == 0 and geteuid() == 0:
    if armAdmission(15) != 0 or hardenProcess() != 0: quit(1)
    try:
      verifyInstalledLibrary()
      disarmAdmission()
      quit(0)
    except CatchableError:
      stderr.writeLine("labwc-help: installed release verification failed")
      quit(1)
  case parseRequest(args).kind
  of requestUsage:
    echo HelpUsage
    quit(0)
  of requestVersion:
    echo "Help " & HelpVersion
    quit(0)
  of requestInvalid:
    stderr.writeLine(HelpUsage)
    quit(2)
  else: discard
  if getuid() == 0 or getuid() != geteuid() or
      getEnv("DBUS_SESSION_BUS_ADDRESS").len == 0 or
      getEnv("WAYLAND_DISPLAY").len == 0 or getEnv("XDG_RUNTIME_DIR").len == 0:
    stderr.writeLine("labwc-help: admitted desktop session required")
    quit(1)
  discard umask(Mode(0o077))
  try:
    admitSession()
  except CatchableError:
    stderr.writeLine("labwc-help: managed session identity rejected")
    quit(1)
  if hardenProcess() != 0:
    stderr.writeLine("labwc-help: process hardening unavailable")
    quit(1)
  # The compositor owns ordinary window frames, including native dialogs.
  putEnv("GTK_CSD", "0")
  # Enforce the application-local renderer even at the admitted ELF boundary.
  # Text and document widgets need neither EGL nor GPU buffer allocation.
  putEnv("GSK_RENDERER", "cairo")
  putEnv("GDK_DISABLE", "gl,vulkan,dmabuf")
  # Help is a read-only local viewer. Keep PR_SET_DUMPABLE=0: the portal
  # cannot inspect this process root and no Help operation needs a portal.
  # Scope GTK4 portal opt-out to this executable, not the desktop session.
  putEnv("GDK_DEBUG", "no-portals")
  try:
    quit(runHelp(args))
  except CatchableError:
    stderr.writeLine("labwc-help: native application unavailable")
    quit(1)
