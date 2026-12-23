## A fixed proxy exec boundary, never a generic host command launcher.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native D-Bus proxy target".}
import std/[os, posix]
import native_dbus_proxy, native_descriptors

try:
  let args = commandLineParams()
  if args == @["--installer-self-test"]: quit(if proxySelfTest(): 0 else: 1)
  if args.len < 4 or getuid() == 0 or getuid() != geteuid(): quit(1)
  let paths = ProxyPaths(
    binary: "__INSTALLER_PATH_DIR_USR__/bin/xdg-dbus-proxy",
    ownerAnchor: "__INSTALLER_PATH_DIR_USR__",
    sessionSocket: "__INSTALLER_PATH_DIR_RUN_USER__/" & $getuid() & "/bus",
    systemSocket: "__INSTALLER_PATH_DIR_RUN__/dbus/system_bus_socket",
    managedPath: "__INSTALLER_PATH_DIR_USR_LOCAL_SBIN__:__INSTALLER_PATH_DIR_USR_LOCAL_BIN__:__INSTALLER_PATH_DIR_USR__/sbin:__INSTALLER_PATH_DIR_USR__/bin:/sbin:/bin")
  executeProxy(paths, uint32(getuid()), parseDescriptor(args[0]), args[1], args[2], args[3], args[4..^1])
except CatchableError:
  stderr.writeLine("managed filtered D-Bus proxy startup rejected")
  quit(1)
