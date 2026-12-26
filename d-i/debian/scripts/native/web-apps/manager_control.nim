## Single-owner session toggle controller for labwc-webapp-manager.
## Handles --toggle, --open, --close without initializing GTK, enforcing the
## closed -> starting -> mapped -> closing -> closed finite state machine via
## authenticated per-session SOCK_SEQPACKET IPC + direct systemd1 D-Bus StartUnit.
import std/[json, os, posix, strutils]
import ../session/account
import control_ipc

{.compile: "manager_control.c".}

proc toggleLockRaw(dir: cstring; uid: uint32; timeoutMs: cint): cint
  {.importc: "webapp_mgr_toggle_lock", cdecl.}
proc bindLockRaw(dir: cstring; uid: uint32; timeoutMs: cint): cint
  {.importc: "webapp_mgr_bind_lock", cdecl.}
proc writeHandoffRaw(dir, connector, sessionKey: cstring; uid: uint32): cint
  {.importc: "webapp_mgr_write_handoff", cdecl.}
proc waitGoneRaw(dir, sockPath: cstring; timeoutMs: cint): cint
  {.importc: "webapp_mgr_wait_gone", cdecl.}
proc startUnitRaw(timeoutMs: cint): cint
  {.importc: "webapp_mgr_start_unit", cdecl.}

proc acquireToggleLock*(dir: string; uid: uint32; timeoutMs = 3000): cint =
  toggleLockRaw(dir.cstring, uid, cint(timeoutMs))

proc acquireBindLock*(dir: string; uid: uint32; timeoutMs = 3000): cint =
  bindLockRaw(dir.cstring, uid, cint(timeoutMs))

proc validConnector*(s: string): bool =
  if s.len notin 1..128: return false
  for ch in s:
    if ch notin {'a'..'z', 'A'..'Z', '0'..'9', '-', '_', '.'}: return false
  true

proc sessionKey*(account: DesktopAccount): string =
  ## Derive a bounded session token bound to this active Wayland session.
  var raw = getEnv("LABWC_WEBAPP_MANAGER_SESSION").strip()
  if raw.len == 0:
    raw = getEnv("XDG_SESSION_ID").strip()
  if raw.len == 0:
    raw = getEnv("WAYLAND_DISPLAY").strip()
  if raw.len == 0:
    raw = "default"
  for ch in raw:
    if result.len >= 32: break
    if ch in {'a'..'z', 'A'..'Z', '0'..'9', '-', '_'}:
      result.add(ch)
  if result.len == 0: result = "default"

proc managerDir*(runtimeDir: string): string =
  runtimeDir & "/labwc/web-apps"

proc managerSocketPath*(account: DesktopAccount): string =
  result = managerDir(account.runtime) & "/manager-" & sessionKey(account) & ".sock"
  if result.len >= 107:
    result = managerDir(account.runtime) & "/manager.sock"

const managerPeerLabel = "labwc-webapp-manager (enforce)"

proc probeManager(sockPath: string; uid: uint32): ControlReply =
  sendInstanceCommand(sockPath, uid, "status", timeoutMs = 400,
    requireSupervisorLabel = false, requiredLabel = managerPeerLabel)

proc requestClose(sockPath: string; uid: uint32): ControlReply =
  sendInstanceCommand(sockPath, uid, "close", timeoutMs = 1500,
    requireSupervisorLabel = false, requiredLabel = managerPeerLabel)

proc requestPresent(sockPath: string; uid: uint32; connector: string): ControlReply =
  sendInstanceCommand(sockPath, uid, "present", extra = %*{"output": connector},
    timeoutMs = 1000, requireSupervisorLabel = false, requiredLabel = managerPeerLabel)

proc runManagerControl*(action, explicitConnector: string): int =
  ## Action in {"toggle", "open", "close"}. Never initializes GTK.
  if action notin ["toggle", "open", "close"]: return 64
  var connector = explicitConnector
  if connector.len == 0:
    let fromWaybar = getEnv("WAYBAR_OUTPUT_NAME").strip()
    if validConnector(fromWaybar):
      connector = fromWaybar
  elif not validConnector(connector):
    return 64

  let account = discoverDesktopAccount()
  assertSessionOpen(account)
  if not ensureWebAppRuntimeDirs(account.runtime, account.uid):
    return 1

  let dir = managerDir(account.runtime)
  let lockFd = toggleLockRaw(dir.cstring, account.uid, 3000)
  if lockFd < 0: return 1
  defer: discard posix.close(lockFd)

  let sock = managerSocketPath(account)
  let status = probeManager(sock, account.uid)
  let alive = status.ok and status.payload != nil
  let curState = if alive: status.payload.getOrDefault("state").getStr("") else: ""
  let curOutput = if alive: status.payload.getOrDefault("output").getStr("") else: ""

  case action
  of "close":
    if not alive or curState == "closing": return 0
    discard requestClose(sock, account.uid)
    0
  of "open":
    if alive and curState == "closing":
      if waitGoneRaw(dir.cstring, sock.cstring, 5000) != 0:
        return 1
    elif alive and curState in ["starting", "mapped"]:
      if connector.len == 0 or connector == curOutput:
        discard requestPresent(sock, account.uid, connector)
        return 0
      # Relocate to newly requested connector: close cleanly, wait reactively, start fresh.
      let closed = requestClose(sock, account.uid)
      if closed.ok and closed.payload != nil and
          closed.payload.getOrDefault("state").getStr("") == "confirming":
        return 0
      if waitGoneRaw(dir.cstring, sock.cstring, 5000) != 0:
        return 1
    if writeHandoffRaw(dir.cstring, connector.cstring, sessionKey(account).cstring, account.uid) != 0:
      return 1
    if startUnitRaw(8000) != 0: return 1
    0
  of "toggle":
    if alive and curState == "closing":
      if waitGoneRaw(dir.cstring, sock.cstring, 5000) != 0:
        return 1
    elif alive and curState in ["starting", "mapped"]:
      if connector.len > 0 and curOutput.len > 0 and connector != curOutput:
        # Clicked on a DIFFERENT monitor: close on old output, reopen on clicked output.
        let closed = requestClose(sock, account.uid)
        if closed.ok and closed.payload != nil and
            closed.payload.getOrDefault("state").getStr("") == "confirming":
          return 0
        if waitGoneRaw(dir.cstring, sock.cstring, 5000) != 0:
          return 1
        if writeHandoffRaw(dir.cstring, connector.cstring, sessionKey(account).cstring, account.uid) != 0:
          return 1
        if startUnitRaw(8000) != 0: return 1
        return 0
      # Same monitor (or unspecified): toggle closed cleanly (zero resident daemon).
      discard requestClose(sock, account.uid)
      return 0
    # Closed -> write handoff and start transient user unit.
    if writeHandoffRaw(dir.cstring, connector.cstring, sessionKey(account).cstring, account.uid) != 0:
      return 1
    if startUnitRaw(8000) != 0: return 1
    0
  else:
    64

proc managerControlSelfTest*(): bool =
  validConnector("DP-1") and validConnector("eDP-1") and validConnector("HDMI-A-1") and
    not validConnector("") and not validConnector("DP 1") and not validConnector("../bad")
