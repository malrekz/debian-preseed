## Safe local icon ingestion & rasterization wrapper for labwc-webapp and
## labwc-webapp-manager. Never makes network requests, never accepts SVG/XML,
## and validates size/dimensions before pixel allocation.
import std/strutils
import ../session/account

{.compile: "icon_store.c".}

const
  maxIconInputBytes* = 2 * 1024 * 1024
  maxIconOutputBytes* = 256 * 1024

proc readHomeRaw(home, relative: cstring; uid: uint32;
                 output: pointer; cap: csize_t; outLen: ptr csize_t): cint
  {.importc: "webapp_icon_read_home", cdecl.}

proc readPortalDocRaw(runtimeDir, docId, leaf: cstring; uid: uint32;
                      output: pointer; cap: csize_t; outLen: ptr csize_t): cint
  {.importc: "webapp_icon_read_portal_doc", cdecl.}

proc rasterizeRaw(input: pointer; inLen: csize_t;
                  output: pointer; outCap: csize_t; outLen: ptr csize_t): cint
  {.importc: "webapp_icon_rasterize", cdecl.}

proc iconSelfTestRaw(): cint {.importc: "webapp_icon_self_test", cdecl.}

proc rasterizeIconBytes*(raw: string): string =
  ## Validate PNG/JPEG/WebP magic and <= 2048x2048 dimensions, decode and scale
  ## to a normalized 128x128 RGBA PNG (<= 256 KiB).
  if raw.len < 8 or raw.len > maxIconInputBytes:
    raise newException(ValueError, "icon file exceeds 2 MiB limit or is empty")
  result = newString(maxIconOutputBytes)
  var outLen: csize_t = 0
  if rasterizeRaw(unsafeAddr raw[0], csize_t(raw.len), addr result[0],
                  csize_t(result.len), addr outLen) != 0 or
      outLen == 0 or outLen > csize_t(maxIconOutputBytes):
    raise newException(ValueError,
      "icon must be a valid local PNG, JPEG, or WebP image (max 2048x2048)")
  result.setLen(int(outLen))

proc rasterizeLocalIcon*(account: DesktopAccount; selected: string): string =
  ## Open a user-selected local icon safely via openat2 (either under verified
  ## $HOME or under the user's XDG Document Portal /run/user/<uid>/doc/<id>/<leaf>)
  ## and rasterize to a bounded 128x128 PNG.
  if selected.len == 0 or selected.len >= 4096 or '\0' in selected:
    raise newException(ValueError, "invalid local icon path")
  var raw = newString(maxIconInputBytes)
  var readLen: csize_t = 0
  let docPrefix = account.runtime & "/doc/"
  if selected.startsWith(docPrefix):
    let tail = selected[docPrefix.len..^1]
    let slash = tail.find('/')
    if slash <= 0 or slash >= tail.high or tail.find('/', slash + 1) != -1:
      raise newException(ValueError, "invalid portal document icon path")
    let docId = tail[0 ..< slash]
    let leaf = tail[slash + 1 .. ^1]
    if readPortalDocRaw(account.runtime.cstring, docId.cstring, leaf.cstring,
                        account.uid, addr raw[0], csize_t(raw.len), addr readLen) != 0:
      raise newException(ValueError, "cannot safely read portal icon file")
  else:
    var relative = selected
    if selected.startsWith("/"):
      let homePrefix = account.home & "/"
      if not selected.startsWith(homePrefix):
        raise newException(ValueError, "icon file must be under the verified account home or document portal")
      relative = selected[homePrefix.len..^1]
    if relative.len == 0 or relative.startsWith("/"):
      raise newException(ValueError, "invalid local icon path")
    if readHomeRaw(account.home.cstring, relative.cstring, account.uid,
                   addr raw[0], csize_t(raw.len), addr readLen) != 0:
      raise newException(ValueError, "cannot safely read local icon file (symlinks/cross-mount/over-2MiB rejected)")
  if readLen == 0 or readLen > csize_t(maxIconInputBytes):
    raise newException(ValueError, "empty or oversized local icon file")
  raw.setLen(int(readLen))
  rasterizeIconBytes(raw)

proc iconSelfTest*(): bool =
  iconSelfTestRaw() == 1
