## Native TUI owner; aria2 is the maintained HTTP(S)/BitTorrent protocol engine.
import std/[os, posix, strutils, uri]
import transfer_common

{.compile: "download_policy.c".}
proc transferPolicy(text: cstring; size: csize_t; values: ptr cint): cint {.importc: "transfer_policy", cdecl.}
const
  policyText = staticRead("download_policy.lua")
  aria = "__INSTALLER_PATH_DIR_USR_BIN__/aria2c"
  hexDigits = {'0'..'9', 'a'..'f', 'A'..'F'}

proc validatePercent(value: string) =
  var i = 0
  while i < value.len:
    if value[i] == '%':
      if i + 2 >= value.len or value[i+1] notin hexDigits or value[i+2] notin hexDigits:
        fail("invalid percent encoding")
      i += 3
    else: inc i

proc normalizedMagnet*(raw: string): string =
  if not raw.startsWith("magnet:?") or '#' in raw or raw.len <= 8 or raw.len > 65536:
    fail("expected a BitTorrent magnet URI")
  validatePercent(raw)
  var topic: string
  var fields: seq[string]
  for field in raw[8..^1].split('&'):
    let parts = field.split('=', maxsplit = 1)
    let key = decodeUrl(parts[0]).toLowerAscii
    if key == "xt" and parts.len == 2:
      let value = decodeUrl(parts[1]).toLowerAscii
      if value.startsWith("urn:btih:"):
        let hash = value[9..^1]
        var canonical: string
        if hash.len == 40:
          for ch in hash:
            if ch notin hexDigits: fail("invalid v1 info hash")
          canonical = hash
        elif hash.len == 32:
          var bits = 0
          var accumulator = 0
          for ch in hash:
            let index = "abcdefghijklmnopqrstuvwxyz234567".find(ch)
            if index < 0: fail("invalid base32 info hash")
            accumulator = (accumulator shl 5) or index
            bits += 5
            if bits >= 8:
              bits -= 8
              canonical.add(toHex((accumulator shr bits) and 255, 2).toLowerAscii)
              accumulator = accumulator and ((1 shl bits)-1)
        else: fail("invalid v1 info hash length")
        if topic.len != 0 and topic != canonical: fail("conflicting magnet info hashes")
        topic = canonical
    elif key != "so" and field.len != 0:
      fields.add(field)
  if topic.len == 0: fail("aria2 requires a BitTorrent v1 or hybrid magnet; v2-only is unsupported")
  result = "magnet:?xt=urn:btih:" & topic
  for field in fields: result.add("&" & field)

proc httpSource(raw: string): string =
  validatePercent(raw)
  let parsed = parseUri(raw)
  if parsed.scheme.toLowerAscii notin ["http", "https"] or parsed.hostname.len == 0 or
      parsed.username.len != 0 or parsed.password.len != 0:
    fail("enter an HTTP(S) URL without embedded credentials")
  for ch in raw:
    if ch in {' ', '\\'}: fail("encode spaces and backslashes in URLs")
  raw

proc transfer(mode: int; tuning: array[6, cint]) =
  let raw = prompt(if mode == 1: "HTTP(S) URL" elif mode == 2: "Magnet URI" else: "Local .torrent file")
  if raw.len == 0: raise newException(Cancelled, "empty source")
  let source = if mode == 1: httpSource(raw) elif mode == 2: normalizedMagnet(raw) else: pathInput(raw)
  var fd: cint = -1
  if mode == 3:
    if not source.toLowerAscii.endsWith(".torrent"): fail("expected a .torrent file")
    fd = inputFile(source, torrent = true)
  defer:
    if fd >= 0: discard posix.close(fd)
  let target = destination()
  let name = outputName(if mode == 1: "Final filename" else: "Final download folder", if mode == 1: "download" else: "torrent-download")
  var tx = beginTransaction(target)
  defer: tx.finish()
  var args = @[aria, "--no-conf=true", "--enable-rpc=false", "--dir=.",
    "--allow-overwrite=false", "--auto-file-renaming=false", "--check-integrity=true",
    "--follow-torrent=false", "--follow-metalink=false", "--check-certificate=true",
    "--max-connection-per-server=" & $tuning[0], "--split=" & $tuning[1],
    "--max-tries=" & $tuning[2], "--timeout=" & $tuning[3],
    "--connect-timeout=" & $tuning[4], "--retry-wait=" & $tuning[5],
    "--file-allocation=none", "--summary-interval=10", "--console-log-level=warn"]
  if mode == 1:
    args.add(["--out=" & name, "--", source])
  else:
    tx.prepareDht()
    args.add(["--seed-time=0", "--enable-dht=true", "--enable-dht6=false", "--dht-file-path=./.aria2-dht", "--enable-peer-exchange=true", "--bt-enable-lpd=false", "--bt-save-metadata=false", "--bt-hash-check-seed=false", "--", source])
  tx.run(args, fd, network = true)
  if mode != 1: tx.removeInternal(".aria2-dht")
  tx.publish(name, fileOnly = mode == 1)

proc main() =
  let args = commandLineParams()
  if args == @["--help"]:
    echo "Usage: download-manager [--menu]\nHTTP(S), BitTorrent v1/hybrid magnets and local torrents."
    return
  if args.len != 0 and args != @["--menu"]: quit(64)
  requireTerminal()
  var tuning: array[6, cint]
  if transferPolicy(policyText.cstring, csize_t(policyText.len), addr tuning[0]) != 0:
    fail("invalid embedded LuaJIT download policy")
  while true:
    try:
      let action = menu("Download Manager", ["Download HTTP(S) file", "Download magnet", "Download .torrent file"])
      if action == 0: return
      transfer(action, tuning)
      pauseMenu()
    except Cancelled: return
    except CatchableError as err:
      stderr.writeLine("download-manager: " & safeDisplay(err.msg))

when isMainModule:
  try: main()
  except CatchableError as err:
    stderr.writeLine("download-manager: " & safeDisplay(err.msg))
    quit(1)
