## Stable registration ID, desktop/Wayland identity and canonical URL.
import std/strutils
from std/unicode import validateUtf8
when defined(webappFlatBuild):
  {.compile: "native_webapp_identity_glib.c".}
else:
  {.compile: "identity_glib.c".}

const
  desktopPrefix* = "local.webapp."
  maxUrlBytes* = 4096
  maxTextBytes* = 2048
  reserved = ["defaults", "policy", "applications", "registry", "manager",
              "runtime", "profile", "profiles", "state", "cache", "lock",
              "journal", "tombstones"]

type WebUrl* = object
  canonical*, origin*: string
  insecure*: bool

proc applicationIdRaw(id: cstring): cint {.importc: "webapp_application_id", cdecl.}
proc uriRaw(input: cstring; canonical: pointer; cap: csize_t;
            origin: pointer; originCap: csize_t): cint {.importc: "webapp_uri", cdecl.}

proc validId*(id: string): bool =
  id.len in 1..64 and id[0] in {'a'..'z'} and id[^1] != '-' and
    id.allCharsInSet({'a'..'z', '0'..'9', '-'}) and id notin reserved

proc applicationId*(id: string): string =
  if not validId(id): raise newException(ValueError, "invalid web application ID")
  result = desktopPrefix & id
  if applicationIdRaw(result.cstring) != 1:
    raise newException(ValueError, "invalid GLib application identity")

proc desktopId*(id: string): string =
  applicationId(id) & ".desktop"

proc idFromDesktop*(desktop: string): string =
  if not desktop.startsWith(desktopPrefix) or not desktop.endsWith(".desktop") or
      desktop.len <= desktopPrefix.len + 8:
    raise newException(ValueError, "invalid reserved desktop identity")
  result = desktop[desktopPrefix.len ..< desktop.len - 8]
  if desktopId(result) != desktop:
    raise newException(ValueError, "noncanonical web application identity")

proc displayText*(value: string; required = false): string =
  if value.len > maxTextBytes or (required and value.strip().len == 0) or
      validateUtf8(value) != -1:
    raise newException(ValueError, "invalid web application display text")
  for c in value:
    if ord(c) < 32 or ord(c) == 127:
      raise newException(ValueError, "control character in display text")
  value

proc webUrl*(value: string): WebUrl =
  if value.len notin 1..maxUrlBytes or '\0' in value or validateUtf8(value) != -1:
    raise newException(ValueError, "invalid web application URL")
  var canonical: array[maxUrlBytes + 1, char]
  var origin: array[512, char]
  if uriRaw(value.cstring, addr canonical[0], csize_t(canonical.len),
            addr origin[0], csize_t(origin.len)) != 0:
    raise newException(ValueError, "HTTP(S) URL with unambiguous authority required")
  result.canonical = $cast[cstring](addr canonical[0])
  result.origin = $cast[cstring](addr origin[0])
  result.insecure = result.origin.startsWith("http://")

proc exactOrigin*(value: string): string =
  let url = webUrl(value)
  if url.canonical != url.origin & "/":
    raise newException(ValueError, "scheme and authority only required for an origin")
  url.origin

proc revisionRaw(domain: cstring; a: cstring; alen: csize_t;
                 b: cstring; blen: csize_t; output: pointer; cap: csize_t): cint
  {.importc: "webapp_revision", cdecl.}
proc revisionBytesRaw(domain: cstring; a: pointer; alen: csize_t;
                      b: pointer; blen: csize_t; output: pointer; cap: csize_t): cint
  {.importc: "webapp_revision_bytes", cdecl.}

proc revision*(domain, first, second: string): string =
  if domain.len notin 1..64 or '\0' in domain or '\0' in first or '\0' in second:
    raise newException(ValueError, "invalid web application revision input")
  var digest: array[65, char]
  if revisionRaw(domain.cstring, first.cstring, csize_t(first.len), second.cstring,
                 csize_t(second.len), addr digest[0], csize_t(digest.len)) != 0:
    raise newException(ValueError, "web application revision unavailable")
  $cast[cstring](addr digest[0])

proc revisionBytes*(domain, first, second: string): string =
  ## Binary-safe SHA-256 revision (permits NUL bytes and up to 256 KiB in second).
  if domain.len notin 1..64 or '\0' in domain or '\0' in first or second.len > 262144:
    raise newException(ValueError, "invalid web application binary revision input")
  var digest: array[65, char]
  let aPtr = if first.len > 0: unsafeAddr first[0] else: nil
  let bPtr = if second.len > 0: unsafeAddr second[0] else: nil
  if revisionBytesRaw(domain.cstring, aPtr, csize_t(first.len), bPtr,
                      csize_t(second.len), addr digest[0], csize_t(digest.len)) != 0:
    raise newException(ValueError, "web application binary revision unavailable")
  $cast[cstring](addr digest[0])
