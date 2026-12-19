## Ordinary-account wallpaper admission. The privileged helper receives
## immutable image bytes only; it never resolves or opens a user pathname.
import std/[os, strutils, options]
import posix
import bounded_json, safe_fs, wallpaper_plan, bounded_transport

type
  WallpaperRoots* = object
    home*, gallery*, greeter*: string
  WallpaperSource* = object
    root*, relative*: string
    owner*: uint32
    managed*: bool

proc cleanAbsolute(path: string): bool =
  if path.len < 2 or path.len > 4096 or path[0] != '/': return false
  for part in path[1 .. ^1].split('/'):
    if part in ["", ".", ".."]: return false
    for ch in part:
      if ord(ch) < 32 or ord(ch) == 127: return false
  true

proc selectSource*(absolute: string; roots: WallpaperRoots; uid: uint32): WallpaperSource =
  ## Classify the canonical resolved name, not a string-prefix lookalike.
  ## The later descriptor walk independently rejects symlinks and unsafe
  ## ownership, even if a pathname changes after realpath.
  if uid == 0 or not cleanAbsolute(absolute) or not cleanAbsolute(roots.home) or
      not cleanAbsolute(roots.gallery) or not cleanAbsolute(roots.greeter):
    invalid("invalid wallpaper selection")
  if absolute.startsWith(roots.gallery & "/"):
    return WallpaperSource(root: roots.gallery, relative: absolute[roots.gallery.len+1 .. ^1])
  let pictures = roots.home & "/Pictures"
  if absolute.startsWith(pictures & "/"):
    return WallpaperSource(root: pictures, relative: absolute[pictures.len+1 .. ^1], owner: uid)
  if absolute.startsWith(roots.greeter & "/"):
    let leaf = absolute[roots.greeter.len+1 .. ^1]
    if assetName(leaf):
      return WallpaperSource(root: roots.greeter, relative: leaf, managed: true)
  invalid("select a wallpaper from the desktop gallery or Pictures")

proc snapshotWallpaper*(value: string; roots: WallpaperRoots; uid: uint32): string =
  if uid == 0 or uid != uint32(getuid()) or getuid() != geteuid():
    invalid("ordinary desktop account required")
  if value.len == 0 or value.len > 4096: invalid("invalid wallpaper path")
  for ch in value:
    if ord(ch) < 32 or ord(ch) == 127: invalid("invalid wallpaper path")
  let expanded = if value.startsWith("~/"): roots.home & value[1 .. ^1] else: value
  if expanded.startsWith("~"): invalid("unsupported wallpaper home expansion")
  let source = selectSource(expandFilename(expanded), roots, uid)
  var tree = openTree(source.root, source.owner)
  let data = tree.read(source.relative, MaxWallpaperBytes, nonExecutable = true)
  if data.isNone: invalid("wallpaper source disappeared")
  result = data.get()
  discard imageSuffix(result)
  if source.managed and wallpaperName(result) != source.relative:
    invalid("managed wallpaper identity does not match its content")

proc currentGreeterWallpaper*(greeterRoot: string): Option[string] =
  if not cleanAbsolute(greeterRoot): invalid("invalid greeter wallpaper root")
  var tree = openTree(greeterRoot, 0)
  let css = tree.read("gtkgreet.css", 2 * 1024 * 1024, exactMode = 0o644)
  if css.isNone: invalid("greeter stylesheet unavailable")
  let name = currentWallpaper(css.get(), greeterRoot)
  if name.isSome:
    if tree.probeSize(name.get(), MaxWallpaperBytes).isNone:
      invalid("referenced greeter wallpaper is unavailable")
    return some(greeterRoot & "/" & name.get())
  none(string)

proc requestWallpaper*(value: string; roots: WallpaperRoots; uid: uint32;
                       trustedHelper: string): CommandResult =
  let bytes = snapshotWallpaper(value, roots, uid)
  privilegedCommand(trustedHelper, wallpaperAction, input = bytes)
