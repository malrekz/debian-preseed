## Pure source-admission fixture; no installed files or services.
import bounded_json, wallpaper_account, wallpaper_plan

template rejects(body: untyped) =
  block:
    var rejected = false
    try: body
    except DataError: rejected = true
    doAssert rejected

let roots = WallpaperRoots(home: "/home/test", gallery: "/usr/share/backgrounds/desktop",
  greeter: "/etc/greetd")
let uid = 1000'u32
let own = selectSource("/home/test/Pictures/album/a.png", roots, uid)
doAssert own.owner == uid and own.relative == "album/a.png"
let gallery = selectSource("/usr/share/backgrounds/desktop/a.jpg", roots, uid)
doAssert gallery.owner == 0 and not gallery.managed
let name = wallpaperName("\x89PNG\r\n\x1a\n")
let managed = selectSource("/etc/greetd/" & name, roots, uid)
doAssert managed.managed and managed.owner == 0 and managed.relative == name
for path in ["/home/test/Pictures-other/a.png", "/home/test/Pictures/../secret",
             "/home/test/Pictures//a.png", "/etc/greetd/gtkgreet.css",
             "/etc/greetd/sub/" & name, "/tmp/a.png"]:
  rejects:
    discard selectSource(path, roots, uid)
rejects:
  discard selectSource("/home/test/Pictures/a.png", roots, 0)
