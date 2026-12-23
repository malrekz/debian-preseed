## Fixed Waybar/desktop shortcut launcher. Resolve the effective desktop
## entry through GIO and honor its Exec field codes without a shell or a
## capability-registry ID. The separate AppArmor domain only admits the
## existing application/terminal launchers, not arbitrary package commands.
when not defined(linux):
  {.error: "Linux desktop launch required".}
import std/[os, posix]

{.emit: """
#include <gio/gio.h>
#include <gio/gdesktopappinfo.h>
#include <string.h>

static int favorite_launch(const char *id,const char *first,const char *second) {
    GAppInfo *app = id ? G_APP_INFO(g_desktop_app_info_new(id)) :
                        g_app_info_get_default_for_type("inode/directory",FALSE);
    if (!app) return 0;
    int success=0;
    if (!G_IS_DESKTOP_APP_INFO(app)) goto done;
    GDesktopAppInfo *desktop=G_DESKTOP_APP_INFO(app);
    const char *selected=g_app_info_get_id(app);
    const char *exe=g_app_info_get_executable(app);
    gchar *type=g_desktop_app_info_get_string(desktop,"Type");
    int application=type && !strcmp(type,"Application");
    g_free(type);
    if (!application || !selected || (id && strcmp(id,selected)) ||
        g_desktop_app_info_get_is_hidden(desktop) ||
        g_desktop_app_info_get_boolean(desktop,"DBusActivatable") ||
        g_desktop_app_info_get_boolean(desktop,"Terminal") ||
        !exe || (strcmp(exe,first) && (!second || strcmp(exe,second)))) goto done;
    /* No shell reconstruction or fallback to a raw vendor command. GIO
     * resolves %k and the usual empty file/URL argument list itself. */
    GAppLaunchContext *context=g_app_launch_context_new();
    GError *error=NULL;
    success=g_app_info_launch(app,NULL,context,&error);
    if (error) g_error_free(error);
    g_object_unref(context);
done:
    g_object_unref(app);
    return success;
}
""".}
proc launchRaw(id,first,second:cstring):cint {.importc:"favorite_launch",nodecl.}

const
  managed="__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-app"
  terminal="__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-terminal"

proc main():int =
  if getuid()==0 or getuid()!=geteuid() or paramCount()!=1:return 2
  let favorite=paramStr(1)
  if favorite notin ["terminal","files","notes","tuta","sleek","browser",
      "passwords","music","sync"]:return 2
  for key in ["GIO_LAUNCH_DESKTOP","GIO_EXTRA_MODULES","GIO_MODULE_DIR",
      "GI_TYPELIB_PATH","GIO_USE_VFS","GIO_USE_VOLUME_MONITOR"]:
    delEnv(key)
  let launched = case favorite
    of "terminal":launchRaw("foot.desktop",terminal.cstring,nil)
    of "files":launchRaw(nil,managed.cstring,nil)
    of "notes":launchRaw("l3afpad.desktop",managed.cstring,nil)
    of "tuta":launchRaw("tutanota-desktop.desktop",managed.cstring,nil)
    of "sleek":launchRaw("sleek.desktop",managed.cstring,nil)
    of "browser":launchRaw("vivaldi-stable.desktop",managed.cstring,nil)
    of "passwords":launchRaw("bitwarden.desktop",managed.cstring,nil)
    of "music":launchRaw("spotify.desktop",managed.cstring,nil)
    of "sync":launchRaw("Filen.desktop",managed.cstring,nil)
    else:0.cint
  if launched==0:
    stderr.writeLine("managed desktop favorite unavailable or not reconciled")
    return 1
  0

try:quit(main())
except CatchableError:
  stderr.writeLine("managed desktop favorite rejected")
  quit(2)
