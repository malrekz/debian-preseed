## The only client-side extension entry point; no interpreter is linked.
import ./borrowed_text
{.compile:"extension_async.c".}
{.compile:"../labwc-appearance/safe_fs.c".}
{.compile:"../labwc-appearance/bounded_transport.c".}
type ExtensionCallback* = proc(status:cint; output:BorrowedText; length:csize_t; data:pointer) {.cdecl, raises: [].}
proc lc_extension_start(home,worker:cstring; cb:ExtensionCallback; data:pointer):cint
  {.importc,cdecl,header:"\"extension_async.h\"".}
const Worker = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-calendar-extension-worker"
proc startExtensionEvaluation*(verifiedHome:string; cb:ExtensionCallback):bool =
  lc_extension_start(verifiedHome.cstring,Worker.cstring,cb,nil)!=0
