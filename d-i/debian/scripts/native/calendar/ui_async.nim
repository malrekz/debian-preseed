## Native GTK client transport. C GTask owns blocking socket I/O and data
## copies. The callback runs on the initiating GLib main context.
import ./[private_worker, borrowed_text]
{.compile:"ui_async.c".}
type UiTransportCallback* = proc(transport:cint; output:BorrowedText; length:csize_t;
                                 data:pointer) {.cdecl, raises: [].}
proc startRaw(runtime,input:cstring; length:csize_t; callback:UiTransportCallback;
              data:pointer):cint {.importc:"lc_ui_start",cdecl,header:"\"ui_async.h\"".}

proc startUiRequest*(verifiedRuntime,input:string; callback:UiTransportCallback;
                     data:pointer=nil):bool =
  if '\0' in verifiedRuntime or input.len notin 1..65536 or callback==nil:return false
  startRaw(verifiedRuntime.cstring,input.cstring,csize_t(input.len),callback,data)!=0
