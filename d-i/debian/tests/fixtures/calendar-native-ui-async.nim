## Link the real async socket adapter without starting a task, display,
## service or endpoint. All invalid inputs must fail synchronously.
import ../../scripts/native/calendar/[ui_async,borrowed_text]
proc neverCalled(transport:cint; output:BorrowedText; length:csize_t; data:pointer) {.cdecl, raises: [].} =
  doAssert false
doAssert not startUiRequest("/fixture","",neverCalled)
doAssert not startUiRequest("relative","{}",neverCalled)
doAssert not startUiRequest("/fixture","{}",nil)
