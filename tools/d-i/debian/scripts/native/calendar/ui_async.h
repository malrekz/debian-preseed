#ifndef LC_UI_ASYNC_H
#define LC_UI_ASYNC_H
#include <stddef.h>
/* Callback on the initiating GLib main context. Output borrowed only during
 * callback; the caller must not modify or retain the buffer. No Nim/GTK
 * objects enter the task thread. */
typedef void (*lc_ui_callback)(int transport, const char *output,
                               size_t length, void *data);
/* One fixed socket leaf under the verified user runtime directory. A
 * successful start schedules exactly one callback, with no retry. */
int lc_ui_start(const char *runtime, const char *input, size_t length,
                lc_ui_callback callback, void *data);
#endif
