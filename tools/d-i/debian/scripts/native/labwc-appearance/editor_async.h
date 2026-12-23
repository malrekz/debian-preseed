#ifndef AP_EDITOR_ASYNC_H
#define AP_EDITOR_ASYNC_H
#include <stddef.h>
/* Callback on the initiating GLib main context. Output is borrowed only
 * during the callback and must not be modified; the worker thread never invokes Nim or GTK. */
typedef void (*ap_editor_callback)(int transport, int status,
    char *output, size_t output_len, char *diagnostics,
    size_t diagnostic_len, void *data);
int ap_editor_start(const char *worker, const char *input, size_t length,
                    int mutation, ap_editor_callback callback, void *data);
#endif
