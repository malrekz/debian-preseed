#ifndef LC_EXTENSION_ASYNC_H
#define LC_EXTENSION_ASYNC_H
#include <stddef.h>
/* Borrowed read-only output for the duration of the callback. */
typedef void (*lc_extension_cb)(int result,const char *output,size_t length,void *data);
/* Called only on GTK's owning context; callback executes on that context.
 * Result: 0 validated transport, 1 absent, -1 failed, -4097 cleanup unknown.
 * Caller must validate preference output before using it. */
int lc_extension_start(const char *home,const char *worker,lc_extension_cb cb,void *data);
#endif
