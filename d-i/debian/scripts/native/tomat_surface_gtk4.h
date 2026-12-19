#ifndef LABWC_TOMAT_SURFACE_GTK4_H
#define LABWC_TOMAT_SURFACE_GTK4_H
#include <stddef.h>
#include <stdint.h>

/* The clock callback is synchronous, never retained after run returns.
 * It writes a NUL-terminated label (capacity >= 9), returning 1 on change,
 * 2 on no change, 0 at expiry, or -1 on failure. No exceptions may cross. */
typedef int (*tomat_clock_fn)(char *output, size_t capacity, void *data);
int64_t tomat_monotonic_us(void);
int tomat_surface_run(const char *css, size_t css_size, const char *title,
                      const char *help, int64_t deadline_us,
                      tomat_clock_fn clock, void *data);
#endif
