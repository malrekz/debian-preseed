#ifndef LABWC_CALENDAR_DESKTOP_NOTIFY_H
#define LABWC_CALENDAR_DESKTOP_NOTIFY_H
#include <stdint.h>
/* Only the separately supervised notification worker opens this handle.
 * All timeouts are within the parent's independent hard watchdog. */
void *lc_notify_open(const char *runtime, uint32_t uid);
void lc_notify_close(void *handle);
/* ready=0, unavailable=1, DND active=2, DND unknown=3 */
int lc_notify_readiness(void *handle, int64_t deadline);
/* accepted=0, positively not invoked=1, uncertain=2 */
int lc_notify_once(void *handle, const char *title, const char *body,
                   const char *urgency, int allow_dnd, int64_t deadline);
/* Advisory one-shot watch: 0 change, 1 unavailable, 2 timeout/cancel.
 * No delivery permission; every notification still checks live readiness. */
int lc_notify_watch(const char *runtime,uint32_t uid,int parent_fd,int64_t deadline);
/* Pure signal shape fixture; no session connection. */
int lc_notify_watch_fixture(void);
#endif
