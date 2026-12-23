#ifndef LABWC_CALENDAR_DAV_HTTP_H
#define LABWC_CALENDAR_DAV_HTTP_H
#include <stddef.h>

struct lc_dav_reply {
    long status;
    char *body;
    size_t body_len;
    char etag[259];
    char location[4097];
};
/* Private worker ABI. The Nim caller owns canonical URL and method admission.
 * Result contains only bounded response data; no raw transport diagnostics. */
void *lc_dav_open(const char *origin, const char *username, const char *password);
void lc_dav_close(void *session);
int lc_dav_perform(void *session, int method, const char *url,
                   const char *body, size_t body_len, const char *etag,
                   int depth, long timeout_ms, size_t body_limit,
                   struct lc_dav_reply *reply);
void lc_dav_clear(struct lc_dav_reply *reply);
/* Pure callback fixture: no curl initialization, network, filesystem or clock. */
int lc_dav_callback_fixture(void);
#endif
