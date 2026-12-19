#ifndef LC_PHONE_HTTP_H
#define LC_PHONE_HTTP_H
#include <stddef.h>
#include <stdint.h>
struct lc_phone_reply {
    long status;
    size_t body_len;
    unsigned retry_seconds;
    char body[16384];
};
/* Fixed root-owned policy directory; no caller-provided filename. */
int lc_phone_policy_read(const char *directory, uint32_t gid, char *out, size_t cap);
/* 0: valid HTTP response, 1: definitely not sent, 2: uncertain. */
int lc_phone_post(const char *url, const char *auth, int provider,
                  const char *body, size_t len, long timeout_ms,
                  struct lc_phone_reply *reply);
int lc_phone_fixture(void);
#endif
