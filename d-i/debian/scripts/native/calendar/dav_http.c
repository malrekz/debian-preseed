/* Dedicated bounded libcurl transport. No credentials in argv, logs, URLs
 * or responses. A single thread in the confined network process owns this
 * handle. Do not call from GTK or admit user-controlled arbitrary HTTP. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dav_http.h"
#include <curl/curl.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#define MAX_BODY (4u * 1024u * 1024u)
#define MAX_REQUEST (256u * 1024u)
#define MAX_HEADERS (64u * 1024u)
#define MAX_HEADER_LINE 8192u
#define MAX_URL 4096u

struct session {
    CURL *easy;
    char *origin, *username, *password;
};
struct transfer {
    struct lc_dav_reply *reply;
    size_t capacity, body_limit, header_bytes;
    unsigned seen_etag, seen_location, seen_encoding, saw_status;
};

static void wipe_free(char *value) {
    if (value) {
        explicit_bzero(value, strlen(value));
        free(value);
    }
}

static int credentials_ok(const char *value, size_t limit, int username) {
    if (!value) return 0;
    size_t n = strnlen(value, limit + 1);
    if (!n || n > limit) return 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned char ch = (unsigned char)value[i];
        if (ch < 32 || ch == 127 || (username && ch == ':')) return 0;
    }
    return 1;
}

static int origin_ok(const char *origin) {
    /* The canonical Nim origin has no explicit port, path, userinfo,
     * unicode, query, fragment, or scheme other than HTTPS. */
    if (!origin || strncmp(origin, "https://", 8)) return 0;
    size_t n = strnlen(origin, 262);
    if (n < 9 || n >= 262) return 0;
    for (size_t i = 8; i < n; ++i) {
        char ch = origin[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
              ch == '-' || ch == '.')) return 0;
    }
    return 1;
}

static unsigned dav_global_refs = 0;

static int dav_curl_global_acquire(void) {
    if (dav_global_refs == 0) {
        if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) return -1;
    }
    ++dav_global_refs;
    return 0;
}

static void dav_curl_global_release(void) {
    if (dav_global_refs > 0 && --dav_global_refs == 0) {
        curl_global_cleanup();
    }
}

void *lc_dav_open(const char *origin, const char *username, const char *password) {
    if (!origin_ok(origin) || !credentials_ok(username, 4096, 1) ||
        !credentials_ok(password, 4096, 0)) return NULL;
    if (dav_curl_global_acquire() != 0) return NULL;
    curl_version_info_data *version = curl_version_info(CURLVERSION_NOW);
    /* Without asynchronous DNS, NOSIGNAL can leave name resolution outside
     * the timeout. Production process watchdog/teardown remains mandatory. */
    if (!version || !(version->features & CURL_VERSION_ASYNCHDNS) ||
        !(version->features & CURL_VERSION_SSL)) {
        dav_curl_global_release();
        return NULL;
    }
    struct session *s = calloc(1, sizeof *s);
    if (!s) { dav_curl_global_release(); return NULL; }
    s->origin = strdup(origin);
    s->username = strdup(username);
    s->password = strdup(password);
    s->easy = curl_easy_init();
    if (!s->origin || !s->username || !s->password || !s->easy) {
        lc_dav_close(s);
        return NULL;
    }
    return s;
}

void lc_dav_close(void *handle) {
    struct session *s = handle;
    if (!s) return;
    if (s->easy) curl_easy_cleanup(s->easy);
    free(s->origin);
    wipe_free(s->username);
    wipe_free(s->password);
    free(s);
    dav_curl_global_release();
}

void lc_dav_clear(struct lc_dav_reply *reply) {
    if (!reply) return;
    free(reply->body);
    memset(reply, 0, sizeof *reply);
}

static size_t append_body(char *ptr, size_t size, size_t count, void *userdata) {
    struct transfer *t = userdata;
    if (size && count > SIZE_MAX / size) return 0;
    size_t n = size * count;
    if (t->reply->body_len > t->body_limit || n > t->body_limit - t->reply->body_len) return 0;
    size_t needed = t->reply->body_len + n;
    if (needed > t->capacity) {
        size_t cap = t->capacity ? t->capacity : 4096;
        if (cap > t->body_limit) cap = t->body_limit;
        while (cap < needed) {
            if (cap > t->body_limit / 2) { cap = t->body_limit; break; }
            cap *= 2;
        }
        if (cap == 0 || cap > t->body_limit) return 0;
        char *data = realloc(t->reply->body, cap);
        if (!data) return 0;
        t->reply->body = data;
        t->capacity = cap;
    }
    if (n) memcpy(t->reply->body + t->reply->body_len, ptr, n);
    t->reply->body_len = needed;
    return n;
}

static int copy_header(char *dst, size_t capacity, unsigned *seen,
                       const char *src, size_t n) {
    if (*seen || !n || n >= capacity) return 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned char ch = (unsigned char)src[i];
        if (ch < 32 || ch == 127) return 0;
    }
    memcpy(dst, src, n);
    dst[n] = 0;
    *seen = 1;
    return 1;
}

static int name_eq(const char *ptr, size_t n, const char *name) {
    return n == strlen(name) && !strncasecmp(ptr, name, n);
}

static size_t append_header(char *ptr, size_t size, size_t count, void *userdata) {
    struct transfer *t = userdata;
    if (size && count > SIZE_MAX / size) return 0;
    size_t n = size * count;
    if (!n || n > MAX_HEADER_LINE || n > MAX_HEADERS - t->header_bytes) return 0;
    t->header_bytes += n;
    size_t end = n;
    if (ptr[end - 1] != '\n') return 0;
    --end;
    if (end && ptr[end - 1] == '\r') --end;
    if (!end) return n;
    if (end >= 5 && !memcmp(ptr, "HTTP/", 5)) {
        if (t->reply->body_len) return 0; /* no second response after a body */
        t->saw_status = 1;
        t->seen_etag = t->seen_location = t->seen_encoding = 0;
        t->reply->etag[0] = t->reply->location[0] = 0;
        return n;
    }
    if (!t->saw_status || ptr[0] == ' ' || ptr[0] == '\t') return 0;
    size_t colon = 0;
    while (colon < end && ptr[colon] != ':') ++colon;
    if (!colon || colon == end) return 0;
    size_t start = colon + 1;
    while (start < end && (ptr[start] == ' ' || ptr[start] == '\t')) ++start;
    while (end > start && (ptr[end - 1] == ' ' || ptr[end - 1] == '\t')) --end;
    size_t value_len = end - start;
    if (name_eq(ptr, colon, "etag")) {
        if (!copy_header(t->reply->etag, sizeof t->reply->etag, &t->seen_etag,
                         ptr + start, value_len)) return 0;
    } else if (name_eq(ptr, colon, "location")) {
        if (!copy_header(t->reply->location, sizeof t->reply->location, &t->seen_location,
                         ptr + start, value_len)) return 0;
    } else if (name_eq(ptr, colon, "content-encoding")) {
        if (t->seen_encoding || value_len != 8 || strncasecmp(ptr + start, "identity", 8))
            return 0;
        t->seen_encoding = 1;
    }
    return n;
}

static int append_list(struct curl_slist **list, const char *value) {
    struct curl_slist *next = curl_slist_append(*list, value);
    if (!next) return 0;
    *list = next;
    return 1;
}

static int strong_etag(const char *etag) {
    if (!etag) return 0;
    size_t n = strnlen(etag, 259);
    if (n < 3 || n > 258 || etag[0] != '"' || etag[n-1] != '"') return 0;
    for (size_t i = 1; i < n-1; ++i) {
        unsigned char ch = (unsigned char)etag[i];
        if (ch < 0x21 || ch > 0x7e || ch == '"') return 0;
    }
    return 1;
}

static int request_ok(struct session *s, int method, const char *url,
                      const char *body, size_t body_len, const char *etag,
                      int depth, long timeout_ms, size_t limit) {
    if (!s || !s->easy || !url || !etag || method < 0 || method > 5 ||
        timeout_ms < 1 || timeout_ms > 8000 || !limit || limit > MAX_BODY ||
        body_len > MAX_REQUEST || (body_len && !body)) return 0;
    size_t n = strnlen(url, MAX_URL + 1), origin_len = strlen(s->origin);
    if (n > MAX_URL || n <= origin_len || strncmp(url, s->origin, origin_len) ||
        url[origin_len] != '/') return 0;
    for (size_t i = origin_len; i < n; ++i) {
        unsigned char ch = (unsigned char)url[i];
        if (ch <= 32 || ch >= 127 || ch == '\\' || ch == '?' || ch == '#') return 0;
    }
    switch (method) {
    case 0: return !body_len && !*etag && depth == 0;
    case 1: return body_len && !*etag && (depth == 0 || depth == 1);
    case 2: return body_len && !*etag && depth == 1;
    case 3: return body_len && !strcmp(etag, "*") && depth == 0;
    case 4: return body_len && strong_etag(etag) && depth == 0;
    case 5: return !body_len && strong_etag(etag) && depth == 0;
    default: return 0;
    }
}

int lc_dav_perform(void *handle, int method, const char *url,
                   const char *body, size_t body_len, const char *etag,
                   int depth, long timeout_ms, size_t body_limit,
                   struct lc_dav_reply *reply) {
    struct session *s = handle;
    if (!reply) return 0;
    memset(reply, 0, sizeof *reply);
    if (!request_ok(s, method, url, body, body_len, etag, depth, timeout_ms, body_limit))
        return 0;
    const char *methods[] = {"GET", "PROPFIND", "REPORT", "PUT", "PUT", "DELETE"};
    struct transfer t = {.reply = reply, .body_limit = body_limit};
    struct curl_slist *headers = NULL;
    char conditional[280];
    int ok = 0;
    CURL *easy = s->easy;
    /* Reset request-specific options, not the read connection cache. */
    curl_easy_reset(easy);
#define SET(option, value) do { if (curl_easy_setopt(easy, option, value) != CURLE_OK) goto done; } while (0)
#define HEADER(value) do { if (!append_list(&headers, value)) goto done; } while (0)
    HEADER("Expect:");
    if (method == 1 || method == 2) {
        HEADER(depth ? "Depth: 1" : "Depth: 0");
        HEADER("Content-Type: application/xml; charset=utf-8");
    } else if (method == 3 || method == 4) {
        HEADER("Content-Type: text/calendar; charset=utf-8");
    }
    if (method == 3) {
        HEADER("If-None-Match: *");
    } else if (method == 4 || method == 5) {
        int count = snprintf(conditional, sizeof conditional, "If-Match: %s", etag);
        if (count < 0 || (size_t)count >= sizeof conditional) goto done;
        HEADER(conditional);
    }
    SET(CURLOPT_URL, url);
    SET(CURLOPT_PROTOCOLS_STR, "https");
    SET(CURLOPT_REDIR_PROTOCOLS_STR, "https");
    SET(CURLOPT_FOLLOWLOCATION, 0L);
    SET(CURLOPT_MAXREDIRS, 0L);
    SET(CURLOPT_UNRESTRICTED_AUTH, 0L);
    SET(CURLOPT_PROXY, "");
    SET(CURLOPT_NOPROXY, "*");
    SET(CURLOPT_NETRC, (long)CURL_NETRC_IGNORED);
    SET(CURLOPT_HTTPAUTH, (long)CURLAUTH_BASIC);
    SET(CURLOPT_USERNAME, s->username);
    SET(CURLOPT_PASSWORD, s->password);
    SET(CURLOPT_SSL_VERIFYPEER, 1L);
    SET(CURLOPT_SSL_VERIFYHOST, 2L);
    SET(CURLOPT_SSLVERSION, (long)CURL_SSLVERSION_TLSv1_2);
    SET(CURLOPT_NOSIGNAL, 1L);
    SET(CURLOPT_VERBOSE, 0L);
    SET(CURLOPT_PATH_AS_IS, 1L);
    SET(CURLOPT_USERAGENT, "labwc-calendar-native/2");
    SET(CURLOPT_ACCEPT_ENCODING, "identity");
    SET(CURLOPT_HTTP_CONTENT_DECODING, 0L);
    SET(CURLOPT_HTTP_VERSION, (long)CURL_HTTP_VERSION_1_1);
    SET(CURLOPT_CONNECTTIMEOUT_MS, timeout_ms < 3000 ? timeout_ms : 3000L);
    SET(CURLOPT_TIMEOUT_MS, timeout_ms);
    SET(CURLOPT_MAXFILESIZE_LARGE, (curl_off_t)body_limit);
    SET(CURLOPT_HTTPHEADER, headers);
    SET(CURLOPT_WRITEFUNCTION, append_body);
    SET(CURLOPT_WRITEDATA, &t);
    SET(CURLOPT_HEADERFUNCTION, append_header);
    SET(CURLOPT_HEADERDATA, &t);
    if (method >= 3) {
        /* Do not risk a stale pooled connection retry for a mutation. */
        SET(CURLOPT_FRESH_CONNECT, 1L);
        SET(CURLOPT_FORBID_REUSE, 1L);
    }
    if (body_len) {
        SET(CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)body_len);
        SET(CURLOPT_POSTFIELDS, body);
    }
    SET(CURLOPT_CUSTOMREQUEST, methods[method]);
    if (curl_easy_perform(easy) != CURLE_OK || !t.saw_status ||
        curl_easy_getinfo(easy, CURLINFO_RESPONSE_CODE, &reply->status) != CURLE_OK)
        goto done;
    ok = 1;
done:
    /* Clear borrowed pointers before returning. A successful read connection
     * can be reused only within this account-bound easy handle. */
    curl_easy_reset(easy);
    curl_slist_free_all(headers);
    return ok;
#undef SET
#undef HEADER
}

int lc_dav_callback_fixture(void) {
    struct lc_dav_reply reply = {0};
    struct transfer t = {.reply = &reply, .body_limit = 5};
#define LINE(value) append_header(value, 1, sizeof(value)-1, &t)
    int ok = LINE("HTTP/1.1 200 OK\r\n") && LINE("ETag: \"v1\"\r\n") &&
             !LINE("etag: \"v2\"\r\n") && LINE("Content-Encoding: identity\r\n") &&
             !LINE("Content-Encoding: gzip\r\n") &&
             append_body("abc", 1, 3, &t) == 3 &&
             !append_body("def", 1, 3, &t) && reply.body_len == 3 &&
             !memcmp(reply.body, "abc", 3);
    lc_dav_clear(&reply);
    return ok;
#undef LINE
}
