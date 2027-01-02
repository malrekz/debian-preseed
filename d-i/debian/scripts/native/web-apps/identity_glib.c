/* Public GLib/GIO identity and URI ABI; no browser, file or bus access. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <gio/gio.h>
#include <string.h>

int webapp_application_id(const char *id) {
    return g_application_id_is_valid(id) != FALSE;
}

static gboolean dns_host_valid(const char *host) {
    size_t size = strlen(host);
    if (!size || size > 253 || host[size - 1] == '.') return FALSE;
    const char *part = host;
    for (const char *p = host; ; ++p) {
        if (*p == '.' || !*p) {
            size_t n = (size_t)(p - part);
            if (!n || n > 63 || *part == '-' || p[-1] == '-') return FALSE;
            if (!*p) {
                /* WHATWG's special-URL parser interprets numeric final labels
                 * as IPv4; reject ambiguous/noncanonical encodings. */
                gboolean numeric = TRUE;
                for (const char *q = part; q < p; ++q)
                    if (*q < '0' || *q > '9') numeric = FALSE;
                if (numeric || g_str_has_prefix(part, "0x")) return FALSE;
                return TRUE;
            }
            part = p + 1;
        } else if (!g_ascii_isalnum(*p) && *p != '-') return FALSE;
    }
}

int webapp_uri(const char *input, char *canonical, size_t canonical_cap,
               char *origin, size_t origin_cap) {
    int result = -1;
    char *host = NULL, *url = NULL, *scope = NULL;
    GInetAddress *ip = NULL;
    GUri *uri = NULL;
    if (!input || !canonical || !origin || !canonical_cap || !origin_cap ||
        !g_utf8_validate(input, -1, NULL)) return -1;
    for (const unsigned char *p = (const unsigned char *)input; *p; ++p) {
        if (*p <= 32 || *p == 127 || *p == '\\') return -1;
        if (*p == '%') {
            if (!p[1] || !p[2]) return -1;
            int a = g_ascii_xdigit_value(p[1]), b = g_ascii_xdigit_value(p[2]);
            if (a < 0 || b < 0 || a * 16 + b < 32 || a * 16 + b == 127) return -1;
        }
    }
    uri = g_uri_parse(input, G_URI_FLAGS_ENCODED, NULL);
    if (!uri || g_uri_get_userinfo(uri)) goto done;
    const char *scheme = g_uri_get_scheme(uri);
    const char *raw_host = g_uri_get_host(uri);
    if (!scheme || !raw_host || !*raw_host || strchr(raw_host, '%')) goto done;
    gboolean https = !g_ascii_strcasecmp(scheme, "https");
    if (!https && g_ascii_strcasecmp(scheme, "http")) goto done;
    scheme = https ? "https" : "http";
    /* No opaque URI, alternate scheme syntax or relative authority. */
    const char *colon = strchr(input, ':');
    if (!colon || !g_str_has_prefix(colon, "://")) goto done;
    ip = g_inet_address_new_from_string(raw_host);
    if (ip) {
        host = g_inet_address_to_string(ip);
        /* Reject noncanonical dotted-quad encodings before the browser can
         * interpret them differently. IPv6 text is normalized by GLib. */
        if (g_inet_address_get_family(ip) == G_SOCKET_FAMILY_IPV4 && strcmp(raw_host, host))
            goto done;
    } else {
        char *ascii = g_hostname_to_ascii(raw_host);
        if (!ascii) goto done;
        host = g_ascii_strdown(ascii, -1);
        g_free(ascii);
        if (!dns_host_valid(host)) goto done;
    }
    int port = g_uri_get_port(uri);
    if (port == -1) port = https ? 443 : 80;
    if (port < 1 || port > 65535) goto done;
    int nondefault = port == (https ? 443 : 80) ? -1 : port;
    const char *path = g_uri_get_path(uri);
    if (!path || !*path) path = "/";
    if (*path != '/') goto done;
    url = g_uri_join(G_URI_FLAGS_ENCODED, scheme, NULL, host, nondefault,
                     path, g_uri_get_query(uri), g_uri_get_fragment(uri));
    scope = g_uri_join(G_URI_FLAGS_ENCODED, scheme, NULL, host, nondefault,
                       "", NULL, NULL);
    if (!url || !scope || strlen(url) >= canonical_cap || strlen(scope) >= origin_cap) goto done;
    memcpy(canonical, url, strlen(url) + 1);
    memcpy(origin, scope, strlen(scope) + 1);
    result = 0;
done:
    g_clear_object(&ip);
    g_free(host);
    g_free(url);
    g_free(scope);
    if (uri) g_uri_unref(uri);
    return result;
}

/* Length-delimited source pair checksum; no path or browsing data in logs. */
int webapp_revision(const char *domain, const unsigned char *a, size_t alen,
                    const unsigned char *b, size_t blen, char *out, size_t cap) {
    if (!domain || !out || cap < 65 || alen > 65536U || blen > 65536U ||
        (alen > 0 && !a) || (blen > 0 && !b)) return -1;
    GChecksum *sum = g_checksum_new(G_CHECKSUM_SHA256);
    if (!sum) return -1;
    unsigned char delimiter = 0;
    g_checksum_update(sum, (const guchar *)domain, (gssize)strlen(domain));
    g_checksum_update(sum, &delimiter, 1);
    if (alen > 0) g_checksum_update(sum, a, (gssize)alen);
    g_checksum_update(sum, &delimiter, 1);
    if (blen > 0) g_checksum_update(sum, b, (gssize)blen);
    const char *digest = g_checksum_get_string(sum);
    int rc = -1;
    if (digest && strlen(digest) == 64) { memcpy(out, digest, 65); rc = 0; }
    g_checksum_free(sum);
    return rc;
}

/* Binary-safe length-delimited pair checksum (up to 256 KiB, e.g. rasterized PNG icons). */
int webapp_revision_bytes(const char *domain, const unsigned char *a, size_t alen,
                          const unsigned char *b, size_t blen, char *out, size_t cap) {
    if (!domain || !out || cap < 65 || alen > 65536U || blen > 262144U ||
        (alen > 0 && !a) || (blen > 0 && !b)) return -1;
    GChecksum *sum = g_checksum_new(G_CHECKSUM_SHA256);
    if (!sum) return -1;
    unsigned char delimiter = 0;
    g_checksum_update(sum, (const guchar *)domain, (gssize)strlen(domain));
    g_checksum_update(sum, &delimiter, 1);
    if (alen > 0) g_checksum_update(sum, a, (gssize)alen);
    g_checksum_update(sum, &delimiter, 1);
    if (blen > 0) g_checksum_update(sum, b, (gssize)blen);
    const char *digest = g_checksum_get_string(sum);
    int rc = -1;
    if (digest && strlen(digest) == 64) { memcpy(out, digest, 65); rc = 0; }
    g_checksum_free(sum);
    return rc;
}
