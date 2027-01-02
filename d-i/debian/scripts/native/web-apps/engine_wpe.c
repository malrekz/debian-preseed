/* Typed WPEPlatform/GObject bridge for WPE WebKit 2.54+ Wayland.
 * The Nim owner admits navigation, origin permissions, and the immutable
 * settings payload; this file owns only the public engine ABI, single
 * GMainContext/GMainLoop signal handlers, and filtered portal D-Bus calls.
 * Zero GTK, zero legacy WPE backend, zero polling timers. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <wpe/webkit.h>
#include <wpe/wpe-platform.h>
#include <wpe/wayland/wpe-wayland.h>
#include <glib-unix.h>
#include <gio/gio.h>
#include <gio/gunixfdlist.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#if !WEBKIT_CHECK_VERSION(2, 54, 0)
#error WPE WebKit 2.54 or later is required
#endif

#define MAX_POPUPS 4
#define MAX_NOTIFICATIONS 16
#define MAX_ACTIVE_CHOOSERS 16
#define MAX_ACTIVE_DOWNLOADS 16
#define MAX_CTRL_FRAME 16384
#define MAINTENANCE_DEADLINE_MS 15000

#define PORTAL_BIT_SETTINGS     (1U << 0)
#define PORTAL_BIT_FILE_CHOOSER (1U << 1)
#define PORTAL_BIT_DOCUMENTS    (1U << 2)
#define PORTAL_BIT_OPEN_URI     (1U << 3)
#define PORTAL_BIT_NOTIFICATION (1U << 4)
#define PORTAL_BIT_SCREEN_CAST  (1U << 5)
#define PORTAL_BIT_CAMERA       (1U << 6)

static gboolean runtime_domain(void)
{
    char label[128];
    const char expected[] = "labwc-webapp-bwrap//&labwc-webapp-runtime (enforce)\n";
    int fd = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return FALSE;
    size_t used = 0;
    while (used < sizeof label) {
        ssize_t n = read(fd, label + used, sizeof label - used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { close(fd); return FALSE; }
        if (n == 0) break;
        used += (size_t)n;
    }
    close(fd);
    return used == sizeof expected - 1 && !memcmp(label, expected, sizeof expected - 1);
}

static gboolean control_peer(int fd)
{
    struct ucred owner;
    socklen_t len = sizeof owner;
    int type = 0;
    socklen_t type_size = sizeof type;
    char label[128];
    socklen_t label_size = sizeof label;
    const char expected[] = "labwc-webapp-supervisor (enforce)";
    struct sockaddr_storage peer;
    socklen_t peer_size = sizeof peer;
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &type_size) ||
        type != SOCK_SEQPACKET ||
        getpeername(fd, (struct sockaddr *)&peer, &peer_size) ||
        peer.ss_family != AF_UNIX ||
        getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &owner, &len) ||
        len != sizeof owner || owner.uid != getuid() ||
        getsockopt(fd, SOL_SOCKET, SO_PEERSEC, label, &label_size))
        return FALSE;
    return (label_size == sizeof expected - 1 ||
            (label_size == sizeof expected && label[label_size - 1] == '\0')) &&
        !memcmp(label, expected, sizeof expected - 1);
}

int webapp_read_admission(int snapshot, int control, void *data, size_t cap, int maintenance_mode)
{
    struct stat s;
    const int required = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE;
    if (webkit_get_major_version() < 2 ||
        (webkit_get_major_version() == 2 && webkit_get_minor_version() < 54))
        return -1;
    if (snapshot != 3 || control != 4 || !data || !cap ||
        getuid() == 0 || getuid() != geteuid() || getgid() != getegid() ||
        !runtime_domain() || !control_peer(control))
        return -1;
    int seals = fcntl(snapshot, F_GET_SEALS);
    if (seals < 0 || (seals & required) != required ||
        fstat(snapshot, &s) || !S_ISREG(s.st_mode) || s.st_size <= 0 ||
        (uint64_t)s.st_size > cap || s.st_size > 48 * 1024 ||
        fcntl(control, F_SETFD, FD_CLOEXEC))
        return -1;
    const char *home = g_getenv("HOME");
    const char *data_dir = g_getenv("XDG_DATA_HOME");
    const char *cache = g_getenv("XDG_CACHE_HOME");
    const char *config = g_getenv("XDG_CONFIG_HOME");
    const char *state = g_getenv("XDG_STATE_HOME");
    const char *runtime = g_getenv("XDG_RUNTIME_DIR");
    const char *bus = g_getenv("DBUS_SESSION_BUS_ADDRESS");
    if (g_strcmp0(home, "/home/webapp") ||
        g_strcmp0(data_dir, "/home/webapp/.local/share") ||
        g_strcmp0(cache, "/home/webapp/.cache") ||
        g_strcmp0(config, "/home/webapp/.config") ||
        g_strcmp0(state, "/home/webapp/.local/state") ||
        g_getenv("DBUS_SYSTEM_BUS_ADDRESS") ||
        g_getenv("DISPLAY") || g_getenv("WAYLAND_SOCKET") ||
        (!maintenance_mode && !g_getenv("WAYLAND_DISPLAY")))
        return -1;
    g_autofree char *expected_runtime = g_strdup_printf("/run/user/%u", (unsigned)getuid());
    g_autofree char *expected_bus = g_strdup_printf("unix:path=%s/bus", expected_runtime);
    if (g_strcmp0(runtime, expected_runtime) || g_strcmp0(bus, expected_bus))
        return -1;
    for (char **e = environ; *e; ++e)
        if (g_str_has_prefix(*e, "WEBKIT_") || g_str_has_prefix(*e, "WPE_"))
            return -1;
    size_t want = (size_t)s.st_size, off = 0;
    while (off < want) {
        ssize_t n = pread(snapshot, (char *)data + off, want - off, (off_t)off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { close(snapshot); return -1; }
        off += (size_t)n;
    }
    close(snapshot);
    return (int)off;
}

typedef int (*NavigationCheck)(const char *, void *);
typedef int (*PermissionCheck)(const char *origin, const char *feature, void *data);
typedef void (*PermissionRememberCb)(const char *origin, const char *feature, int allow, void *data);
typedef void (*PermissionResetCb)(void *data);

typedef struct {
    const char *app_id;
    const char *title;
    const char *initial_uri;
    const char *external_links; /* deny | ask | system-browser */
    const char *popups;         /* deny | ask | restricted */
    const char *appearance;     /* system | light | dark */
    const char *autoplay;       /* deny | user-gesture */
    const char *user_agent;
    const char *gpu_mode;
    int ephemeral;
    int allow_http;
    int javascript;
    int webassembly;
    int webgl;
    int webgpu;
    int webrtc;
    int site_storage;
    int service_workers;
    int tracking;
    int spellcheck;
    int audio;
    int background_audio;
    int developer_extras;
    int maximized;
    int fullscreen;
    int resizable;
    int restore_window;
    int video_decode;
    int video_encode;
    int width;
    int height;
    int zoom;
    int64_t download_limit_bytes;
    uint32_t portal_mask;
    int control_fd;
    NavigationCheck navigation_cb;
    NavigationCheck auth_origin_cb;
    PermissionCheck permission_cb;
    PermissionRememberCb remember_cb;
    PermissionResetCb reset_perms_cb;
    void *cb_data;
} EngineConfig;

typedef enum {
    PENDING_NONE = 0,
    PENDING_PERMISSION,
    PENDING_AUTH,
    PENDING_EXTERNAL_URI,
    PENDING_POPUP,
} PendingConsentKind;

typedef struct {
    GMainLoop *loop;
    WPEDisplay *display;
    WebKitNetworkSession *session;
    WebKitSettings *settings;
    WebKitWebsitePolicies *policies;
    WebKitWebView *view;
    WPEToplevel *top;
    GDBusConnection *bus;
    GCancellable *cancellable;
    guint settings_sub_id;
    const EngineConfig *cfg;
    int status;
    gboolean load_failed;
    gboolean showing_error_page;
    gboolean enforcing_fixed_size;
    int64_t crash_window_start_us;
    int crash_count;
    int last_width;
    int last_height;
    gboolean last_maximized;
    uint64_t nav_generation;
    uint64_t nonce_seq;

    /* Bounded OAuth / restricted popups sharing WebKitNetworkSession */
    WebKitWebView *popups[MAX_POPUPS];
    int popup_count;

    /* Bounded active notification IDs for cleanup on exit */
    char *notifications[MAX_NOTIFICATIONS];
    int notification_count;

    /* Active async FileChooser, Download, and Maintenance contexts tracked for clean teardown */
    GPtrArray *active_choosers;
    GPtrArray *active_downloads;
    GPtrArray *active_maint;
    guint peer_id;
    guint term_id;
    guint intr_id;

    /* Single outstanding trusted consent request per instance */
    PendingConsentKind pending_kind;
    char pending_nonce[48];
    char *pending_origin;
    char *pending_feature;
    char *pending_uri;
    WebKitWebView *pending_view;
    WebKitPermissionRequest *pending_perm;
    WebKitAuthenticationRequest *pending_auth;
    WebKitPolicyDecision *pending_policy;
    uint64_t pending_nav_gen;
} Engine;

static gboolean send_json_frame(Engine *e, const char *json_text)
{
    size_t len = strlen(json_text);
    if (len == 0 || len > MAX_CTRL_FRAME) return FALSE;
    ssize_t n;
    do {
        n = send(e->cfg->control_fd, json_text, len, MSG_DONTWAIT | MSG_NOSIGNAL);
    } while (n < 0 && errno == EINTR);
    return n == (ssize_t)len;
}

/* Minimal JSON string escaper for control frames (plain UTF-8, no control chars). */
static char *json_escape(const char *s)
{
    GString *out = g_string_new("\"");
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
            if (*p == '"') g_string_append(out, "\\\"");
            else if (*p == '\\') g_string_append(out, "\\\\");
            else if (*p == '\n') g_string_append(out, "\\n");
            else if (*p == '\r') g_string_append(out, "\\r");
            else if (*p == '\t') g_string_append(out, "\\t");
            else if (*p >= 0x20 && *p != 0x7f) g_string_append_c(out, (char)*p);
        }
    }
    g_string_append_c(out, '"');
    return g_string_free(out, FALSE);
}

static char *extract_origin(const char *uri)
{
    if (!uri) return g_strdup("");
    g_autoptr(GUri) parsed = g_uri_parse(uri, G_URI_FLAGS_NONE, NULL);
    if (!parsed) return g_strdup("");
    const char *scheme = g_uri_get_scheme(parsed);
    const char *host = g_uri_get_host(parsed);
    int port = g_uri_get_port(parsed);
    if (!scheme || !host) return g_strdup("");
    if (port > 0 && !((!g_strcmp0(scheme, "https") && port == 443) ||
                      (!g_strcmp0(scheme, "http") && port == 80)))
        return g_strdup_printf("%s://%s:%d", scheme, host, port);
    return g_strdup_printf("%s://%s", scheme, host);
}

static void title_status(Engine *e, const char *status)
{
    if (!e->top) return;
    if (!status) {
        wpe_toplevel_set_title(e->top, e->cfg->title);
        return;
    }
    g_autofree char *t = g_strdup_printf("%s — %s", e->cfg->title, status);
    wpe_toplevel_set_title(e->top, t);
}

static gboolean apply_webkit_features(WebKitSettings *settings, gboolean webgpu,
                                      gboolean service_workers, gboolean webassembly)
{
    WebKitFeatureList *list = webkit_settings_get_all_features();
    if (!list) return FALSE;
    gsize len = webkit_feature_list_get_length(list);
    gboolean webgpu_done = FALSE;
    gboolean sw_done = FALSE;
    gboolean wasm_enforced = FALSE;
    for (gsize i = 0; i < len && !(webgpu_done && sw_done && wasm_enforced); ++i) {
        WebKitFeature *feat = webkit_feature_list_get(list, i);
        if (!feat) continue;
        const char *ident = webkit_feature_get_identifier(feat);
        if (!webgpu_done && g_strcmp0(ident, "WebGPU") == 0) {
            webkit_settings_set_feature_enabled(settings, feat, webgpu);
            webgpu_done = TRUE;
        } else if (!sw_done && g_strcmp0(ident, "ServiceWorkers") == 0) {
            webkit_settings_set_feature_enabled(settings, feat, service_workers);
            sw_done = TRUE;
        } else if (!wasm_enforced &&
                   (g_strcmp0(ident, "WebAssembly") == 0 ||
                    g_strcmp0(ident, "JavaScriptWebAssembly") == 0)) {
            webkit_settings_set_feature_enabled(settings, feat, webassembly);
            wasm_enforced = TRUE;
        }
    }
    webkit_feature_list_unref(list);
    return wasm_enforced;
}

static void apply_dark_mode(Engine *e, gboolean dark)
{
    if (!e->display) return;
    WPESettings *s = wpe_display_get_settings(e->display);
    if (!s) return;
    g_autoptr(GError) err = NULL;
    wpe_settings_set_boolean(s, WPE_SETTING_DARK_MODE, dark,
                             WPE_SETTINGS_SOURCE_APPLICATION, &err);
}

static void on_portal_setting_changed(GDBusConnection *conn, const gchar *sender,
                                      const gchar *path, const gchar *iface,
                                      const gchar *signal_name, GVariant *params,
                                      gpointer user_data)
{
    (void)conn; (void)sender; (void)path; (void)iface; (void)signal_name;
    Engine *e = user_data;
    const gchar *ns = NULL, *key = NULL;
    g_autoptr(GVariant) val = NULL;
    g_variant_get(params, "(&s&sv)", &ns, &key, &val);
    if (g_strcmp0(ns, "org.freedesktop.appearance") == 0 &&
        g_strcmp0(key, "color-scheme") == 0 && val && g_variant_is_of_type(val, G_VARIANT_TYPE_UINT32)) {
        guint32 scheme = g_variant_get_uint32(val);
        apply_dark_mode(e, scheme == 1);
    }
}

static void on_portal_read_color_scheme(GObject *src, GAsyncResult *res, gpointer user_data)
{
    Engine *e = user_data;
    g_autoptr(GError) err = NULL;
    g_autoptr(GVariant) out = g_dbus_connection_call_finish(G_DBUS_CONNECTION(src), res, &err);
    if (!out) return;
    g_autoptr(GVariant) v1 = NULL;
    g_variant_get(out, "(v)", &v1);
    if (v1 && g_variant_is_of_type(v1, G_VARIANT_TYPE_VARIANT)) {
        g_autoptr(GVariant) v2 = g_variant_get_variant(v1);
        if (v2 && g_variant_is_of_type(v2, G_VARIANT_TYPE_UINT32))
            apply_dark_mode(e, g_variant_get_uint32(v2) == 1);
    } else if (v1 && g_variant_is_of_type(v1, G_VARIANT_TYPE_UINT32)) {
        apply_dark_mode(e, g_variant_get_uint32(v1) == 1);
    }
}

static void setup_appearance(Engine *e)
{
    if (g_strcmp0(e->cfg->appearance, "dark") == 0) {
        apply_dark_mode(e, TRUE);
    } else if (g_strcmp0(e->cfg->appearance, "light") == 0) {
        apply_dark_mode(e, FALSE);
    } else if (e->bus && (e->cfg->portal_mask & PORTAL_BIT_SETTINGS)) {
        e->settings_sub_id = g_dbus_connection_signal_subscribe(
            e->bus, "org.freedesktop.portal.Desktop", "org.freedesktop.portal.Settings",
            "SettingChanged", "/org/freedesktop/portal/desktop", NULL,
            G_DBUS_SIGNAL_FLAGS_NONE, on_portal_setting_changed, e, NULL);
        g_dbus_connection_call(
            e->bus, "org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.Settings", "Read",
            g_variant_new("(ss)", "org.freedesktop.appearance", "color-scheme"),
            G_VARIANT_TYPE("(v)"), G_DBUS_CALL_FLAGS_NONE, 2000,
            e->cancellable, on_portal_read_color_scheme, e);
    }
}

static void invoke_open_uri_portal(Engine *e, const char *uri)
{
    if (!e->bus || !(e->cfg->portal_mask & PORTAL_BIT_OPEN_URI) || !uri) return;
    GVariantBuilder opts;
    g_variant_builder_init(&opts, G_VARIANT_TYPE("a{sv}"));
    g_dbus_connection_call(
        e->bus, "org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.OpenURI", "OpenURI",
        g_variant_new("(ssa{sv})", "", uri, &opts),
        NULL, G_DBUS_CALL_FLAGS_NONE, 5000, e->cancellable, NULL, NULL);
}

static void cancel_pending_consent(Engine *e, gboolean notify_supervisor)
{
    if (e->pending_kind == PENDING_NONE) return;
    if (notify_supervisor && e->pending_nonce[0]) {
        g_autofree char *esc = json_escape(e->pending_nonce);
        g_autofree char *frame = g_strdup_printf("{\"v\":1,\"op\":\"consent-cancel\",\"nonce\":%s}", esc);
        send_json_frame(e, frame);
    }
    if (e->pending_kind == PENDING_PERMISSION && e->pending_perm) {
        webkit_permission_request_deny(e->pending_perm);
        g_clear_object(&e->pending_perm);
    } else if (e->pending_kind == PENDING_AUTH && e->pending_auth) {
        webkit_authentication_request_cancel(e->pending_auth);
        g_clear_object(&e->pending_auth);
    } else if (e->pending_kind == PENDING_POPUP && e->pending_policy) {
        webkit_policy_decision_ignore(e->pending_policy);
        g_clear_object(&e->pending_policy);
    }
    e->pending_view = NULL;
    g_clear_pointer(&e->pending_origin, g_free);
    g_clear_pointer(&e->pending_feature, g_free);
    g_clear_pointer(&e->pending_uri, g_free);
    e->pending_nonce[0] = '\0';
    e->pending_kind = PENDING_NONE;
}

static gboolean start_consent_request(Engine *e, PendingConsentKind kind,
                                      const char *origin, const char *feature,
                                      const char *detail)
{
    if (e->pending_kind != PENDING_NONE) return FALSE;
    e->nonce_seq++;
    snprintf(e->pending_nonce, sizeof e->pending_nonce, "c%016lx%08x",
             (unsigned long)e->nonce_seq, (unsigned)getpid());
    e->pending_kind = kind;
    e->pending_origin = g_strdup(origin ? origin : "");
    e->pending_feature = g_strdup(feature ? feature : "");
    e->pending_nav_gen = e->nav_generation;
    g_autofree char *j_nonce = json_escape(e->pending_nonce);
    g_autofree char *j_orig = json_escape(e->pending_origin);
    g_autofree char *j_feat = json_escape(e->pending_feature);
    g_autofree char *j_det = json_escape(detail ? detail : "");
    g_autofree char *frame = g_strdup_printf(
        "{\"v\":1,\"op\":\"consent-request\",\"nonce\":%s,\"origin\":%s,\"feature\":%s,\"detail\":%s}",
        j_nonce, j_orig, j_feat, j_det);
    if (!send_json_frame(e, frame)) {
        cancel_pending_consent(e, FALSE);
        return FALSE;
    }
    return TRUE;
}

static void render_error_page(Engine *e, WebKitWebView *view, const char *uri,
                              const char *heading, const char *summary)
{
    g_autofree char *esc_uri = g_markup_escape_text(uri ? uri : "", -1);
    g_autofree char *esc_head = g_markup_escape_text(heading, -1);
    g_autofree char *esc_sum = g_markup_escape_text(summary, -1);
    g_autofree char *html = g_strdup_printf(
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<meta name='color-scheme' content='light dark'>"
        "<style>body{font-family:sans-serif;max-width:36rem;margin:12vh auto;padding:1.5rem;line-height:1.5}"
        "h1{font-size:1.3rem;margin:0 0 .75rem}code{word-break:break-all;opacity:.8}</style>"
        "<title>%s</title></head><body><h1>%s</h1><p>%s</p><p><code>%s</code></p></body></html>",
        esc_head, esc_head, esc_sum, esc_uri);
    e->showing_error_page = TRUE;
    webkit_web_view_load_alternate_html(view, html, uri ? uri : "about:blank", NULL);
}

/* Bounded OAuth / restricted popup cleanup */
static void close_popup_view(WebKitWebView *popup, Engine *e)
{
    if (e->pending_view == popup)
        cancel_pending_consent(e, TRUE);
    for (int i = 0; i < e->popup_count; ++i) {
        if (e->popups[i] == popup) {
            WPEView *pv = webkit_web_view_get_wpe_view(popup);
            if (pv) g_signal_handlers_disconnect_by_data(pv, e);
            g_signal_handlers_disconnect_by_data(popup, e);
            g_object_unref(popup);
            for (int j = i; j < e->popup_count - 1; ++j)
                e->popups[j] = e->popups[j + 1];
            e->popups[--e->popup_count] = NULL;
            break;
        }
    }
}

static void on_popup_closed_view(WPEView *wpe_view, Engine *e)
{
    for (int i = 0; i < e->popup_count; ++i) {
        if (webkit_web_view_get_wpe_view(e->popups[i]) == wpe_view) {
            close_popup_view(e->popups[i], e);
            return;
        }
    }
}

static void on_popup_close(WebKitWebView *popup, Engine *e)
{
    close_popup_view(popup, e);
}

static gboolean on_decide_policy(WebKitWebView *view, WebKitPolicyDecision *decision,
                                 WebKitPolicyDecisionType kind, Engine *e)
{
    if (kind == WEBKIT_POLICY_DECISION_TYPE_NAVIGATION_ACTION) {
        WebKitNavigationAction *action = webkit_navigation_policy_decision_get_navigation_action(
            WEBKIT_NAVIGATION_POLICY_DECISION(decision));
        WebKitURIRequest *req = action ? webkit_navigation_action_get_request(action) : NULL;
        const char *uri = req ? webkit_uri_request_get_uri(req) : NULL;
        if (uri && e->cfg->navigation_cb(uri, e->cfg->cb_data)) {
            webkit_policy_decision_use(decision);
            return TRUE;
        }
        /* Out-of-scope user-gesture link handling via OpenURI portal */
        if (uri && action && webkit_navigation_action_is_user_gesture(action) &&
            (g_str_has_prefix(uri, "https://") || (e->cfg->allow_http && g_str_has_prefix(uri, "http://"))) &&
            (e->cfg->portal_mask & PORTAL_BIT_OPEN_URI)) {
            if (g_strcmp0(e->cfg->external_links, "system-browser") == 0) {
                invoke_open_uri_portal(e, uri);
            } else if (g_strcmp0(e->cfg->external_links, "ask") == 0) {
                g_autofree char *orig = extract_origin(uri);
                if (start_consent_request(e, PENDING_EXTERNAL_URI, orig, "external_link", uri)) {
                    e->pending_uri = g_strdup(uri);
                    e->pending_view = view;
                }
            }
        }
        webkit_policy_decision_ignore(decision);
        return TRUE;
    }
    if (kind == WEBKIT_POLICY_DECISION_TYPE_NEW_WINDOW_ACTION) {
        WebKitNavigationAction *action = webkit_navigation_policy_decision_get_navigation_action(
            WEBKIT_NAVIGATION_POLICY_DECISION(decision));
        WebKitURIRequest *req = action ? webkit_navigation_action_get_request(action) : NULL;
        const char *uri = req ? webkit_uri_request_get_uri(req) : NULL;
        gboolean user_gest = action && webkit_navigation_action_is_user_gesture(action);
        if (user_gest && g_strcmp0(e->cfg->popups, "deny") != 0 &&
            e->popup_count < MAX_POPUPS && uri &&
            (e->cfg->auth_origin_cb(uri, e->cfg->cb_data) || e->cfg->navigation_cb(uri, e->cfg->cb_data))) {
            if (g_strcmp0(e->cfg->popups, "ask") == 0) {
                g_autofree char *orig = extract_origin(uri);
                if (start_consent_request(e, PENDING_POPUP, orig, "popup", uri)) {
                    e->pending_policy = g_object_ref(decision);
                    e->pending_view = view;
                    return TRUE;
                }
                webkit_policy_decision_ignore(decision);
                return TRUE;
            }
            webkit_policy_decision_use(decision);
            return TRUE;
        }
        if (user_gest && uri &&
            (g_str_has_prefix(uri, "https://") || (e->cfg->allow_http && g_str_has_prefix(uri, "http://"))) &&
            (e->cfg->portal_mask & PORTAL_BIT_OPEN_URI)) {
            if (g_strcmp0(e->cfg->external_links, "system-browser") == 0)
                invoke_open_uri_portal(e, uri);
            else if (g_strcmp0(e->cfg->external_links, "ask") == 0) {
                g_autofree char *orig = extract_origin(uri);
                if (start_consent_request(e, PENDING_EXTERNAL_URI, orig, "external_link", uri)) {
                    e->pending_uri = g_strdup(uri);
                    e->pending_view = view;
                }
            }
        }
        webkit_policy_decision_ignore(decision);
        return TRUE;
    }
    if (kind == WEBKIT_POLICY_DECISION_TYPE_RESPONSE) {
        WebKitResponsePolicyDecision *resp = WEBKIT_RESPONSE_POLICY_DECISION(decision);
        WebKitURIRequest *req = webkit_response_policy_decision_get_request(resp);
        const char *uri = req ? webkit_uri_request_get_uri(req) : NULL;
        gboolean main_res = webkit_response_policy_decision_is_main_frame_main_resource(resp);
        if (!webkit_response_policy_decision_is_mime_type_supported(resp)) {
            g_autofree char *orig = extract_origin(uri);
            int dl_perm = e->cfg->permission_cb(orig, "download", e->cfg->cb_data);
            if (dl_perm != 0 && (e->cfg->portal_mask & PORTAL_BIT_FILE_CHOOSER) &&
                e->cfg->download_limit_bytes > 0) {
                webkit_policy_decision_download(decision);
                return TRUE;
            }
            webkit_policy_decision_ignore(decision);
            return TRUE;
        }
        if (!main_res || (uri && e->cfg->navigation_cb(uri, e->cfg->cb_data))) {
            webkit_policy_decision_use(decision);
            return TRUE;
        }
    }
    (void)view;
    webkit_policy_decision_ignore(decision);
    return TRUE;
}

static gboolean on_permission_request(WebKitWebView *view, WebKitPermissionRequest *req, Engine *e);
static gboolean on_query_permission_state(WebKitWebView *view, WebKitPermissionStateQuery *query, Engine *e);
static gboolean on_authenticate(WebKitWebView *view, WebKitAuthenticationRequest *req, Engine *e);
static gboolean on_run_file_chooser(WebKitWebView *view, WebKitFileChooserRequest *req, Engine *e);
static gboolean on_show_notification(WebKitWebView *view, WebKitNotification *notif, Engine *e);
static gboolean on_script_dialog(WebKitWebView *view, WebKitScriptDialog *dialog, Engine *e);
static gboolean on_option_menu(WebKitWebView *view, WebKitOptionMenu *menu, WebKitRectangle *rect, Engine *e);
static gboolean on_context_menu(WebKitWebView *view, WebKitContextMenu *menu, WebKitHitTestResult *hit, Engine *e);
static void on_load_changed(WebKitWebView *view, WebKitLoadEvent ev, Engine *e);
static gboolean on_load_failed(WebKitWebView *view, WebKitLoadEvent ev, const char *uri, GError *err, Engine *e);
static gboolean on_tls_failed(WebKitWebView *view, const char *uri, GTlsCertificate *cert, GTlsCertificateFlags errors, Engine *e);
static void on_process_terminated(WebKitWebView *view, WebKitWebProcessTerminationReason reason, Engine *e);

static void on_toplevel_state(WPEView *view, WPEToplevelState prev, Engine *e);

static WebKitWebView *on_create_popup(WebKitWebView *view, WebKitNavigationAction *action, Engine *e)
{
    if (g_strcmp0(e->cfg->popups, "deny") == 0 || e->popup_count >= MAX_POPUPS) return NULL;
    WebKitURIRequest *req = action ? webkit_navigation_action_get_request(action) : NULL;
    const char *uri = req ? webkit_uri_request_get_uri(req) : NULL;
    if (!uri || (!e->cfg->auth_origin_cb(uri, e->cfg->cb_data) && !e->cfg->navigation_cb(uri, e->cfg->cb_data)))
        return NULL;
    WebKitWebView *popup = g_object_new(WEBKIT_TYPE_WEB_VIEW,
        "display", e->display, "related-view", view, "settings", e->settings,
        "website-policies", e->policies, "is-muted", !e->cfg->audio,
        "default-content-security-policy", "block-all-mixed-content", NULL);
    if (!popup) return NULL;
    WPEView *pv = webkit_web_view_get_wpe_view(popup);
    WPEToplevel *ptop = pv ? wpe_view_get_toplevel(pv) : NULL;
    if (!ptop || !WPE_IS_TOPLEVEL_WAYLAND(ptop)) {
        g_object_unref(popup);
        return NULL;
    }
    wpe_toplevel_set_title(ptop, e->cfg->title);
    wpe_toplevel_resize(ptop, 720, 680);
    g_signal_connect(popup, "decide-policy", G_CALLBACK(on_decide_policy), e);
    g_signal_connect(popup, "permission-request", G_CALLBACK(on_permission_request), e);
    g_signal_connect(popup, "query-permission-state", G_CALLBACK(on_query_permission_state), e);
    g_signal_connect(popup, "authenticate", G_CALLBACK(on_authenticate), e);
    g_signal_connect(popup, "run-file-chooser", G_CALLBACK(on_run_file_chooser), e);
    g_signal_connect(popup, "show-notification", G_CALLBACK(on_show_notification), e);
    g_signal_connect(popup, "script-dialog", G_CALLBACK(on_script_dialog), e);
    g_signal_connect(popup, "show-option-menu", G_CALLBACK(on_option_menu), e);
    g_signal_connect(popup, "context-menu", G_CALLBACK(on_context_menu), e);
    g_signal_connect(popup, "load-changed", G_CALLBACK(on_load_changed), e);
    g_signal_connect(popup, "load-failed", G_CALLBACK(on_load_failed), e);
    g_signal_connect(popup, "load-failed-with-tls-errors", G_CALLBACK(on_tls_failed), e);
    g_signal_connect(popup, "web-process-terminated", G_CALLBACK(on_process_terminated), e);
    g_signal_connect(popup, "close", G_CALLBACK(on_popup_close), e);
    g_signal_connect(pv, "closed", G_CALLBACK(on_popup_closed_view), e);
    g_signal_connect(pv, "toplevel-state-changed", G_CALLBACK(on_toplevel_state), e);
    /* WebKitWebView::create is (transfer full): retain our own reference for e->popups[]. */
    e->popups[e->popup_count++] = g_object_ref(popup);
    return popup;
}

static const char *classify_permission(WebKitPermissionRequest *req)
{
    if (WEBKIT_IS_NOTIFICATION_PERMISSION_REQUEST(req)) return "notifications";
    if (WEBKIT_IS_USER_MEDIA_PERMISSION_REQUEST(req)) {
        WebKitUserMediaPermissionRequest *um = WEBKIT_USER_MEDIA_PERMISSION_REQUEST(req);
        if (webkit_user_media_permission_is_for_display_device(um)) return "screen_capture";
        if (webkit_user_media_permission_is_for_video_device(um)) return "camera";
        if (webkit_user_media_permission_is_for_audio_device(um)) return "microphone";
        return NULL;
    }
#ifdef WEBKIT_IS_CLIPBOARD_PERMISSION_REQUEST
    if (WEBKIT_IS_CLIPBOARD_PERMISSION_REQUEST(req)) return "clipboard_read";
#endif
    if (WEBKIT_IS_GEOLOCATION_PERMISSION_REQUEST(req)) return "geolocation";
    if (WEBKIT_IS_POINTER_LOCK_PERMISSION_REQUEST(req)) return "pointer_lock";
    if (WEBKIT_IS_WEBSITE_DATA_ACCESS_PERMISSION_REQUEST(req)) return "persistent_storage";
    return NULL;
}

static gboolean on_permission_request(WebKitWebView *view, WebKitPermissionRequest *req, Engine *e)
{
    const char *feat = classify_permission(req);
    if (!feat) {
        webkit_permission_request_deny(req);
        return TRUE;
    }
    const char *uri = webkit_web_view_get_uri(view);
    g_autofree char *orig = extract_origin(uri);
    int decision = e->cfg->permission_cb(orig, feat, e->cfg->cb_data);
    if (decision == 1) {
        webkit_permission_request_allow(req);
    } else if (decision == 2 && start_consent_request(e, PENDING_PERMISSION, orig, feat, "")) {
        e->pending_perm = g_object_ref(req);
        e->pending_view = view;
    } else {
        webkit_permission_request_deny(req);
    }
    return TRUE;
}

static gboolean on_query_permission_state(WebKitWebView *view, WebKitPermissionStateQuery *query, Engine *e)
{
    const char *qname = webkit_permission_state_query_get_name(query);
    const char *feat = NULL;
    if (g_strcmp0(qname, "notifications") == 0) feat = "notifications";
    else if (g_strcmp0(qname, "microphone") == 0) feat = "microphone";
    else if (g_strcmp0(qname, "camera") == 0) feat = "camera";
    else if (g_strcmp0(qname, "geolocation") == 0) feat = "geolocation";
    else if (g_strcmp0(qname, "clipboard-read") == 0) feat = "clipboard_read";
    else if (g_strcmp0(qname, "clipboard-write") == 0) feat = "clipboard_write";
    else if (g_strcmp0(qname, "persistent-storage") == 0) feat = "persistent_storage";
    if (!feat) {
        webkit_permission_state_query_finish(query, WEBKIT_PERMISSION_STATE_DENIED);
        return TRUE;
    }
    g_autofree char *orig = extract_origin(webkit_web_view_get_uri(view));
    int decision = e->cfg->permission_cb(orig, feat, e->cfg->cb_data);
    WebKitPermissionState state = (decision == 1) ? WEBKIT_PERMISSION_STATE_GRANTED :
                                  (decision == 2) ? WEBKIT_PERMISSION_STATE_PROMPT :
                                                    WEBKIT_PERMISSION_STATE_DENIED;
    webkit_permission_state_query_finish(query, state);
    return TRUE;
}

static gboolean on_authenticate(WebKitWebView *view, WebKitAuthenticationRequest *req, Engine *e)
{
    (void)view;
    WebKitAuthenticationScheme scheme = webkit_authentication_request_get_scheme(req);
    if (scheme == WEBKIT_AUTHENTICATION_SCHEME_CLIENT_CERTIFICATE_REQUESTED ||
        scheme == WEBKIT_AUTHENTICATION_SCHEME_CLIENT_CERTIFICATE_PIN_REQUESTED ||
        scheme == WEBKIT_AUTHENTICATION_SCHEME_SERVER_TRUST_EVALUATION_REQUESTED) {
        webkit_authentication_request_cancel(req);
        return TRUE;
    }
    const char *host = webkit_authentication_request_get_host(req);
    const char *realm = webkit_authentication_request_get_realm(req);
    g_autofree char *orig = g_strdup_printf("https://%s", host ? host : "");
    if (start_consent_request(e, PENDING_AUTH, orig, "http_auth", realm ? realm : "")) {
        e->pending_auth = g_object_ref(req);
        e->pending_view = view;
    } else {
        webkit_authentication_request_cancel(req);
    }
    return TRUE;
}

/* Async FileChooser portal (OpenFile) for uploads via D-Bus signal — zero polling */
typedef struct {
    Engine *engine;
    WebKitFileChooserRequest *req;
    char *req_path;
    guint sub_id;
    int refcount;
    gboolean completed;
} FileChooserCtx;

static void file_chooser_ctx_unref(FileChooserCtx *ctx)
{
    if (!ctx) return;
    ctx->refcount--;
    if (ctx->refcount > 0) return;
    if (ctx->req) {
        webkit_file_chooser_request_cancel(ctx->req);
        g_clear_object(&ctx->req);
    }
    g_free(ctx->req_path);
    g_free(ctx);
}

static void file_chooser_ctx_cancel(FileChooserCtx *ctx)
{
    if (!ctx || ctx->completed) return;
    ctx->completed = TRUE;
    Engine *e = ctx->engine;
    ctx->engine = NULL;
    if (e && e->active_choosers)
        g_ptr_array_remove_fast(e->active_choosers, ctx);
    if (ctx->sub_id && e && e->bus) {
        g_dbus_connection_signal_unsubscribe(e->bus, ctx->sub_id);
        ctx->sub_id = 0;
    }
    if (ctx->req) {
        webkit_file_chooser_request_cancel(ctx->req);
        g_clear_object(&ctx->req);
    }
    file_chooser_ctx_unref(ctx);
}

static void on_open_file_response(GDBusConnection *conn, const gchar *sender,
                                  const gchar *path, const gchar *iface,
                                  const gchar *signal_name, GVariant *params,
                                  gpointer user_data)
{
    (void)conn; (void)sender; (void)path; (void)iface; (void)signal_name;
    FileChooserCtx *ctx = user_data;
    if (!ctx || ctx->completed) return;
    guint32 response = 1;
    g_autoptr(GVariant) results = NULL;
    g_variant_get(params, "(u@a{sv})", &response, &results);
    if (response == 0 && results && ctx->req) {
        g_autoptr(GVariant) uris = g_variant_lookup_value(results, "uris", G_VARIANT_TYPE_STRING_ARRAY);
        if (uris) {
            gsize len = 0;
            const gchar **strv = g_variant_get_strv(uris, &len);
            if (len > 0) {
                g_autoptr(GPtrArray) paths = g_ptr_array_new_with_free_func(g_free);
                for (gsize i = 0; i < len && i < 64; ++i) {
                    char *local = g_filename_from_uri(strv[i], NULL, NULL);
                    if (local) g_ptr_array_add(paths, local);
                }
                g_ptr_array_add(paths, NULL);
                if (paths->len > 1) {
                    webkit_file_chooser_request_select_files(ctx->req, (const gchar *const *)paths->pdata);
                    g_clear_object(&ctx->req);
                }
            }
            g_free(strv);
        }
    }
    file_chooser_ctx_cancel(ctx);
}

static void on_open_file_called(GObject *src, GAsyncResult *res, gpointer user_data)
{
    FileChooserCtx *ctx = user_data;
    g_autoptr(GError) err = NULL;
    g_autoptr(GVariant) out = g_dbus_connection_call_finish(G_DBUS_CONNECTION(src), res, &err);
    if (!out) {
        file_chooser_ctx_cancel(ctx);
    } else if (!ctx->completed && ctx->engine && ctx->engine->bus) {
        const gchar *returned_path = NULL;
        g_variant_get(out, "(&o)", &returned_path);
        if (returned_path && returned_path[0] &&
            (!ctx->req_path || g_strcmp0(returned_path, ctx->req_path) != 0)) {
            if (ctx->sub_id) {
                g_dbus_connection_signal_unsubscribe(ctx->engine->bus, ctx->sub_id);
                ctx->sub_id = 0;
            }
            g_free(ctx->req_path);
            ctx->req_path = g_strdup(returned_path);
            ctx->sub_id = g_dbus_connection_signal_subscribe(
                ctx->engine->bus, "org.freedesktop.portal.Desktop", "org.freedesktop.portal.Request",
                "Response", ctx->req_path, NULL, G_DBUS_SIGNAL_FLAGS_NO_MATCH_RULE,
                on_open_file_response, ctx, NULL);
        }
    }
    file_chooser_ctx_unref(ctx);
}

static gboolean on_run_file_chooser(WebKitWebView *view, WebKitFileChooserRequest *req, Engine *e)
{
    g_autofree char *orig = extract_origin(webkit_web_view_get_uri(view));
    int perm = e->cfg->permission_cb(orig, "upload", e->cfg->cb_data);
    if (perm == 0 || !e->bus || !(e->cfg->portal_mask & PORTAL_BIT_FILE_CHOOSER) ||
        (e->active_choosers && e->active_choosers->len >= MAX_ACTIVE_CHOOSERS)) {
        webkit_file_chooser_request_cancel(req);
        return TRUE;
    }
    FileChooserCtx *ctx = g_new0(FileChooserCtx, 1);
    ctx->engine = e;
    ctx->req = g_object_ref(req);
    ctx->refcount = 2; /* 1 for lifecycle/signal subscription, 1 for async D-Bus call */
    if (e->active_choosers) g_ptr_array_add(e->active_choosers, ctx);
    e->nonce_seq++;
    g_autofree char *token = g_strdup_printf("wa_open_%lu_%u", (unsigned long)e->nonce_seq, (unsigned)getpid());
    const gchar *unique = g_dbus_connection_get_unique_name(e->bus);
    g_autofree char *sender_esc = g_strdup((unique && unique[0] == ':') ? unique + 1 : (unique ? unique : ""));
    for (char *p = sender_esc; *p; ++p) if (*p == '.') *p = '_';
    ctx->req_path = g_strdup_printf("/org/freedesktop/portal/desktop/request/%s/%s", sender_esc, token);
    ctx->sub_id = g_dbus_connection_signal_subscribe(
        e->bus, "org.freedesktop.portal.Desktop", "org.freedesktop.portal.Request",
        "Response", ctx->req_path, NULL, G_DBUS_SIGNAL_FLAGS_NO_MATCH_RULE,
        on_open_file_response, ctx, NULL);
    GVariantBuilder opts;
    g_variant_builder_init(&opts, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&opts, "{sv}", "handle_token", g_variant_new_string(token));
    g_variant_builder_add(&opts, "{sv}", "multiple",
                          g_variant_new_boolean(webkit_file_chooser_request_get_select_multiple(req)));
    g_dbus_connection_call(
        e->bus, "org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.FileChooser", "OpenFile",
        g_variant_new("(ssa{sv})", "", "Select file to upload", &opts),
        G_VARIANT_TYPE("(o)"), G_DBUS_CALL_FLAGS_NONE, 10000,
        e->cancellable, on_open_file_called, ctx);
    return TRUE;
}

/* Bounded downloads mediated via exclusive temp file + FileChooser.SaveFile portal */
typedef struct {
    Engine *engine;
    WebKitDownload *dl;
    char *temp_path;
    char *suggested_name;
    char *req_path;
    guint sub_id;
    int64_t received;
    int refcount;
    gboolean failed;
    gboolean finished;
    gboolean completed;
} DownloadCtx;

static void download_ctx_unref(DownloadCtx *d)
{
    if (!d) return;
    d->refcount--;
    if (d->refcount > 0) return;
    if (d->dl) {
        g_signal_handlers_disconnect_by_data(d->dl, d);
        if (!d->finished) webkit_download_cancel(d->dl);
        g_clear_object(&d->dl);
    }
    if (d->temp_path) {
        (void)unlink(d->temp_path);
        g_free(d->temp_path);
    }
    g_free(d->suggested_name);
    g_free(d->req_path);
    g_free(d);
}

static void download_ctx_cancel(DownloadCtx *d)
{
    if (!d || d->completed) return;
    d->completed = TRUE;
    Engine *e = d->engine;
    d->engine = NULL;
    if (e && e->active_downloads)
        g_ptr_array_remove_fast(e->active_downloads, d);
    if (d->dl) {
        g_signal_handlers_disconnect_by_data(d->dl, d);
        if (!d->finished) webkit_download_cancel(d->dl);
        g_clear_object(&d->dl);
    }
    if (d->sub_id && e && e->bus) {
        g_dbus_connection_signal_unsubscribe(e->bus, d->sub_id);
        d->sub_id = 0;
    }
    download_ctx_unref(d);
}

static char *sanitize_filename(const char *raw)
{
    if (!raw || !*raw) return g_strdup("download.bin");
    const char *base = strrchr(raw, '/');
    const char *src = base ? base + 1 : raw;
    GString *out = g_string_new("");
    for (const unsigned char *p = (const unsigned char *)src; *p && out->len < 120; ++p) {
        if ((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
            (*p >= '0' && *p <= '9') || *p == '.' || *p == '_' || *p == '-')
            g_string_append_c(out, (char)*p);
        else
            g_string_append_c(out, '_');
    }
    if (out->len == 0 || out->str[0] == '.') g_string_prepend_c(out, '_');
    return g_string_free(out, FALSE);
}

static void on_save_copy_done(GObject *src, GAsyncResult *res, gpointer user_data)
{
    DownloadCtx *d = user_data;
    g_autoptr(GError) err = NULL;
    (void)g_file_copy_finish(G_FILE(src), res, &err);
    download_ctx_cancel(d);
    download_ctx_unref(d);
}

static void on_save_file_response(GDBusConnection *conn, const gchar *sender,
                                  const gchar *path, const gchar *iface,
                                  const gchar *signal_name, GVariant *params,
                                  gpointer user_data)
{
    (void)conn; (void)sender; (void)path; (void)iface; (void)signal_name;
    DownloadCtx *d = user_data;
    if (!d || d->completed) return;
    if (d->sub_id && d->engine && d->engine->bus) {
        g_dbus_connection_signal_unsubscribe(d->engine->bus, d->sub_id);
        d->sub_id = 0;
    }
    guint32 response = 1;
    g_autoptr(GVariant) results = NULL;
    g_variant_get(params, "(u@a{sv})", &response, &results);
    if (response == 0 && results && d->temp_path) {
        g_autoptr(GVariant) uris = g_variant_lookup_value(results, "uris", G_VARIANT_TYPE_STRING_ARRAY);
        if (uris) {
            gsize len = 0;
            const gchar **strv = g_variant_get_strv(uris, &len);
            if (len >= 1) {
                g_autofree char *dest = g_filename_from_uri(strv[0], NULL, NULL);
                if (dest) {
                    g_autoptr(GFile) src_file = g_file_new_for_path(d->temp_path);
                    g_autoptr(GFile) dst_file = g_file_new_for_path(dest);
                    g_free(strv);
                    d->refcount++; /* held by g_file_copy_async -> on_save_copy_done */
                    g_file_copy_async(
                        src_file, dst_file,
                        G_FILE_COPY_OVERWRITE | G_FILE_COPY_NOFOLLOW_SYMLINKS,
                        G_PRIORITY_DEFAULT,
                        d->engine ? d->engine->cancellable : NULL,
                        NULL, NULL, on_save_copy_done, d);
                    return;
                }
            }
            g_free(strv);
        }
    }
    download_ctx_cancel(d);
}

static void on_save_file_called(GObject *src, GAsyncResult *res, gpointer user_data)
{
    DownloadCtx *d = user_data;
    g_autoptr(GError) err = NULL;
    g_autoptr(GVariant) out = g_dbus_connection_call_finish(G_DBUS_CONNECTION(src), res, &err);
    if (!out) {
        download_ctx_cancel(d);
    } else if (!d->completed && d->engine && d->engine->bus) {
        const gchar *returned_path = NULL;
        g_variant_get(out, "(&o)", &returned_path);
        if (returned_path && returned_path[0] &&
            (!d->req_path || g_strcmp0(returned_path, d->req_path) != 0)) {
            if (d->sub_id) {
                g_dbus_connection_signal_unsubscribe(d->engine->bus, d->sub_id);
                d->sub_id = 0;
            }
            g_free(d->req_path);
            d->req_path = g_strdup(returned_path);
            d->sub_id = g_dbus_connection_signal_subscribe(
                d->engine->bus, "org.freedesktop.portal.Desktop", "org.freedesktop.portal.Request",
                "Response", d->req_path, NULL, G_DBUS_SIGNAL_FLAGS_NO_MATCH_RULE,
                on_save_file_response, d, NULL);
        }
    }
    download_ctx_unref(d);
}

static gboolean on_dl_decide_dest(WebKitDownload *dl, const char *suggested, DownloadCtx *d)
{
    d->suggested_name = sanitize_filename(suggested);
    g_mkdir_with_parents("/home/webapp/.cache/downloads", 0700);
    g_autofree char *tmpl = g_strdup("/home/webapp/.cache/downloads/dl-XXXXXX");
    int fd = mkostemp(tmpl, O_CLOEXEC);
    if (fd < 0) {
        d->failed = TRUE;
        webkit_download_cancel(dl);
        return TRUE;
    }
    close(fd);
    d->temp_path = g_strdup(tmpl);
    webkit_download_set_destination(dl, d->temp_path);
    return TRUE;
}

static void on_dl_received_data(WebKitDownload *dl, guint64 data_len, DownloadCtx *d)
{
    if (!d->engine) return;
    d->received += (int64_t)data_len;
    if (d->received > d->engine->cfg->download_limit_bytes) {
        d->failed = TRUE;
        webkit_download_cancel(dl);
    }
}

static void on_dl_failed(WebKitDownload *dl, GError *err, DownloadCtx *d)
{
    (void)dl; (void)err;
    d->failed = TRUE;
}

static void on_dl_finished(WebKitDownload *dl, DownloadCtx *d)
{
    (void)dl;
    d->finished = TRUE;
    if (d->dl) {
        g_signal_handlers_disconnect_by_data(d->dl, d);
        g_clear_object(&d->dl);
    }
    Engine *e = d->engine;
    if (d->completed || d->failed || !d->temp_path || !e || !e->bus ||
        !(e->cfg->portal_mask & PORTAL_BIT_FILE_CHOOSER)) {
        download_ctx_cancel(d);
        return;
    }
    e->nonce_seq++;
    g_autofree char *token = g_strdup_printf("wa_save_%lu_%u", (unsigned long)e->nonce_seq, (unsigned)getpid());
    const gchar *unique = g_dbus_connection_get_unique_name(e->bus);
    g_autofree char *sender_esc = g_strdup((unique && unique[0] == ':') ? unique + 1 : (unique ? unique : ""));
    for (char *p = sender_esc; *p; ++p) if (*p == '.') *p = '_';
    d->req_path = g_strdup_printf("/org/freedesktop/portal/desktop/request/%s/%s", sender_esc, token);
    d->sub_id = g_dbus_connection_signal_subscribe(
        e->bus, "org.freedesktop.portal.Desktop", "org.freedesktop.portal.Request",
        "Response", d->req_path, NULL, G_DBUS_SIGNAL_FLAGS_NO_MATCH_RULE,
        on_save_file_response, d, NULL);
    GVariantBuilder opts;
    g_variant_builder_init(&opts, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&opts, "{sv}", "handle_token", g_variant_new_string(token));
    g_variant_builder_add(&opts, "{sv}", "current_name",
                          g_variant_new_string(d->suggested_name ? d->suggested_name : "download.bin"));
    d->refcount++; /* held by async SaveFile D-Bus call -> on_save_file_called */
    g_dbus_connection_call(
        e->bus, "org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.FileChooser", "SaveFile",
        g_variant_new("(ssa{sv})", "", "Save downloaded file", &opts),
        G_VARIANT_TYPE("(o)"), G_DBUS_CALL_FLAGS_NONE, 10000,
        e->cancellable, on_save_file_called, d);
}

static void on_download_started(WebKitNetworkSession *session, WebKitDownload *dl, Engine *e)
{
    (void)session;
    WebKitURIRequest *req = webkit_download_get_request(dl);
    g_autofree char *orig = extract_origin(req ? webkit_uri_request_get_uri(req) : NULL);
    if (!e->bus || e->cfg->download_limit_bytes <= 0 ||
        !(e->cfg->portal_mask & PORTAL_BIT_FILE_CHOOSER) ||
        (e->active_downloads && e->active_downloads->len >= MAX_ACTIVE_DOWNLOADS) ||
        e->cfg->permission_cb(orig, "download", e->cfg->cb_data) == 0) {
        webkit_download_cancel(dl);
        return;
    }
    DownloadCtx *d = g_new0(DownloadCtx, 1);
    d->engine = e;
    d->dl = g_object_ref(dl);
    d->refcount = 1; /* held by active_downloads lifecycle */
    if (e->active_downloads) g_ptr_array_add(e->active_downloads, d);
    g_signal_connect(dl, "decide-destination", G_CALLBACK(on_dl_decide_dest), d);
    g_signal_connect(dl, "received-data", G_CALLBACK(on_dl_received_data), d);
    g_signal_connect(dl, "failed", G_CALLBACK(on_dl_failed), d);
    g_signal_connect(dl, "finished", G_CALLBACK(on_dl_finished), d);
}

/* Scoped Notification portal with tracked IDs retired on exit */
static void remove_all_notifications(Engine *e)
{
    if (!e->bus) return;
    for (int i = 0; i < e->notification_count; ++i) {
        g_dbus_connection_call(
            e->bus, "org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.Notification", "RemoveNotification",
            g_variant_new("(s)", e->notifications[i]),
            NULL, G_DBUS_CALL_FLAGS_NONE, 1000, NULL, NULL, NULL);
        g_clear_pointer(&e->notifications[i], g_free);
    }
    e->notification_count = 0;
}

static gboolean on_show_notification(WebKitWebView *view, WebKitNotification *notif, Engine *e)
{
    g_autofree char *orig = extract_origin(webkit_web_view_get_uri(view));
    if (!e->bus || !(e->cfg->portal_mask & PORTAL_BIT_NOTIFICATION) ||
        e->cfg->permission_cb(orig, "notifications", e->cfg->cb_data) != 1)
        return TRUE;
    e->nonce_seq++;
    char *nid = g_strdup_printf("%s-%lu", e->cfg->app_id, (unsigned long)e->nonce_seq);
    if (e->notification_count >= MAX_NOTIFICATIONS) {
        g_dbus_connection_call(
            e->bus, "org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.Notification", "RemoveNotification",
            g_variant_new("(s)", e->notifications[0]),
            NULL, G_DBUS_CALL_FLAGS_NONE, 1000, NULL, NULL, NULL);
        g_free(e->notifications[0]);
        memmove(&e->notifications[0], &e->notifications[1],
                sizeof(char *) * (MAX_NOTIFICATIONS - 1));
        e->notification_count--;
    }
    e->notifications[e->notification_count++] = nid;
    const char *ntitle = webkit_notification_get_title(notif);
    const char *nbody = webkit_notification_get_body(notif);
    GVariantBuilder payload;
    g_variant_builder_init(&payload, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&payload, "{sv}", "title", g_variant_new_string(ntitle ? ntitle : e->cfg->title));
    if (nbody && *nbody)
        g_variant_builder_add(&payload, "{sv}", "body", g_variant_new_string(nbody));
    g_dbus_connection_call(
        e->bus, "org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.Notification", "AddNotification",
        g_variant_new("(sa{sv})", nid, &payload),
        NULL, G_DBUS_CALL_FLAGS_NONE, 3000, e->cancellable, NULL, NULL);
    return TRUE;
}

static gboolean on_script_dialog(WebKitWebView *view, WebKitScriptDialog *dialog, Engine *e)
{
    (void)view; (void)e;
    WebKitScriptDialogType t = webkit_script_dialog_get_dialog_type(dialog);
    if (t == WEBKIT_SCRIPT_DIALOG_CONFIRM || t == WEBKIT_SCRIPT_DIALOG_BEFORE_UNLOAD_CONFIRM)
        webkit_script_dialog_confirm_set_confirmed(dialog, FALSE);
    return TRUE;
}

static gboolean on_option_menu(WebKitWebView *view, WebKitOptionMenu *menu,
                               WebKitRectangle *rect, Engine *e)
{
    (void)view; (void)rect; (void)e;
    webkit_option_menu_close(menu);
    return TRUE;
}

static gboolean on_context_menu(WebKitWebView *view, WebKitContextMenu *menu,
                                WebKitHitTestResult *hit, Engine *e)
{
    (void)view; (void)menu; (void)hit; (void)e;
    /* Suppress unmanaged default context menu actions (no host open/inspect bypass). */
    return TRUE;
}

static void on_load_changed(WebKitWebView *view, WebKitLoadEvent ev, Engine *e)
{
    gboolean is_main = (view == e->view);
    if (ev == WEBKIT_LOAD_STARTED) {
        e->nav_generation++;
        if (e->pending_view == view || is_main)
            cancel_pending_consent(e, TRUE);
        if (is_main && !e->showing_error_page) {
            e->load_failed = FALSE;
            title_status(e, "Loading");
        }
    } else if (ev == WEBKIT_LOAD_REDIRECTED || ev == WEBKIT_LOAD_COMMITTED) {
        if (ev == WEBKIT_LOAD_COMMITTED) {
            e->nav_generation++;
            if (e->pending_view == view || is_main)
                cancel_pending_consent(e, TRUE);
        }
        if (is_main && e->showing_error_page) return;
        const char *uri = webkit_web_view_get_uri(view);
        if (!uri || (!g_str_has_prefix(uri, "about:") && !e->cfg->navigation_cb(uri, e->cfg->cb_data))) {
            if (is_main) {
                e->load_failed = TRUE;
                title_status(e, "Navigation denied");
            }
            webkit_web_view_stop_loading(view);
            render_error_page(e, view, uri, "Navigation Blocked",
                              "This address is outside the configured scope of this web app.");
        }
    } else if (ev == WEBKIT_LOAD_FINISHED) {
        if (is_main) {
            if (e->showing_error_page) {
                e->showing_error_page = FALSE;
            } else if (!e->load_failed) {
                title_status(e, NULL);
                if (e->crash_count > 0 &&
                    (g_get_monotonic_time() - e->crash_window_start_us) > 30 * G_USEC_PER_SEC) {
                    e->crash_count = 0;
                    e->crash_window_start_us = 0;
                }
            }
        }
    }
}

static gboolean on_load_failed(WebKitWebView *view, WebKitLoadEvent ev, const char *uri,
                               GError *err, Engine *e)
{
    (void)ev;
    if (err && (g_error_matches(err, WEBKIT_NETWORK_ERROR, WEBKIT_NETWORK_ERROR_CANCELLED) ||
                g_error_matches(err, WEBKIT_POLICY_ERROR,
                                WEBKIT_POLICY_ERROR_FRAME_LOAD_INTERRUPTED_BY_POLICY_CHANGE))) {
        return TRUE;
    }
    if (view == e->view) {
        e->load_failed = TRUE;
        title_status(e, "Load failed");
    }
    render_error_page(e, view, uri, "Page Could Not Load",
                      err && err->message ? err->message : "The network or remote server returned an error.");
    return TRUE;
}

static gboolean on_tls_failed(WebKitWebView *view, const char *uri, GTlsCertificate *cert,
                              GTlsCertificateFlags errors, Engine *e)
{
    (void)cert; (void)errors;
    if (view == e->view) {
        e->load_failed = TRUE;
        title_status(e, "Certificate rejected");
    }
    render_error_page(e, view, uri, "TLS Certificate Rejected",
                      "The connection could not be verified. Certificate errors are never bypassed.");
    return TRUE;
}

static void on_process_terminated(WebKitWebView *view, WebKitWebProcessTerminationReason reason, Engine *e)
{
    if (view != e->view) {
        close_popup_view(view, e);
        return;
    }
    if (reason == WEBKIT_WEB_PROCESS_TERMINATED_BY_API) {
        e->status = 0;
        g_main_loop_quit(e->loop);
        return;
    }
    if (reason == WEBKIT_WEB_PROCESS_CRASHED ||
        reason == WEBKIT_WEB_PROCESS_EXCEEDED_MEMORY_LIMIT) {
        int64_t now = g_get_monotonic_time();
        if (e->crash_window_start_us == 0 ||
            (now - e->crash_window_start_us) > 30 * G_USEC_PER_SEC) {
            e->crash_window_start_us = now;
            e->crash_count = 0;
        }
        e->crash_count++;
        if (e->crash_count <= 2) {
            cancel_pending_consent(e, TRUE);
            e->load_failed = FALSE;
            e->showing_error_page = FALSE;
            title_status(e, "Recovering…");
            g_autofree char *frame = g_strdup_printf(
                "{\"v\":1,\"op\":\"webprocess-recovered\",\"count\":%d}", e->crash_count);
            send_json_frame(e, frame);
            const char *cur = webkit_web_view_get_uri(e->view);
            g_autofree char *target = g_strdup((cur && cur[0] && e->cfg->navigation_cb(cur, e->cfg->cb_data))
                ? cur : e->cfg->initial_uri);
            webkit_web_view_load_uri(e->view, target);
            return;
        }
    }
    e->status = 75;
    g_main_loop_quit(e->loop);
}

static void on_view_resized(WPEView *view, Engine *e)
{
    int w = wpe_view_get_width(view);
    int h = wpe_view_get_height(view);
    if (!e->cfg->resizable) {
        if (!e->enforcing_fixed_size && e->top) {
            WPEToplevelState st = wpe_toplevel_get_state(e->top);
            if (!(st & (WPE_TOPLEVEL_STATE_MAXIMIZED | WPE_TOPLEVEL_STATE_FULLSCREEN)) &&
                (w != e->cfg->width || h != e->cfg->height)) {
                e->enforcing_fixed_size = TRUE;
                wpe_toplevel_resize(e->top, e->cfg->width, e->cfg->height);
                e->enforcing_fixed_size = FALSE;
            }
        }
        return;
    }
    if (w >= 240 && w <= 8192 && h >= 160 && h <= 8192) {
        e->last_width = w;
        e->last_height = h;
    }
}

static void on_toplevel_state(WPEView *view, WPEToplevelState prev, Engine *e)
{
    (void)prev;
    WPEToplevel *top = wpe_view_get_toplevel(view);
    if (!top) return;
    if (e->view && view == webkit_web_view_get_wpe_view(e->view)) {
        WPEToplevelState st = wpe_toplevel_get_state(top);
        e->last_maximized = (st & WPE_TOPLEVEL_STATE_MAXIMIZED) != 0;
    }
    if (e->cfg->audio && !e->cfg->background_audio) {
        gboolean any_active = FALSE;
        if (e->top && (wpe_toplevel_get_state(e->top) & WPE_TOPLEVEL_STATE_ACTIVE) != 0)
            any_active = TRUE;
        for (int i = 0; !any_active && i < e->popup_count; ++i) {
            WPEView *pv = webkit_web_view_get_wpe_view(e->popups[i]);
            WPEToplevel *ptop = pv ? wpe_view_get_toplevel(pv) : NULL;
            if (ptop && (wpe_toplevel_get_state(ptop) & WPE_TOPLEVEL_STATE_ACTIVE) != 0)
                any_active = TRUE;
        }
        webkit_web_view_set_is_muted(e->view, !any_active);
        for (int i = 0; i < e->popup_count; ++i)
            webkit_web_view_set_is_muted(e->popups[i], !any_active);
    }
}

static void on_view_closed(WPEView *view, Engine *e)
{
    (void)view;
    g_main_loop_quit(e->loop);
}

static gboolean on_unix_stop(gpointer data)
{
    Engine *e = data;
    GSource *cur = g_main_current_source();
    guint id = cur ? g_source_get_id(cur) : 0;
    if (id && id == e->term_id) e->term_id = 0;
    else if (id && id == e->intr_id) e->intr_id = 0;
    g_main_loop_quit(e->loop);
    return G_SOURCE_REMOVE;
}

/* Strict flat JSON object scanner for trusted supervisor frames on FD 4.
 * Respects string boundaries, escapes, and avoids strstr substring collisions. */
static const char *json_skip_ws(const char *p)
{
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
    return p;
}

static const char *json_skip_string(const char *p)
{
    if (*p != '"') return NULL;
    ++p;
    while (*p && *p != '"') {
        if (*p == '\\') {
            if (!p[1]) return NULL;
            p += 2;
        } else {
            ++p;
        }
    }
    return (*p == '"') ? (p + 1) : NULL;
}

static const char *json_skip_value(const char *p)
{
    p = json_skip_ws(p);
    if (*p == '"') return json_skip_string(p);
    if (*p == '{' || *p == '[') {
        char open = *p, close = (open == '{') ? '}' : ']';
        int depth = 1;
        ++p;
        while (*p && depth > 0) {
            if (*p == '"') {
                p = json_skip_string(p);
                if (!p) return NULL;
                continue;
            }
            if (*p == open) ++depth;
            else if (*p == close) --depth;
            ++p;
        }
        return depth == 0 ? p : NULL;
    }
    while (*p && *p != ',' && *p != '}' && *p != ']' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n')
        ++p;
    return p;
}

static const char *json_find_value(const char *json, const char *key)
{
    const char *p = json_skip_ws(json);
    if (*p != '{') return NULL;
    ++p;
    size_t klen = strlen(key);
    for (;;) {
        p = json_skip_ws(p);
        if (*p == '}' || !*p) return NULL;
        if (*p != '"') return NULL;
        const char *kstart = p + 1;
        const char *kend = json_skip_string(p);
        if (!kend) return NULL;
        size_t found_len = (size_t)((kend - 1) - kstart);
        p = json_skip_ws(kend);
        if (*p != ':') return NULL;
        p = json_skip_ws(p + 1);
        if (found_len == klen && memcmp(kstart, key, klen) == 0)
            return p;
        p = json_skip_value(p);
        if (!p) return NULL;
        p = json_skip_ws(p);
        if (*p == ',') { ++p; continue; }
        return NULL;
    }
}

static gboolean extract_json_str(const char *json, const char *key, char *out, size_t cap)
{
    const char *p = json_find_value(json, key);
    if (!p || *p != '"' || cap == 0) return FALSE;
    ++p;
    size_t n = 0;
    while (*p && *p != '"' && n + 1 < cap) {
        if (*p == '\\') {
            ++p;
            if (!*p) return FALSE;
            switch (*p) {
            case '"':  out[n++] = '"'; break;
            case '\\': out[n++] = '\\'; break;
            case '/':  out[n++] = '/'; break;
            case 'n':  out[n++] = '\n'; break;
            case 'r':  out[n++] = '\r'; break;
            case 't':  out[n++] = '\t'; break;
            default:   out[n++] = *p; break;
            }
            ++p;
        } else {
            out[n++] = *p++;
        }
    }
    out[n] = '\0';
    return *p == '"';
}

static gboolean extract_json_bool(const char *json, const char *key, gboolean def)
{
    const char *p = json_find_value(json, key);
    if (!p) return def;
    if (strncmp(p, "true", 4) == 0 && (p[4] == '\0' || p[4] == ',' || p[4] == '}' || p[4] == ' ' || p[4] == '\n' || p[4] == '\r' || p[4] == '\t'))
        return TRUE;
    if (strncmp(p, "false", 5) == 0 && (p[5] == '\0' || p[5] == ',' || p[5] == '}' || p[5] == ' ' || p[5] == '\n' || p[5] == '\r' || p[5] == '\t'))
        return FALSE;
    return def;
}

typedef struct {
    Engine *engine;
    char nonce[48];
} LiveMaintCtx;

static void on_live_clear_done(GObject *src, GAsyncResult *res, gpointer data)
{
    LiveMaintCtx *ctx = data;
    g_autoptr(GError) err = NULL;
    gboolean ok = webkit_website_data_manager_clear_finish(WEBKIT_WEBSITE_DATA_MANAGER(src), res, &err);
    Engine *e = ctx->engine;
    ctx->engine = NULL;
    if (e && e->active_maint)
        g_ptr_array_remove_fast(e->active_maint, ctx);
    if (e && ctx->nonce[0] && !(err && g_error_matches(err, G_IO_ERROR, G_IO_ERROR_CANCELLED))) {
        g_autofree char *esc = json_escape(ctx->nonce);
        g_autofree char *frame = g_strdup_printf(
            "{\"v\":1,\"op\":\"maint-reply\",\"nonce\":%s,\"ok\":%s}", esc, ok ? "true" : "false");
        send_json_frame(e, frame);
    }
    g_free(ctx);
}

static void handle_live_clear(Engine *e, WebKitWebsiteDataTypes types, const char *nonce)
{
    WebKitWebsiteDataManager *wdm = webkit_network_session_get_website_data_manager(e->session);
    if (!wdm) {
        if (nonce && *nonce) {
            g_autofree char *esc = json_escape(nonce);
            g_autofree char *frame = g_strdup_printf(
                "{\"v\":1,\"op\":\"maint-reply\",\"nonce\":%s,\"ok\":false}", esc);
            send_json_frame(e, frame);
        }
        return;
    }
    LiveMaintCtx *ctx = g_new0(LiveMaintCtx, 1);
    ctx->engine = e;
    if (nonce && *nonce) g_strlcpy(ctx->nonce, nonce, sizeof ctx->nonce);
    if (e->active_maint) g_ptr_array_add(e->active_maint, ctx);
    webkit_website_data_manager_clear(wdm, types, 0, e->cancellable, on_live_clear_done, ctx);
}

static gboolean on_control_event(gint fd, GIOCondition cond, gpointer data)
{
    Engine *e = data;
    if (cond & (G_IO_HUP | G_IO_ERR | G_IO_NVAL)) {
        e->peer_id = 0;
        e->status = 75;
        g_main_loop_quit(e->loop);
        return G_SOURCE_REMOVE;
    }
    char buf[MAX_CTRL_FRAME + 1];
    struct iovec iov = { buf, MAX_CTRL_FRAME };
    struct msghdr msg;
    memset(&msg, 0, sizeof msg);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    ssize_t n;
    do { n = recvmsg(fd, &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC); } while (n < 0 && errno == EINTR);
    if (n <= 0 || (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC))) {
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return G_SOURCE_CONTINUE;
        e->peer_id = 0;
        e->status = 75;
        g_main_loop_quit(e->loop);
        return G_SOURCE_REMOVE;
    }
    buf[n] = '\0';
    char op[64] = {0};
    if (!extract_json_str(buf, "op", op, sizeof op)) {
        explicit_bzero(buf, (size_t)n);
        return G_SOURCE_CONTINUE;
    }

    if (g_strcmp0(op, "stop") == 0 || g_strcmp0(op, "revoke") == 0) {
        cancel_pending_consent(e, FALSE);
        remove_all_notifications(e);
        g_main_loop_quit(e->loop);
    } else if (g_strcmp0(op, "focus") == 0) {
        /* WPEPlatform 2.54 WPEToplevel has no public xdg_activation_v1 activate API;
         * report focus-unsupported honestly instead of faking focus via set_title. */
        char nonce[48] = {0};
        if (extract_json_str(buf, "nonce", nonce, sizeof nonce) && nonce[0]) {
            g_autofree char *esc = json_escape(nonce);
            g_autofree char *frame = g_strdup_printf(
                "{\"v\":1,\"op\":\"focus-reply\",\"nonce\":%s,\"ok\":false,\"error\":\"focus-unsupported\"}", esc);
            send_json_frame(e, frame);
        }
    } else if (g_strcmp0(op, "clear-cache") == 0) {
        char nonce[48] = {0};
        (void)extract_json_str(buf, "nonce", nonce, sizeof nonce);
        handle_live_clear(e, WEBKIT_WEBSITE_DATA_MEMORY_CACHE | WEBKIT_WEBSITE_DATA_DISK_CACHE, nonce);
    } else if (g_strcmp0(op, "clear-cookies") == 0) {
        char nonce[48] = {0};
        (void)extract_json_str(buf, "nonce", nonce, sizeof nonce);
        handle_live_clear(e, WEBKIT_WEBSITE_DATA_COOKIES, nonce);
    } else if (g_strcmp0(op, "clear-site-data") == 0) {
        char nonce[48] = {0};
        (void)extract_json_str(buf, "nonce", nonce, sizeof nonce);
        handle_live_clear(e, WEBKIT_WEBSITE_DATA_ALL, nonce);
    } else if (g_strcmp0(op, "reset-permissions") == 0) {
        char nonce[48] = {0};
        (void)extract_json_str(buf, "nonce", nonce, sizeof nonce);
        cancel_pending_consent(e, FALSE);
        if (e->cfg->reset_perms_cb) e->cfg->reset_perms_cb(e->cfg->cb_data);
        if (nonce[0]) {
            g_autofree char *esc = json_escape(nonce);
            g_autofree char *frame = g_strdup_printf(
                "{\"v\":1,\"op\":\"maint-reply\",\"nonce\":%s,\"ok\":true}", esc);
            send_json_frame(e, frame);
        }
    } else if (g_strcmp0(op, "consent-reply") == 0 && e->pending_kind != PENDING_NONE) {
        char nonce[48] = {0}, dec[16] = {0};
        if (extract_json_str(buf, "nonce", nonce, sizeof nonce) &&
            g_strcmp0(nonce, e->pending_nonce) == 0 &&
            extract_json_str(buf, "decision", dec, sizeof dec)) {
            gboolean allow = (g_strcmp0(dec, "allow") == 0) && (e->pending_nav_gen == e->nav_generation);
            if (e->pending_kind == PENDING_PERMISSION && e->pending_perm) {
                gboolean remember = extract_json_bool(buf, "remember", FALSE);
                if (remember && !e->cfg->ephemeral && e->cfg->remember_cb)
                    e->cfg->remember_cb(e->pending_origin, e->pending_feature, allow ? 1 : 0, e->cfg->cb_data);
                if (allow) webkit_permission_request_allow(e->pending_perm);
                else webkit_permission_request_deny(e->pending_perm);
                g_clear_object(&e->pending_perm);
            } else if (e->pending_kind == PENDING_AUTH && e->pending_auth) {
                char user[256] = {0}, pass[256] = {0};
                if (allow && extract_json_str(buf, "username", user, sizeof user) &&
                    extract_json_str(buf, "password", pass, sizeof pass)) {
                    WebKitCredential *cred = webkit_credential_new(user, pass, WEBKIT_CREDENTIAL_PERSISTENCE_NONE);
                    webkit_authentication_request_authenticate(e->pending_auth, cred);
                    webkit_credential_free(cred);
                } else {
                    webkit_authentication_request_cancel(e->pending_auth);
                }
                explicit_bzero(user, sizeof user);
                explicit_bzero(pass, sizeof pass);
                g_clear_object(&e->pending_auth);
            } else if (e->pending_kind == PENDING_EXTERNAL_URI) {
                if (allow && e->pending_uri)
                    invoke_open_uri_portal(e, e->pending_uri);
            } else if (e->pending_kind == PENDING_POPUP && e->pending_policy) {
                if (allow) webkit_policy_decision_use(e->pending_policy);
                else webkit_policy_decision_ignore(e->pending_policy);
                g_clear_object(&e->pending_policy);
            }
            cancel_pending_consent(e, FALSE);
        }
    }
    explicit_bzero(buf, (size_t)n);
    return G_SOURCE_CONTINUE;
}

static gboolean on_view_event(WPEView *view, WPEEvent *event, Engine *e)
{
    (void)view;
    if (wpe_event_get_event_type(event) != WPE_EVENT_KEYBOARD_KEY_DOWN) return FALSE;
    guint key = wpe_event_keyboard_get_keyval(event);
    WPEModifiers mods = wpe_event_get_modifiers(event);
    if (key == WPE_KEY_Escape && e->top &&
        (wpe_toplevel_get_state(e->top) & WPE_TOPLEVEL_STATE_FULLSCREEN)) {
        wpe_toplevel_unfullscreen(e->top);
        return TRUE;
    }
    if (key == WPE_KEY_F5) {
        webkit_web_view_reload(e->view);
        return TRUE;
    }
    if (mods & WPE_MODIFIER_KEYBOARD_ALT) {
        if (key == WPE_KEY_Left && webkit_web_view_can_go_back(e->view)) {
            webkit_web_view_go_back(e->view);
            return TRUE;
        }
        if (key == WPE_KEY_Right && webkit_web_view_can_go_forward(e->view)) {
            webkit_web_view_go_forward(e->view);
            return TRUE;
        }
    }
    if (!(mods & WPE_MODIFIER_KEYBOARD_CONTROL)) return FALSE;
    switch (key) {
    case WPE_KEY_r:
    case WPE_KEY_R:
        if (mods & WPE_MODIFIER_KEYBOARD_SHIFT) webkit_web_view_reload_bypass_cache(e->view);
        else webkit_web_view_reload(e->view);
        break;
    case WPE_KEY_q:
    case WPE_KEY_Q:
        g_main_loop_quit(e->loop);
        break;
    case WPE_KEY_Left:
        if (webkit_web_view_can_go_back(e->view)) webkit_web_view_go_back(e->view);
        break;
    case WPE_KEY_Right:
        if (webkit_web_view_can_go_forward(e->view)) webkit_web_view_go_forward(e->view);
        break;
    case WPE_KEY_plus:
    case WPE_KEY_equal:
    case WPE_KEY_KP_Add: {
        double z = webkit_web_view_get_zoom_level(e->view) + 0.1;
        if (z > 3.0) z = 3.0;
        webkit_web_view_set_zoom_level(e->view, z);
        break;
    }
    case WPE_KEY_minus:
    case WPE_KEY_KP_Subtract: {
        double z = webkit_web_view_get_zoom_level(e->view) - 0.1;
        if (z < 0.5) z = 0.5;
        webkit_web_view_set_zoom_level(e->view, z);
        break;
    }
    case WPE_KEY_0:
    case WPE_KEY_KP_0:
        webkit_web_view_set_zoom_level(e->view, (double)e->cfg->zoom / 100.0);
        break;
    default:
        return FALSE;
    }
    return TRUE;
}

int webapp_engine_run(const EngineConfig *cfg)
{
    if (!cfg || !cfg->navigation_cb || !cfg->auth_origin_cb || !cfg->permission_cb ||
        !cfg->navigation_cb(cfg->initial_uri, cfg->cb_data) ||
        !g_application_id_is_valid(cfg->app_id))
        return 64;
    g_set_prgname(cfg->app_id);
    g_set_application_name(cfg->title);

    g_autoptr(GError) error = NULL;
    g_autoptr(WPEDisplay) display = wpe_display_wayland_new();
    if (!display || !wpe_display_connect(display, &error)) return 70;

    g_autoptr(WebKitWebContext) context = webkit_web_context_new();
    g_autoptr(WebKitNetworkSession) session = cfg->ephemeral
        ? webkit_network_session_new_ephemeral()
        : webkit_network_session_new("/home/webapp/.local/share/webkit", "/home/webapp/.cache/webkit");
    if (!context || !session || webkit_network_session_is_ephemeral(session) != !!cfg->ephemeral)
        return 70;

    webkit_web_context_set_automation_allowed(context, FALSE);
    webkit_web_context_set_spell_checking_enabled(context, cfg->spellcheck);
    webkit_network_session_set_tls_errors_policy(session, WEBKIT_TLS_ERRORS_POLICY_FAIL);
    webkit_network_session_set_persistent_credential_storage_enabled(session, FALSE);
    webkit_network_session_set_itp_enabled(session, cfg->tracking);
    if (!cfg->ephemeral) {
        webkit_cookie_manager_set_persistent_storage(
            webkit_network_session_get_cookie_manager(session),
            "/home/webapp/.local/share/webkit/cookies.sqlite",
            WEBKIT_COOKIE_PERSISTENT_STORAGE_SQLITE);
    }

    g_autoptr(WebKitSettings) settings = webkit_settings_new();
    webkit_settings_set_enable_javascript(settings, cfg->javascript);
    webkit_settings_set_enable_webgl(settings, cfg->webgl);
    webkit_settings_set_enable_html5_local_storage(settings, cfg->site_storage);
    webkit_settings_set_enable_html5_database(settings, cfg->site_storage);
    webkit_settings_set_enable_developer_extras(settings, cfg->developer_extras);
    webkit_settings_set_enable_webrtc(settings, cfg->webrtc);
    webkit_settings_set_enable_media_stream(settings, cfg->webrtc);
    webkit_settings_set_enable_mock_capture_devices(settings, FALSE);
    webkit_settings_set_enable_fullscreen(settings, cfg->fullscreen ||
        cfg->permission_cb("", "fullscreen", cfg->cb_data) != 0);
    webkit_settings_set_javascript_can_access_clipboard(settings, FALSE);
    webkit_settings_set_javascript_can_open_windows_automatically(settings, FALSE);
    webkit_settings_set_disable_web_security(settings, FALSE);
    webkit_settings_set_allow_file_access_from_file_urls(settings, FALSE);
    webkit_settings_set_allow_universal_access_from_file_urls(settings, FALSE);
    webkit_settings_set_allow_top_navigation_to_data_urls(settings, FALSE);
    /* Keep HTML5 audio/video playback enabled on user gesture for both "user-gesture"
     * and "deny" autoplay modes; never disable all media via enable-media = FALSE. */
    webkit_settings_set_enable_media(settings, TRUE);
    webkit_settings_set_media_playback_requires_user_gesture(settings, TRUE);
    webkit_settings_set_enable_write_console_messages_to_stdout(settings, FALSE);
    if (cfg->user_agent && cfg->user_agent[0])
        webkit_settings_set_user_agent(settings, cfg->user_agent);
    gboolean wasm_enforced = apply_webkit_features(
        settings, cfg->webgpu ? TRUE : FALSE,
        cfg->service_workers ? TRUE : FALSE,
        cfg->webassembly ? TRUE : FALSE);

    WebKitWebsitePolicies *policies = webkit_website_policies_new_with_policies(
        "autoplay",
        (g_strcmp0(cfg->autoplay, "deny") == 0)
            ? WEBKIT_AUTOPLAY_DENY
            : WEBKIT_AUTOPLAY_ALLOW_WITHOUT_SOUND,
        NULL);
    if (!policies) return 70;

    g_autoptr(WebKitWebView) view = g_object_new(WEBKIT_TYPE_WEB_VIEW,
        "display", display, "web-context", context, "network-session", session,
        "settings", settings, "website-policies", policies, "is-muted", !cfg->audio,
        "default-content-security-policy", "block-all-mixed-content", NULL);
    if (!view) {
        g_clear_object(&policies);
        return 70;
    }
    WPEView *platform_view = webkit_web_view_get_wpe_view(view);
    WPEToplevel *top = platform_view ? wpe_view_get_toplevel(platform_view) : NULL;
    if (!top || !WPE_IS_TOPLEVEL_WAYLAND(top)) {
        g_clear_object(&policies);
        return 70;
    }

    wpe_toplevel_set_title(top, cfg->title);
    wpe_toplevel_resize(top, cfg->width, cfg->height);
    if (cfg->maximized) wpe_toplevel_maximize(top);
    if (cfg->fullscreen) wpe_toplevel_fullscreen(top);
    webkit_web_view_set_zoom_level(view, (double)cfg->zoom / 100.0);

    /* Read-only buffer format inventory (never touches KMS or binds raw protocols) */
    WPEBufferFormats *fmts = wpe_display_get_preferred_buffer_formats(display);
    guint dmabuf_groups = fmts ? wpe_buffer_formats_get_n_groups(fmts) : 0;

    g_autoptr(GMainLoop) loop = g_main_loop_new(NULL, FALSE);
    g_autoptr(GCancellable) cancellable = g_cancellable_new();
    g_autoptr(GDBusConnection) bus = (cfg->portal_mask != 0)
        ? g_bus_get_sync(G_BUS_TYPE_SESSION, NULL, NULL)
        : NULL;

    Engine engine = {
        .loop = loop, .display = display, .session = session, .settings = settings,
        .policies = policies, .view = view, .top = top, .bus = bus, .cancellable = cancellable,
        .cfg = cfg, .last_width = cfg->width, .last_height = cfg->height,
        .last_maximized = cfg->maximized ? TRUE : FALSE,
        .active_choosers = g_ptr_array_new(),
        .active_downloads = g_ptr_array_new(),
        .active_maint = g_ptr_array_new(),
    };
    setup_appearance(&engine);

    g_signal_connect(platform_view, "closed", G_CALLBACK(on_view_closed), &engine);
    g_signal_connect(platform_view, "event", G_CALLBACK(on_view_event), &engine);
    g_signal_connect(platform_view, "resized", G_CALLBACK(on_view_resized), &engine);
    g_signal_connect(platform_view, "toplevel-state-changed", G_CALLBACK(on_toplevel_state), &engine);
    g_signal_connect(view, "decide-policy", G_CALLBACK(on_decide_policy), &engine);
    g_signal_connect(view, "create", G_CALLBACK(on_create_popup), &engine);
    g_signal_connect(view, "permission-request", G_CALLBACK(on_permission_request), &engine);
    g_signal_connect(view, "query-permission-state", G_CALLBACK(on_query_permission_state), &engine);
    g_signal_connect(view, "authenticate", G_CALLBACK(on_authenticate), &engine);
    g_signal_connect(view, "run-file-chooser", G_CALLBACK(on_run_file_chooser), &engine);
    g_signal_connect(view, "script-dialog", G_CALLBACK(on_script_dialog), &engine);
    g_signal_connect(view, "show-notification", G_CALLBACK(on_show_notification), &engine);
    g_signal_connect(view, "show-option-menu", G_CALLBACK(on_option_menu), &engine);
    g_signal_connect(view, "context-menu", G_CALLBACK(on_context_menu), &engine);
    g_signal_connect(view, "load-changed", G_CALLBACK(on_load_changed), &engine);
    g_signal_connect(view, "load-failed", G_CALLBACK(on_load_failed), &engine);
    g_signal_connect(view, "load-failed-with-tls-errors", G_CALLBACK(on_tls_failed), &engine);
    g_signal_connect(view, "web-process-terminated", G_CALLBACK(on_process_terminated), &engine);
    g_signal_connect(session, "download-started", G_CALLBACK(on_download_started), &engine);

    engine.peer_id = g_unix_fd_add(cfg->control_fd, G_IO_IN | G_IO_HUP | G_IO_ERR | G_IO_NVAL,
                                   on_control_event, &engine);
    engine.term_id = g_unix_signal_add(SIGTERM, on_unix_stop, &engine);
    engine.intr_id = g_unix_signal_add(SIGINT, on_unix_stop, &engine);

    webkit_web_view_load_uri(view, cfg->initial_uri);
    g_autofree char *ready_msg = g_strdup_printf(
        "{\"v\":1,\"op\":\"ready\",\"webkit\":\"%u.%u.%u\",\"dmabuf_groups\":%u,\"gpu_mode\":\"%s\",\"webassembly_enforced\":%s}",
        webkit_get_major_version(), webkit_get_minor_version(), webkit_get_micro_version(),
        dmabuf_groups, cfg->gpu_mode ? cfg->gpu_mode : "software",
        wasm_enforced ? "true" : "false");
    if (send_json_frame(&engine, ready_msg))
        g_main_loop_run(loop);
    else
        engine.status = 75;

    /* Clean reverse-order teardown */
    g_cancellable_cancel(cancellable);
    if (engine.active_maint) {
        for (guint i = 0; i < engine.active_maint->len; ++i) {
            LiveMaintCtx *mctx = g_ptr_array_index(engine.active_maint, i);
            if (mctx) mctx->engine = NULL;
        }
        g_clear_pointer(&engine.active_maint, g_ptr_array_unref);
    }
    while (engine.active_choosers && engine.active_choosers->len > 0)
        file_chooser_ctx_cancel(g_ptr_array_index(engine.active_choosers, 0));
    g_clear_pointer(&engine.active_choosers, g_ptr_array_unref);
    while (engine.active_downloads && engine.active_downloads->len > 0)
        download_ctx_cancel(g_ptr_array_index(engine.active_downloads, 0));
    g_clear_pointer(&engine.active_downloads, g_ptr_array_unref);
    cancel_pending_consent(&engine, FALSE);
    remove_all_notifications(&engine);
    if (bus) {
        g_autoptr(GError) flush_err = NULL;
        (void)g_dbus_connection_flush_sync(bus, NULL, &flush_err);
    }
    while (engine.popup_count > 0)
        close_popup_view(engine.popups[0], &engine);
    if (cfg->restore_window && !cfg->ephemeral && engine.status == 0) {
        g_autofree char *win_msg = g_strdup_printf(
            "{\"v\":1,\"op\":\"window-state\",\"width\":%d,\"height\":%d,\"maximized\":%s}",
            engine.last_width, engine.last_height, engine.last_maximized ? "true" : "false");
        send_json_frame(&engine, win_msg);
    }
    if (engine.settings_sub_id && bus)
        g_dbus_connection_signal_unsubscribe(bus, engine.settings_sub_id);
    if (engine.peer_id) { g_source_remove(engine.peer_id); engine.peer_id = 0; }
    if (engine.term_id) { g_source_remove(engine.term_id); engine.term_id = 0; }
    if (engine.intr_id) { g_source_remove(engine.intr_id); engine.intr_id = 0; }
    g_signal_handlers_disconnect_by_data(top, &engine);
    g_signal_handlers_disconnect_by_data(platform_view, &engine);
    g_signal_handlers_disconnect_by_data(view, &engine);
    g_signal_handlers_disconnect_by_data(session, &engine);
    g_clear_object(&engine.policies);
    return engine.status;
}

/* Headless WebKitWebsiteDataManager maintenance (zero Wayland/display/navigation) */
typedef struct {
    GMainLoop *loop;
    GCancellable *cancellable;
    guint timer_id;
    int status;
} MaintState;

static void on_maint_clear_done(GObject *src, GAsyncResult *res, gpointer data)
{
    MaintState *st = data;
    g_autoptr(GError) err = NULL;
    if (st->timer_id) {
        g_source_remove(st->timer_id);
        st->timer_id = 0;
    }
    if (webkit_website_data_manager_clear_finish(WEBKIT_WEBSITE_DATA_MANAGER(src), res, &err))
        st->status = 0;
    else
        st->status = 75;
    g_main_loop_quit(st->loop);
}

static void on_maint_deadline(gpointer data)
{
    MaintState *st = data;
    st->timer_id = 0;
    g_cancellable_cancel(st->cancellable);
    st->status = 75;
    g_main_loop_quit(st->loop);
}

int webapp_engine_maintenance(const char *op)
{
    if (!op) return 64;
    if (g_strcmp0(op, "reset-permissions") == 0) return 0;
    WebKitWebsiteDataTypes types = 0;
    if (g_strcmp0(op, "clear-cache") == 0)
        types = WEBKIT_WEBSITE_DATA_MEMORY_CACHE | WEBKIT_WEBSITE_DATA_DISK_CACHE;
    else if (g_strcmp0(op, "clear-cookies") == 0)
        types = WEBKIT_WEBSITE_DATA_COOKIES;
    else if (g_strcmp0(op, "clear-site-data") == 0)
        types = WEBKIT_WEBSITE_DATA_ALL;
    else
        return 64;

    g_autoptr(WebKitNetworkSession) session = webkit_network_session_new(
        "/home/webapp/.local/share/webkit", "/home/webapp/.cache/webkit");
    if (!session) return 70;
    webkit_cookie_manager_set_persistent_storage(
        webkit_network_session_get_cookie_manager(session),
        "/home/webapp/.local/share/webkit/cookies.sqlite",
        WEBKIT_COOKIE_PERSISTENT_STORAGE_SQLITE);
    WebKitWebsiteDataManager *wdm = webkit_network_session_get_website_data_manager(session);
    if (!wdm) return 70;
    g_autoptr(GMainLoop) loop = g_main_loop_new(NULL, FALSE);
    g_autoptr(GCancellable) cancellable = g_cancellable_new();
    MaintState st = { .loop = loop, .cancellable = cancellable, .timer_id = 0, .status = 75 };
    st.timer_id = g_timeout_add_once(MAINTENANCE_DEADLINE_MS, on_maint_deadline, &st);
    webkit_website_data_manager_clear(wdm, types, 0, cancellable, on_maint_clear_done, &st);
    g_main_loop_run(loop);
    if (st.timer_id) {
        g_source_remove(st.timer_id);
        st.timer_id = 0;
    }
    return st.status;
}
