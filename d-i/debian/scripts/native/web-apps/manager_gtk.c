/* GTK4 + gtk4-layer-shell Web Apps Manager overlay and trusted consent UI.
 * Single GMainContext, one Nim worker completion eventfd, one per-session
 * SOCK_SEQPACKET control socket, GFileMonitor reactivity, zero idle polling. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <gtk4-layer-shell.h>
#include <gtk/gtk.h>
#include <gdk/wayland/gdkwayland.h>
#include <glib-unix.h>
#include <ctype.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

typedef int (*SubmitCb)(int64_t gen, const char *op, const char *payload_json);
typedef void (*DrainCb)(void *gui);

#define MAX_ICON_CACHE 64
#define NUM_CATEGORIES 10
#define NUM_PERMISSIONS 14

static const char *const CATEGORY_NAMES[NUM_CATEGORIES] = {
    "Network", "Office", "Utility", "Development", "Education",
    "Game", "Graphics", "AudioVideo", "Science", "Settings"
};

static const char *const PERMISSION_KEYS[NUM_PERMISSIONS] = {
    "notifications", "microphone", "camera", "screen_capture",
    "geolocation", "clipboard_read", "clipboard_write", "fullscreen",
    "midi", "persistent_storage", "gamepad", "pointer_lock",
    "upload", "download"
};

static const char *const PERMISSION_LABELS[NUM_PERMISSIONS] = {
    "Notifications", "Microphone", "Camera", "Screen Capture",
    "Geolocation", "Clipboard Read", "Clipboard Write", "Fullscreen",
    "MIDI", "Persistent Storage", "Gamepad", "Pointer Lock",
    "File Upload", "Downloads"
};

/* Matches preferences.nim permitMap(): capture/transfer/hardware permissions are ask-or-deny only. */
static const gboolean PERMISSION_CAN_ALLOW[NUM_PERMISSIONS] = {
    TRUE,  FALSE, FALSE, FALSE,
    FALSE, FALSE, TRUE,  TRUE,
    FALSE, TRUE,  FALSE, TRUE,
    FALSE, FALSE
};

/* ---- Compact bounded JSON helpers (zero external json-glib dependency) ---- */
static void j_append_escaped(GString *out, const char *s) {
    g_string_append_c(out, '"');
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
            if (*p == '"') g_string_append(out, "\\\"");
            else if (*p == '\\') g_string_append(out, "\\\\");
            else if (*p == '\n') g_string_append(out, "\\n");
            else if (*p == '\r') g_string_append(out, "\\r");
            else if (*p == '\t') g_string_append(out, "\\t");
            else if (*p >= 32) g_string_append_c(out, (char)*p);
        }
    }
    g_string_append_c(out, '"');
}

static const char *j_skip_ws(const char *p) {
    while (p && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) ++p;
    return p;
}

/* Locate a JSON value for exact key inside a JSON object substring [start, end). */
static const char *j_find_value(const char *json, const char *key) {
    if (!json || !key) return NULL;
    const char *p = j_skip_ws(json);
    if (*p != '{') return NULL;
    ++p;
    size_t klen = strlen(key);
    int depth = 0;
    while (*p) {
        p = j_skip_ws(p);
        if (*p == '}' && depth == 0) return NULL;
        if (*p == '"' && depth == 0) {
            ++p;
            const char *ks = p;
            while (*p && *p != '"') {
                if (*p == '\\' && p[1]) p += 2;
                else ++p;
            }
            size_t len = (size_t)(p - ks);
            if (*p == '"') ++p;
            p = j_skip_ws(p);
            if (*p == ':') {
                ++p;
                p = j_skip_ws(p);
                if (len == klen && memcmp(ks, key, klen) == 0) return p;
            }
            /* Skip value at depth 0 */
            if (*p == '{' || *p == '[') {
                char open_c = *p, close_c = (*p == '{') ? '}' : ']';
                int d = 1; ++p;
                while (*p && d > 0) {
                    if (*p == '"') { ++p; while (*p && *p != '"') { if (*p == '\\' && p[1]) p += 2; else ++p; } if (*p) ++p; }
                    else { if (*p == open_c) ++d; else if (*p == close_c) --d; ++p; }
                }
            } else if (*p == '"') {
                ++p; while (*p && *p != '"') { if (*p == '\\' && p[1]) p += 2; else ++p; } if (*p) ++p;
            } else {
                while (*p && *p != ',' && *p != '}') ++p;
            }
            p = j_skip_ws(p);
            if (*p == ',') ++p;
            continue;
        }
        ++p;
    }
    return NULL;
}

static int parse_hex4(const char *p, uint32_t *out) {
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) {
        unsigned char c = (unsigned char)p[i];
        uint32_t d;
        if (c >= '0' && c <= '9') d = (uint32_t)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (uint32_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (uint32_t)(c - 'A' + 10);
        else return 0;
        v = (v << 4) | d;
    }
    *out = v;
    return 1;
}

static char *j_read_string(const char *val) {
    if (!val) return g_strdup("");
    val = j_skip_ws(val);
    if (*val != '"') return g_strdup("");
    ++val;
    GString *out = g_string_new("");
    while (*val && *val != '"') {
        if (*val == '\\' && val[1]) {
            ++val;
            if (*val == 'n') g_string_append_c(out, '\n');
            else if (*val == 'r') g_string_append_c(out, '\r');
            else if (*val == 't') g_string_append_c(out, '\t');
            else if (*val == 'u' && val[1] && val[2] && val[3] && val[4]) {
                uint32_t cp = 0;
                if (parse_hex4(val + 1, &cp)) {
                    val += 4;
                    if (cp >= 0xD800U && cp <= 0xDBFFU) {
                        if (val[1] == '\\' && val[2] == 'u' &&
                            val[3] && val[4] && val[5] && val[6]) {
                            uint32_t lo = 0;
                            if (parse_hex4(val + 3, &lo) && lo >= 0xDC00U && lo <= 0xDFFFU) {
                                cp = 0x10000U + (((cp - 0xD800U) << 10) | (lo - 0xDC00U));
                                val += 6;
                                g_string_append_unichar(out, (gunichar)cp);
                            }
                        }
                    } else if (cp < 0xDC00U || cp > 0xDFFFU) {
                        if (!(cp < 0x20U || cp == 0x7FU || (cp >= 0x80U && cp <= 0x9FU)))
                            g_string_append_unichar(out, (gunichar)cp);
                    }
                } else {
                    val += 4;
                }
            } else g_string_append_c(out, *val);
            ++val;
        } else {
            g_string_append_c(out, *val++);
        }
    }
    return g_string_free(out, FALSE);
}

static char *j_get_str(const char *json, const char *key) {
    return j_read_string(j_find_value(json, key));
}

static gboolean j_get_bool(const char *json, const char *key, gboolean def) {
    const char *v = j_find_value(json, key);
    if (!v) return def;
    if (strncmp(v, "true", 4) == 0) return TRUE;
    if (strncmp(v, "false", 5) == 0) return FALSE;
    return def;
}

static int64_t j_get_int(const char *json, const char *key, int64_t def) {
    const char *v = j_find_value(json, key);
    if (!v) return def;
    char *end = NULL;
    long long n = strtoll(v, &end, 10);
    return (end && end != v) ? (int64_t)n : def;
}

/* Extract a balanced JSON object/array substring starting at val. */
static char *j_read_balanced(const char *val) {
    if (!val) return NULL;
    val = j_skip_ws(val);
    if (*val != '{' && *val != '[') return NULL;
    char open_c = *val, close_c = (*val == '{') ? '}' : ']';
    const char *p = val + 1;
    int d = 1;
    while (*p && d > 0) {
        if (*p == '"') {
            ++p;
            while (*p && *p != '"') { if (*p == '\\' && p[1]) p += 2; else ++p; }
            if (*p) ++p;
        } else {
            if (*p == open_c) ++d;
            else if (*p == close_c) --d;
            ++p;
        }
    }
    if (d != 0) return NULL;
    return g_strndup(val, (gsize)(p - val));
}

/* Exact JSON string array membership check (never uses substring strstr). */
static gboolean j_array_has_str(const char *arr_json, const char *needle) {
    if (!arr_json || !needle || arr_json[0] != '[') return FALSE;
    const char *p = arr_json + 1;
    while (*p) {
        p = j_skip_ws(p);
        if (*p == ']' || !*p) break;
        if (*p == '"') {
            g_autofree char *elem = j_read_string(p);
            if (elem && strcmp(elem, needle) == 0) return TRUE;
            ++p;
            while (*p && *p != '"') { if (*p == '\\' && p[1]) p += 2; else ++p; }
            if (*p == '"') ++p;
        } else {
            while (*p && *p != ',' && *p != ']') ++p;
        }
        p = j_skip_ws(p);
        if (*p == ',') ++p;
    }
    return FALSE;
}

/* ---- Bounded LRU Icon Cache ---- */
typedef struct {
    char *id;
    char *rev;
    GdkTexture *texture;
    uint64_t last_use;
} IconCacheEntry;

typedef struct {
    IconCacheEntry entries[MAX_ICON_CACHE];
    int count;
    uint64_t seq;
} IconCache;

static void icon_cache_clear(IconCache *c) {
    for (int i = 0; i < c->count; ++i) {
        g_free(c->entries[i].id);
        g_free(c->entries[i].rev);
        g_clear_object(&c->entries[i].texture);
    }
    c->count = 0;
}

static GdkTexture *icon_cache_get(IconCache *c, const char *id, const char *rev, const char *path) {
    if (!id || !*id || !path || !*path) return NULL;
    int existing_id_slot = -1;
    for (int i = 0; i < c->count; ++i) {
        if (strcmp(c->entries[i].id, id) == 0) {
            if (g_strcmp0(c->entries[i].rev, rev) == 0) {
                c->entries[i].last_use = ++c->seq;
                return c->entries[i].texture;
            }
            existing_id_slot = i;
            break;
        }
    }
    GError *err = NULL;
    GdkTexture *tex = gdk_texture_new_from_filename(path, &err);
    if (!tex) { g_clear_error(&err); return NULL; }

    int slot = existing_id_slot;
    if (slot >= 0) {
        g_free(c->entries[slot].rev);
        g_clear_object(&c->entries[slot].texture);
    } else if (c->count >= MAX_ICON_CACHE) {
        slot = 0;
        for (int i = 1; i < c->count; ++i)
            if (c->entries[i].last_use < c->entries[slot].last_use) slot = i;
        g_free(c->entries[slot].id);
        g_free(c->entries[slot].rev);
        g_clear_object(&c->entries[slot].texture);
        c->entries[slot].id = g_strdup(id);
    } else {
        slot = c->count++;
        c->entries[slot].id = g_strdup(id);
    }
    c->entries[slot].rev = g_strdup(rev ? rev : "");
    c->entries[slot].texture = tex;
    c->entries[slot].last_use = ++c->seq;
    return tex;
}

/* ---- Row data stored in GPtrArray + GtkStringList ---- */
typedef struct {
    char *id;
    char *name;
    char *origin;
    char *profile;
    char *state;
    char *network_profile;
    char *icon_path;
    char *icon_rev;
    char *search_key;
    char *error;
    int instance_count;
} RowInfo;

static void row_info_free(gpointer p) {
    RowInfo *r = p;
    if (!r) return;
    g_free(r->id); g_free(r->name); g_free(r->origin); g_free(r->profile);
    g_free(r->state); g_free(r->network_profile); g_free(r->icon_path);
    g_free(r->icon_rev); g_free(r->search_key); g_free(r->error);
    g_free(r);
}

/* ---- Main Manager UI State ---- */
typedef struct {
    GtkApplication *app;
    GMainLoop *loop;
    GtkWindow *window;
    GtkWidget *panel;
    GPtrArray *dismiss_windows;
    GListModel *monitors;
    GdkMonitor *monitor;
    char *connector;
    char *state_name; /* "starting", "mapped", "closing" */
    uint32_t uid;

    GtkStack *stack;
    GtkLabel *status;
    GtkWidget *list_scroll, *empty_box;
    GtkSearchEntry *search;
    GtkToggleButton *chip_all, *chip_running, *chip_persistent, *chip_ephemeral;
    int filter_mode; /* 0=all, 1=running, 2=persistent, 3=ephemeral */
    GtkStringList *row_ids;
    GHashTable *row_map; /* id -> RowInfo* (O(1) lookup!) */
    GtkFilter *filter;
    GtkSingleSelection *selection;
    IconCache icons;

    /* Grouped native GTK4 Form controls (ZERO raw JSON entry!) */
    GtkEntry *f_id, *f_name, *f_url, *f_desc, *f_ua, *f_origins, *f_auth_origins;
    GtkLabel *f_http_warn, *f_net_summary, *f_sec_summary, *f_icon_label;
    GtkDropDown *f_profile, *f_appearance, *f_nav_scope, *f_ext_links, *f_popups, *f_autoplay;
    GtkDropDown *f_net_profile, *f_accel, *f_renderer, *f_gpu, *f_gpu_fallback, *f_vdec, *f_venc;
    GtkCheckButton *f_restore;
    GtkCheckButton *f_cats[NUM_CATEGORIES];
    GtkSwitch *f_maximized, *f_fullscreen, *f_resizable, *f_restore_win;
    GtkSwitch *f_allow_http, *f_js, *f_wasm, *f_webgl, *f_webgpu, *f_webrtc;
    GtkSwitch *f_storage, *f_sw, *f_tracking, *f_spell, *f_audio, *f_bg_audio, *f_devtools;
    GtkSwitch *f_rem_perms, *f_net_online;
    GtkSpinButton *f_width, *f_height, *f_zoom, *f_cpu_w, *f_mem_mib, *f_tasks, *f_t_start, *f_t_stop;
    GtkDropDown *f_perms[NUM_PERMISSIONS];
    GtkLabel *f_perm_badges[NUM_PERMISSIONS];
    GtkWidget *f_save_btn, *f_save_launch_btn, *f_cancel_btn, *f_clone_btn, *f_remove_btn, *f_purge_btn, *f_icon_box;
    GHashTable *pref_snaps;
    GtkWidget *f_basic_box;
    char *pending_icon_file;

    /* Viewer page (Diagnostics / Export) */
    GtkLabel *viewer_title;
    GtkTextView *viewer_text;

    char *query;
    char *revision;
    char *editing_id;
    char *import_file;
    char *import_rev;

    GCancellable *dialog_cancel;
    void *clone_dlg;
    GFileMonitor *config_monitor, *record_monitor, *instances_monitor;
    const char *registry_path;
    const char *instances_path;
    guint refresh_source;
    guint s_comp, s_ctrl, s_term, s_int;
    guint pending_ctrl_count;
    GPtrArray *pending_ctrl_peers;
    gboolean ready_notified;
    int64_t next_gen;
    int64_t active_gen;
    gboolean refresh_pending;
    gboolean busy, closing, dirty, filling, creating, editing_defaults, modal_open;
    gboolean auto_id_sync, had_explicit_perms;

    SubmitCb submit;
    DrainCb drain;
} Manager;

/* ---- eventfd helpers ---- */
int webapp_manager_eventfd(void) {
    return eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
}

int webapp_manager_notify(int fd) {
    uint64_t one = 1;
    ssize_t n;
    do { n = write(fd, &one, sizeof one); } while (n < 0 && errno == EINTR);
    return n == sizeof one ? 0 : -1;
}

static void set_status(Manager *m, const char *text) {
    gtk_label_set_text(m->status, text ? text : "");
}

static void set_dismiss_paused(Manager *m, gboolean paused) {
    if (m->dismiss_windows) {
        for (guint i = 0; i < m->dismiss_windows->len; ++i) {
            GtkWidget *w = g_ptr_array_index(m->dismiss_windows, i);
            if (w) gtk_widget_set_visible(w, !paused && !m->closing);
        }
    }
    if (m->window) {
        GdkSurface *surface = gtk_native_get_surface(GTK_NATIVE(m->window));
        if (surface) {
            if (paused && m->panel) {
                graphene_rect_t bounds;
                if (gtk_widget_compute_bounds(m->panel, GTK_WIDGET(m->window), &bounds)) {
                    cairo_rectangle_int_t rect = {
                        (int)bounds.origin.x, (int)bounds.origin.y,
                        (int)(bounds.size.width + 1.0f), (int)(bounds.size.height + 1.0f)
                    };
                    cairo_region_t *region = cairo_region_create_rectangle(&rect);
                    gdk_surface_set_input_region(surface, region);
                    cairo_region_destroy(region);
                }
            } else {
                gdk_surface_set_input_region(surface, NULL);
            }
        }
    }
}

static void destroy_dismiss_windows(Manager *m) {
    if (!m->dismiss_windows) return;
    for (guint i = 0; i < m->dismiss_windows->len; ++i) {
        GtkWidget *w = g_ptr_array_index(m->dismiss_windows, i);
        if (w) {
            g_signal_handlers_disconnect_by_data(w, m);
            gtk_window_destroy(GTK_WINDOW(w));
            g_object_unref(w);
        }
    }
    g_ptr_array_set_size(m->dismiss_windows, 0);
}

static void set_busy(Manager *m, gboolean busy) {
    m->busy = busy;
    if (busy && m->window) gtk_window_set_focus(m->window, NULL);
    gtk_widget_set_sensitive(GTK_WIDGET(m->stack), !busy);
    if (busy) set_status(m, "Working…");
}

static gboolean dispatch_json(Manager *m, const char *op, const char *json_payload) {
    if (m->busy || m->closing) return FALSE;
    int64_t gen = ++m->next_gen;
    m->active_gen = gen;
    if (!m->submit(gen, op, json_payload ? json_payload : "{}")) {
        set_status(m, "Manager is busy; please retry");
        return FALSE;
    }
    set_busy(m, TRUE);
    return TRUE;
}

static gboolean dispatch_id(Manager *m, const char *op, const char *id) {
    GString *s = g_string_new("{\"id\":");
    j_append_escaped(s, id);
    g_string_append_c(s, '}');
    gboolean ok = dispatch_json(m, op, s->str);
    g_string_free(s, TRUE);
    return ok;
}

/* ---- Reactive GFileMonitor debounced refresh (ZERO polling) ---- */
static gboolean refresh_once(gpointer data) {
    Manager *m = data;
    m->refresh_source = 0;
    if (m->closing) return G_SOURCE_REMOVE;
    if (m->busy || g_strcmp0(gtk_stack_get_visible_child_name(m->stack), "list") != 0) {
        m->refresh_pending = TRUE;
        return G_SOURCE_REMOVE;
    }
    m->refresh_pending = FALSE;
    dispatch_json(m, "list", "{}");
    return G_SOURCE_REMOVE;
}

static void queue_refresh(Manager *m) {
    if (!m->closing && !m->refresh_source)
        m->refresh_source = g_timeout_add(80, refresh_once, m);
}

static void fs_changed(GFileMonitor *mon, GFile *f, GFile *o, GFileMonitorEvent ev, Manager *m) {
    (void)mon; (void)f; (void)o; (void)ev;
    queue_refresh(m);
}

static void watch_directories(Manager *m) {
    if (m->closing) return;
    if (!m->config_monitor && m->registry_path) {
        g_autoptr(GFile) f = g_file_new_for_path(m->registry_path);
        m->config_monitor = g_file_monitor_directory(f, G_FILE_MONITOR_WATCH_MOVES, NULL, NULL);
        if (m->config_monitor) {
            g_file_monitor_set_rate_limit(m->config_monitor, 100);
            g_signal_connect(m->config_monitor, "changed", G_CALLBACK(fs_changed), m);
        }
    }
    if (!m->record_monitor && m->registry_path) {
        g_autofree char *p = g_build_filename(m->registry_path, "applications.d", NULL);
        g_autoptr(GFile) f = g_file_new_for_path(p);
        m->record_monitor = g_file_monitor_directory(f, G_FILE_MONITOR_WATCH_MOVES, NULL, NULL);
        if (m->record_monitor) {
            g_file_monitor_set_rate_limit(m->record_monitor, 100);
            g_signal_connect(m->record_monitor, "changed", G_CALLBACK(fs_changed), m);
        }
    }
    if (!m->instances_monitor && m->instances_path) {
        g_autoptr(GFile) f = g_file_new_for_path(m->instances_path);
        m->instances_monitor = g_file_monitor_directory(f, G_FILE_MONITOR_WATCH_MOVES, NULL, NULL);
        if (m->instances_monitor) {
            g_file_monitor_set_rate_limit(m->instances_monitor, 100);
            g_signal_connect(m->instances_monitor, "changed", G_CALLBACK(fs_changed), m);
        }
    }
}

/* Self-contained sd_notify helper (AF_UNIX SOCK_DGRAM on $NOTIFY_SOCKET, zero libsystemd dep). */
static void webapp_mgr_sd_notify(const char *state) {
    const char *path = g_getenv("NOTIFY_SOCKET");
    if (!path || !*path || !state || !*state) return;
    if (path[0] != '/' && path[0] != '@') return;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    size_t plen = strlen(path);
    if (plen >= sizeof addr.sun_path) return;
    memcpy(addr.sun_path, path, plen + 1);
    socklen_t addr_len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + plen);
    if (path[0] == '@') {
        addr.sun_path[0] = '\0';
    } else {
        addr_len += 1;
    }
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return;
    (void)sendto(fd, state, strlen(state), MSG_NOSIGNAL, (struct sockaddr *)&addr, addr_len);
    close(fd);
}

static void full_input_on_map(GtkWidget *w, gpointer data) {
    (void)data;
    GdkSurface *surface = gtk_native_get_surface(GTK_NATIVE(w));
    if (surface) gdk_surface_set_input_region(surface, NULL);
}

static void on_window_mapped(GtkWidget *w, Manager *m) {
    full_input_on_map(w, NULL);
    if (!m->ready_notified) {
        m->ready_notified = TRUE;
        webapp_mgr_sd_notify("READY=1");
    }
}

static void clone_dlg_close_raw(void *raw);

/* ---- Clean shutdown & dirty-form guard ---- */
static void close_now(Manager *m) {
    m->closing = TRUE;
    webapp_mgr_sd_notify("STOPPING=1");
    g_free(m->state_name);
    m->state_name = g_strdup("closing");
    destroy_dismiss_windows(m);
    if (m->clone_dlg) clone_dlg_close_raw(m->clone_dlg);
    if (m->window) {
        gtk_window_set_focus(m->window, NULL);
        gtk_widget_set_visible(GTK_WIDGET(m->window), FALSE);
    }
    if (m->dialog_cancel) g_cancellable_cancel(m->dialog_cancel);
    if (!m->busy && !m->modal_open) g_main_loop_quit(m->loop);
}

static void close_answer(GObject *source, GAsyncResult *res, gpointer data) {
    Manager *m = data;
    GError *err = NULL;
    int choice = gtk_alert_dialog_choose_finish(GTK_ALERT_DIALOG(source), res, &err);
    g_clear_error(&err);
    m->modal_open = FALSE;
    g_clear_object(&m->dialog_cancel);
    set_dismiss_paused(m, FALSE);
    if (m->closing) { if (!m->busy) g_main_loop_quit(m->loop); return; }
    if (choice == 1) close_now(m);
}

static gboolean request_close(Manager *m) {
    if (m->closing) return TRUE;
    if (m->dirty && !m->busy) {
        if (m->modal_open) return TRUE;
        m->modal_open = TRUE;
        set_dismiss_paused(m, TRUE);
        GtkAlertDialog *dlg = gtk_alert_dialog_new("Discard unsaved changes?");
        const char *btns[] = { "Keep editing", "Discard and close", NULL };
        gtk_alert_dialog_set_buttons(dlg, btns);
        gtk_alert_dialog_set_cancel_button(dlg, 0);
        gtk_alert_dialog_set_default_button(dlg, 0);
        m->dialog_cancel = g_cancellable_new();
        gtk_alert_dialog_choose(dlg, m->window, m->dialog_cancel, close_answer, m);
        g_object_unref(dlg);
        return TRUE;
    }
    close_now(m);
    return TRUE;
}

static gboolean on_close_request(GtkWindow *w, Manager *m) {
    (void)w;
    return request_close(m);
}

static gboolean on_signal_close(gpointer data) {
    Manager *m = data;
    GSource *cur = g_main_current_source();
    guint id = cur ? g_source_get_id(cur) : 0;
    if (id && id == m->s_term) m->s_term = 0;
    else if (id && id == m->s_int) m->s_int = 0;
    close_now(m);
    return G_SOURCE_REMOVE;
}

static void on_topology_changed(GListModel *monitors, guint pos, guint rem, guint add, Manager *m) {
    (void)monitors; (void)pos; (void)rem; (void)add;
    close_now(m);
}

static void on_monitor_invalidated(GdkMonitor *mon, Manager *m) {
    (void)mon;
    close_now(m);
}

/* ---- Outside-click dismissal (matches labwc-calendar-popup full-output pattern) ---- */
static gboolean on_outside_event(GtkEventControllerLegacy *ctrl, GdkEvent *ev, Manager *m) {
    GdkEventType t = gdk_event_get_event_type(ev);
    if (t != GDK_BUTTON_PRESS && t != GDK_TOUCH_BEGIN) return FALSE;
    if (m->closing) return TRUE;
    if (m->modal_open) return FALSE;
    GtkWidget *widget = gtk_event_controller_get_widget(GTK_EVENT_CONTROLLER(ctrl));
    if (m->window && widget == GTK_WIDGET(m->window)) {
        double x, y;
        graphene_rect_t bounds;
        if (!m->panel || !gdk_event_get_position(ev, &x, &y) ||
            !gtk_widget_compute_bounds(m->panel, widget, &bounds)) return FALSE;
        if (x >= bounds.origin.x && y >= bounds.origin.y &&
            x < bounds.origin.x + bounds.size.width &&
            y < bounds.origin.y + bounds.size.height) return FALSE;
    }
    request_close(m);
    return TRUE;
}

static void create_dismiss_windows(Manager *m) {
    if (!m->monitors) return;
    guint n = g_list_model_get_n_items(m->monitors);
    for (guint i = 0; i < n && i < 16; ++i) {
        GdkMonitor *mon = GDK_MONITOR(g_list_model_get_item(m->monitors, i));
        if (!mon) continue;
        GtkWidget *w = m->app ? gtk_application_window_new(m->app) : gtk_window_new();
        gtk_window_set_title(GTK_WINDOW(w), "Web Apps dismissal surface");
        gtk_window_set_decorated(GTK_WINDOW(w), FALSE);
        gtk_window_set_resizable(GTK_WINDOW(w), TRUE);
        gtk_widget_add_css_class(w, "webapp-dismiss-window");
        gtk_layer_init_for_window(GTK_WINDOW(w));
        gtk_layer_set_namespace(GTK_WINDOW(w), "labwc-webapp-manager-dismiss");
        gtk_layer_set_monitor(GTK_WINDOW(w), mon);
        gtk_layer_set_layer(GTK_WINDOW(w), GTK_LAYER_SHELL_LAYER_TOP);
        gtk_layer_set_anchor(GTK_WINDOW(w), GTK_LAYER_SHELL_EDGE_TOP, TRUE);
        gtk_layer_set_anchor(GTK_WINDOW(w), GTK_LAYER_SHELL_EDGE_BOTTOM, TRUE);
        gtk_layer_set_anchor(GTK_WINDOW(w), GTK_LAYER_SHELL_EDGE_LEFT, TRUE);
        gtk_layer_set_anchor(GTK_WINDOW(w), GTK_LAYER_SHELL_EDGE_RIGHT, TRUE);
        /* -1 covers the whole output including Waybar/dock strips without reserving space. */
        gtk_layer_set_exclusive_zone(GTK_WINDOW(w), -1);
        gtk_layer_set_keyboard_mode(GTK_WINDOW(w), GTK_LAYER_SHELL_KEYBOARD_MODE_NONE);
        GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
        gtk_widget_set_hexpand(box, TRUE);
        gtk_widget_set_vexpand(box, TRUE);
        gtk_widget_set_can_target(box, TRUE);
        gtk_window_set_child(GTK_WINDOW(w), box);
        g_signal_connect(w, "map", G_CALLBACK(full_input_on_map), NULL);
        GtkEventController *legacy = gtk_event_controller_legacy_new();
        gtk_event_controller_set_propagation_phase(legacy, GTK_PHASE_CAPTURE);
        g_signal_connect(legacy, "event", G_CALLBACK(on_outside_event), m);
        gtk_widget_add_controller(w, legacy);
        g_ptr_array_add(m->dismiss_windows, g_object_ref(w));
        gtk_widget_set_visible(w, TRUE);
        g_object_unref(mon);
    }
}

/* ---- Peer security verification helper (fail-closed SO_TYPE + SO_PEERCRED + SO_PEERSEC) ---- */
static gboolean peer_verify_seqpacket(int fd, uint32_t expected_uid, const char *expected_label) {
    int stype = 0;
    socklen_t slen = sizeof stype;
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &stype, &slen) != 0 || stype != SOCK_SEQPACKET)
        return FALSE;
    struct ucred cred;
    socklen_t clen = sizeof cred;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
        clen != sizeof cred || cred.uid != expected_uid || cred.pid <= 1)
        return FALSE;
    if (expected_label && *expected_label) {
        char label[256];
        socklen_t llen = sizeof label;
        if (getsockopt(fd, SOL_SOCKET, SO_PEERSEC, label, &llen) != 0)
            return FALSE;
        if (llen > 0 && label[llen - 1] == '\0') --llen;
        size_t need = strlen(expected_label);
        if (llen != need || memcmp(label, expected_label, need) != 0)
            return FALSE;
    }
    return TRUE;
}

/* ---- Non-blocking control socket handler (zero synchronous poll() on GTK4 main loop) ---- */
#define MAX_PENDING_CTRL_PEERS 8

typedef struct {
    Manager *m;
    int fd;
    guint fd_src;
    guint timer_src;
} CtrlPeerCtx;

static void ctrl_peer_free(CtrlPeerCtx *p) {
    if (!p) return;
    if (p->fd_src) { g_source_remove(p->fd_src); p->fd_src = 0; }
    if (p->timer_src) { g_source_remove(p->timer_src); p->timer_src = 0; }
    if (p->fd >= 0) { close(p->fd); p->fd = -1; }
    if (p->m && p->m->pending_ctrl_peers) {
        g_ptr_array_remove_fast(p->m->pending_ctrl_peers, p);
        if (p->m->pending_ctrl_count > 0) p->m->pending_ctrl_count--;
    }
    g_free(p);
}

static void on_control_peer_timeout(gpointer data) {
    CtrlPeerCtx *p = data;
    p->timer_src = 0;
    ctrl_peer_free(p);
}

static gboolean on_control_peer_io(gint fd, GIOCondition cond, gpointer data) {
    CtrlPeerCtx *p = data;
    Manager *m = p->m;
    if (cond & (G_IO_ERR | G_IO_HUP | G_IO_NVAL)) {
        p->fd_src = 0;
        ctrl_peer_free(p);
        return G_SOURCE_REMOVE;
    }
    char buf[4096];
    struct iovec iov = { buf, sizeof buf - 1 };
    struct msghdr msg;
    memset(&msg, 0, sizeof msg);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    ssize_t n;
    do { n = recvmsg(fd, &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC); } while (n < 0 && errno == EINTR);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return G_SOURCE_CONTINUE;
    gboolean do_close = FALSE;
    if (n > 0 && !(msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC))) {
        buf[n] = '\0';
        g_autofree char *op = j_get_str(buf, "op");
        GString *reply = g_string_new("{\"ok\":true,\"state\":");
        if (strcmp(op, "status") == 0) {
            j_append_escaped(reply, m->state_name);
            g_string_append(reply, ",\"output\":");
            j_append_escaped(reply, m->connector);
            g_string_append_c(reply, '}');
        } else if (strcmp(op, "close") == 0) {
            gboolean will_confirm = (m->dirty && !m->busy);
            j_append_escaped(reply, will_confirm ? "confirming" : "closing");
            g_string_append_c(reply, '}');
            do_close = TRUE;
        } else if (strcmp(op, "present") == 0) {
            g_autofree char *req_out = j_get_str(buf, "output");
            if (*req_out && strcmp(req_out, m->connector) != 0) {
                g_string_assign(reply, "{\"ok\":false,\"error\":\"different-output\"}");
            } else {
                gtk_window_present(m->window);
                j_append_escaped(reply, m->state_name);
                g_string_append_c(reply, '}');
            }
        } else {
            g_string_assign(reply, "{\"ok\":false,\"error\":\"unsupported\"}");
        }
        ssize_t sent;
        do {
            sent = send(fd, reply->str, reply->len, MSG_DONTWAIT | MSG_NOSIGNAL);
        } while (sent < 0 && errno == EINTR);
        (void)sent;
        g_string_free(reply, TRUE);
    }
    p->fd_src = 0;
    ctrl_peer_free(p);
    if (do_close) request_close(m);
    return G_SOURCE_REMOVE;
}

static gboolean on_control_socket(gint listener, GIOCondition cond, gpointer data) {
    Manager *m = data;
    if (cond & (G_IO_ERR | G_IO_HUP | G_IO_NVAL)) {
        m->s_ctrl = 0;
        return G_SOURCE_REMOVE;
    }
    for (int accepted = 0; accepted < MAX_PENDING_CTRL_PEERS && m->pending_ctrl_count < MAX_PENDING_CTRL_PEERS; ++accepted) {
        int client = accept4(listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (client < 0) break;
        if (!peer_verify_seqpacket(client, m->uid, "labwc-webapp-manager (enforce)")) {
            close(client);
            continue;
        }
        CtrlPeerCtx *p = g_new0(CtrlPeerCtx, 1);
        p->m = m;
        p->fd = client;
        if (!m->pending_ctrl_peers) m->pending_ctrl_peers = g_ptr_array_new();
        g_ptr_array_add(m->pending_ctrl_peers, p);
        m->pending_ctrl_count++;
        p->fd_src = g_unix_fd_add(client, G_IO_IN | G_IO_HUP | G_IO_ERR | G_IO_NVAL, on_control_peer_io, p);
        p->timer_src = g_timeout_add_once(200, on_control_peer_timeout, p);
    }
    return G_SOURCE_CONTINUE;
}

static gboolean on_worker_complete(gint fd, GIOCondition cond, gpointer data) {
    Manager *m = data;
    if (cond & (G_IO_ERR | G_IO_HUP | G_IO_NVAL)) {
        m->s_comp = 0;
        close_now(m);
        return G_SOURCE_REMOVE;
    }
    uint64_t count = 0;
    ssize_t n;
    do {
        n = read(fd, &count, sizeof count);
    } while (n < 0 && errno == EINTR);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        return G_SOURCE_CONTINUE;
    }
    if (n != (ssize_t)sizeof count) {
        m->s_comp = 0;
        close_now(m);
        return G_SOURCE_REMOVE;
    }
    m->drain(m);
    return G_SOURCE_CONTINUE;
}

/* ---- CSS theme loader ---- */
static void load_css(void) {
    GdkDisplay *display = gdk_display_get_default();
    if (!display) return;
    GtkCssProvider *base = gtk_css_provider_new();
    gtk_css_provider_load_from_string(base,
        "window.webapp-manager-window, window.webapp-dismiss-window, window.webapp-consent-window "
        "{ background: transparent; box-shadow: none; }"
        ".webapp-manager-shell, .webapp-consent-shell { background-color: #20242b; color: #e4e8ef; "
        "border: 1px solid #434c5b; border-radius: 14px; padding: 12px; }"
        ".webapp-manager-shell button, .webapp-consent-shell button, .webapp-manager-shell togglebutton "
        "{ background-image: none; box-shadow: none; text-shadow: none; border-radius: 8px; min-height: 28px; padding: 5px 10px; }"
        ".webapp-manager-shell button:not(.webapp-primary-action):not(.webapp-danger-action):not(.webapp-chip), "
        ".webapp-consent-shell button:not(.webapp-primary-action):not(.webapp-danger-action):not(.webapp-chip) "
        "{ background-color: alpha(currentColor,0.14); color: inherit; border: 1px solid alpha(currentColor,0.26); }"
        ".webapp-manager-shell button:not(.webapp-primary-action):not(.webapp-danger-action):not(.webapp-chip):hover, "
        ".webapp-consent-shell button:not(.webapp-primary-action):not(.webapp-danger-action):not(.webapp-chip):hover "
        "{ background-color: alpha(currentColor,0.22); border-color: alpha(currentColor,0.40); }"
        ".webapp-primary-action, .webapp-chip:checked { background-color: #3584e4; color: #ffffff; border-color: transparent; }"
        ".webapp-danger-action { background-color: alpha(#e01b24,0.26); color: #ffb3ad; border: 1px solid alpha(#ff7b63,0.45); }"
        ".webapp-chip:not(:checked) { background-color: alpha(currentColor,0.10); color: inherit; border: 1px solid alpha(currentColor,0.24); border-radius: 999px; }"
        ".webapp-manager-shell entry, .webapp-manager-shell searchentry, .webapp-manager-shell spinbutton, "
        ".webapp-manager-shell textview, .webapp-consent-shell entry, .webapp-consent-shell passwordentry "
        "{ background-image: none; background-color: alpha(#000000,0.28); color: inherit; caret-color: currentColor; "
        "border: 1px solid alpha(currentColor,0.24); border-radius: 8px; box-shadow: none; }"
        ".webapp-manager-shell textview > text { background: transparent; color: inherit; }"
        ".webapp-manager-shell dropdown > button { background-image: none; background-color: alpha(currentColor,0.12); color: inherit; border: 1px solid alpha(currentColor,0.24); border-radius: 8px; box-shadow: none; }"
        ".webapp-manager-shell popover > contents, .webapp-consent-shell popover > contents "
        "{ background-color: #1f232c; color: #edf4ff; border: 1px solid alpha(#edf4ff,0.22); border-radius: 10px; padding: 4px; }"
        ".webapp-manager-shell listview > row { border-radius: 10px; padding: 6px 8px; background: transparent; color: inherit; }"
        ".webapp-manager-shell listview > row:hover { background-color: alpha(currentColor,0.08); }"
        ".webapp-manager-shell listview > row:selected { background-color: alpha(currentColor,0.16); }"
        ".webapp-status-running { background-color: alpha(#2ec27e,0.22); color: #57e389; border-radius: 999px; padding: 1px 7px; font-size: 0.85em; }"
        ".webapp-status-starting { background-color: alpha(#f5c211,0.22); color: #f8e45c; border-radius: 999px; padding: 1px 7px; font-size: 0.85em; }"
        ".webapp-status-stopped, .webapp-badge-dim { background-color: alpha(currentColor,0.09); border-radius: 999px; padding: 1px 7px; font-size: 0.85em; }"
        ".webapp-badge-locked { background-color: alpha(#e66100,0.22); color: #ffbe6f; border-radius: 999px; padding: 1px 7px; font-size: 0.82em; }"
        ".webapp-badge-warning { color: #ff7b63; font-size: 0.85em; }"
        ".webapp-group-card { border: 1px solid alpha(currentColor,0.16); border-radius: 10px; padding: 8px; }");
    gtk_style_context_add_provider_for_display(display, GTK_STYLE_PROVIDER(base),
        GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    g_object_unref(base);

    g_autofree char *path = g_build_filename(g_get_user_config_dir(), "labwc-webapp-manager", "style.css", NULL);
    if (g_file_test(path, G_FILE_TEST_IS_REGULAR)) {
        GtkCssProvider *user = gtk_css_provider_new();
        gtk_css_provider_load_from_path(user, path);
        gtk_style_context_add_provider_for_display(display, GTK_STYLE_PROVIDER(user),
            GTK_STYLE_PROVIDER_PRIORITY_APPLICATION + 1);
        g_object_unref(user);
    }
}

/* ---- Dropdown helper ---- */
static const char *dd_str(GtkDropDown *dd) {
    GtkStringObject *o = gtk_drop_down_get_selected_item(dd);
    return o ? gtk_string_object_get_string(o) : "";
}

static void dd_select_str(GtkDropDown *dd, const char *val) {
    GListModel *model = gtk_drop_down_get_model(dd);
    if (!model || !val) { gtk_drop_down_set_selected(dd, 0); return; }
    guint n = g_list_model_get_n_items(model);
    for (guint i = 0; i < n; ++i) {
        g_autoptr(GtkStringObject) o = g_list_model_get_item(model, i);
        if (o && strcmp(gtk_string_object_get_string(o), val) == 0) {
            gtk_drop_down_set_selected(dd, i);
            return;
        }
    }
    gtk_drop_down_set_selected(dd, 0);
}

/* ---- List filtering & row binding ---- */
static gboolean filter_row(gpointer item, gpointer data) {
    Manager *m = data;
    const char *id = gtk_string_object_get_string(item);
    RowInfo *r = g_hash_table_lookup(m->row_map, id);
    if (!r) return FALSE;
    if (m->filter_mode == 1 && strcmp(r->state, "running") != 0 && strcmp(r->state, "starting") != 0)
        return FALSE;
    if (m->filter_mode == 2 && strcmp(r->profile, "persistent") != 0) return FALSE;
    if (m->filter_mode == 3 && strcmp(r->profile, "ephemeral") != 0) return FALSE;
    if (m->query && *m->query && (!r->search_key || !strstr(r->search_key, m->query)))
        return FALSE;
    return TRUE;
}

static void on_search_changed(GtkSearchEntry *s, Manager *m) {
    g_free(m->query);
    const char *txt = gtk_editable_get_text(GTK_EDITABLE(s));
    m->query = strlen(txt) <= 4096 ? g_utf8_casefold(txt, -1) : g_strdup("\t");
    gtk_filter_changed(m->filter, GTK_FILTER_CHANGE_DIFFERENT);
}

static void on_chip_toggled(GtkToggleButton *btn, Manager *m) {
    if (!gtk_toggle_button_get_active(btn)) return;
    if (btn == m->chip_all) m->filter_mode = 0;
    else if (btn == m->chip_running) m->filter_mode = 1;
    else if (btn == m->chip_persistent) m->filter_mode = 2;
    else if (btn == m->chip_ephemeral) m->filter_mode = 3;
    gtk_filter_changed(m->filter, GTK_FILTER_CHANGE_DIFFERENT);
}

static const char *selected_row_id(Manager *m) {
    GtkStringObject *o = gtk_single_selection_get_selected_item(m->selection);
    return o ? gtk_string_object_get_string(o) : NULL;
}

static void on_row_quick_action(GtkButton *btn, Manager *m) {
    const char *id = g_object_get_data(G_OBJECT(btn), "row-id");
    if (!id) return;
    RowInfo *r = g_hash_table_lookup(m->row_map, id);
    if (r && (strcmp(r->state, "running") == 0 || strcmp(r->state, "starting") == 0)) {
        dispatch_id(m, "stop", id);
    } else {
        GString *s = g_string_new("{\"id\":");
        j_append_escaped(s, id);
        g_string_append(s, ",\"ephemeral\":false}");
        dispatch_json(m, "launch", s->str);
        g_string_free(s, TRUE);
    }
}

static void on_row_edit_clicked(GtkButton *btn, Manager *m) {
    const char *id = g_object_get_data(G_OBJECT(btn), "row-id");
    if (id) dispatch_id(m, "details", id);
}

static void setup_list_row(GtkSignalListItemFactory *f, GtkListItem *item, gpointer data) {
    Manager *m = data;
    (void)f;
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_margin_top(box, 5);
    gtk_widget_set_margin_bottom(box, 5);
    gtk_widget_set_margin_start(box, 4);
    gtk_widget_set_margin_end(box, 4);

    GtkWidget *icon = gtk_image_new_from_icon_name("web-browser-symbolic");
    gtk_image_set_pixel_size(GTK_IMAGE(icon), 28);
    gtk_box_append(GTK_BOX(box), icon);

    GtkWidget *mid = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    gtk_widget_set_hexpand(mid, TRUE);
    GtkWidget *top = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    GtkWidget *name = gtk_label_new(NULL);
    gtk_label_set_xalign(GTK_LABEL(name), 0);
    gtk_label_set_ellipsize(GTK_LABEL(name), PANGO_ELLIPSIZE_END);
    gtk_widget_set_hexpand(name, TRUE);
    GtkWidget *badge = gtk_label_new(NULL);
    gtk_box_append(GTK_BOX(top), name);
    gtk_box_append(GTK_BOX(top), badge);
    GtkWidget *detail = gtk_label_new(NULL);
    gtk_label_set_xalign(GTK_LABEL(detail), 0);
    gtk_label_set_ellipsize(GTK_LABEL(detail), PANGO_ELLIPSIZE_END);
    gtk_widget_add_css_class(detail, "webapp-dim");
    gtk_box_append(GTK_BOX(mid), top);
    gtk_box_append(GTK_BOX(mid), detail);
    gtk_box_append(GTK_BOX(box), mid);

    GtkWidget *act = gtk_button_new_from_icon_name("media-playback-start-symbolic");
    gtk_widget_set_valign(act, GTK_ALIGN_CENTER);
    g_signal_connect(act, "clicked", G_CALLBACK(on_row_quick_action), m);
    gtk_box_append(GTK_BOX(box), act);

    GtkWidget *edit = gtk_button_new_from_icon_name("document-edit-symbolic");
    gtk_widget_set_tooltip_text(edit, "Edit settings");
    gtk_widget_set_valign(edit, GTK_ALIGN_CENTER);
    g_signal_connect(edit, "clicked", G_CALLBACK(on_row_edit_clicked), m);
    gtk_box_append(GTK_BOX(box), edit);

    gtk_list_item_set_child(item, box);
    g_object_set_data(G_OBJECT(item), "icon", icon);
    g_object_set_data(G_OBJECT(item), "name", name);
    g_object_set_data(G_OBJECT(item), "badge", badge);
    g_object_set_data(G_OBJECT(item), "detail", detail);
    g_object_set_data(G_OBJECT(item), "act", act);
    g_object_set_data(G_OBJECT(item), "edit", edit);
}

static void bind_list_row(GtkSignalListItemFactory *f, GtkListItem *item, gpointer data) {
    Manager *m = data;
    (void)f;
    GtkStringObject *obj = gtk_list_item_get_item(item);
    if (!obj) return;
    const char *id = gtk_string_object_get_string(obj);
    RowInfo *r = g_hash_table_lookup(m->row_map, id);
    if (!r) return;

    GtkWidget *icon = g_object_get_data(G_OBJECT(item), "icon");
    GdkTexture *tex = icon_cache_get(&m->icons, r->id, r->icon_rev, r->icon_path);
    if (tex) gtk_image_set_from_paintable(GTK_IMAGE(icon), GDK_PAINTABLE(tex));
    else gtk_image_set_from_icon_name(GTK_IMAGE(icon), "web-browser-symbolic");

    gtk_label_set_text(GTK_LABEL(g_object_get_data(G_OBJECT(item), "name")), r->name);
    g_autofree char *sub = (r->network_profile && *r->network_profile)
        ? g_strdup_printf("%s · %s · %s", r->origin, r->profile, r->network_profile)
        : g_strdup_printf("%s · %s", r->origin, r->profile);
    gtk_label_set_text(GTK_LABEL(g_object_get_data(G_OBJECT(item), "detail")), sub);

    GtkWidget *badge = g_object_get_data(G_OBJECT(item), "badge");
    gtk_widget_remove_css_class(badge, "webapp-status-running");
    gtk_widget_remove_css_class(badge, "webapp-status-starting");
    gtk_widget_remove_css_class(badge, "webapp-status-stopped");
    GtkWidget *act = g_object_get_data(G_OBJECT(item), "act");
    if (strcmp(r->state, "running") == 0) {
        gtk_label_set_text(GTK_LABEL(badge), "Running");
        gtk_widget_add_css_class(badge, "webapp-status-running");
        gtk_button_set_icon_name(GTK_BUTTON(act), "media-playback-stop-symbolic");
        gtk_widget_set_tooltip_text(act, "Stop running instance");
    } else if (strcmp(r->state, "starting") == 0) {
        gtk_label_set_text(GTK_LABEL(badge), "Starting");
        gtk_widget_add_css_class(badge, "webapp-status-starting");
        gtk_button_set_icon_name(GTK_BUTTON(act), "media-playback-stop-symbolic");
        gtk_widget_set_tooltip_text(act, "Stop instance");
    } else {
        gtk_label_set_text(GTK_LABEL(badge), "Saved");
        gtk_widget_add_css_class(badge, "webapp-status-stopped");
        gtk_button_set_icon_name(GTK_BUTTON(act), "media-playback-start-symbolic");
        gtk_widget_set_tooltip_text(act, "Launch");
    }

    g_object_set_data_full(G_OBJECT(act), "row-id", g_strdup(r->id), g_free);
    GtkWidget *edit = g_object_get_data(G_OBJECT(item), "edit");
    g_object_set_data_full(G_OBJECT(edit), "row-id", g_strdup(r->id), g_free);
}

static void on_row_activate(GtkListView *view, guint pos, Manager *m) {
    (void)view;
    gtk_single_selection_set_selected(m->selection, pos);
    const char *id = selected_row_id(m);
    if (!id) return;
    GString *s = g_string_new("{\"id\":");
    j_append_escaped(s, id);
    g_string_append(s, ",\"ephemeral\":false}");
    dispatch_json(m, "launch", s->str);
    g_string_free(s, TRUE);
}

/* ---- Dirty tracking & live Create helpers ---- */
static void mark_dirty(Manager *m) {
    if (!m->filling) m->dirty = TRUE;
}

static void on_entry_changed(GtkEditable *e, Manager *m) {
    (void)e;
    mark_dirty(m);
}

static void on_name_changed(GtkEditable *e, Manager *m) {
    mark_dirty(m);
    if (!m->filling && m->creating && m->auto_id_sync) {
        const char *name = gtk_editable_get_text(e);
        GString *slug = g_string_new("");
        gboolean prev_dash = TRUE;
        for (const unsigned char *p = (const unsigned char *)name; *p && slug->len < 48; ++p) {
            if (isalnum(*p)) {
                g_string_append_c(slug, (char)tolower(*p));
                prev_dash = FALSE;
            } else if (!prev_dash) {
                g_string_append_c(slug, '-');
                prev_dash = TRUE;
            }
        }
        while (slug->len > 0 && slug->str[slug->len - 1] == '-')
            g_string_truncate(slug, slug->len - 1);
        m->filling = TRUE;
        gtk_editable_set_text(GTK_EDITABLE(m->f_id), slug->str);
        m->filling = FALSE;
        g_string_free(slug, TRUE);
    }
}

static void on_id_changed(GtkEditable *e, Manager *m) {
    (void)e;
    if (!m->filling && m->creating) m->auto_id_sync = FALSE;
    mark_dirty(m);
}

static void on_url_changed(GtkEditable *e, Manager *m) {
    const char *u = gtk_editable_get_text(e);
    gboolean insecure = g_str_has_prefix(u, "http://");
    gtk_widget_set_visible(GTK_WIDGET(m->f_http_warn), insecure);
    mark_dirty(m);
}

static void on_notify_dirty(GObject *o, GParamSpec *ps, Manager *m) {
    (void)o; (void)ps;
    mark_dirty(m);
}

static void on_toggle_dirty(GtkCheckButton *b, Manager *m) {
    (void)b;
    mark_dirty(m);
}

static void on_spin_dirty(GtkSpinButton *s, Manager *m) {
    (void)s;
    mark_dirty(m);
}

/* ---- Populate allowed network profile dropdown from read-only W04 JSON ---- */
static void update_network_dropdown(Manager *m, const char *net_json) {
    if (!net_json) return;
    g_autofree char *arr = j_read_balanced(j_find_value(net_json, "allowed_profiles"));
    g_autofree char *def_prof = j_get_str(net_json, "default_profile");
    gboolean avail = j_get_bool(net_json, "available", FALSE);

    GPtrArray *items = g_ptr_array_new_with_free_func(g_free);
    g_ptr_array_add(items, g_strdup("inherit"));
    if (arr && arr[0] == '[') {
        const char *p = arr + 1;
        while (*p && *p != ']') {
            p = j_skip_ws(p);
            if (*p == '"') {
                char *val = j_read_string(p);
                if (*val) g_ptr_array_add(items, val);
                else g_free(val);
                ++p;
                while (*p && *p != '"') { if (*p == '\\' && p[1]) p += 2; else ++p; }
                if (*p == '"') ++p;
            }
            p = j_skip_ws(p);
            if (*p == ',') ++p;
            else if (*p != ']') break;
        }
    }
    g_ptr_array_add(items, NULL);
    GtkStringList *list = gtk_string_list_new((const char *const *)items->pdata);
    gtk_drop_down_set_model(m->f_net_profile, G_LIST_MODEL(list));
    g_object_unref(list);
    g_ptr_array_free(items, TRUE);

    g_autofree char *summary = avail
        ? g_strdup_printf("Managed Network active · Default profile: %s (independent per-instance lease)",
                          *def_prof ? def_prof : "browser")
        : g_strdup("Managed Network projection unavailable · Offline editing uses inherited network profile");
    gtk_label_set_text(m->f_net_summary, summary);
}

/* ---- Populate grouped native GTK4 form from worker JSON ---- */
typedef struct {
    gboolean explicit_override;
    gboolean unavailable;
    gboolean locked;
    char *initial_val;
} PrefSnap;

static void pref_snap_free(gpointer p) {
    PrefSnap *s = p;
    if (!s) return;
    g_free(s->initial_val);
    g_free(s);
}

static void record_pref_snap(Manager *m, const char *key, const char *obj, const char *initial_val) {
    if (!m->pref_snaps) m->pref_snaps = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, pref_snap_free);
    PrefSnap *s = g_new0(PrefSnap, 1);
    g_autofree char *src = obj ? j_get_str(obj, "source") : g_strdup("");
    const char *own_src = m->editing_defaults ? "personal" : "application";
    s->explicit_override = (!m->creating && strcmp(src, own_src) == 0);
    s->locked = obj ? j_get_bool(obj, "locked", FALSE) : FALSE;
    s->unavailable = obj ? j_get_bool(obj, "unavailable", FALSE) : FALSE;
    s->initial_val = g_strdup(initial_val ? initial_val : "");
    g_hash_table_replace(m->pref_snaps, g_strdup(key), s);
}

static gboolean should_emit_pref(Manager *m, const char *key, const char *cur_val) {
    if (!m->pref_snaps) return TRUE;
    PrefSnap *s = g_hash_table_lookup(m->pref_snaps, key);
    if (!s) return TRUE;
    if (s->locked || s->unavailable) return FALSE;
    if (s->explicit_override) return TRUE;
    return g_strcmp0(s->initial_val, cur_val ? cur_val : "") != 0;
}

static void apply_pref_provenance_tooltip(GtkWidget *w, const char *obj, gboolean locked, gboolean unavailable) {
    if (locked) {
        gtk_widget_set_tooltip_text(w, "Admin Locked by /etc/labwc/web-apps/policy.lua");
    } else if (unavailable) {
        gtk_widget_set_tooltip_text(w, "Unavailable in WPE WebKit 2.54");
    } else {
        g_autofree char *src = obj ? j_get_str(obj, "source") : g_strdup("default");
        g_autofree char *tip = g_strdup_printf("Source: %s", *src ? src : "inherited");
        gtk_widget_set_tooltip_text(w, tip);
    }
}

static void set_pref_switch(Manager *m, GtkSwitch *sw, const char *prefs_json, const char *key, gboolean def) {
    g_autofree char *obj = j_read_balanced(j_find_value(prefs_json, key));
    gboolean locked = obj ? j_get_bool(obj, "locked", FALSE) : FALSE;
    gboolean unavail = obj ? j_get_bool(obj, "unavailable", FALSE) : FALSE;
    const char *eff = obj ? j_find_value(obj, "policy_effective") : NULL;
    if (!eff || strncmp(eff, "null", 4) == 0) eff = obj ? j_find_value(obj, "requested") : NULL;
    gboolean val = def;
    if (eff) {
        if (strncmp(eff, "true", 4) == 0) val = TRUE;
        else if (strncmp(eff, "false", 5) == 0) val = FALSE;
    }
    gtk_switch_set_active(sw, val);
    gtk_widget_set_sensitive(GTK_WIDGET(sw), !locked && !unavail);
    apply_pref_provenance_tooltip(GTK_WIDGET(sw), obj, locked, unavail);
    record_pref_snap(m, key, obj, val ? "true" : "false");
}

static void set_pref_dropdown(Manager *m, GtkDropDown *dd, const char *prefs_json, const char *key, const char *def) {
    g_autofree char *obj = j_read_balanced(j_find_value(prefs_json, key));
    gboolean locked = obj ? j_get_bool(obj, "locked", FALSE) : FALSE;
    gboolean unavail = obj ? j_get_bool(obj, "unavailable", FALSE) : FALSE;
    g_autofree char *val = obj ? j_get_str(obj, "requested") : g_strdup("");
    if (!*val) { g_free(val); val = g_strdup(def); }
    dd_select_str(dd, val);
    gtk_widget_set_sensitive(GTK_WIDGET(dd), !locked && !unavail);
    apply_pref_provenance_tooltip(GTK_WIDGET(dd), obj, locked, unavail);
    record_pref_snap(m, key, obj, val);
}

static void set_pref_spin(Manager *m, GtkSpinButton *sp, const char *prefs_json, const char *key, double def, double scale) {
    g_autofree char *obj = j_read_balanced(j_find_value(prefs_json, key));
    gboolean locked = obj ? j_get_bool(obj, "locked", FALSE) : FALSE;
    gboolean unavail = obj ? j_get_bool(obj, "unavailable", FALSE) : FALSE;
    int64_t val = obj ? j_get_int(obj, "requested", (int64_t)(def * scale)) : (int64_t)(def * scale);
    int display_val = (int)((double)val / scale);
    gtk_spin_button_set_value(sp, (double)display_val);
    gtk_widget_set_sensitive(GTK_WIDGET(sp), !locked && !unavail);
    apply_pref_provenance_tooltip(GTK_WIDGET(sp), obj, locked, unavail);
    g_autofree char *iv = g_strdup_printf("%d", display_val);
    record_pref_snap(m, key, obj, iv);
}

static void set_pref_origins(Manager *m, GtkEntry *entry, const char *prefs_json, const char *key) {
    g_autofree char *obj = j_read_balanced(j_find_value(prefs_json, key));
    gboolean locked = obj ? j_get_bool(obj, "locked", FALSE) : FALSE;
    g_autofree char *arr = obj ? j_read_balanced(j_find_value(obj, "requested")) : NULL;
    if (!arr || arr[0] != '[') {
        gtk_editable_set_text(GTK_EDITABLE(entry), "");
        apply_pref_provenance_tooltip(GTK_WIDGET(entry), obj, locked, FALSE);
        record_pref_snap(m, key, obj, "");
        return;
    }
    GString *joined = g_string_new("");
    const char *p = arr + 1;
    while (*p && *p != ']') {
        p = j_skip_ws(p);
        if (*p == '"') {
            g_autofree char *val = j_read_string(p);
            if (*val) {
                if (joined->len > 0) g_string_append(joined, ", ");
                g_string_append(joined, val);
            }
            ++p;
            while (*p && *p != '"') { if (*p == '\\' && p[1]) p += 2; else ++p; }
            if (*p == '"') ++p;
        }
        p = j_skip_ws(p);
        if (*p == ',') ++p;
        else if (*p != ']') break;
    }
    gtk_editable_set_text(GTK_EDITABLE(entry), joined->str);
    apply_pref_provenance_tooltip(GTK_WIDGET(entry), obj, locked, FALSE);
    record_pref_snap(m, key, obj, joined->str);
    g_string_free(joined, TRUE);
}

static void populate_form_from_json(Manager *m, const char *json, gboolean creating, gboolean defaults) {
    m->filling = TRUE;
    m->creating = creating;
    m->editing_defaults = defaults;
    m->auto_id_sync = creating;
    g_clear_pointer(&m->pending_icon_file, g_free);
    g_clear_pointer(&m->revision, g_free);
    g_clear_pointer(&m->editing_id, g_free);

    g_autofree char *id = j_get_str(json, "id");
    g_autofree char *rev = j_get_str(json, "revision");
    g_autofree char *name = j_get_str(json, "name");
    g_autofree char *url = j_get_str(json, "url");
    g_autofree char *desc = j_get_str(json, "description");
    g_autofree char *prof = j_get_str(json, "profile");
    g_autofree char *sec = j_get_str(json, "security_summary");
    gboolean has_icon = j_get_bool(json, "has_icon", FALSE);

    m->revision = g_strdup(rev);
    m->editing_id = g_strdup(id);

    gtk_editable_set_text(GTK_EDITABLE(m->f_id), creating ? "" : id);
    gtk_editable_set_text(GTK_EDITABLE(m->f_name), creating ? "" : name);
    gtk_editable_set_text(GTK_EDITABLE(m->f_url), creating ? "https://" : url);
    gtk_editable_set_text(GTK_EDITABLE(m->f_desc), creating ? "" : desc);
    dd_select_str(m->f_profile, (*prof && strcmp(prof, "ephemeral") == 0) ? "ephemeral" : "persistent");
    gtk_check_button_set_active(m->f_restore, FALSE);
    gtk_label_set_text(m->f_icon_label, has_icon ? "Custom local icon installed" : "Default icon (web-browser)");
    gtk_widget_set_visible(GTK_WIDGET(m->f_http_warn), g_str_has_prefix(url, "http://"));

    /* Categories */
    g_autofree char *cats = j_read_balanced(j_find_value(json, "categories"));
    for (int i = 0; i < NUM_CATEGORIES; ++i) {
        gboolean active = (!creating && cats && strstr(cats, CATEGORY_NAMES[i]) != NULL);
        if (creating && i == 0) active = TRUE; /* Default Network */
        gtk_check_button_set_active(m->f_cats[i], active);
    }

    g_autofree char *net = j_read_balanced(j_find_value(json, "network"));
    update_network_dropdown(m, net);

    if (m->pref_snaps) g_hash_table_remove_all(m->pref_snaps);
    g_autofree char *ua_val = j_get_str(json, "user_agent");
    g_autofree char *prefs = j_read_balanced(j_find_value(json, "preferences"));
    if (prefs) {
        set_pref_spin(m, m->f_width, prefs, "width", 1024, 1.0);
        set_pref_spin(m, m->f_height, prefs, "height", 768, 1.0);
        set_pref_spin(m, m->f_zoom, prefs, "zoom_percent", 100, 1.0);
        set_pref_dropdown(m, m->f_appearance, prefs, "appearance", "system");
        set_pref_switch(m, m->f_maximized, prefs, "maximized", FALSE);
        set_pref_switch(m, m->f_fullscreen, prefs, "fullscreen", FALSE);
        set_pref_switch(m, m->f_resizable, prefs, "resizable", TRUE);
        set_pref_switch(m, m->f_restore_win, prefs, "restore_window", TRUE);

        set_pref_dropdown(m, m->f_nav_scope, prefs, "navigation_scope", "app");
        set_pref_switch(m, m->f_allow_http, prefs, "allow_http", FALSE);
        set_pref_dropdown(m, m->f_ext_links, prefs, "external_links", "deny");
        set_pref_dropdown(m, m->f_popups, prefs, "popups", "deny");
        if (creating || defaults) {
            gtk_editable_set_text(GTK_EDITABLE(m->f_origins), "");
            gtk_editable_set_text(GTK_EDITABLE(m->f_auth_origins), "");
            record_pref_snap(m, "origins", NULL, "");
            record_pref_snap(m, "auth_origins", NULL, "");
        } else {
            set_pref_origins(m, m->f_origins, prefs, "origins");
            set_pref_origins(m, m->f_auth_origins, prefs, "auth_origins");
        }

        set_pref_switch(m, m->f_js, prefs, "javascript", TRUE);
        set_pref_switch(m, m->f_wasm, prefs, "webassembly", TRUE);
        set_pref_switch(m, m->f_webgl, prefs, "webgl", FALSE);
        set_pref_switch(m, m->f_webgpu, prefs, "webgpu", FALSE);
        set_pref_switch(m, m->f_webrtc, prefs, "webrtc", FALSE);
        set_pref_switch(m, m->f_storage, prefs, "site_storage", TRUE);
        set_pref_switch(m, m->f_sw, prefs, "service_workers", TRUE);
        set_pref_switch(m, m->f_tracking, prefs, "tracking_prevention", TRUE);
        set_pref_switch(m, m->f_spell, prefs, "spellcheck", FALSE);
        set_pref_dropdown(m, m->f_autoplay, prefs, "autoplay", "user-gesture");
        set_pref_switch(m, m->f_bg_audio, prefs, "background_audio", FALSE);
        set_pref_switch(m, m->f_devtools, prefs, "developer_extras", FALSE);
        {
            g_autofree char *ua_obj = j_read_balanced(j_find_value(prefs, "user_agent"));
            const char *ua_text = creating ? "" : (ua_val ? ua_val : "");
            gtk_editable_set_text(GTK_EDITABLE(m->f_ua), ua_text);
            record_pref_snap(m, "user_agent", ua_obj, ua_text);
        }

        set_pref_switch(m, m->f_rem_perms, prefs, "remember_permissions", FALSE);
        g_autofree char *perm_obj = j_read_balanced(j_find_value(prefs, "permissions"));
        g_autofree char *perm_eff = perm_obj ? j_read_balanced(j_find_value(perm_obj, "policy_effective")) : NULL;
        g_autofree char *admin_denied = perm_obj ? j_read_balanced(j_find_value(perm_obj, "administrator_denied")) : NULL;
        g_autofree char *exp_perms = j_read_balanced(j_find_value(json, "explicit_permissions"));
        m->had_explicit_perms = FALSE;
        for (int i = 0; i < NUM_PERMISSIONS; ++i) {
            g_autofree char *ev = perm_eff ? j_get_str(perm_eff, PERMISSION_KEYS[i]) : g_strdup("");
            g_autofree char *xv = exp_perms ? j_get_str(exp_perms, PERMISSION_KEYS[i]) : g_strdup("");
            gboolean admin_locked = admin_denied && j_array_has_str(admin_denied, PERMISSION_KEYS[i]);
            if (admin_locked) {
                dd_select_str(m->f_perms[i], "deny");
                gtk_widget_set_sensitive(GTK_WIDGET(m->f_perms[i]), FALSE);
                gtk_widget_set_visible(GTK_WIDGET(m->f_perm_badges[i]), TRUE);
                gtk_widget_set_tooltip_text(GTK_WIDGET(m->f_perms[i]),
                    "Admin Locked by /etc/labwc/web-apps/policy.lua");
            } else {
                gtk_widget_set_sensitive(GTK_WIDGET(m->f_perms[i]), TRUE);
                gtk_widget_set_visible(GTK_WIDGET(m->f_perm_badges[i]), FALSE);
                if (*xv) {
                    m->had_explicit_perms = TRUE;
                    dd_select_str(m->f_perms[i], xv);
                    gtk_widget_set_tooltip_text(GTK_WIDGET(m->f_perms[i]), NULL);
                } else {
                    dd_select_str(m->f_perms[i], "inherit");
                    g_autofree char *tip = g_strdup_printf("Inherited (%s)", *ev ? ev : "default");
                    gtk_widget_set_tooltip_text(GTK_WIDGET(m->f_perms[i]), tip);
                }
            }
        }

        set_pref_switch(m, m->f_net_online, prefs, "network_online", TRUE);
        g_autofree char *np_obj = j_read_balanced(j_find_value(prefs, "network_profile"));
        g_autofree char *np_src = np_obj ? j_get_str(np_obj, "source") : g_strdup("default");
        g_autofree char *np_val = np_obj ? j_get_str(np_obj, "requested") : g_strdup("");
        if (strcmp(np_src, "application") == 0 && *np_val) dd_select_str(m->f_net_profile, np_val);
        else dd_select_str(m->f_net_profile, "inherit");

        set_pref_dropdown(m, m->f_accel, prefs, "acceleration", "auto");
        set_pref_dropdown(m, m->f_renderer, prefs, "renderer", "auto");
        set_pref_dropdown(m, m->f_gpu, prefs, "gpu", "auto");
        set_pref_dropdown(m, m->f_gpu_fallback, prefs, "gpu_fallback", "reject");
        set_pref_dropdown(m, m->f_vdec, prefs, "video_decode", "auto");
        set_pref_dropdown(m, m->f_venc, prefs, "video_encode", "disabled");
        set_pref_switch(m, m->f_audio, prefs, "audio_output", TRUE);

        set_pref_spin(m, m->f_cpu_w, prefs, "cpu_weight", 100, 1.0);
        set_pref_spin(m, m->f_mem_mib, prefs, "memory_max_bytes", 1024.0, 1024.0 * 1024.0);
        set_pref_spin(m, m->f_tasks, prefs, "tasks_max", 256, 1.0);
        set_pref_spin(m, m->f_t_start, prefs, "start_timeout_sec", 30, 1.0);
        set_pref_spin(m, m->f_t_stop, prefs, "stop_timeout_sec", 10, 1.0);
    }

    gtk_label_set_text(m->f_sec_summary, *sec ? sec : "Sandbox: Bubblewrap + AppArmor + Filtered Bus");
    gtk_widget_set_visible(m->f_basic_box, !defaults);
    gtk_widget_set_sensitive(GTK_WIDGET(m->f_origins), !defaults);
    gtk_widget_set_sensitive(GTK_WIDGET(m->f_auth_origins), !defaults);
    gtk_widget_set_sensitive(GTK_WIDGET(m->f_id), creating);
    gtk_widget_set_visible(GTK_WIDGET(m->f_restore), creating);
    gtk_widget_set_visible(m->f_save_launch_btn, !defaults);
    if (m->f_clone_btn) gtk_widget_set_visible(m->f_clone_btn, !creating && !defaults);
    gtk_widget_set_visible(m->f_remove_btn, !creating && !defaults);
    gtk_widget_set_visible(m->f_purge_btn, !creating && !defaults);

    gtk_stack_set_visible_child_name(m->stack, "details");
    m->dirty = FALSE;
    m->filling = FALSE;
}

/* ---- Build structured save JSON from grouped native GTK4 controls ---- */
static void append_origin_array(GString *out, const char *csv) {
    g_string_append_c(out, '[');
    gboolean first = TRUE;
    g_auto(GStrv) parts = g_strsplit_set(csv ? csv : "", ",\n ", -1);
    for (int i = 0; parts && parts[i]; ++i) {
        g_strstrip(parts[i]);
        if (!*parts[i]) continue;
        if (!first) g_string_append_c(out, ',');
        j_append_escaped(out, parts[i]);
        first = FALSE;
    }
    g_string_append_c(out, ']');
}

static char *build_form_json(Manager *m) {
    GString *s = g_string_new("{");
    g_string_append_printf(s, "\"creating\":%s,\"id\":", m->creating ? "true" : "false");
    j_append_escaped(s, gtk_editable_get_text(GTK_EDITABLE(m->f_id)));
    g_string_append(s, ",\"revision\":");
    j_append_escaped(s, m->revision ? m->revision : "");
    g_string_append(s, ",\"name\":");
    j_append_escaped(s, gtk_editable_get_text(GTK_EDITABLE(m->f_name)));
    g_string_append(s, ",\"url\":");
    j_append_escaped(s, gtk_editable_get_text(GTK_EDITABLE(m->f_url)));
    g_string_append(s, ",\"description\":");
    j_append_escaped(s, gtk_editable_get_text(GTK_EDITABLE(m->f_desc)));
    g_string_append(s, ",\"profile\":");
    j_append_escaped(s, dd_str(m->f_profile));
    g_string_append_printf(s, ",\"restore\":%s", gtk_check_button_get_active(m->f_restore) ? "true" : "false");
    if (m->pending_icon_file && *m->pending_icon_file) {
        g_string_append(s, ",\"icon_file\":");
        j_append_escaped(s, m->pending_icon_file);
    }

    g_string_append(s, ",\"categories\":[");
    gboolean first_cat = TRUE;
    for (int i = 0; i < NUM_CATEGORIES; ++i) {
        if (gtk_check_button_get_active(m->f_cats[i])) {
            if (!first_cat) g_string_append_c(s, ',');
            j_append_escaped(s, CATEGORY_NAMES[i]);
            first_cat = FALSE;
        }
    }
    g_string_append(s, "],\"settings\":{");
    gboolean first_s = TRUE;
    #define EMIT_COMMA() do { if (!first_s) g_string_append_c(s, ','); first_s = FALSE; } while (0)
    #define EMIT_BOOL_PREF(key, sw) do { \
        const char *_bv = gtk_switch_get_active(sw) ? "true" : "false"; \
        if (should_emit_pref(m, key, _bv)) { EMIT_COMMA(); g_string_append_printf(s, "\"" key "\":%s", _bv); } \
    } while (0)
    #define EMIT_INT_PREF(key, sp, mult) do { \
        int _iv = gtk_spin_button_get_value_as_int(sp); \
        g_autofree char *_is = g_strdup_printf("%d", _iv); \
        if (should_emit_pref(m, key, _is)) { EMIT_COMMA(); g_string_append_printf(s, "\"" key "\":%lld", (long long)_iv * (mult)); } \
    } while (0)
    #define EMIT_DD_PREF(key, dd) do { \
        const char *_dv = dd_str(dd); \
        if (should_emit_pref(m, key, _dv)) { EMIT_COMMA(); g_string_append(s, "\"" key "\":"); j_append_escaped(s, _dv); } \
    } while (0)

    EMIT_INT_PREF("width", m->f_width, 1LL);
    EMIT_INT_PREF("height", m->f_height, 1LL);
    EMIT_INT_PREF("zoom_percent", m->f_zoom, 1LL);
    EMIT_BOOL_PREF("maximized", m->f_maximized);
    EMIT_BOOL_PREF("fullscreen", m->f_fullscreen);
    EMIT_BOOL_PREF("resizable", m->f_resizable);
    EMIT_BOOL_PREF("restore_window", m->f_restore_win);
    EMIT_BOOL_PREF("javascript", m->f_js);
    EMIT_BOOL_PREF("webassembly", m->f_wasm);
    EMIT_BOOL_PREF("webgl", m->f_webgl);
    EMIT_BOOL_PREF("webgpu", m->f_webgpu);
    EMIT_BOOL_PREF("webrtc", m->f_webrtc);
    EMIT_BOOL_PREF("site_storage", m->f_storage);
    EMIT_BOOL_PREF("service_workers", m->f_sw);
    EMIT_BOOL_PREF("tracking_prevention", m->f_tracking);
    EMIT_BOOL_PREF("spellcheck", m->f_spell);
    EMIT_BOOL_PREF("audio_output", m->f_audio);
    EMIT_BOOL_PREF("background_audio", m->f_bg_audio);
    EMIT_BOOL_PREF("remember_permissions", m->f_rem_perms);
    EMIT_BOOL_PREF("network_online", m->f_net_online);
    EMIT_INT_PREF("cpu_weight", m->f_cpu_w, 1LL);
    EMIT_INT_PREF("memory_max_bytes", m->f_mem_mib, 1024LL * 1024LL);
    EMIT_INT_PREF("tasks_max", m->f_tasks, 1LL);
    EMIT_INT_PREF("start_timeout_sec", m->f_t_start, 1LL);
    EMIT_INT_PREF("stop_timeout_sec", m->f_t_stop, 1LL);
    EMIT_BOOL_PREF("allow_http", m->f_allow_http);
    EMIT_BOOL_PREF("developer_extras", m->f_devtools);

    EMIT_DD_PREF("appearance", m->f_appearance);
    EMIT_DD_PREF("navigation_scope", m->f_nav_scope);
    EMIT_DD_PREF("external_links", m->f_ext_links);
    EMIT_DD_PREF("popups", m->f_popups);
    EMIT_DD_PREF("autoplay", m->f_autoplay);
    EMIT_DD_PREF("acceleration", m->f_accel);
    EMIT_DD_PREF("renderer", m->f_renderer);
    EMIT_DD_PREF("gpu", m->f_gpu);
    EMIT_DD_PREF("gpu_fallback", m->f_gpu_fallback);
    EMIT_DD_PREF("video_decode", m->f_vdec);
    EMIT_DD_PREF("video_encode", m->f_venc);

    const char *np = dd_str(m->f_net_profile);
    EMIT_COMMA();
    if (strcmp(np, "inherit") == 0 || !*np) g_string_append(s, "\"network_profile\":null");
    else { g_string_append(s, "\"network_profile\":"); j_append_escaped(s, np); }

    const char *ua = gtk_editable_get_text(GTK_EDITABLE(m->f_ua));
    if (should_emit_pref(m, "user_agent", ua ? ua : "")) {
        EMIT_COMMA();
        if (ua && *ua) { g_string_append(s, "\"user_agent\":"); j_append_escaped(s, ua); }
        else { g_string_append(s, "\"user_agent\":null"); }
    }

    if (!m->editing_defaults) {
        const char *orig = gtk_editable_get_text(GTK_EDITABLE(m->f_origins));
        if (should_emit_pref(m, "origins", orig ? orig : "")) {
            EMIT_COMMA();
            if (orig && *orig) { g_string_append(s, "\"origins\":"); append_origin_array(s, orig); }
            else { g_string_append(s, "\"origins\":null"); }
        }
        const char *aorig = gtk_editable_get_text(GTK_EDITABLE(m->f_auth_origins));
        if (should_emit_pref(m, "auth_origins", aorig ? aorig : "")) {
            EMIT_COMMA();
            if (aorig && *aorig) { g_string_append(s, "\"auth_origins\":"); append_origin_array(s, aorig); }
            else { g_string_append(s, "\"auth_origins\":null"); }
        }
    }

    /* Permissions table: preserve inheritance; never materialize inherited or Admin Locked rows */
    gboolean any_perm = FALSE;
    for (int i = 0; i < NUM_PERMISSIONS; ++i) {
        if (!gtk_widget_get_sensitive(GTK_WIDGET(m->f_perms[i]))) continue;
        if (strcmp(dd_str(m->f_perms[i]), "inherit") != 0) any_perm = TRUE;
    }
    if (any_perm) {
        EMIT_COMMA();
        g_string_append(s, "\"permissions\":{");
        gboolean first = TRUE;
        for (int i = 0; i < NUM_PERMISSIONS; ++i) {
            if (!gtk_widget_get_sensitive(GTK_WIDGET(m->f_perms[i]))) continue;
            const char *v = dd_str(m->f_perms[i]);
            if (strcmp(v, "inherit") == 0) continue;
            if (!first) g_string_append_c(s, ',');
            j_append_escaped(s, PERMISSION_KEYS[i]);
            g_string_append_c(s, ':');
            j_append_escaped(s, v);
            first = FALSE;
        }
        g_string_append_c(s, '}');
    } else if (m->had_explicit_perms) {
        EMIT_COMMA();
        g_string_append(s, "\"permissions\":null");
    }
    #undef EMIT_COMMA
    #undef EMIT_BOOL_PREF
    #undef EMIT_INT_PREF
    #undef EMIT_DD_PREF

    g_string_append(s, "}}");
    return g_string_free(s, FALSE);
}

/* ---- Parse rows array into O(1) hash map + GtkStringList ---- */
static void update_rows_from_json(Manager *m, const char *rows_json) {
    if (!rows_json || rows_json[0] != '[') return;
    g_autofree char *prev = g_strdup(selected_row_id(m));
    g_hash_table_remove_all(m->row_map);
    GPtrArray *ids = g_ptr_array_new_with_free_func(g_free);

    const char *p = rows_json + 1;
    while (*p && *p != ']') {
        p = j_skip_ws(p);
        if (*p == '{') {
            g_autofree char *obj = j_read_balanced(p);
            if (!obj) break;
            p += strlen(obj);
            RowInfo *r = g_new0(RowInfo, 1);
            r->id = j_get_str(obj, "id");
            r->name = j_get_str(obj, "name");
            r->origin = j_get_str(obj, "origin");
            r->profile = j_get_str(obj, "profile");
            r->state = j_get_str(obj, "state");
            r->network_profile = j_get_str(obj, "network_profile");
            r->icon_path = j_get_str(obj, "icon_path");
            r->icon_rev = j_get_str(obj, "icon_rev");
            r->search_key = j_get_str(obj, "search_key");
            r->error = j_get_str(obj, "error");
            r->instance_count = (int)j_get_int(obj, "instance_count", 0);
            if (*r->id) {
                g_hash_table_replace(m->row_map, g_strdup(r->id), r);
                g_ptr_array_add(ids, g_strdup(r->id));
            } else {
                row_info_free(r);
            }
        }
        p = j_skip_ws(p);
        if (*p == ',') ++p;
        else if (*p != ']') break;
    }

    guint count = ids->len;
    g_ptr_array_add(ids, NULL);
    gtk_string_list_splice(m->row_ids, 0, g_list_model_get_n_items(G_LIST_MODEL(m->row_ids)),
                           (const char *const *)ids->pdata);
    g_ptr_array_free(ids, TRUE);

    gtk_widget_set_visible(m->empty_box, count == 0);
    gtk_widget_set_visible(m->list_scroll, count > 0);

    if (prev && *prev) {
        GListModel *model = gtk_single_selection_get_model(m->selection);
        guint n = g_list_model_get_n_items(model);
        for (guint i = 0; i < n; ++i) {
            g_autoptr(GtkStringObject) o = g_list_model_get_item(model, i);
            if (o && strcmp(gtk_string_object_get_string(o), prev) == 0) {
                gtk_single_selection_set_selected(m->selection, i);
                break;
            }
        }
    }
}

/* ---- Dialogs (Import, Icon Picker, Remove, Purge, Discard) ---- */
static void on_import_confirm_answer(GObject *src, GAsyncResult *res, gpointer data) {
    Manager *m = data;
    GError *err = NULL;
    int choice = gtk_alert_dialog_choose_finish(GTK_ALERT_DIALOG(src), res, &err);
    g_clear_error(&err);
    m->modal_open = FALSE;
    g_clear_object(&m->dialog_cancel);
    set_dismiss_paused(m, FALSE);
    if (choice == 1 && m->import_file && m->import_rev) {
        GString *s = g_string_new("{\"file\":");
        j_append_escaped(s, m->import_file);
        g_string_append(s, ",\"revision\":");
        j_append_escaped(s, m->import_rev);
        g_string_append_c(s, '}');
        dispatch_json(m, "import-confirm", s->str);
        g_string_free(s, TRUE);
    }
}

static void on_import_file_chosen(GObject *src, GAsyncResult *res, gpointer data) {
    Manager *m = data;
    GError *err = NULL;
    g_autoptr(GFile) file = gtk_file_dialog_open_finish(GTK_FILE_DIALOG(src), res, &err);
    g_clear_error(&err);
    m->modal_open = FALSE;
    g_clear_object(&m->dialog_cancel);
    set_dismiss_paused(m, FALSE);
    if (!file) return;
    g_autofree char *path = g_file_get_path(file);
    if (!path) return;
    GString *s = g_string_new("{\"file\":");
    j_append_escaped(s, path);
    g_string_append_c(s, '}');
    dispatch_json(m, "import-preview", s->str);
    g_string_free(s, TRUE);
}

static void on_import_clicked(GtkButton *b, Manager *m) {
    (void)b;
    if (m->modal_open || m->busy) return;
    m->modal_open = TRUE;
    set_dismiss_paused(m, TRUE);
    GtkFileDialog *dlg = gtk_file_dialog_new();
    gtk_file_dialog_set_title(dlg, "Import Web App (.lua)");
    m->dialog_cancel = g_cancellable_new();
    gtk_file_dialog_open(dlg, m->window, m->dialog_cancel, on_import_file_chosen, m);
    g_object_unref(dlg);
}

static void on_icon_file_chosen(GObject *src, GAsyncResult *res, gpointer data) {
    Manager *m = data;
    GError *err = NULL;
    g_autoptr(GFile) file = gtk_file_dialog_open_finish(GTK_FILE_DIALOG(src), res, &err);
    g_clear_error(&err);
    m->modal_open = FALSE;
    g_clear_object(&m->dialog_cancel);
    set_dismiss_paused(m, FALSE);
    if (!file) return;
    g_autofree char *path = g_file_get_path(file);
    if (!path) return;
    if (m->creating) {
        g_free(m->pending_icon_file);
        m->pending_icon_file = g_strdup(path);
        gtk_label_set_text(m->f_icon_label, "Local icon selected (will install on Save)");
        mark_dirty(m);
    } else if (m->editing_id && *m->editing_id) {
        GString *s = g_string_new("{\"id\":");
        j_append_escaped(s, m->editing_id);
        g_string_append(s, ",\"file\":");
        j_append_escaped(s, path);
        g_string_append_c(s, '}');
        dispatch_json(m, "update-icon", s->str);
        g_string_free(s, TRUE);
    }
}

static void on_choose_icon_clicked(GtkButton *b, Manager *m) {
    (void)b;
    if (m->modal_open || m->busy) return;
    m->modal_open = TRUE;
    set_dismiss_paused(m, TRUE);
    GtkFileDialog *dlg = gtk_file_dialog_new();
    gtk_file_dialog_set_title(dlg, "Select Local Icon (PNG, JPEG, or WebP)");
    GtkFileFilter *flt = gtk_file_filter_new();
    gtk_file_filter_set_name(flt, "PNG, JPEG, WebP Images");
    gtk_file_filter_add_mime_type(flt, "image/png");
    gtk_file_filter_add_mime_type(flt, "image/jpeg");
    gtk_file_filter_add_mime_type(flt, "image/webp");
    GListStore *filters = g_list_store_new(GTK_TYPE_FILE_FILTER);
    g_list_store_append(filters, flt);
    gtk_file_dialog_set_filters(dlg, G_LIST_MODEL(filters));
    g_object_unref(flt);
    g_object_unref(filters);
    m->dialog_cancel = g_cancellable_new();
    gtk_file_dialog_open(dlg, m->window, m->dialog_cancel, on_icon_file_chosen, m);
    g_object_unref(dlg);
}

static void on_reset_icon_clicked(GtkButton *b, Manager *m) {
    (void)b;
    if (m->creating) {
        g_clear_pointer(&m->pending_icon_file, g_free);
        gtk_label_set_text(m->f_icon_label, "Default icon (web-browser)");
    } else if (m->editing_id && *m->editing_id) {
        GString *s = g_string_new("{\"id\":");
        j_append_escaped(s, m->editing_id);
        g_string_append(s, ",\"reset\":true}");
        dispatch_json(m, "update-icon", s->str);
        g_string_free(s, TRUE);
    }
}

static void on_remove_answer(GObject *src, GAsyncResult *res, gpointer data) {
    Manager *m = data;
    GError *err = NULL;
    int choice = gtk_alert_dialog_choose_finish(GTK_ALERT_DIALOG(src), res, &err);
    g_clear_error(&err);
    m->modal_open = FALSE;
    g_clear_object(&m->dialog_cancel);
    set_dismiss_paused(m, FALSE);
    if (choice == 1 && m->editing_id) {
        GString *s = g_string_new("{\"id\":");
        j_append_escaped(s, m->editing_id);
        g_string_append(s, ",\"revision\":");
        j_append_escaped(s, m->revision ? m->revision : "");
        g_string_append_c(s, '}');
        dispatch_json(m, "remove", s->str);
        g_string_free(s, TRUE);
    }
}

static void on_remove_clicked(GtkButton *b, Manager *m) {
    (void)b;
    if (m->modal_open || m->busy) return;
    m->modal_open = TRUE;
    set_dismiss_paused(m, TRUE);
    GtkAlertDialog *dlg = gtk_alert_dialog_new("Unregister this web app? Private cookies and profile data will be retained.");
    const char *btns[] = { "Cancel", "Unregister", NULL };
    gtk_alert_dialog_set_buttons(dlg, btns);
    gtk_alert_dialog_set_cancel_button(dlg, 0);
    m->dialog_cancel = g_cancellable_new();
    gtk_alert_dialog_choose(dlg, m->window, m->dialog_cancel, on_remove_answer, m);
    g_object_unref(dlg);
}

static void on_purge_answer(GObject *src, GAsyncResult *res, gpointer data) {
    Manager *m = data;
    GError *err = NULL;
    int choice = gtk_alert_dialog_choose_finish(GTK_ALERT_DIALOG(src), res, &err);
    g_clear_error(&err);
    m->modal_open = FALSE;
    g_clear_object(&m->dialog_cancel);
    set_dismiss_paused(m, FALSE);
    if (choice == 1 && m->editing_id) dispatch_id(m, "purge", m->editing_id);
}

static void on_purge_clicked(GtkButton *b, Manager *m) {
    (void)b;
    if (m->modal_open || m->busy) return;
    m->modal_open = TRUE;
    set_dismiss_paused(m, TRUE);
    GtkAlertDialog *dlg = gtk_alert_dialog_new("PERMANENTLY PURGE this web app and ALL its cookies, cache, storage, and profile data?");
    const char *btns[] = { "Cancel", "Permanently Purge", NULL };
    gtk_alert_dialog_set_buttons(dlg, btns);
    gtk_alert_dialog_set_cancel_button(dlg, 0);
    m->dialog_cancel = g_cancellable_new();
    gtk_alert_dialog_choose(dlg, m->window, m->dialog_cancel, on_purge_answer, m);
    g_object_unref(dlg);
}

static void on_discard_answer(GObject *src, GAsyncResult *res, gpointer data) {
    Manager *m = data;
    GError *err = NULL;
    int choice = gtk_alert_dialog_choose_finish(GTK_ALERT_DIALOG(src), res, &err);
    g_clear_error(&err);
    m->modal_open = FALSE;
    g_clear_object(&m->dialog_cancel);
    set_dismiss_paused(m, FALSE);
    if (choice == 1) {
        m->dirty = FALSE;
        gtk_stack_set_visible_child_name(m->stack, "list");
        if (m->refresh_pending) queue_refresh(m);
    }
}

static void on_cancel_clicked(GtkButton *b, Manager *m) {
    (void)b;
    if (!m->dirty) {
        gtk_stack_set_visible_child_name(m->stack, "list");
        if (m->refresh_pending) queue_refresh(m);
        return;
    }
    if (m->modal_open) return;
    m->modal_open = TRUE;
    set_dismiss_paused(m, TRUE);
    GtkAlertDialog *dlg = gtk_alert_dialog_new("Discard unsaved changes?");
    const char *btns[] = { "Keep editing", "Discard", NULL };
    gtk_alert_dialog_set_buttons(dlg, btns);
    gtk_alert_dialog_set_cancel_button(dlg, 0);
    m->dialog_cancel = g_cancellable_new();
    gtk_alert_dialog_choose(dlg, m->window, m->dialog_cancel, on_discard_answer, m);
    g_object_unref(dlg);
}

/* ---- Action callbacks ---- */
static void on_create_clicked(GtkButton *b, Manager *m) { (void)b; dispatch_json(m, "new-form", "{}"); }
static void on_defaults_clicked(GtkButton *b, Manager *m) { (void)b; dispatch_json(m, "defaults", "{}"); }
static void on_refresh_clicked(GtkButton *b, Manager *m) { (void)b; dispatch_json(m, "list", "{}"); }

typedef struct {
    Manager *m;
    GtkWindow *dlg;
    GtkEntry *entry;
    char *source_id;
} CloneDlgCtx;

static void clone_dlg_close(CloneDlgCtx *c) {
    if (!c) return;
    Manager *m = c->m;
    if (m && m->clone_dlg == c) m->clone_dlg = NULL;
    if (c->dlg) {
        g_signal_handlers_disconnect_by_data(c->dlg, c);
        gtk_window_destroy(c->dlg);
    }
    g_free(c->source_id);
    g_free(c);
    if (m) {
        m->modal_open = FALSE;
        set_dismiss_paused(m, FALSE);
        if (m->closing && !m->busy) g_main_loop_quit(m->loop);
    }
}

static void clone_dlg_close_raw(void *raw) {
    clone_dlg_close((CloneDlgCtx *)raw);
}

static void on_clone_cancel(GtkButton *b, gpointer data) {
    (void)b;
    clone_dlg_close(data);
}

static gboolean on_clone_close_req(GtkWindow *w, gpointer data) {
    (void)w;
    clone_dlg_close(data);
    return TRUE;
}

static void on_clone_confirm(GtkButton *b, gpointer data) {
    (void)b;
    CloneDlgCtx *c = data;
    const char *new_id = gtk_editable_get_text(GTK_EDITABLE(c->entry));
    if (new_id && *new_id) {
        GString *s = g_string_new("{\"id\":");
        j_append_escaped(s, c->source_id);
        g_string_append(s, ",\"new_id\":");
        j_append_escaped(s, new_id);
        g_string_append_c(s, '}');
        Manager *m = c->m;
        clone_dlg_close(c);
        dispatch_json(m, "clone", s->str);
        g_string_free(s, TRUE);
    } else {
        clone_dlg_close(c);
    }
}

static void on_seed_defaults_clicked(GtkButton *b, Manager *m) {
    (void)b;
    dispatch_json(m, "seed-defaults", "{}");
}

static void on_clone_clicked(GtkButton *b, Manager *m) {
    (void)b;
    if (!m->editing_id || !*m->editing_id || m->modal_open) return;
    m->modal_open = TRUE;
    set_dismiss_paused(m, TRUE);
    CloneDlgCtx *c = g_new0(CloneDlgCtx, 1);
    c->m = m;
    m->clone_dlg = c;
    c->source_id = g_strdup(m->editing_id);
    c->dlg = GTK_WINDOW(m->app ? gtk_application_window_new(m->app) : gtk_window_new());
    gtk_window_set_title(c->dlg, "Clone Web App");
    gtk_window_set_icon_name(c->dlg, "web-browser");
    gtk_widget_add_css_class(GTK_WIDGET(c->dlg), "webapp-consent-window");
    gtk_window_set_transient_for(c->dlg, m->window);
    gtk_window_set_modal(c->dlg, TRUE);
    gtk_window_set_default_size(c->dlg, 320, -1);
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_add_css_class(box, "webapp-consent-shell");
    gtk_window_set_child(c->dlg, box);
    GtkWidget *lbl = gtk_label_new("New web app slug ID:");
    gtk_label_set_xalign(GTK_LABEL(lbl), 0);
    gtk_box_append(GTK_BOX(box), lbl);
    c->entry = GTK_ENTRY(gtk_entry_new());
    g_autofree char *def_id = g_strdup_printf("%s-copy", m->editing_id);
    gtk_editable_set_text(GTK_EDITABLE(c->entry), def_id);
    gtk_box_append(GTK_BOX(box), GTK_WIDGET(c->entry));
    GtkWidget *btns = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_widget_set_halign(btns, GTK_ALIGN_END);
    GtkWidget *bc = gtk_button_new_with_label("Cancel");
    GtkWidget *bo = gtk_button_new_with_label("Clone");
    gtk_widget_add_css_class(bo, "webapp-primary-action");
    g_signal_connect(bc, "clicked", G_CALLBACK(on_clone_cancel), c);
    g_signal_connect(bo, "clicked", G_CALLBACK(on_clone_confirm), c);
    g_signal_connect(c->dlg, "close-request", G_CALLBACK(on_clone_close_req), c);
    gtk_box_append(GTK_BOX(btns), bc);
    gtk_box_append(GTK_BOX(btns), bo);
    gtk_box_append(GTK_BOX(box), btns);
    gtk_window_present(c->dlg);
}

static void on_save_clicked(GtkButton *b, Manager *m) {
    (void)b;
    g_autofree char *payload = build_form_json(m);
    dispatch_json(m, m->editing_defaults ? "save-defaults" : (m->creating ? "create" : "save"), payload);
}

static void on_save_launch_clicked(GtkButton *b, Manager *m) {
    (void)b;
    g_autofree char *payload = build_form_json(m);
    dispatch_json(m, "save-and-launch", payload);
}

static void on_launch_temp_clicked(GtkButton *b, Manager *m) {
    (void)b;
    const char *id = selected_row_id(m);
    if (!id) { set_status(m, "Select a web app first"); return; }
    GString *s = g_string_new("{\"id\":");
    j_append_escaped(s, id);
    g_string_append(s, ",\"ephemeral\":true}");
    dispatch_json(m, "launch", s->str);
    g_string_free(s, TRUE);
}

static void on_restart_clicked(GtkButton *b, Manager *m) {
    (void)b;
    const char *id = selected_row_id(m);
    if (!id) { set_status(m, "Select a web app first"); return; }
    GString *s = g_string_new("{\"id\":");
    j_append_escaped(s, id);
    g_string_append(s, ",\"ephemeral\":false}");
    dispatch_json(m, "restart", s->str);
    g_string_free(s, TRUE);
}

static void on_maint_clicked(GtkButton *b, Manager *m) {
    const char *op = g_object_get_data(G_OBJECT(b), "maint-op");
    const char *id = (g_strcmp0(gtk_stack_get_visible_child_name(m->stack), "details") == 0)
        ? m->editing_id : selected_row_id(m);
    if (!id || !*id || !op) { set_status(m, "Select a web app first"); return; }
    GString *s = g_string_new("{\"id\":");
    j_append_escaped(s, id);
    g_string_append(s, ",\"op\":");
    j_append_escaped(s, op);
    g_string_append_c(s, '}');
    dispatch_json(m, "maintenance", s->str);
    g_string_free(s, TRUE);
}

static void on_export_clicked(GtkButton *b, Manager *m) {
    (void)b;
    const char *id = (g_strcmp0(gtk_stack_get_visible_child_name(m->stack), "details") == 0)
        ? m->editing_id : selected_row_id(m);
    if (!id || !*id) { set_status(m, "Select a web app first"); return; }
    dispatch_id(m, "export", id);
}

static void on_logs_clicked(GtkButton *b, Manager *m) {
    (void)b;
    const char *id = (g_strcmp0(gtk_stack_get_visible_child_name(m->stack), "details") == 0)
        ? m->editing_id : selected_row_id(m);
    if (!id || !*id) { set_status(m, "Select a web app first"); return; }
    dispatch_id(m, "logs", id);
}

static void on_viewer_back(GtkButton *b, Manager *m) {
    (void)b;
    gtk_stack_set_visible_child_name(m->stack, "list");
}

static void on_viewer_copy(GtkButton *b, Manager *m) {
    (void)b;
    GtkTextBuffer *buf = gtk_text_view_get_buffer(m->viewer_text);
    GtkTextIter s, e;
    gtk_text_buffer_get_bounds(buf, &s, &e);
    g_autofree char *txt = gtk_text_buffer_get_text(buf, &s, &e, FALSE);
    GdkClipboard *cb = gdk_display_get_clipboard(gdk_display_get_default());
    if (cb && txt) gdk_clipboard_set_text(cb, txt);
    set_status(m, "Copied to clipboard");
}

/* ---- Keyboard shortcuts ---- */
static gboolean on_key_pressed(GtkEventControllerKey *k, guint keyval, guint kc,
                               GdkModifierType mods, Manager *m) {
    (void)k; (void)kc;
    if (keyval == GDK_KEY_Escape) {
        const char *page = gtk_stack_get_visible_child_name(m->stack);
        if (g_strcmp0(page, "viewer") == 0) {
            gtk_stack_set_visible_child_name(m->stack, "list");
            return TRUE;
        }
        if (g_strcmp0(page, "details") == 0) {
            on_cancel_clicked(NULL, m);
            return TRUE;
        }
        return request_close(m);
    }
    if ((mods & GDK_CONTROL_MASK) && (keyval == GDK_KEY_n || keyval == GDK_KEY_N)) {
        if (g_strcmp0(gtk_stack_get_visible_child_name(m->stack), "list") == 0) {
            on_create_clicked(NULL, m);
            return TRUE;
        }
    }
    if ((mods & GDK_CONTROL_MASK) && (keyval == GDK_KEY_f || keyval == GDK_KEY_F)) {
        if (g_strcmp0(gtk_stack_get_visible_child_name(m->stack), "list") == 0) {
            gtk_widget_grab_focus(GTK_WIDGET(m->search));
            return TRUE;
        }
    }
    return FALSE;
}

/* ---- Worker reply delivery (generation-guarded against stale replies) ---- */
void webapp_manager_deliver(void *gui, int64_t gen, const char *operation, const char *reply_json) {
    Manager *m = gui;
    if (!m || !reply_json) return;
    if (gen < m->active_gen) return; /* Reject stale reply */
    set_busy(m, FALSE);
    if (m->closing) {
        if (!m->modal_open) g_main_loop_quit(m->loop);
        return;
    }

    gboolean ok = j_get_bool(reply_json, "ok", FALSE);
    g_autofree char *err = j_get_str(reply_json, "error");
    g_autofree char *msg = j_get_str(reply_json, "message");
    if (!ok) {
        set_status(m, *err ? err : "Operation failed");
        return;
    }

    g_autofree char *rows = j_read_balanced(j_find_value(reply_json, "rows"));
    if (rows) update_rows_from_json(m, rows);

    if (strcmp(operation, "new-form") == 0) {
        populate_form_from_json(m, reply_json, TRUE, FALSE);
        gtk_widget_grab_focus(GTK_WIDGET(m->f_name));
    } else if (strcmp(operation, "details") == 0) {
        populate_form_from_json(m, reply_json, FALSE, FALSE);
    } else if (strcmp(operation, "defaults") == 0) {
        populate_form_from_json(m, reply_json, FALSE, TRUE);
    } else if (strcmp(operation, "export") == 0 || strcmp(operation, "logs") == 0) {
        g_autofree char *title = j_get_str(reply_json, "title");
        g_autofree char *text = j_get_str(reply_json, "text");
        gtk_label_set_text(m->viewer_title, *title ? title : "Output");
        gtk_text_buffer_set_text(gtk_text_view_get_buffer(m->viewer_text), text, -1);
        gtk_stack_set_visible_child_name(m->stack, "viewer");
    } else if (strcmp(operation, "import-preview") == 0) {
        g_autofree char *iname = j_get_str(reply_json, "name");
        g_autofree char *iorig = j_get_str(reply_json, "origin");
        g_free(m->import_file); m->import_file = j_get_str(reply_json, "file");
        g_free(m->import_rev); m->import_rev = j_get_str(reply_json, "revision");
        m->modal_open = TRUE;
        set_dismiss_paused(m, TRUE);
        g_autofree char *prompt = g_strdup_printf("Import web app \"%s\" (%s)?", iname, iorig);
        GtkAlertDialog *dlg = gtk_alert_dialog_new("%s", prompt);
        const char *btns[] = { "Cancel", "Import", NULL };
        gtk_alert_dialog_set_buttons(dlg, btns);
        gtk_alert_dialog_set_cancel_button(dlg, 0);
        m->dialog_cancel = g_cancellable_new();
        gtk_alert_dialog_choose(dlg, m->window, m->dialog_cancel, on_import_confirm_answer, m);
        g_object_unref(dlg);
    } else if (strcmp(operation, "update-icon") == 0) {
        gboolean hi = j_get_bool(reply_json, "has_icon", FALSE);
        gtk_label_set_text(m->f_icon_label, hi ? "Custom local icon installed" : "Default icon (web-browser)");
        icon_cache_clear(&m->icons);
    } else if (strcmp(operation, "launch") == 0 || strcmp(operation, "save-and-launch") == 0) {
        m->dirty = FALSE;
        if (j_get_bool(reply_json, "launched", FALSE)) {
            close_now(m);
            return;
        }
        gtk_stack_set_visible_child_name(m->stack, "list");
    } else if (strcmp(operation, "list") != 0 && strcmp(operation, "maintenance") != 0) {
        m->dirty = FALSE;
        gtk_stack_set_visible_child_name(m->stack, "list");
    }

    set_status(m, msg);
    watch_directories(m);
    if (m->refresh_pending) queue_refresh(m);
}

/* ---- UI Builder Helpers ---- */
static GtkWidget *make_group(GtkWidget *parent, const char *title, gboolean expanded) {
    GtkWidget *exp = gtk_expander_new(title);
    gtk_expander_set_expanded(GTK_EXPANDER(exp), expanded);
    gtk_widget_add_css_class(exp, "webapp-group-card");
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_widget_set_margin_top(box, 6);
    gtk_expander_set_child(GTK_EXPANDER(exp), box);
    gtk_box_append(GTK_BOX(parent), exp);
    return box;
}

static GtkWidget *add_labeled_row(GtkWidget *box, const char *label, GtkWidget *ctrl) {
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *lbl = gtk_label_new(label);
    gtk_label_set_xalign(GTK_LABEL(lbl), 0);
    gtk_widget_set_hexpand(lbl, TRUE);
    gtk_box_append(GTK_BOX(row), lbl);
    gtk_box_append(GTK_BOX(row), ctrl);
    gtk_box_append(GTK_BOX(box), row);
    return ctrl;
}

static GtkWidget *add_stacked_field(GtkWidget *box, const char *label, GtkWidget *ctrl) {
    GtkWidget *col = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    GtkWidget *lbl = gtk_label_new(label);
    gtk_label_set_xalign(GTK_LABEL(lbl), 0);
    gtk_box_append(GTK_BOX(col), lbl);
    gtk_box_append(GTK_BOX(col), ctrl);
    gtk_box_append(GTK_BOX(box), col);
    return ctrl;
}

static GtkSwitch *add_switch_row(GtkWidget *box, const char *label, Manager *m) {
    GtkSwitch *sw = GTK_SWITCH(gtk_switch_new());
    gtk_widget_set_valign(GTK_WIDGET(sw), GTK_ALIGN_CENTER);
    g_signal_connect(sw, "notify::active", G_CALLBACK(on_notify_dirty), m);
    add_labeled_row(box, label, GTK_WIDGET(sw));
    return sw;
}

static GtkDropDown *add_dd_row(GtkWidget *box, const char *label, const char *const *opts, Manager *m) {
    GtkDropDown *dd = GTK_DROP_DOWN(gtk_drop_down_new_from_strings(opts));
    g_signal_connect(dd, "notify::selected", G_CALLBACK(on_notify_dirty), m);
    add_labeled_row(box, label, GTK_WIDGET(dd));
    return dd;
}

static GtkSpinButton *add_spin_row(GtkWidget *box, const char *label, double lo, double hi, double step, Manager *m) {
    GtkSpinButton *sp = GTK_SPIN_BUTTON(gtk_spin_button_new_with_range(lo, hi, step));
    g_signal_connect(sp, "value-changed", G_CALLBACK(on_spin_dirty), m);
    add_labeled_row(box, label, GTK_WIDGET(sp));
    return sp;
}

static GtkWidget *add_btn(GtkWidget *row, const char *label, GCallback cb, Manager *m) {
    GtkWidget *b = gtk_button_new_with_label(label);
    g_signal_connect(b, "clicked", cb, m);
    gtk_box_append(GTK_BOX(row), b);
    return b;
}

/* ---- Main Service Entrypoint ---- */
int webapp_manager_run(const char *connector, const char *registry_path, const char *instances_path,
                       int completion_fd, int control_fd, uint32_t uid,
                       SubmitCb submit, DrainCb drain) {
    if (!registry_path || !submit || !drain || !gtk_init_check() || !gtk_layer_is_supported())
        return 70;
    GdkDisplay *display = gdk_display_get_default();
    if (!display || !GDK_IS_WAYLAND_DISPLAY(display)) return 70;

    GListModel *monitors = gdk_display_get_monitors(display);
    guint n_mon = monitors ? g_list_model_get_n_items(monitors) : 0;
    if (n_mon == 0 || n_mon > 64) return 70;

    g_autoptr(GdkMonitor) monitor = NULL;
    if (connector && *connector) {
        for (guint i = 0; i < n_mon; ++i) {
            GdkMonitor *cand = GDK_MONITOR(g_list_model_get_item(monitors, i));
            if (cand && g_strcmp0(gdk_monitor_get_connector(cand), connector) == 0) {
                if (monitor) { g_object_unref(cand); return 70; }
                monitor = cand;
            } else if (cand) {
                g_object_unref(cand);
            }
        }
    } else if (n_mon >= 1) {
        monitor = GDK_MONITOR(g_list_model_get_item(monitors, 0));
    }
    if (!monitor || !gdk_monitor_is_valid(monitor)) return 70;

    GdkRectangle geom;
    gdk_monitor_get_geometry(monitor, &geom);
    if (geom.width < 180 || geom.height < 180) return 70;

    g_set_prgname("com.labwc.WebAppManager");
    g_set_application_name("Web Apps Manager");
    load_css();

    GtkApplication *app = gtk_application_new("com.labwc.WebAppManager", G_APPLICATION_NON_UNIQUE);
    g_application_register(G_APPLICATION(app), NULL, NULL);

    g_autoptr(GMainLoop) loop = g_main_loop_new(NULL, FALSE);
    Manager m;
    memset(&m, 0, sizeof m);
    m.app = app;
    m.loop = loop;
    m.monitors = monitors;
    m.monitor = monitor;
    m.connector = g_strdup(gdk_monitor_get_connector(monitor) ? gdk_monitor_get_connector(monitor) : "");
    m.state_name = g_strdup("starting");
    m.uid = uid;
    m.registry_path = registry_path;
    m.instances_path = instances_path;
    m.submit = submit;
    m.drain = drain;
    m.dismiss_windows = g_ptr_array_new();
    m.row_map = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, row_info_free);

    GtkWindow *win = GTK_WINDOW(gtk_application_window_new(app));
    m.window = win;
    gtk_window_set_title(win, "Web Apps Manager");
    gtk_window_set_icon_name(win, "web-browser");
    gtk_window_set_decorated(win, FALSE);
    gtk_window_set_resizable(win, TRUE);
    gtk_widget_add_css_class(GTK_WIDGET(win), "webapp-manager-window");

    gtk_layer_init_for_window(win);
    gtk_layer_set_namespace(win, "labwc-webapp-manager");
    gtk_layer_set_layer(win, GTK_LAYER_SHELL_LAYER_OVERLAY);
    gtk_layer_set_anchor(win, GTK_LAYER_SHELL_EDGE_TOP, TRUE);
    gtk_layer_set_anchor(win, GTK_LAYER_SHELL_EDGE_BOTTOM, TRUE);
    gtk_layer_set_anchor(win, GTK_LAYER_SHELL_EDGE_LEFT, TRUE);
    gtk_layer_set_anchor(win, GTK_LAYER_SHELL_EDGE_RIGHT, TRUE);
    int top_margin = 8;
    const char *margin_env = g_getenv("LABWC_WEBAPP_MANAGER_TOP_MARGIN");
    if (margin_env && *margin_env) {
        char *end = NULL;
        long parsed = strtol(margin_env, &end, 10);
        if (end && *end == '\0' && parsed >= 0 && parsed <= 128) top_margin = (int)parsed;
    }
    gtk_layer_set_exclusive_zone(win, 0);
    gtk_layer_set_monitor(win, monitor);
    gtk_layer_set_keyboard_mode(win, GTK_LAYER_SHELL_KEYBOARD_MODE_ON_DEMAND);

    GtkWidget *overlay = gtk_overlay_new();
    GtkWidget *backdrop = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_set_hexpand(backdrop, TRUE);
    gtk_widget_set_vexpand(backdrop, TRUE);
    gtk_widget_set_can_target(backdrop, TRUE);
    gtk_overlay_set_child(GTK_OVERLAY(overlay), backdrop);

    GtkWidget *shell = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    m.panel = shell;
    gtk_widget_add_css_class(shell, "webapp-manager-shell");
    gtk_widget_set_halign(shell, GTK_ALIGN_END);
    gtk_widget_set_valign(shell, GTK_ALIGN_START);
    gtk_widget_set_margin_top(shell, top_margin);
    gtk_widget_set_margin_end(shell, 8);
    gtk_widget_set_size_request(shell, MIN(460, geom.width - 16), MIN(740, geom.height - 32));
    gtk_overlay_add_overlay(GTK_OVERLAY(overlay), shell);
    gtk_overlay_set_measure_overlay(GTK_OVERLAY(overlay), shell, FALSE);
    gtk_overlay_set_clip_overlay(GTK_OVERLAY(overlay), shell, TRUE);
    gtk_window_set_child(win, overlay);

    /* Header */
    GtkWidget *hdr = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_widget_add_css_class(hdr, "webapp-manager-header");
    GtkWidget *title = gtk_label_new("Web Apps");
    gtk_widget_set_hexpand(title, TRUE);
    gtk_label_set_xalign(GTK_LABEL(title), 0);
    gtk_box_append(GTK_BOX(hdr), title);
    GtkWidget *new_btn = gtk_button_new_from_icon_name("list-add-symbolic");
    gtk_widget_set_tooltip_text(new_btn, "Create Web App (Ctrl+N)");
    g_signal_connect(new_btn, "clicked", G_CALLBACK(on_create_clicked), &m);
    gtk_box_append(GTK_BOX(hdr), new_btn);
    GtkWidget *close_btn = gtk_button_new_from_icon_name("window-close-symbolic");
    gtk_widget_set_tooltip_text(close_btn, "Close (Esc)");
    g_signal_connect_swapped(close_btn, "clicked", G_CALLBACK(gtk_window_close), win);
    gtk_box_append(GTK_BOX(hdr), close_btn);
    gtk_box_append(GTK_BOX(shell), hdr);

    m.stack = GTK_STACK(gtk_stack_new());
    gtk_widget_set_vexpand(GTK_WIDGET(m.stack), TRUE);
    gtk_box_append(GTK_BOX(shell), GTK_WIDGET(m.stack));

    m.status = GTK_LABEL(gtk_label_new(""));
    gtk_label_set_wrap(m.status, TRUE);
    gtk_label_set_xalign(m.status, 0);
    gtk_widget_add_css_class(GTK_WIDGET(m.status), "webapp-status-bar");
    gtk_box_append(GTK_BOX(shell), GTK_WIDGET(m.status));

    /* ---- Page 1: List & Search ---- */
    GtkWidget *list_page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_stack_add_named(m.stack, list_page, "list");

    m.search = GTK_SEARCH_ENTRY(gtk_search_entry_new());
    gtk_box_append(GTK_BOX(list_page), GTK_WIDGET(m.search));
    g_signal_connect(m.search, "search-changed", G_CALLBACK(on_search_changed), &m);

    GtkWidget *chips = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4);
    m.chip_all = GTK_TOGGLE_BUTTON(gtk_toggle_button_new_with_label("All"));
    m.chip_running = GTK_TOGGLE_BUTTON(gtk_toggle_button_new_with_label("Running"));
    m.chip_persistent = GTK_TOGGLE_BUTTON(gtk_toggle_button_new_with_label("Persistent"));
    m.chip_ephemeral = GTK_TOGGLE_BUTTON(gtk_toggle_button_new_with_label("Ephemeral"));
    gtk_toggle_button_set_group(m.chip_running, m.chip_all);
    gtk_toggle_button_set_group(m.chip_persistent, m.chip_all);
    gtk_toggle_button_set_group(m.chip_ephemeral, m.chip_all);
    gtk_toggle_button_set_active(m.chip_all, TRUE);
    GtkToggleButton *all_chips[4] = { m.chip_all, m.chip_running, m.chip_persistent, m.chip_ephemeral };
    for (int i = 0; i < 4; ++i) {
        gtk_widget_add_css_class(GTK_WIDGET(all_chips[i]), "webapp-chip");
        g_signal_connect(all_chips[i], "toggled", G_CALLBACK(on_chip_toggled), &m);
        gtk_box_append(GTK_BOX(chips), GTK_WIDGET(all_chips[i]));
    }
    gtk_box_append(GTK_BOX(list_page), chips);

    m.row_ids = gtk_string_list_new(NULL);
    m.filter = GTK_FILTER(gtk_custom_filter_new(filter_row, &m, NULL));
    GtkFilterListModel *filtered = gtk_filter_list_model_new(G_LIST_MODEL(m.row_ids), m.filter);
    m.selection = gtk_single_selection_new(G_LIST_MODEL(filtered));
    gtk_single_selection_set_autoselect(m.selection, TRUE);
    gtk_single_selection_set_can_unselect(m.selection, FALSE);
    GtkListItemFactory *factory = gtk_signal_list_item_factory_new();
    g_signal_connect(factory, "setup", G_CALLBACK(setup_list_row), &m);
    g_signal_connect(factory, "bind", G_CALLBACK(bind_list_row), &m);
    GtkWidget *lv = gtk_list_view_new(GTK_SELECTION_MODEL(m.selection), factory);
    g_signal_connect(lv, "activate", G_CALLBACK(on_row_activate), &m);

    m.list_scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(m.list_scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(m.list_scroll), lv);
    gtk_widget_set_vexpand(m.list_scroll, TRUE);
    gtk_box_append(GTK_BOX(list_page), m.list_scroll);

    m.empty_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_vexpand(m.empty_box, TRUE);
    gtk_widget_set_valign(m.empty_box, GTK_ALIGN_CENTER);
    gtk_box_append(GTK_BOX(m.empty_box), gtk_label_new("No web apps registered yet."));
    GtkWidget *empty_btns = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_widget_set_halign(empty_btns, GTK_ALIGN_CENTER);
    GtkWidget *seed_empty = add_btn(empty_btns, "Add Predefined", G_CALLBACK(on_seed_defaults_clicked), &m);
    gtk_widget_add_css_class(seed_empty, "webapp-primary-action");
    add_btn(empty_btns, "Create Web App", G_CALLBACK(on_create_clicked), &m);
    add_btn(empty_btns, "Import", G_CALLBACK(on_import_clicked), &m);
    gtk_box_append(GTK_BOX(m.empty_box), empty_btns);
    gtk_widget_set_visible(m.empty_box, FALSE);
    gtk_box_append(GTK_BOX(list_page), m.empty_box);

    GtkWidget *bar1 = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4);
    add_btn(bar1, "Temp Launch", G_CALLBACK(on_launch_temp_clicked), &m);
    add_btn(bar1, "Restart", G_CALLBACK(on_restart_clicked), &m);
    add_btn(bar1, "Logs", G_CALLBACK(on_logs_clicked), &m);
    add_btn(bar1, "Export", G_CALLBACK(on_export_clicked), &m);
    gtk_box_append(GTK_BOX(list_page), bar1);

    GtkWidget *bar2 = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4);
    add_btn(bar2, "Create", G_CALLBACK(on_create_clicked), &m);
    add_btn(bar2, "Predefined", G_CALLBACK(on_seed_defaults_clicked), &m);
    add_btn(bar2, "Import", G_CALLBACK(on_import_clicked), &m);
    add_btn(bar2, "Defaults", G_CALLBACK(on_defaults_clicked), &m);
    add_btn(bar2, "Refresh", G_CALLBACK(on_refresh_clicked), &m);
    gtk_box_append(GTK_BOX(list_page), bar2);

    /* ---- Page 2: Grouped Native GTK4 Create/Edit/Defaults Form ---- */
    GtkWidget *form_outer = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    GtkWidget *form_scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(form_scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_widget_set_vexpand(form_scroll, TRUE);
    GtkWidget *form = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(form_scroll), form);
    gtk_box_append(GTK_BOX(form_outer), form_scroll);
    gtk_stack_add_named(m.stack, form_outer, "details");

    /* Group 1: Basic */
    m.f_basic_box = make_group(form, "1. Application & Profile", TRUE);
    m.f_name = GTK_ENTRY(add_stacked_field(m.f_basic_box, "Name", gtk_entry_new()));
    gtk_entry_set_max_length(m.f_name, 2048);
    g_signal_connect(m.f_name, "changed", G_CALLBACK(on_name_changed), &m);
    m.f_id = GTK_ENTRY(add_stacked_field(m.f_basic_box, "Stable ID (lowercase, digits, hyphens)", gtk_entry_new()));
    gtk_entry_set_max_length(m.f_id, 64);
    g_signal_connect(m.f_id, "changed", G_CALLBACK(on_id_changed), &m);
    m.f_url = GTK_ENTRY(add_stacked_field(m.f_basic_box, "URL (https:// recommended)", gtk_entry_new()));
    gtk_entry_set_max_length(m.f_url, 4096);
    g_signal_connect(m.f_url, "changed", G_CALLBACK(on_url_changed), &m);
    m.f_http_warn = GTK_LABEL(gtk_label_new("Warning: Plain HTTP requires Allow HTTP enabled by policy."));
    gtk_label_set_xalign(m.f_http_warn, 0);
    gtk_widget_add_css_class(GTK_WIDGET(m.f_http_warn), "webapp-badge-warning");
    gtk_widget_set_visible(GTK_WIDGET(m.f_http_warn), FALSE);
    gtk_box_append(GTK_BOX(m.f_basic_box), GTK_WIDGET(m.f_http_warn));
    m.f_desc = GTK_ENTRY(add_stacked_field(m.f_basic_box, "Description", gtk_entry_new()));
    gtk_entry_set_max_length(m.f_desc, 2048);
    g_signal_connect(m.f_desc, "changed", G_CALLBACK(on_entry_changed), &m);
    const char *prof_opts[] = { "persistent", "ephemeral", NULL };
    m.f_profile = add_dd_row(m.f_basic_box, "Profile Mode", prof_opts, &m);
    m.f_restore = GTK_CHECK_BUTTON(gtk_check_button_new_with_label("Restore retained profile (exact ID & origin)"));
    g_signal_connect(m.f_restore, "toggled", G_CALLBACK(on_toggle_dirty), &m);
    gtk_box_append(GTK_BOX(m.f_basic_box), GTK_WIDGET(m.f_restore));

    GtkWidget *cat_grid = gtk_flow_box_new();
    gtk_flow_box_set_selection_mode(GTK_FLOW_BOX(cat_grid), GTK_SELECTION_NONE);
    for (int i = 0; i < NUM_CATEGORIES; ++i) {
        m.f_cats[i] = GTK_CHECK_BUTTON(gtk_check_button_new_with_label(CATEGORY_NAMES[i]));
        g_signal_connect(m.f_cats[i], "toggled", G_CALLBACK(on_toggle_dirty), &m);
        gtk_flow_box_append(GTK_FLOW_BOX(cat_grid), GTK_WIDGET(m.f_cats[i]));
    }
    add_stacked_field(m.f_basic_box, "Categories", cat_grid);

    m.f_icon_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    m.f_icon_label = GTK_LABEL(gtk_label_new("Default icon (web-browser)"));
    gtk_widget_set_hexpand(GTK_WIDGET(m.f_icon_label), TRUE);
    gtk_label_set_xalign(m.f_icon_label, 0);
    gtk_box_append(GTK_BOX(m.f_icon_box), GTK_WIDGET(m.f_icon_label));
    add_btn(m.f_icon_box, "Choose Icon…", G_CALLBACK(on_choose_icon_clicked), &m);
    add_btn(m.f_icon_box, "Reset", G_CALLBACK(on_reset_icon_clicked), &m);
    gtk_box_append(GTK_BOX(m.f_basic_box), m.f_icon_box);

    /* Group 2: Window & Appearance */
    GtkWidget *g2 = make_group(form, "2. Window & Appearance", FALSE);
    m.f_width = add_spin_row(g2, "Width (px)", 240, 8192, 16, &m);
    m.f_height = add_spin_row(g2, "Height (px)", 160, 8192, 16, &m);
    m.f_zoom = add_spin_row(g2, "Zoom (%)", 50, 300, 10, &m);
    const char *app_opts[] = { "system", "light", "dark", NULL };
    m.f_appearance = add_dd_row(g2, "Appearance", app_opts, &m);
    m.f_maximized = add_switch_row(g2, "Start Maximized", &m);
    m.f_fullscreen = add_switch_row(g2, "Start Fullscreen", &m);
    m.f_resizable = add_switch_row(g2, "Resizable", &m);
    m.f_restore_win = add_switch_row(g2, "Restore Window Size", &m);

    /* Group 3: Navigation & Auth */
    GtkWidget *g3 = make_group(form, "3. Navigation & Auth Origins", FALSE);
    const char *nav_opts[] = { "app", "origins", "http", NULL };
    m.f_nav_scope = add_dd_row(g3, "Navigation Scope", nav_opts, &m);
    m.f_allow_http = add_switch_row(g3, "Allow Plain HTTP", &m);
    const char *ext_opts[] = { "deny", "ask", "system-browser", NULL };
    m.f_ext_links = add_dd_row(g3, "External Links", ext_opts, &m);
    const char *pop_opts[] = { "deny", "ask", "restricted", NULL };
    m.f_popups = add_dd_row(g3, "Popups (OAuth)", pop_opts, &m);
    m.f_origins = GTK_ENTRY(add_stacked_field(g3, "Allowed Origins (comma-separated https://...)", gtk_entry_new()));
    g_signal_connect(m.f_origins, "changed", G_CALLBACK(on_entry_changed), &m);
    m.f_auth_origins = GTK_ENTRY(add_stacked_field(g3, "Auth Origins (comma-separated https://...)", gtk_entry_new()));
    g_signal_connect(m.f_auth_origins, "changed", G_CALLBACK(on_entry_changed), &m);

    /* Group 4: Web Engine */
    GtkWidget *g4 = make_group(form, "4. Web Engine Features", FALSE);
    m.f_js = add_switch_row(g4, "JavaScript", &m);
    m.f_wasm = add_switch_row(g4, "WebAssembly", &m);
    m.f_webgl = add_switch_row(g4, "WebGL", &m);
    m.f_webgpu = add_switch_row(g4, "WebGPU (WPE experimental)", &m);
    m.f_webrtc = add_switch_row(g4, "WebRTC", &m);
    m.f_storage = add_switch_row(g4, "Site Storage", &m);
    m.f_sw = add_switch_row(g4, "Service Workers", &m);
    m.f_tracking = add_switch_row(g4, "Tracking Prevention", &m);
    m.f_spell = add_switch_row(g4, "Spellcheck", &m);
    const char *auto_opts[] = { "deny", "user-gesture", NULL };
    m.f_autoplay = add_dd_row(g4, "Autoplay", auto_opts, &m);
    m.f_bg_audio = add_switch_row(g4, "Background Audio", &m);
    m.f_devtools = add_switch_row(g4, "Developer Extras", &m);
    m.f_ua = GTK_ENTRY(add_stacked_field(g4, "Custom User-Agent (optional)", gtk_entry_new()));
    g_signal_connect(m.f_ua, "changed", G_CALLBACK(on_entry_changed), &m);

    /* Group 5: Website Permissions */
    GtkWidget *g5 = make_group(form, "5. Website Permissions", FALSE);
    m.f_rem_perms = add_switch_row(g5, "Remember Origin Permissions", &m);
    const char *perm_opts_full[] = { "inherit", "deny", "ask", "allow", NULL };
    const char *perm_opts_restricted[] = { "inherit", "deny", "ask", NULL };
    for (int i = 0; i < NUM_PERMISSIONS; ++i) {
        GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
        GtkWidget *lbl = gtk_label_new(PERMISSION_LABELS[i]);
        gtk_label_set_xalign(GTK_LABEL(lbl), 0);
        gtk_widget_set_hexpand(lbl, TRUE);
        m.f_perm_badges[i] = GTK_LABEL(gtk_label_new("Admin Locked"));
        gtk_widget_add_css_class(GTK_WIDGET(m.f_perm_badges[i]), "webapp-badge-locked");
        gtk_widget_set_visible(GTK_WIDGET(m.f_perm_badges[i]), FALSE);
        m.f_perms[i] = GTK_DROP_DOWN(gtk_drop_down_new_from_strings(
            PERMISSION_CAN_ALLOW[i] ? perm_opts_full : perm_opts_restricted));
        g_signal_connect(m.f_perms[i], "notify::selected", G_CALLBACK(on_notify_dirty), &m);
        gtk_box_append(GTK_BOX(row), lbl);
        gtk_box_append(GTK_BOX(row), GTK_WIDGET(m.f_perm_badges[i]));
        gtk_box_append(GTK_BOX(row), GTK_WIDGET(m.f_perms[i]));
        gtk_box_append(GTK_BOX(g5), row);
    }

    /* Group 6: Network */
    GtkWidget *g6 = make_group(form, "6. Managed Network", FALSE);
    m.f_net_online = add_switch_row(g6, "Network Online (off = loopback netns)", &m);
    const char *init_net[] = { "inherit", NULL };
    m.f_net_profile = add_dd_row(g6, "Authorized Network Profile", init_net, &m);
    m.f_net_summary = GTK_LABEL(gtk_label_new(""));
    gtk_label_set_wrap(m.f_net_summary, TRUE);
    gtk_label_set_xalign(m.f_net_summary, 0);
    gtk_widget_add_css_class(GTK_WIDGET(m.f_net_summary), "webapp-dim");
    gtk_box_append(GTK_BOX(g6), GTK_WIDGET(m.f_net_summary));

    /* Group 7: Graphics & Media */
    GtkWidget *g7 = make_group(form, "7. Graphics & Media", FALSE);
    const char *acc_opts[] = { "auto", "required", "disabled", NULL };
    const char *ren_opts[] = { "auto", "opengl", "software", NULL };
    const char *gpu_opts[] = { "auto", "intel", "nvidia", NULL };
    const char *fb_opts[] = { "reject", "software", NULL };
    const char *vid_opts[] = { "auto", "required", "disabled", NULL };
    m.f_accel = add_dd_row(g7, "Hardware Acceleration", acc_opts, &m);
    m.f_renderer = add_dd_row(g7, "Renderer (WPE 2.54+)", ren_opts, &m);
    m.f_gpu = add_dd_row(g7, "GPU Selection", gpu_opts, &m);
    m.f_gpu_fallback = add_dd_row(g7, "GPU Fallback", fb_opts, &m);
    m.f_vdec = add_dd_row(g7, "Video Decode", vid_opts, &m);
    m.f_venc = add_dd_row(g7, "Video Encode", vid_opts, &m);
    m.f_audio = add_switch_row(g7, "Audio Output", &m);

    /* Group 8: Storage Maintenance, Resources & Security Summary */
    GtkWidget *g8 = make_group(form, "8. Storage, Resources & Security", FALSE);
    m.f_cpu_w = add_spin_row(g8, "CPU Weight", 1, 10000, 10, &m);
    m.f_mem_mib = add_spin_row(g8, "Memory Max (MiB)", 64, 16384, 64, &m);
    m.f_tasks = add_spin_row(g8, "Tasks Max", 16, 4096, 16, &m);
    m.f_t_start = add_spin_row(g8, "Startup Timeout (s)", 1, 120, 5, &m);
    m.f_t_stop = add_spin_row(g8, "Shutdown Timeout (s)", 1, 20, 1, &m);

    GtkWidget *m_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4);
    const char *m_ops[4] = { "clear-cache", "clear-cookies", "reset-permissions", "clear-site-data" };
    const char *m_lbl[4] = { "Clear Cache", "Cookies", "Reset Perms", "Site Data" };
    for (int i = 0; i < 4; ++i) {
        GtkWidget *mb = add_btn(m_row, m_lbl[i], G_CALLBACK(on_maint_clicked), &m);
        g_object_set_data(G_OBJECT(mb), "maint-op", (gpointer)m_ops[i]);
    }
    gtk_box_append(GTK_BOX(g8), m_row);

    m.f_sec_summary = GTK_LABEL(gtk_label_new(""));
    gtk_label_set_wrap(m.f_sec_summary, TRUE);
    gtk_label_set_xalign(m.f_sec_summary, 0);
    gtk_widget_add_css_class(GTK_WIDGET(m.f_sec_summary), "webapp-dim");
    gtk_box_append(GTK_BOX(g8), GTK_WIDGET(m.f_sec_summary));

    /* Form footer */
    GtkWidget *form_actions = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4);
    m.f_save_btn = add_btn(form_actions, "Save", G_CALLBACK(on_save_clicked), &m);
    m.f_save_launch_btn = add_btn(form_actions, "Save & Launch", G_CALLBACK(on_save_launch_clicked), &m);
    gtk_widget_add_css_class(m.f_save_launch_btn, "webapp-primary-action");
    m.f_cancel_btn = add_btn(form_actions, "Cancel", G_CALLBACK(on_cancel_clicked), &m);
    m.f_clone_btn = add_btn(form_actions, "Clone…", G_CALLBACK(on_clone_clicked), &m);
    m.f_remove_btn = add_btn(form_actions, "Remove", G_CALLBACK(on_remove_clicked), &m);
    gtk_widget_add_css_class(m.f_remove_btn, "webapp-danger-action");
    m.f_purge_btn = add_btn(form_actions, "Purge", G_CALLBACK(on_purge_clicked), &m);
    gtk_widget_add_css_class(m.f_purge_btn, "webapp-danger-action");
    gtk_box_append(GTK_BOX(form_outer), form_actions);

    /* ---- Page 3: Read-Only Viewer (Diagnostics / Export) ---- */
    GtkWidget *viewer_page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    m.viewer_title = GTK_LABEL(gtk_label_new(""));
    gtk_label_set_xalign(m.viewer_title, 0);
    gtk_box_append(GTK_BOX(viewer_page), GTK_WIDGET(m.viewer_title));
    GtkWidget *v_scroll = gtk_scrolled_window_new();
    gtk_widget_set_vexpand(v_scroll, TRUE);
    m.viewer_text = GTK_TEXT_VIEW(gtk_text_view_new());
    gtk_text_view_set_editable(m.viewer_text, FALSE);
    gtk_text_view_set_monospace(m.viewer_text, TRUE);
    gtk_text_view_set_wrap_mode(m.viewer_text, GTK_WRAP_WORD_CHAR);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(v_scroll), GTK_WIDGET(m.viewer_text));
    gtk_box_append(GTK_BOX(viewer_page), v_scroll);
    GtkWidget *v_btns = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    add_btn(v_btns, "Copy", G_CALLBACK(on_viewer_copy), &m);
    add_btn(v_btns, "Back", G_CALLBACK(on_viewer_back), &m);
    gtk_box_append(GTK_BOX(viewer_page), v_btns);
    gtk_stack_add_named(m.stack, viewer_page, "viewer");

    /* Wire signals, outside-click dismissal, control socket & eventfd */
    g_signal_connect(win, "close-request", G_CALLBACK(on_close_request), &m);
    g_signal_connect(win, "map", G_CALLBACK(on_window_mapped), &m);
    GtkEventController *outside = gtk_event_controller_legacy_new();
    gtk_event_controller_set_propagation_phase(outside, GTK_PHASE_CAPTURE);
    g_signal_connect(outside, "event", G_CALLBACK(on_outside_event), &m);
    gtk_widget_add_controller(GTK_WIDGET(win), outside);
    GtkEventController *keys = gtk_event_controller_key_new();
    g_signal_connect(keys, "key-pressed", G_CALLBACK(on_key_pressed), &m);
    gtk_widget_add_controller(GTK_WIDGET(win), keys);

    gulong h_topo = g_signal_connect(monitors, "items-changed", G_CALLBACK(on_topology_changed), &m);
    gulong h_inv = g_signal_connect(monitor, "invalidate", G_CALLBACK(on_monitor_invalidated), &m);
    m.s_comp = g_unix_fd_add(completion_fd, G_IO_IN | G_IO_ERR | G_IO_HUP | G_IO_NVAL, on_worker_complete, &m);
    m.s_ctrl = (control_fd >= 0)
        ? g_unix_fd_add(control_fd, G_IO_IN | G_IO_ERR | G_IO_HUP | G_IO_NVAL, on_control_socket, &m) : 0;
    m.s_term = g_unix_signal_add(SIGTERM, on_signal_close, &m);
    m.s_int = g_unix_signal_add(SIGINT, on_signal_close, &m);

    create_dismiss_windows(&m);
    gtk_stack_set_visible_child_name(m.stack, "list");
    gtk_window_present(win);
    g_free(m.state_name);
    m.state_name = g_strdup("mapped");
    gtk_widget_grab_focus(GTK_WIDGET(m.search));
    watch_directories(&m);
    dispatch_json(&m, "list", "{}");

    g_main_loop_run(loop);

    /* Exact deterministic teardown (zero resident process, zero leaks) */
    if (m.clone_dlg) clone_dlg_close_raw(m.clone_dlg);
    while (m.pending_ctrl_peers && m.pending_ctrl_peers->len > 0)
        ctrl_peer_free(g_ptr_array_index(m.pending_ctrl_peers, 0));
    g_clear_pointer(&m.pending_ctrl_peers, g_ptr_array_unref);
    if (m.s_comp) { g_source_remove(m.s_comp); m.s_comp = 0; }
    if (m.s_ctrl) { g_source_remove(m.s_ctrl); m.s_ctrl = 0; }
    if (m.s_term) { g_source_remove(m.s_term); m.s_term = 0; }
    if (m.s_int) { g_source_remove(m.s_int); m.s_int = 0; }
    if (m.refresh_source) { g_source_remove(m.refresh_source); m.refresh_source = 0; }
    g_signal_handler_disconnect(monitors, h_topo);
    g_signal_handler_disconnect(monitor, h_inv);
    if (m.config_monitor) { g_signal_handlers_disconnect_by_data(m.config_monitor, &m); g_file_monitor_cancel(m.config_monitor); g_clear_object(&m.config_monitor); }
    if (m.record_monitor) { g_signal_handlers_disconnect_by_data(m.record_monitor, &m); g_file_monitor_cancel(m.record_monitor); g_clear_object(&m.record_monitor); }
    if (m.instances_monitor) { g_signal_handlers_disconnect_by_data(m.instances_monitor, &m); g_file_monitor_cancel(m.instances_monitor); g_clear_object(&m.instances_monitor); }
    destroy_dismiss_windows(&m);
    g_ptr_array_unref(m.dismiss_windows);
    icon_cache_clear(&m.icons);
    if (m.pref_snaps) g_hash_table_destroy(m.pref_snaps);
    g_hash_table_destroy(m.row_map);
    gtk_window_destroy(win);
    g_clear_object(&m.app);
    g_free(m.connector);
    g_free(m.state_name);
    g_free(m.query);
    g_free(m.revision);
    g_free(m.editing_id);
    g_free(m.pending_icon_file);
    g_free(m.import_file);
    g_free(m.import_rev);
    return 0;
}

/* ---- Trusted Out-of-Content Consent Mode (--consent-fd FD) ---- */
typedef struct {
    GMainLoop *loop;
    GtkWindow *window;
    GtkCheckButton *remember;
    GtkEntry *user_entry;
    GtkPasswordEntry *pass_entry;
    char *nonce;
    char *decision;
    gboolean remember_checked;
    gboolean is_http_auth;
    guint timer_id;
    guint c_hup, c_term, c_int;
} ConsentCtx;

static void consent_finish(ConsentCtx *c, const char *decision) {
    if (c->decision) return;
    c->decision = g_strdup(decision);
    if (c->timer_id) { g_source_remove(c->timer_id); c->timer_id = 0; }
    g_main_loop_quit(c->loop);
}

static void on_consent_deny(GtkButton *b, ConsentCtx *c) { (void)b; consent_finish(c, "deny"); }
static void on_consent_allow(GtkButton *b, ConsentCtx *c) {
    (void)b;
    c->remember_checked = (c->remember && gtk_check_button_get_active(c->remember));
    consent_finish(c, "allow");
}
static gboolean on_consent_close(GtkWindow *w, ConsentCtx *c) { (void)w; consent_finish(c, "deny"); return TRUE; }
static gboolean on_consent_timeout(gpointer data) {
    ConsentCtx *c = data;
    c->timer_id = 0;
    consent_finish(c, "deny");
    return G_SOURCE_REMOVE;
}
static gboolean on_consent_key(GtkEventControllerKey *k, guint kv, guint kc, GdkModifierType m, ConsentCtx *c) {
    (void)k; (void)kc; (void)m;
    if (kv == GDK_KEY_Escape) { consent_finish(c, "deny"); return TRUE; }
    return FALSE;
}

static gboolean on_consent_fd_hup(gint fd, GIOCondition cond, gpointer data) {
    (void)fd;
    ConsentCtx *c = data;
    if (cond & (G_IO_HUP | G_IO_ERR | G_IO_NVAL)) {
        c->c_hup = 0;
        consent_finish(c, "deny");
        return G_SOURCE_REMOVE;
    }
    return G_SOURCE_CONTINUE;
}

static gboolean on_consent_sig(gpointer data) {
    ConsentCtx *c = data;
    GSource *cur = g_main_current_source();
    guint id = cur ? g_source_get_id(cur) : 0;
    if (id && id == c->c_term) c->c_term = 0;
    else if (id && id == c->c_int) c->c_int = 0;
    consent_finish(c, "deny");
    return G_SOURCE_REMOVE;
}

int webapp_manager_run_consent(int fd, uint32_t uid) {
    if (fd < 3 || !gtk_init_check() || !gtk_layer_is_supported()) return 70;
    if (!peer_verify_seqpacket(fd, uid, "labwc-webapp-supervisor (enforce)"))
        return 64;

    char buf[8192];
    ssize_t n = -1;
    int64_t deadline_us = g_get_monotonic_time() + 5000000;
    for (;;) {
        int64_t rem_us = deadline_us - g_get_monotonic_time();
        if (rem_us <= 0) return 1;
        int rem_ms = (int)((rem_us + 999) / 1000);
        struct pollfd p = { fd, POLLIN, 0 };
        int pr = poll(&p, 1, rem_ms);
        if (pr < 0 && errno == EINTR) continue;
        if (pr <= 0 || (p.revents & (POLLHUP | POLLERR | POLLNVAL))) return 1;
        struct iovec iov = { buf, sizeof buf - 1 };
        struct msghdr msg;
        memset(&msg, 0, sizeof msg);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        n = recvmsg(fd, &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n <= 0 || (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC))) return 1;
        break;
    }
    buf[n] = '\0';

    g_autofree char *nonce = j_get_str(buf, "nonce");
    g_autofree char *app_name = j_get_str(buf, "app_name");
    g_autofree char *app_id = j_get_str(buf, "app_id");
    g_autofree char *origin = j_get_str(buf, "origin");
    g_autofree char *feature = j_get_str(buf, "feature");
    g_autofree char *detail = j_get_str(buf, "detail");
    gboolean can_remember = j_get_bool(buf, "can_remember", FALSE);
    int64_t timeout_ms = j_get_int(buf, "timeout_ms", 60000);
    if (!*nonce || !*origin || !*feature) return 64;
    if (timeout_ms < 5000 || timeout_ms > 120000) timeout_ms = 60000;

    g_set_prgname("com.labwc.WebAppManager");
    g_set_application_name("Web Apps Manager");
    load_css();

    GtkApplication *app = gtk_application_new("com.labwc.WebAppManager", G_APPLICATION_NON_UNIQUE);
    g_application_register(G_APPLICATION(app), NULL, NULL);

    g_autoptr(GMainLoop) loop = g_main_loop_new(NULL, FALSE);
    ConsentCtx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.loop = loop;
    ctx.nonce = g_strdup(nonce);
    ctx.is_http_auth = (strcmp(feature, "http_auth") == 0);

    GtkWindow *win = GTK_WINDOW(gtk_application_window_new(app));
    ctx.window = win;
    gtk_window_set_title(win, "Web App Permission Request");
    gtk_window_set_icon_name(win, "web-browser");
    gtk_window_set_decorated(win, FALSE);
    gtk_window_set_default_size(win, 400, -1);
    gtk_widget_add_css_class(GTK_WIDGET(win), "webapp-consent-window");
    gtk_layer_init_for_window(win);
    gtk_layer_set_namespace(win, "labwc-webapp-consent");
    gtk_layer_set_layer(win, GTK_LAYER_SHELL_LAYER_OVERLAY);
    gtk_layer_set_exclusive_zone(win, 0);
    gtk_layer_set_keyboard_mode(win, GTK_LAYER_SHELL_KEYBOARD_MODE_EXCLUSIVE);

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_add_css_class(box, "webapp-consent-shell");
    gtk_window_set_child(win, box);

    /* Strictly plain-text labels: zero HTML or Pango markup interpretation. */
    g_autofree char *hdr = g_strdup_printf("Permission request from %s (%s)",
                                           *app_name ? app_name : app_id, app_id);
    GtkWidget *l_hdr = gtk_label_new(hdr);
    gtk_label_set_wrap(GTK_LABEL(l_hdr), TRUE);
    gtk_label_set_xalign(GTK_LABEL(l_hdr), 0);
    gtk_box_append(GTK_BOX(box), l_hdr);

    g_autofree char *orig_txt = g_strdup_printf("Origin: %s", origin);
    GtkWidget *l_orig = gtk_label_new(orig_txt);
    gtk_label_set_wrap(GTK_LABEL(l_orig), TRUE);
    gtk_label_set_xalign(GTK_LABEL(l_orig), 0);
    gtk_box_append(GTK_BOX(box), l_orig);

    g_autofree char *feat_txt = (*detail)
        ? g_strdup_printf("Requested: %s (%s)", feature, detail)
        : g_strdup_printf("Requested: %s", feature);
    GtkWidget *l_feat = gtk_label_new(feat_txt);
    gtk_label_set_wrap(GTK_LABEL(l_feat), TRUE);
    gtk_label_set_xalign(GTK_LABEL(l_feat), 0);
    gtk_box_append(GTK_BOX(box), l_feat);

    if (ctx.is_http_auth) {
        ctx.user_entry = GTK_ENTRY(gtk_entry_new());
        gtk_entry_set_placeholder_text(ctx.user_entry, "Username");
        gtk_box_append(GTK_BOX(box), GTK_WIDGET(ctx.user_entry));
        ctx.pass_entry = GTK_PASSWORD_ENTRY(gtk_password_entry_new());
        gtk_password_entry_set_show_peek_icon(ctx.pass_entry, TRUE);
        gtk_box_append(GTK_BOX(box), GTK_WIDGET(ctx.pass_entry));
    } else if (can_remember) {
        ctx.remember = GTK_CHECK_BUTTON(gtk_check_button_new_with_label("Always allow for this origin"));
        gtk_box_append(GTK_BOX(box), GTK_WIDGET(ctx.remember));
    }

    GtkWidget *btns = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_halign(btns, GTK_ALIGN_END);
    GtkWidget *b_deny = gtk_button_new_with_label("Deny");
    GtkWidget *b_allow = gtk_button_new_with_label(ctx.is_http_auth ? "Authenticate" : "Allow");
    gtk_widget_add_css_class(b_allow, "webapp-primary-action");
    g_signal_connect(b_deny, "clicked", G_CALLBACK(on_consent_deny), &ctx);
    g_signal_connect(b_allow, "clicked", G_CALLBACK(on_consent_allow), &ctx);
    gtk_box_append(GTK_BOX(btns), b_deny);
    gtk_box_append(GTK_BOX(btns), b_allow);
    gtk_box_append(GTK_BOX(box), btns);

    g_signal_connect(win, "close-request", G_CALLBACK(on_consent_close), &ctx);
    GtkEventController *keys = gtk_event_controller_key_new();
    g_signal_connect(keys, "key-pressed", G_CALLBACK(on_consent_key), &ctx);
    gtk_widget_add_controller(GTK_WIDGET(win), keys);

    ctx.timer_id = g_timeout_add((guint)timeout_ms, on_consent_timeout, &ctx);
    ctx.c_hup = g_unix_fd_add(fd, G_IO_HUP | G_IO_ERR | G_IO_NVAL, on_consent_fd_hup, &ctx);
    ctx.c_term = g_unix_signal_add(SIGTERM, on_consent_sig, &ctx);
    ctx.c_int = g_unix_signal_add(SIGINT, on_consent_sig, &ctx);
    gtk_window_present(win);
    g_main_loop_run(loop);
    if (ctx.c_hup) { g_source_remove(ctx.c_hup); ctx.c_hup = 0; }
    if (ctx.c_term) { g_source_remove(ctx.c_term); ctx.c_term = 0; }
    if (ctx.c_int) { g_source_remove(ctx.c_int); ctx.c_int = 0; }

    GString *reply = g_string_sized_new(1024);
    g_string_append(reply, "{\"v\":1,\"nonce\":");
    j_append_escaped(reply, ctx.nonce);
    g_string_append(reply, ",\"decision\":");
    j_append_escaped(reply, ctx.decision ? ctx.decision : "deny");
    g_string_append_printf(reply, ",\"remember\":%s",
        (ctx.decision && strcmp(ctx.decision, "allow") == 0 && ctx.remember_checked) ? "true" : "false");
    if (ctx.is_http_auth && ctx.decision && strcmp(ctx.decision, "allow") == 0) {
        g_string_append(reply, ",\"username\":");
        j_append_escaped(reply, gtk_editable_get_text(GTK_EDITABLE(ctx.user_entry)));
        const char *pw = gtk_editable_get_text(GTK_EDITABLE(ctx.pass_entry));
        g_string_append(reply, ",\"password\":");
        j_append_escaped(reply, pw);
    }
    g_string_append_c(reply, '}');
    ssize_t sent;
    do { sent = send(fd, reply->str, reply->len, MSG_DONTWAIT | MSG_NOSIGNAL); } while (sent < 0 && errno == EINTR);
    (void)sent;
    if (reply->str && reply->allocated_len > 0)
        explicit_bzero(reply->str, reply->allocated_len);
    g_string_free(reply, TRUE);
    if (ctx.is_http_auth && ctx.pass_entry)
        gtk_editable_set_text(GTK_EDITABLE(ctx.pass_entry), "");

    gtk_window_destroy(win);
    g_object_unref(app);
    g_free(ctx.nonce);
    g_free(ctx.decision);
    return 0;
}
