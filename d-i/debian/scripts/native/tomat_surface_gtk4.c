/* One confined GTK4 main context. No process launches or file mutation.
 * Keep GTK objects and foreign callbacks in the header-checked C boundary. */
#include "tomat_surface_gtk4.h"
#include <gtk/gtk.h>
#include <gdk/wayland/gdkwayland.h>
#include <gtk4-layer-shell/gtk4-layer-shell.h>
#include <glib-unix.h>
#include <errno.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>

#define MAX_MONITORS 32U
#define MAX_CSS 65536U
#define CLOCK_CAPACITY 9U

struct surface {
    GdkMonitor *monitor;
    GtkWindow *window;
    GtkLabel *clock;
    int width, height; /* logical monitor dimensions at admission */
};
struct renderer {
    GMainLoop *loop;
    GdkDisplay *display;
    GListModel *monitors;
    GtkCssProvider *provider;
    GSource *ready_source, *tick_source, *signal_sources[3];
    struct surface surfaces[MAX_MONITORS];
    guint count;
    int64_t deadline, ready_deadline;
    tomat_clock_fn clock;
    void *clock_data;
    char text[CLOCK_CAPACITY];
    int status;
    gboolean stopping, provider_installed;
};

int64_t tomat_monotonic_us(void) { return g_get_monotonic_time(); }

static void finish(struct renderer *r, int status) {
    if (r->stopping) return;
    r->status = status;
    r->stopping = TRUE;
    if (r->loop) g_main_loop_quit(r->loop);
}

static void css_error(GtkCssProvider *provider, GtkCssSection *section,
                      const GError *error, gpointer data) {
    (void)provider; (void)section;
    struct renderer *r = data;
    /* Keep warnings visible, but do not confuse parser warnings with errors. */
    g_printerr("labwc-tomat-surface: CSS: %s\n", error->message);
    if (error->domain != GTK_CSS_PARSER_WARNING) finish(r, 1);
}

static void topology_changed(GListModel *model, guint position, guint removed,
                             guint added, gpointer data) {
    (void)model; (void)position; (void)removed; (void)added;
    finish(data, 3);
}
static void monitor_changed(GObject *monitor, GParamSpec *property, gpointer data) {
    (void)monitor; (void)property;
    finish(data, 3);
}
static void monitor_invalidated(GdkMonitor *monitor, gpointer data) {
    (void)monitor;
    finish(data, 3);
}
static void display_closed(GdkDisplay *display, gboolean is_error, gpointer data) {
    (void)display; (void)is_error;
    finish(data, 3);
}
static gboolean window_closed(GtkWindow *window, gpointer data) {
    (void)window;
    finish(data, 3);
    return TRUE; /* teardown, not GTK's default handler, owns destruction */
}
static void window_unmapped(GtkWidget *window, gpointer data) {
    (void)window;
    finish(data, 3);
}
static void full_input_on_map(GtkWidget *window, gpointer data) {
    struct renderer *r = data;
    GdkSurface *surface = gtk_native_get_surface(GTK_NATIVE(window));
    if (!surface) finish(r, 1);
    else gdk_surface_set_input_region(surface, NULL);
}
static gboolean consume_event(GtkEventControllerLegacy *controller,
                               GdkEvent *event, gpointer data) {
    (void)controller; (void)event; (void)data;
    return TRUE; /* no global input hook; only events delivered to our window */
}
static gboolean stop_signal(gpointer data) {
    finish(data, 0);
    return G_SOURCE_REMOVE;
}

/* Own references rather than numeric IDs, including already-fired sources. */
static void drop_source(GSource **source) {
    if (*source) {
        g_source_destroy(*source);
        g_source_unref(*source);
        *source = NULL;
    }
}
static gboolean attach_source(GSource *source, GSourceFunc fn, struct renderer *r) {
    if (!source) return FALSE;
    g_source_set_callback(source, fn, r, NULL);
    return g_source_attach(source, NULL) != 0;
}
static gboolean update_clock(struct renderer *r) {
    if (r->stopping) return FALSE;
    int result = r->clock(r->text, sizeof r->text, r->clock_data);
    if (result == 0) { finish(r, 0); return FALSE; }
    if (result == 2) return TRUE;
    if (result != 1 || !memchr(r->text, '\0', sizeof r->text)) {
        finish(r, 1);
        return FALSE;
    }
    for (guint i = 0; i < r->count && !r->stopping; ++i)
        gtk_label_set_text(r->surfaces[i].clock, r->text);
    return !r->stopping;
}
/* A ready-time-only source avoids the relative timeout source's automatic
 * reschedule after dispatch. Every tick remains anchored to the original
 * deadline, including after a delayed main-context iteration. */
static gboolean clock_dispatch(GSource *source, GSourceFunc callback, gpointer data) {
    (void)source;
    return callback ? callback(data) : G_SOURCE_REMOVE;
}
static GSourceFuncs clock_source_funcs = { .dispatch = clock_dispatch };

static void arm_clock(struct renderer *r, int64_t now) {
    int64_t delta = r->deadline - now;
    int64_t remainder = delta > 0 ? delta % 1000000 : 0;
    g_source_set_ready_time(r->tick_source,
        delta <= 0 ? now : now + (remainder ? remainder : 1000000));
}
static gboolean tick(gpointer data) {
    struct renderer *r = data;
    int64_t now = tomat_monotonic_us();
    if (!update_clock(r)) return G_SOURCE_REMOVE;
    arm_clock(r, now);
    return G_SOURCE_CONTINUE;
}
static gboolean wait_ready(gpointer data) {
    struct renderer *r = data;
    int64_t now = tomat_monotonic_us();
    if (!update_clock(r)) return G_SOURCE_REMOVE;
    if (now >= r->ready_deadline) {
        finish(r, 1);
        return G_SOURCE_REMOVE;
    }
    for (guint i = 0; i < r->count; ++i) {
        struct surface *s = &r->surfaces[i];
        GtkWidget *w = GTK_WIDGET(s->window);
        if (!gtk_widget_get_mapped(w)) return G_SOURCE_CONTINUE;
        GdkSurface *surface = gtk_native_get_surface(GTK_NATIVE(s->window));
        if (!surface || !gdk_surface_get_mapped(surface) ||
            gdk_surface_get_width(surface) != s->width ||
            gdk_surface_get_height(surface) != s->height)
            return G_SOURCE_CONTINUE;
    }
    if (r->stopping) return G_SOURCE_REMOVE;
    /* First tick on the next displayed-second boundary. The absolute clock
     * remains authoritative even if the main context is delayed. */
    if (tomat_monotonic_us() >= r->deadline) { finish(r, 0); return G_SOURCE_REMOVE; }
    r->tick_source = g_source_new(&clock_source_funcs, sizeof(GSource));
    if (!attach_source(r->tick_source, tick, r)) {
        finish(r, 1);
        return G_SOURCE_REMOVE;
    }
    arm_clock(r, now);
    /* Only readiness uses stdout. A closed controller is startup failure. */
    ssize_t written;
    do { written = write(STDOUT_FILENO, "R", 1); } while (written < 0 && errno == EINTR);
    if (written != 1) finish(r, 1);
    return G_SOURCE_REMOVE;
}

static GtkWidget *make_label(const char *text, const char *css_class) {
    GtkWidget *widget = gtk_label_new(text);
    gtk_widget_add_css_class(widget, css_class);
    return widget;
}
static gboolean make_surface(struct renderer *r, guint i, const char *title,
                             const char *help) {
    struct surface *s = &r->surfaces[i];
    s->monitor = g_list_model_get_item(r->monitors, i); /* transfer full */
    if (!s->monitor || !gdk_monitor_is_valid(s->monitor)) return FALSE;
    GdkRectangle geometry;
    gdk_monitor_get_geometry(s->monitor, &geometry);
    if (geometry.width < 2 || geometry.width > 32768 ||
        geometry.height < 2 || geometry.height > 32768) return FALSE;
    s->width = geometry.width;
    s->height = geometry.height;
    g_signal_connect(s->monitor, "notify::geometry", G_CALLBACK(monitor_changed), r);
    g_signal_connect(s->monitor, "notify::scale-factor", G_CALLBACK(monitor_changed), r);
#if GTK_CHECK_VERSION(4, 14, 0)
    g_signal_connect(s->monitor, "notify::scale", G_CALLBACK(monitor_changed), r);
#endif
    g_signal_connect(s->monitor, "invalidate", G_CALLBACK(monitor_invalidated), r);

    /* GTK owns a top-level reference; retain a separate reference so teardown
     * can safely disconnect signals even after an unexpected unmap. */
    s->window = GTK_WINDOW(gtk_window_new());
    g_object_ref(s->window);
    gtk_window_set_decorated(s->window, FALSE);
    gtk_window_set_resizable(s->window, FALSE);
    gtk_window_set_default_size(s->window, geometry.width, geometry.height);
    gtk_widget_add_css_class(GTK_WIDGET(s->window), "labwc-tomat-break");
    gtk_layer_init_for_window(s->window);
    gtk_layer_set_namespace(s->window, "labwc-tomat-break");
    gtk_layer_set_monitor(s->window, s->monitor);
    gtk_layer_set_layer(s->window, GTK_LAYER_SHELL_LAYER_OVERLAY);
    gtk_layer_set_keyboard_mode(s->window, i == 0 ? GTK_LAYER_SHELL_KEYBOARD_MODE_EXCLUSIVE
                                                 : GTK_LAYER_SHELL_KEYBOARD_MODE_NONE);
    gtk_layer_set_exclusive_zone(s->window, -1);
    gtk_layer_set_anchor(s->window, GTK_LAYER_SHELL_EDGE_TOP, TRUE);
    gtk_layer_set_anchor(s->window, GTK_LAYER_SHELL_EDGE_BOTTOM, TRUE);
    gtk_layer_set_anchor(s->window, GTK_LAYER_SHELL_EDGE_LEFT, TRUE);
    gtk_layer_set_anchor(s->window, GTK_LAYER_SHELL_EDGE_RIGHT, TRUE);

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 18);
    gtk_widget_set_halign(box, GTK_ALIGN_CENTER);
    gtk_widget_set_valign(box, GTK_ALIGN_CENTER);
    if (*title) gtk_box_append(GTK_BOX(box), make_label(title, "labwc-tomat-title"));
    s->clock = GTK_LABEL(make_label("--:--", "labwc-tomat-countdown"));
    gtk_box_append(GTK_BOX(box), GTK_WIDGET(s->clock));
    if (*help) gtk_box_append(GTK_BOX(box), make_label(help, "labwc-tomat-help"));
    gtk_window_set_child(s->window, box);
    g_signal_connect(s->window, "close-request", G_CALLBACK(window_closed), r);
    g_signal_connect(s->window, "unmap", G_CALLBACK(window_unmapped), r);
    g_signal_connect(s->window, "map", G_CALLBACK(full_input_on_map), r);
    GtkEventController *events = gtk_event_controller_legacy_new();
    gtk_event_controller_set_propagation_phase(events, GTK_PHASE_CAPTURE);
    g_signal_connect(events, "event", G_CALLBACK(consume_event), NULL);
    gtk_widget_add_controller(GTK_WIDGET(s->window), events); /* transfer full */
    return !r->stopping;
}

static void cleanup(struct renderer *r) {
    r->stopping = TRUE;
    drop_source(&r->ready_source);
    drop_source(&r->tick_source);
    for (guint i = 0; i < G_N_ELEMENTS(r->signal_sources); ++i)
        drop_source(&r->signal_sources[i]);
    if (r->monitors) g_signal_handlers_disconnect_by_data(r->monitors, r);
    if (r->display) g_signal_handlers_disconnect_by_data(r->display, r);
    for (guint i = 0; i < r->count; ++i) {
        struct surface *s = &r->surfaces[i];
        if (s->monitor) g_signal_handlers_disconnect_by_data(s->monitor, r);
        if (s->window) {
            g_signal_handlers_disconnect_by_data(s->window, r);
            s->clock = NULL;
            gtk_window_destroy(s->window);
            g_clear_object(&s->window);
        }
        g_clear_object(&s->monitor);
    }
    if (r->provider) {
        if (r->provider_installed)
            gtk_style_context_remove_provider_for_display(r->display, GTK_STYLE_PROVIDER(r->provider));
        g_signal_handlers_disconnect_by_data(r->provider, r);
        g_clear_object(&r->provider);
    }
    g_clear_object(&r->monitors);
    g_clear_object(&r->display);
    if (r->loop) g_main_loop_unref(r->loop);
}

/* This is a local color/typography stylesheet, not a resource loader.
 * Reject at-rules, escapes, quoted resource strings and URL tokens before
 * GTK parses anything. Comments are skipped, including split URL tokens.
 * The existing Desktop Appearance output uses none of these constructs. */
static gboolean local_css(const char *css, size_t size) {
    unsigned url = 0;
    static const char word[] = "url";
    for (size_t i = 0; i < size; ++i) {
        char ch = css[i];
        if (ch == '/' && i + 1 < size && css[i + 1] == '*') {
            i += 2;
            while (i + 1 < size && !(css[i] == '*' && css[i + 1] == '/')) ++i;
            if (i + 1 >= size) return FALSE;
            ++i;
            continue;
        }
        if (ch == '@' || ch == '\\' || ch == '\'' || ch == '"') return FALSE;
        if (g_ascii_tolower(ch) == word[url]) {
            if (++url == 3) return FALSE;
        } else {
            url = g_ascii_tolower(ch) == 'u' ? 1U : 0U;
        }
    }
    return TRUE;
}

int tomat_surface_run(const char *css, size_t css_size, const char *title,
                      const char *help, int64_t deadline_us,
                      tomat_clock_fn clock, void *data) {
    if (!css || !css_size || css_size > MAX_CSS || memchr(css, '\0', css_size) ||
        !g_utf8_validate(css, (gssize)css_size, NULL) || !local_css(css, css_size) ||
        !title || !help || !clock)
        return 1;
    struct renderer r = { .deadline = deadline_us, .clock = clock, .clock_data = data };
    int64_t now = tomat_monotonic_us();
    if (deadline_us <= now) return 0;
    r.ready_deadline = MIN(deadline_us, now + 6000000);
    r.loop = g_main_loop_new(NULL, FALSE);
    const int signals[] = { SIGTERM, SIGINT, SIGHUP };
    for (guint i = 0; i < G_N_ELEMENTS(signals); ++i) {
        r.signal_sources[i] = g_unix_signal_source_new(signals[i]);
        if (!attach_source(r.signal_sources[i], stop_signal, &r)) {
            finish(&r, 1);
            goto out;
        }
    }
    /* Failure to acknowledge a dead parent must not kill the process before
     * cleanup. The process is a dedicated one-shot renderer. */
    struct sigaction action = { .sa_handler = SIG_IGN };
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGPIPE, &action, NULL) != 0 || !gtk_init_check() ||
        !gtk_layer_is_supported()) { finish(&r, 1); goto out; }
    GdkDisplay *display = gdk_display_get_default();
    if (!display || !GDK_IS_WAYLAND_DISPLAY(display)) { finish(&r, 1); goto out; }
    r.display = g_object_ref(display);
    g_signal_connect(display, "closed", G_CALLBACK(display_closed), &r);
    GListModel *monitors = gdk_display_get_monitors(display);
    if (!monitors) { finish(&r, 1); goto out; }
    r.monitors = g_object_ref(monitors);
    guint count = g_list_model_get_n_items(monitors);
    if (!count || count > MAX_MONITORS) { finish(&r, 1); goto out; }
    g_signal_connect(monitors, "items-changed", G_CALLBACK(topology_changed), &r);
    r.provider = gtk_css_provider_new();
    g_signal_connect(r.provider, "parsing-error", G_CALLBACK(css_error), &r);
    GBytes *bytes = g_bytes_new(css, css_size);
    gtk_css_provider_load_from_bytes(r.provider, bytes);
    g_bytes_unref(bytes);
    if (r.stopping) goto out;
    gtk_style_context_add_provider_for_display(display, GTK_STYLE_PROVIDER(r.provider),
                                               GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    r.provider_installed = TRUE;
    for (guint i = 0; i < count && !r.stopping; ++i) {
        r.count = i + 1; /* includes partially constructed slot for cleanup */
        if (!make_surface(&r, i, title, help)) finish(&r, 1);
    }
    if (r.stopping || !update_clock(&r)) goto out;
    /* Dispatch pending stop/topology events before presenting any window. */
    for (unsigned i = 0; i < 32 && !r.stopping && g_main_context_pending(NULL); ++i)
        g_main_context_iteration(NULL, FALSE);
    for (guint i = 0; i < r.count && !r.stopping; ++i)
        gtk_window_present(r.surfaces[i].window);
    if (r.stopping) goto out;
    r.ready_source = g_timeout_source_new(50);
    if (!attach_source(r.ready_source, wait_ready, &r)) finish(&r, 1);
    if (!r.stopping) g_main_loop_run(r.loop);
out:
    cleanup(&r);
    return r.status;
}
