/* GTK4 presentation binding for the native calendar popup.  The Nim model
 * owns all calendar state.  This file owns only GTK objects and copies every
 * borrowed label before returning to the caller. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "popup_gtk.h"
#include <gtk/gtk.h>
#include <gtk4-layer-shell/gtk4-layer-shell.h>
#include <gdk/gdkkeysyms.h>
#include <stdlib.h>
#include <string.h>

struct popup_view {
    GtkApplication *application;
    GtkWidget *window;
    GtkWidget *panel;
    GPtrArray *dismiss_windows;
    GListModel *monitors;
    gulong monitors_changed;
    GtkWidget *month;
    GtkWidget *status;
    GtkWidget *spinner;
    GtkWidget *grid;
    GtkWidget *agenda_heading;
    GtkWidget *agenda;
    GtkWidget *footer;
    GtkWidget *detail;
    GtkWidget *days[42];
    GtkWidget *day_numbers[42], *day_counts[42];
    lc_popup_event_cb callback;
    void *data;
    int closing;
    int failed;
};

static void emit(struct popup_view *view, int event, const char *value) {
    if (!view->closing && view->callback)
        view->callback(view, event, value ? value : "", view->data);
}

static GtkWidget *text_label(const char *value, const char *style) {
    GtkWidget *label = gtk_label_new(value ? value : "");
    gtk_label_set_xalign(GTK_LABEL(label), 0.0f);
    gtk_label_set_ellipsize(GTK_LABEL(label), PANGO_ELLIPSIZE_END);
    if (style) gtk_widget_add_css_class(label, style);
    return label;
}

static void button_clicked(GtkButton *button, gpointer data) {
    struct popup_view *view = data;
    const char *action = g_object_get_data(G_OBJECT(button), "lc-popup-action");
    emit(view, GPOINTER_TO_INT(g_object_get_data(G_OBJECT(button), "lc-popup-event")),
         action ? action : "");
}

static GtkWidget *action_button(struct popup_view *view, const char *label,
                                int event, const char *action) {
    GtkWidget *button = gtk_button_new_with_mnemonic(label);
    g_object_set_data(G_OBJECT(button), "lc-popup-event", GINT_TO_POINTER(event));
    if (action) g_object_set_data_full(G_OBJECT(button), "lc-popup-action",
                                       g_strdup(action), g_free);
    g_signal_connect(button, "clicked", G_CALLBACK(button_clicked), view);
    return button;
}

static void source_toggled(GtkToggleButton *button, gpointer data) {
    if (gtk_toggle_button_get_active(button)) {
        const char *source = g_object_get_data(G_OBJECT(button), "lc-popup-source");
        emit(data, LC_POPUP_SOURCE, source);
    }
}

static void day_clicked(GtkButton *button, gpointer data) {
    struct popup_view *view = data;
    const char *index = g_object_get_data(G_OBJECT(button), "lc-popup-index");
    emit(view, LC_POPUP_DAY, index ? index : "0");
}

static void row_clicked(GtkButton *button, gpointer data) {
    struct popup_view *view = data;
    const char *index = g_object_get_data(G_OBJECT(button), "lc-popup-index");
    emit(view, LC_POPUP_ROW, index ? index : "0");
}

static gboolean key_pressed(GtkEventControllerKey *controller, guint keyval,
                            guint keycode, GdkModifierType state, gpointer data) {
    (void)controller; (void)keycode; (void)state;
    struct popup_view *view = data;
    const char *name = gdk_keyval_name(keyval);
    if (!name) return FALSE;
    if (keyval == GDK_KEY_Escape) {
        emit(view, LC_POPUP_CLOSE, "escape");
        return TRUE;
    }
    if (keyval == GDK_KEY_Page_Up || keyval == GDK_KEY_Page_Down ||
        keyval == GDK_KEY_Home || keyval == GDK_KEY_End ||
        keyval == GDK_KEY_Left || keyval == GDK_KEY_Right ||
        keyval == GDK_KEY_Up || keyval == GDK_KEY_Down) {
        emit(view, LC_POPUP_KEY, name);
        return TRUE;
    }
    return FALSE;
}

static gboolean window_closed(GtkWindow *window, gpointer data) {
    (void)window;
    struct popup_view *view = data;
    emit(view, LC_POPUP_CLOSE, "window");
    return TRUE;
}

/* The Wayland compositor delivers events only to this client's surfaces.
 * A transparent layer surface on each output is a temporary dismissal
 * target, not a global pointer hook. Capture only the initiating press;
 * never replay it to an underlying application or dismiss on motion/scroll. */
static gboolean outside_pressed(GtkEventControllerLegacy *controller,
                                GdkEvent *event, gpointer data) {
    struct popup_view *view = data;
    GdkEventType type = gdk_event_get_event_type(event);
    if (type != GDK_BUTTON_PRESS && type != GDK_TOUCH_BEGIN) return FALSE;
    if (view->closing) return TRUE;
    GtkWidget *widget = gtk_event_controller_get_widget(GTK_EVENT_CONTROLLER(controller));
    if (widget == view->window) {
        double x, y;
        graphene_rect_t bounds;
        if (!view->panel || !gdk_event_get_position(event, &x, &y) ||
            !gtk_widget_compute_bounds(view->panel, widget, &bounds)) return FALSE;
        if (x >= bounds.origin.x && y >= bounds.origin.y &&
            x < bounds.origin.x + bounds.size.width &&
            y < bounds.origin.y + bounds.size.height) return FALSE;
    }
    emit(view, LC_POPUP_CLOSE, "outside");
    return TRUE;
}

/* Transparent pixels are visual only. Make the whole native surface an
 * input target, including an otherwise empty background. No global pointer
 * listener or coordinate polling; the compositor owns pointer routing. */
static void full_input_on_map(GtkWidget *window, gpointer data) {
    (void)data;
    GdkSurface *surface = gtk_native_get_surface(GTK_NATIVE(window));
    if (surface) gdk_surface_set_input_region(surface, NULL);
}

static void install_outside_controller(GtkWidget *window, struct popup_view *view) {
    g_signal_connect(window, "map", G_CALLBACK(full_input_on_map), NULL);
    GtkEventController *controller = gtk_event_controller_legacy_new();
    gtk_event_controller_set_propagation_phase(controller, GTK_PHASE_CAPTURE);
    g_signal_connect(controller, "event", G_CALLBACK(outside_pressed), view);
    gtk_widget_add_controller(window, controller);
}

/* Never retain a stale input surface after hotplug or output removal.
 * The next clock click discovers the current monitor set again. */
static void monitors_changed(GListModel *model, guint position, guint removed,
                             guint added, gpointer data) {
    (void)model; (void)position; (void)removed; (void)added;
    struct popup_view *view = data;
    emit(view, LC_POPUP_CLOSE, "outputs-changed");
}

static void create_dismiss_window(struct popup_view *view, GdkMonitor *monitor) {
    GtkWidget *window = gtk_application_window_new(view->application);
    g_ptr_array_add(view->dismiss_windows, g_object_ref(window));
    gtk_window_set_title(GTK_WINDOW(window), "Calendar dismissal surface");
    gtk_window_set_decorated(GTK_WINDOW(window), FALSE);
    gtk_window_set_resizable(GTK_WINDOW(window), TRUE);
    gtk_widget_add_css_class(window, "calendar-dismiss-window");
    gtk_layer_init_for_window(GTK_WINDOW(window));
    gtk_layer_set_namespace(GTK_WINDOW(window), "labwc-calendar-popup-dismiss");
    gtk_layer_set_monitor(GTK_WINDOW(window), monitor);
    /* A distinct layer guarantees these companion surfaces cannot obscure
     * the panel, regardless of same-layer mapping order. */
    gtk_layer_set_layer(GTK_WINDOW(window), GTK_LAYER_SHELL_LAYER_TOP);
    gtk_layer_set_anchor(GTK_WINDOW(window), GTK_LAYER_SHELL_EDGE_TOP, TRUE);
    gtk_layer_set_anchor(GTK_WINDOW(window), GTK_LAYER_SHELL_EDGE_BOTTOM, TRUE);
    gtk_layer_set_anchor(GTK_WINDOW(window), GTK_LAYER_SHELL_EDGE_LEFT, TRUE);
    gtk_layer_set_anchor(GTK_WINDOW(window), GTK_LAYER_SHELL_EDGE_RIGHT, TRUE);
    /* -1 covers the whole output, including Waybar's reserved strip.
     * It does not reserve space or move existing windows. No keyboard focus. */
    gtk_layer_set_exclusive_zone(GTK_WINDOW(window), -1);
    gtk_layer_set_keyboard_mode(GTK_WINDOW(window), GTK_LAYER_SHELL_KEYBOARD_MODE_NONE);
    GtkWidget *empty = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_set_hexpand(empty, TRUE);
    gtk_widget_set_vexpand(empty, TRUE);
    gtk_widget_set_can_target(empty, TRUE);
    gtk_widget_add_css_class(empty, "calendar-dismiss-backdrop");
    gtk_window_set_child(GTK_WINDOW(window), empty);
    install_outside_controller(window, view);
    g_signal_connect(window, "close-request", G_CALLBACK(window_closed), view);
    gtk_widget_set_visible(window, TRUE);
}

static void load_css(void) {
    GdkDisplay *display = gdk_display_get_default();
    if (!display) return;
    /* A window background comes from GTK's theme, independently of the
     * themed inner box. Clear it and supply a dark fallback before loading
     * the existing Appearance-managed stylesheet. All rules are scoped. */
    GtkCssProvider *base = gtk_css_provider_new();
    gtk_css_provider_load_from_string(base,
      "window.calendar-popup-window, window.calendar-dismiss-window "
      "{ background: transparent; box-shadow: none; }"
      ".calendar-popup { background-color: #20242b; color: #e4e8ef; "
      "border: 1px solid #434c5b; border-radius: 12px; padding: 12px; }"
      ".calendar-popup button { background: transparent; color: inherit; "
      "box-shadow: none; border: 1px solid transparent; border-radius: 6px; }"
      ".calendar-popup button:hover { background-color: alpha(currentColor,0.12); }"
      ".calendar-popup button:focus-visible { outline: 2px solid currentColor; }"
      ".calendar-popup .calendar-agenda-list, .calendar-popup scrolledwindow, "
      ".calendar-popup viewport { background: transparent; color: inherit; }");
    gtk_style_context_add_provider_for_display(display,GTK_STYLE_PROVIDER(base),
      GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    g_object_unref(base);
    GtkCssProvider *provider = gtk_css_provider_new();
    char *path = g_build_filename(g_get_user_config_dir(), "labwc-calendar-popup",
                                  "style.css", NULL);
    if (g_file_test(path,G_FILE_TEST_IS_REGULAR)) {
        gtk_css_provider_load_from_path(provider, path);
        gtk_style_context_add_provider_for_display(display,
          GTK_STYLE_PROVIDER(provider), GTK_STYLE_PROVIDER_PRIORITY_APPLICATION+1);
    }
    g_free(path);
    g_object_unref(provider);
}

static void create_view(GtkApplication *application, gpointer data) {
    struct popup_view *view = data;
    if (view->closing || view->window) return;
    GdkDisplay *display = gdk_display_get_default();
    if (!display || !gtk_layer_is_supported()) {
        view->failed = 1;
        lc_popup_close(view);
        return;
    }
    GListModel *monitors = gdk_display_get_monitors(display);
    guint count = monitors ? g_list_model_get_n_items(monitors) : 0;
    const char *output = g_getenv("LABWC_CALENDAR_POPUP_OUTPUT");
    gboolean automatic = !output || !strcmp(output, "primary");
    GdkMonitor *selected = NULL;
    if (!automatic) for (guint i = 0; i < count; ++i) {
        GdkMonitor *monitor = GDK_MONITOR(g_list_model_get_item(monitors, i));
        if (!monitor) continue;
        if (!g_strcmp0(output, gdk_monitor_get_connector(monitor))) {
            selected = monitor;
            break;
        }
        g_object_unref(monitor);
    }
    if (!count || (!automatic && !selected)) {
        view->failed = 1;
        lc_popup_close(view);
        return;
    }

    /* Companion surfaces cover the other outputs and the reserved panel
     * strip. The main overlay owns its own entire work area; no ordering
     * between surfaces on the same layer is needed. */
    load_css();
    view->dismiss_windows = g_ptr_array_new_with_free_func(g_object_unref);
    view->monitors = g_object_ref(monitors);
    view->monitors_changed = g_signal_connect(monitors, "items-changed",
                                               G_CALLBACK(monitors_changed), view);
    for (guint i = 0; i < count && !view->closing; ++i) {
        GdkMonitor *monitor = GDK_MONITOR(g_list_model_get_item(monitors, i));
        if (!monitor) {
            view->failed = 1;
            lc_popup_close(view);
            break;
        }
        create_dismiss_window(view, monitor);
        g_object_unref(monitor);
    }
    if (view->closing) {
        g_clear_object(&selected);
        return;
    }

    view->window = g_object_ref(gtk_application_window_new(application));
    gtk_window_set_title(GTK_WINDOW(view->window), "Calendar Popup");
    gtk_widget_add_css_class(view->window,"calendar-popup-window");
    gtk_window_set_decorated(GTK_WINDOW(view->window),FALSE);
    gtk_window_set_default_size(GTK_WINDOW(view->window), 1, 1);
    gtk_window_set_resizable(GTK_WINDOW(view->window), TRUE);

    /* The layer-shell role and namespace are established before mapping. */
    gtk_layer_init_for_window(GTK_WINDOW(view->window));
    gtk_layer_set_namespace(GTK_WINDOW(view->window), "labwc-calendar-popup");
    gtk_layer_set_layer(GTK_WINDOW(view->window), GTK_LAYER_SHELL_LAYER_OVERLAY);
    gtk_layer_set_anchor(GTK_WINDOW(view->window), GTK_LAYER_SHELL_EDGE_TOP, TRUE);
    gtk_layer_set_anchor(GTK_WINDOW(view->window), GTK_LAYER_SHELL_EDGE_BOTTOM, TRUE);
    gtk_layer_set_anchor(GTK_WINDOW(view->window), GTK_LAYER_SHELL_EDGE_LEFT, TRUE);
    gtk_layer_set_anchor(GTK_WINDOW(view->window), GTK_LAYER_SHELL_EDGE_RIGHT, TRUE);
    gtk_layer_set_exclusive_zone(GTK_WINDOW(view->window), 0);
    gtk_layer_set_keyboard_mode(GTK_WINDOW(view->window), GTK_LAYER_SHELL_KEYBOARD_MODE_EXCLUSIVE);
    /* A normal clock click still lets Labwc select the active output.
     * An explicit connector was checked before any surface was mapped. */
    if (selected) gtk_layer_set_monitor(GTK_WINDOW(view->window), selected);
    g_clear_object(&selected);
    const char *margin = g_getenv("LABWC_CALENDAR_POPUP_TOP_MARGIN");
    char *end = NULL;
    /* Exclusive zone zero respects the Waybar reserved area without
     * reserving any additional space. The margin is just visual spacing. */
    long top = margin ? strtol(margin, &end, 10) : 6;
    if (!margin || !end || *end || top < 0 || top > 512) top = 6;
    GtkWidget *backdrop = gtk_overlay_new();
    GtkWidget *empty = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_set_hexpand(empty, TRUE);
    gtk_widget_set_vexpand(empty, TRUE);
    gtk_widget_set_can_target(empty, TRUE);
    gtk_widget_add_css_class(empty, "calendar-backdrop");
    gtk_overlay_set_child(GTK_OVERLAY(backdrop), empty);
    gtk_window_set_child(GTK_WINDOW(view->window), backdrop);

    GtkWidget *root = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    GtkWidget *panel = gtk_scrolled_window_new();
    view->panel = panel;
    gtk_widget_add_css_class(root, "calendar-popup");
    gtk_widget_add_css_class(root, "calendar-root");
    /* Bound the natural panel size in logical output coordinates. A
     * small or highly scaled output can scroll the entire panel instead
     * of clipping the agenda or trapping keyboard focus off screen. */
    int width=440, height=660;
    for (guint i=0; i<count; ++i) {
        GdkMonitor *monitor=GDK_MONITOR(g_list_model_get_item(monitors,i));
        if (!monitor) continue;
        if (automatic || !g_strcmp0(output,gdk_monitor_get_connector(monitor))) {
            GdkRectangle geometry;
            gdk_monitor_get_geometry(monitor,&geometry);
            width=MIN(width,MAX(1,geometry.width-12));
            height=MIN(height,MAX(1,geometry.height-(int)top-80));
        }
        g_object_unref(monitor);
    }
    gtk_widget_add_css_class(panel,"calendar-popup-shell");
    gtk_widget_set_halign(panel, GTK_ALIGN_CENTER);
    gtk_widget_set_valign(panel, GTK_ALIGN_START);
    gtk_widget_set_size_request(panel,width,-1);
    gtk_scrolled_window_set_max_content_height(GTK_SCROLLED_WINDOW(panel),height);
    gtk_scrolled_window_set_propagate_natural_height(GTK_SCROLLED_WINDOW(panel),TRUE);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(panel),GTK_POLICY_AUTOMATIC,GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(panel),root);
    gtk_widget_set_margin_top(panel, (int)top + 2);
    gtk_widget_set_margin_bottom(panel, 6);
    gtk_widget_set_margin_start(panel, 6);
    gtk_widget_set_margin_end(panel, 6);
    gtk_overlay_add_overlay(GTK_OVERLAY(backdrop), panel);
    gtk_overlay_set_measure_overlay(GTK_OVERLAY(backdrop), panel, FALSE);
    gtk_overlay_set_clip_overlay(GTK_OVERLAY(backdrop), panel, TRUE);

    GtkWidget *header = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_widget_add_css_class(header, "calendar-header");
    gtk_box_append(GTK_BOX(root), header);
    GtkWidget *previous = action_button(view, "‹", LC_POPUP_PREVIOUS_MONTH, "previous");
    gtk_widget_set_tooltip_text(previous, "Previous month (Page Up)");
    gtk_box_append(GTK_BOX(header), previous);
    view->month = text_label("Calendar", "calendar-month");
    gtk_widget_set_hexpand(view->month, TRUE);
    gtk_label_set_xalign(GTK_LABEL(view->month), 0.5f);
    gtk_box_append(GTK_BOX(header), view->month);
    GtkWidget *next = action_button(view, "›", LC_POPUP_NEXT_MONTH, "next");
    gtk_widget_set_tooltip_text(next, "Next month (Page Down)");
    gtk_box_append(GTK_BOX(header), next);
    gtk_box_append(GTK_BOX(header), action_button(view, "Today", LC_POPUP_TODAY, "today"));
    GtkWidget *refresh = action_button(view, "↻", LC_POPUP_REFRESH, "refresh");
    gtk_widget_set_tooltip_text(refresh, "Refresh calendar");
    gtk_box_append(GTK_BOX(header), refresh);
    GtkWidget *close = action_button(view, "×", LC_POPUP_CLOSE, "close");
    gtk_widget_set_tooltip_text(close, "Close calendar (Esc)");
    gtk_box_append(GTK_BOX(header), close);

    GtkWidget *sources = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_add_css_class(sources, "linked");
    gtk_widget_add_css_class(sources, "calendar-sources");
    GtkWidget *online = gtk_toggle_button_new_with_label("Online · Fruux");
    GtkWidget *local = gtk_toggle_button_new_with_label("Local");
    gtk_toggle_button_set_group(GTK_TOGGLE_BUTTON(local), GTK_TOGGLE_BUTTON(online));
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(online), TRUE);
    gtk_widget_set_hexpand(online, TRUE);
    gtk_widget_set_hexpand(local, TRUE);
    g_object_set_data(G_OBJECT(online), "lc-popup-source", (gpointer)"fruux");
    g_object_set_data(G_OBJECT(local), "lc-popup-source", (gpointer)"local");
    g_signal_connect(online, "toggled", G_CALLBACK(source_toggled), view);
    g_signal_connect(local, "toggled", G_CALLBACK(source_toggled), view);
    gtk_box_append(GTK_BOX(sources), online);
    gtk_box_append(GTK_BOX(sources), local);
    gtk_box_append(GTK_BOX(root), sources);

    GtkWidget *status_row=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,6);
    view->spinner=gtk_spinner_new();
    gtk_widget_set_visible(view->spinner,FALSE);
    gtk_box_append(GTK_BOX(status_row),view->spinner);
    view->status = text_label("Not synced", "calendar-status");
    gtk_label_set_ellipsize(GTK_LABEL(view->status),PANGO_ELLIPSIZE_NONE);
    gtk_label_set_wrap(GTK_LABEL(view->status),TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(view->status),48);
    gtk_widget_set_hexpand(view->status,TRUE);
    gtk_box_append(GTK_BOX(status_row),view->status);
    gtk_box_append(GTK_BOX(root),status_row);
    view->grid = gtk_grid_new();
    gtk_widget_add_css_class(view->grid, "calendar-grid");
    gtk_grid_set_row_spacing(GTK_GRID(view->grid), 3);
    gtk_grid_set_column_spacing(GTK_GRID(view->grid), 3);
    gtk_grid_set_column_homogeneous(GTK_GRID(view->grid), TRUE);
    const char *weekdays[] = {"Mon","Tue","Wed","Thu","Fri","Sat","Sun"};
    for (int i=0; i<7; ++i) {
        GtkWidget *label=text_label(weekdays[i],"calendar-weekday");
        gtk_label_set_xalign(GTK_LABEL(label),0.5f);
        gtk_grid_attach(GTK_GRID(view->grid),label,i,0,1,1);
    }
    gtk_box_append(GTK_BOX(root), view->grid);
    for (int i = 0; i < 42; ++i) {
        GtkWidget *button = gtk_button_new();
        view->days[i] = button;
        GtkWidget *cell = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
        view->day_numbers[i] = text_label("", "calendar-day-number");
        view->day_counts[i] = text_label(" ", "calendar-day-count");
        gtk_label_set_xalign(GTK_LABEL(view->day_numbers[i]), 0.5f);
        gtk_label_set_xalign(GTK_LABEL(view->day_counts[i]), 0.5f);
        gtk_box_append(GTK_BOX(cell), view->day_numbers[i]);
        gtk_box_append(GTK_BOX(cell), view->day_counts[i]);
        gtk_button_set_child(GTK_BUTTON(button), cell);
        g_object_set_data_full(G_OBJECT(button), "lc-popup-index", g_strdup_printf("%d", i), g_free);
        gtk_widget_add_css_class(button, "calendar-day");
        g_signal_connect(button, "clicked", G_CALLBACK(day_clicked), view);
        gtk_grid_attach(GTK_GRID(view->grid), button, i % 7, 1 + i / 7, 1, 1);
    }

    GtkWidget *legend = text_label("E · Events     T · Open tasks     ✓ · Completed", "calendar-legend");
    gtk_box_append(GTK_BOX(root), legend);
    view->agenda_heading = text_label("Selected day", "agenda-heading");
    gtk_widget_add_css_class(view->agenda_heading, "calendar-agenda");
    gtk_box_append(GTK_BOX(root), view->agenda_heading);
    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_min_content_height(GTK_SCROLLED_WINDOW(scroll), 96);
    gtk_scrolled_window_set_max_content_height(GTK_SCROLLED_WINDOW(scroll), 160);
    gtk_scrolled_window_set_propagate_natural_height(GTK_SCROLLED_WINDOW(scroll), TRUE);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER,
                                   GTK_POLICY_AUTOMATIC);
    view->agenda = gtk_list_box_new();
    gtk_widget_add_css_class(view->agenda, "calendar-agenda-list");
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(view->agenda), GTK_SELECTION_NONE);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), view->agenda);
    gtk_box_append(GTK_BOX(root), scroll);
    view->detail = text_label("", "calendar-detail");
    gtk_label_set_ellipsize(GTK_LABEL(view->detail),PANGO_ELLIPSIZE_NONE);
    gtk_label_set_wrap(GTK_LABEL(view->detail),TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(view->detail),48);
    gtk_widget_set_visible(view->detail,FALSE);
    gtk_box_append(GTK_BOX(root),view->detail);
    view->footer = text_label("", "calendar-footer");
    gtk_box_append(GTK_BOX(root), view->footer);

    GtkEventController *keys = gtk_event_controller_key_new();
    g_signal_connect(keys, "key-pressed", G_CALLBACK(key_pressed), view);
    gtk_widget_add_controller(view->window, keys);
    g_signal_connect(view->window, "close-request", G_CALLBACK(window_closed), view);
    install_outside_controller(view->window, view);
    gtk_widget_set_visible(view->window, TRUE);
    emit(view, LC_POPUP_READY, "");
}

int lc_popup_run(int argc, char **argv, lc_popup_event_cb callback, void *data) {
    if (!callback) return 2;
    /* One lifetime owner for all windows, including cancellation during
     * initial mapping and application shutdown. No widget owns view memory. */
    struct popup_view view = {0};
    view.callback = callback;
    view.data = data;
    GtkApplication *application = gtk_application_new("com.labwc.CalendarPopup",
                                                       G_APPLICATION_NON_UNIQUE);
    view.application = application;
    g_signal_connect(application, "activate", G_CALLBACK(create_view), &view);
    int status = g_application_run(G_APPLICATION(application), argc, argv);
    lc_popup_close(&view);
    g_object_unref(application);
    return status ? status : view.failed;
}

void lc_popup_present(void *opaque) {
    struct popup_view *view = opaque;
    if (view && view->window) gtk_window_present(GTK_WINDOW(view->window));
}

void lc_popup_set_month(void *opaque, const char *label) {
    struct popup_view *view = opaque;
    if (view && view->month) gtk_label_set_text(GTK_LABEL(view->month), label ? label : "Calendar");
}

void lc_popup_set_status(void *opaque, const char *message, int busy) {
    struct popup_view *view = opaque;
    if (!view || !view->status) return;
    gtk_label_set_text(GTK_LABEL(view->status), message ? message : "");
    if (busy) gtk_widget_add_css_class(view->status, "busy");
    else gtk_widget_remove_css_class(view->status, "busy");
    gtk_widget_set_visible(view->spinner,busy!=0);
    gtk_spinner_set_spinning(GTK_SPINNER(view->spinner),busy!=0);
}

void lc_popup_set_days(void *opaque, const struct lc_popup_day *days, size_t count) {
    struct popup_view *view = opaque;
    if (!view || !days || count != 42) return;
    for (size_t i = 0; i < 42; ++i) {
        GtkWidget *button = view->days[i];
        gtk_label_set_text(GTK_LABEL(view->day_numbers[i]), days[i].label ? days[i].label : "");
        const char *classes[] = {"outside-month", "today", "selected", "weekend", "incomplete"};
        const int flags[] = {days[i].outside_month, days[i].today, days[i].selected,
                             days[i].weekend, days[i].incomplete};
        for (size_t j = 0; j < 5; ++j) {
            if (flags[j]) gtk_widget_add_css_class(button, classes[j]);
            else gtk_widget_remove_css_class(button, classes[j]);
        }
        char count_text[128];
        if (days[i].known) g_snprintf(count_text, sizeof count_text,
                   "%s%s%s — %d events, %d open tasks, %d completed tasks%s",
                   days[i].date ? days[i].date : "",
                   days[i].today ? " · Today" : "",days[i].selected ? " · Selected" : "",
                   days[i].event_count, days[i].pending_task_count,
                   days[i].completed_task_count,days[i].incomplete ? " · Partial" : "");
        else g_snprintf(count_text,sizeof count_text,"%s — Calendar data not loaded",
                        days[i].date ? days[i].date : "");
        gtk_widget_set_tooltip_text(button, count_text);
        gtk_accessible_update_property(GTK_ACCESSIBLE(button),
                                       GTK_ACCESSIBLE_PROPERTY_LABEL, count_text, -1);
        GString *counts = g_string_sized_new(24);
        if (days[i].event_count) g_string_append_printf(counts, "%dE", days[i].event_count);
        if (days[i].pending_task_count) g_string_append_printf(counts, "%s%dT", counts->len ? " " : "", days[i].pending_task_count);
        if (days[i].completed_task_count) g_string_append_printf(counts, "%s%d✓", counts->len ? " " : "", days[i].completed_task_count);
        gtk_label_set_text(GTK_LABEL(view->day_counts[i]), counts->len ? counts->str : " ");
        g_string_free(counts, TRUE);
    }
}

void lc_popup_set_agenda(void *opaque, const struct lc_popup_row *rows, size_t count,
                         const char *heading, int undated_tasks, int overflow) {
    struct popup_view *view = opaque;
    if (!view || !view->agenda) return;
    gtk_label_set_text(GTK_LABEL(view->agenda_heading), heading ? heading : "Selected day");
    GtkWidget *child = gtk_widget_get_first_child(view->agenda);
    while (child) {
        GtkWidget *next = gtk_widget_get_next_sibling(child);
        gtk_list_box_remove(GTK_LIST_BOX(view->agenda), child);
        child = next;
    }
    /* The heading distinguishes loading, unavailable and verified empty
     * results; do not paint an empty-success message during a read. */
    for (size_t i = 0; i < count; ++i) {
        GtkWidget *row = gtk_button_new();
        GtkWidget *content = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
        gboolean task = rows[i].kind && rows[i].kind[0] == 't';
        GtkWidget *icon = gtk_image_new_from_icon_name(task ? "view-task-symbolic" : "x-office-calendar-symbolic");
        GtkWidget *summary = text_label(rows[i].label, NULL);
        gtk_widget_set_hexpand(summary, TRUE);
        gtk_label_set_wrap(GTK_LABEL(summary),TRUE);
        gtk_label_set_lines(GTK_LABEL(summary),2);
        gtk_label_set_max_width_chars(GTK_LABEL(summary),42);
        gtk_widget_set_tooltip_text(row,rows[i].label);
        gtk_box_append(GTK_BOX(content), icon);
        gtk_box_append(GTK_BOX(content), summary);
        gtk_button_set_child(GTK_BUTTON(row), content);
        g_object_set_data_full(G_OBJECT(row), "lc-popup-index", g_strdup_printf("%zu", i), g_free);
        gtk_widget_add_css_class(row, rows[i].kind && rows[i].kind[0] == 't' ? "task-row" : "event-row");
        if (rows[i].stale) gtk_widget_add_css_class(row, "stale");
        if (rows[i].incomplete) gtk_widget_add_css_class(row, "incomplete");
        g_signal_connect(row, "clicked", G_CALLBACK(row_clicked), view);
        gtk_list_box_append(GTK_LIST_BOX(view->agenda), row);
    }
    char footer[128] = "";
    if (undated_tasks > 0) g_snprintf(footer, sizeof footer, "%d undated task(s)", undated_tasks);
    if (overflow > 0) {
        size_t used=strlen(footer);
        g_snprintf(footer+used,sizeof footer-used,"%s%d more item(s)",used ? " · " : "",overflow);
    }
    gtk_label_set_text(GTK_LABEL(view->footer), footer);
}

void lc_popup_close(void *opaque) {
    struct popup_view *view = opaque;
    if (!view || view->closing) return;
    view->closing = 1;
    if (view->monitors_changed) {
        g_signal_handler_disconnect(view->monitors, view->monitors_changed);
        view->monitors_changed = 0;
    }
    g_clear_object(&view->monitors);
    /* Release every input surface before quitting. Strong references keep
     * GTK objects valid while destroy/unmap callbacks run. */
    if (view->dismiss_windows) {
        for (guint i = 0; i < view->dismiss_windows->len; ++i)
            gtk_window_destroy(GTK_WINDOW(g_ptr_array_index(view->dismiss_windows, i)));
        g_clear_pointer(&view->dismiss_windows, g_ptr_array_unref);
    }
    if (view->window) {
        gtk_window_destroy(GTK_WINDOW(view->window));
        g_clear_object(&view->window);
    }
    view->panel = NULL;
    if (view->application) g_application_quit(G_APPLICATION(view->application));
}

void lc_popup_set_detail(void *opaque,const char *label) {
    struct popup_view *view=opaque;
    if (view && view->detail) {
        gtk_label_set_text(GTK_LABEL(view->detail),label ? label : "");
        gtk_widget_set_visible(view->detail,label && *label);
    }
}
int lc_popup_local_zone(char *output,size_t capacity) {
    GTimeZone *zone=g_time_zone_new_local();
    if (!zone || !output || !capacity) {
        if (zone) g_time_zone_unref(zone);
        return 0;
    }
    const char *identifier=g_time_zone_get_identifier(zone);
    int ok=identifier && strlen(identifier)<capacity;
    if (ok) memcpy(output,identifier,strlen(identifier)+1);
    g_time_zone_unref(zone);
    return ok;
}
int lc_popup_id(char *output) {
    if (!output) return 0;
    char *uuid=g_uuid_string_random();
    if (!uuid) return 0;
    size_t n=0;
    for (const char *p=uuid; *p && n<32; ++p)
        if (*p!='-') output[n++]=*p;
    output[n]=0;
    g_free(uuid);
    return n==32;
}
