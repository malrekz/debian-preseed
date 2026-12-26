/* Typed GTK4/libadwaita ABI and presentation only. All application state,
 * document admission, ranking, navigation and lifecycle decisions live in Nim.
 * No filesystem, process, network or worker-thread access is provided here. */
#include "gtk_shell.h"
#include <adwaita.h>
#include <glib-unix.h>
#include <string.h>
#include <unistd.h>

struct help_application {
    AdwApplication *application;
    HelpCommand command;
    HelpEvent event;
    void *context;
    gboolean startup_pending;
};
struct help_shell {
    HelpApplication *app;
    GtkWindow *window;
    GtkCssProvider *provider;
    AdwNavigationSplitView *split;
    AdwToastOverlay *toast;
    AdwWindowTitle *title;
    GtkSearchEntry *search, *find;
    GtkWidget *find_bar, *find_count, *list, *caption, *reader, *stack, *status;
    GtkWidget *spinner, *back, *forward, *home, *browse, *bookmark, *menu;
    GtkScrolledWindow *scroll;
    GPtrArray *lines;
    /* Borrowed images, cleared before their parent tree is removed. */
    GPtrArray *reader_icons, *sidebar_icons;
    GHashTable *icons;
    GtkIconTheme *icon_theme;
    gulong icon_signal;
    int zoom;
    gboolean marked;
    GtkWidget *match_widget; /* borrowed from lines until clear_reader */
    GWeakRef find_focus; /* never keep a replaced reader widget alive */
    guint restore_tick, restore_frames;
    double restore_value, restore_upper, restore_page;
};
static void emit(HelpShell *s, const char *event, const char *value) {
    s->app->event(s->app->context, (char *)event, (char *)(value ? value : ""));
}
static int command_cb(GApplication *application, GApplicationCommandLine *command, gpointer data) {
    (void)application;
    HelpApplication *app = data;
    int argc = 0;
    char **argv = g_application_command_line_get_arguments(command, &argc);
    int status = 2;
    if (argv && argc >= 1 && argc <= 3) {
        gboolean valid = TRUE;
        for (int i = 0; i < argc; ++i) {
            if (!argv[i] || strnlen(argv[i], 4097) > 4096 || !g_utf8_validate(argv[i], -1, NULL)) {
                valid = FALSE; break;
            }
        }
        if (valid) status = app->command(app->context, argc, argv);
    }
    g_strfreev(argv);
    return status;
}
static void activate_cb(GApplication *application, gpointer data) {
    (void)application;
    HelpApplication *app = data;
    app->event(app->context, "activate", "");
}
HelpApplication *help_application_new(const char *id, HelpCommand command, HelpEvent event, void *context) {
    /* main has established an unblocked default SIGALRM disposition.
     * One hard deadline spans construction, registration and the first
     * primary presentation (or the secondary's command-line handoff).
     * No startup step can extend it by resetting the alarm. */
    alarm(10);
    HelpApplication *app = g_new0(HelpApplication, 1);
    app->startup_pending = TRUE;
    app->application = adw_application_new(id, G_APPLICATION_HANDLES_COMMAND_LINE);
    app->command = command; app->event = event; app->context = context;
    g_set_application_name("Help");
    g_signal_connect(app->application, "command-line", G_CALLBACK(command_cb), app);
    g_signal_connect(app->application, "activate", G_CALLBACK(activate_cb), app);
    return app;
}
int help_application_register(HelpApplication *app) {
    GError *error = NULL;
    GApplication *application = G_APPLICATION(app->application);
    gboolean registered = g_application_register(application, NULL, &error);
    g_clear_error(&error);
    /* GApplication can otherwise fall back to a nonunique local process. */
    gboolean admitted = registered && g_application_get_dbus_connection(application) != NULL;
    if (!admitted) {
        alarm(0);
        app->startup_pending = FALSE;
    }
    return admitted;
}
int help_application_remote(HelpApplication *app) {
    return g_application_get_is_remote(G_APPLICATION(app->application));
}
int help_application_ready(HelpApplication *app) {
    /* Only the controller of the registered primary can retire the startup
     * deadline, after installing shutdown sources and presenting its shell.
     * A forwarding process never owns a shell or the primary's lifetime. */
    GApplication *application = G_APPLICATION(app->application);
    if (!g_application_get_is_registered(application) ||
        g_application_get_is_remote(application)) return 0;
    if (app->startup_pending) {
        alarm(0);
        app->startup_pending = FALSE;
    }
    return 1;
}
int help_application_run(HelpApplication *app, int argc, char **argv) {
    int status = g_application_run(G_APPLICATION(app->application), argc, argv);
    alarm(0);
    return status;
}
void help_application_quit(HelpApplication *app) { g_application_quit(G_APPLICATION(app->application)); }
void help_application_free(HelpApplication *app) {
    if (!app) return;
    alarm(0);
    g_object_unref(app->application);
    g_free(app);
}
static void action_cb(GSimpleAction *action, GVariant *parameter, gpointer data) {
    (void)parameter;
    HelpApplication *app = data;
    app->event(app->context, (char *)g_action_get_name(G_ACTION(action)), "");
}
void help_action_add(HelpApplication *app, const char *name, const char *accel1, const char *accel2) {
    GSimpleAction *action = g_simple_action_new(name, NULL);
    g_signal_connect(action, "activate", G_CALLBACK(action_cb), app);
    g_action_map_add_action(G_ACTION_MAP(app->application), G_ACTION(action));
    g_object_unref(action);
    if (accel1 && *accel1) {
        char *detailed = g_strdup_printf("app.%s", name);
        const char *accelerators[] = {accel1, accel2 && *accel2 ? accel2 : NULL, NULL};
        gtk_application_set_accels_for_action(GTK_APPLICATION(app->application), detailed, accelerators);
        g_free(detailed);
    }
}
void help_action_enable(HelpApplication *app, const char *name, int enabled) {
    GAction *action = g_action_map_lookup_action(G_ACTION_MAP(app->application), name);
    if (action) g_simple_action_set_enabled(G_SIMPLE_ACTION(action), enabled != 0);
}

typedef struct { HelpTick tick; void *context; } Source;
static gboolean tick_cb(gpointer data) {
    Source *source = data;
    return source->tick(source->context) != 0;
}
static gboolean fd_cb(gint fd, GIOCondition condition, gpointer data) {
    (void)fd; (void)condition;
    return tick_cb(data);
}
static unsigned attach(GSource *source, HelpTick tick, void *context, gboolean fd) {
    Source *data = g_new(Source, 1);
    data->tick = tick; data->context = context;
    g_source_set_callback(source, fd ? G_SOURCE_FUNC(fd_cb) : tick_cb, data, g_free);
    unsigned id = g_source_attach(source, g_main_context_default());
    g_source_unref(source);
    return id;
}
unsigned help_watch_fd(int fd, HelpTick tick, void *context) {
    return attach(g_unix_fd_source_new(fd, G_IO_IN | G_IO_ERR | G_IO_HUP), tick, context, TRUE);
}
unsigned help_idle(HelpTick tick, void *context) {
    return attach(g_idle_source_new(), tick, context, FALSE);
}
unsigned help_timeout(unsigned ms, HelpTick tick, void *context) {
    return attach(g_timeout_source_new(ms), tick, context, FALSE);
}
unsigned help_signal(int signal, HelpTick tick, void *context) {
    return attach(g_unix_signal_source_new(signal), tick, context, FALSE);
}
void help_remove_source(unsigned id) {
    if (!id) return;
    GSource *source = g_main_context_find_source_by_id(g_main_context_default(), id);
    if (source) g_source_destroy(source);
}

static GtkWidget *label(const char *text, const char *style) {
    GtkWidget *widget = gtk_label_new(text);
    gtk_label_set_xalign(GTK_LABEL(widget), 0);
    gtk_label_set_wrap(GTK_LABEL(widget), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(widget), PANGO_WRAP_WORD_CHAR);
    if (style) gtk_widget_add_css_class(widget, style);
    return widget;
}
static void margins(GtkWidget *widget, int size) {
    gtk_widget_set_margin_top(widget, size); gtk_widget_set_margin_bottom(widget, size);
    gtk_widget_set_margin_start(widget, size); gtk_widget_set_margin_end(widget, size);
}
static GtkWidget *action_button(const char *text, const char *action) {
    GtkWidget *button = gtk_button_new_with_label(text);
    gtk_actionable_set_action_name(GTK_ACTIONABLE(button), action);
    gtk_widget_set_tooltip_text(button, text);
    gtk_widget_add_css_class(button, "help-nav-btn");
    gtk_accessible_update_property(GTK_ACCESSIBLE(button), GTK_ACCESSIBLE_PROPERTY_LABEL, text, -1);
    return button;
}
static GtkWidget *navigation_row(const char *title, const char *subtitle) {
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_widget_add_css_class(row, "help-topbar");
    GtkWidget *heading = adw_window_title_new(title, subtitle);
    gtk_widget_set_hexpand(heading, TRUE);
    gtk_box_append(GTK_BOX(row), heading);
    return row;
}
/* Prefer theme-adaptive symbolic artwork so icons recolor cleanly on both
 * light and dark surfaces regardless of whether a dark icon theme is active. */
static const char *resolve_icon_name(GtkIconTheme *theme, const char *name,
                                     char *buf, size_t size) {
    if (!name || !*name) return NULL;
    size_t len = strlen(name);
    const char *suffix = "-symbolic";
    size_t suffix_len = strlen(suffix);
    if (len < suffix_len || strcmp(name + len - suffix_len, suffix) != 0) {
        if (len + suffix_len + 1 <= size) {
            memcpy(buf, name, len);
            memcpy(buf + len, suffix, suffix_len + 1);
            if (gtk_icon_theme_has_icon(theme, buf)) return buf;
        }
    }
    if (gtk_icon_theme_has_icon(theme, name)) return name;
    return NULL;
}
static GtkWidget *search_entry(const char *placeholder) {
    GtkWidget *entry = gtk_search_entry_new();
    gtk_search_entry_set_placeholder_text(GTK_SEARCH_ENTRY(entry), placeholder);
    gtk_widget_set_hexpand(entry, TRUE);
    gtk_search_entry_set_search_delay(GTK_SEARCH_ENTRY(entry), 0);
    return entry;
}
/* Reject oversized inputs with a bounded marker so the controller invalidates
 * the previous generation instead of retaining an actionable stale result. */
static void bounded_query(HelpShell *s, const char *event, const char *value) {
    if (strnlen(value, 4097) <= 4096) {
        emit(s, event, value);
        return;
    }
    char too_long[4098];
    memset(too_long, 'x', sizeof too_long - 1);
    too_long[sizeof too_long - 1] = '\0';
    emit(s, event, too_long);
}
static void query_changed(GtkEditable *entry, gpointer data) {
    bounded_query(data, "query", gtk_editable_get_text(entry));
}
static void query_enter(GtkSearchEntry *entry, gpointer data) {
    bounded_query(data, "query-enter", gtk_editable_get_text(GTK_EDITABLE(entry)));
}
static void query_stop(GtkSearchEntry *entry, gpointer data) {
    (void)data;
    /* The editable changed signal synchronously invalidates the search
     * generation in Nim, including any pending Enter activation. */
    gtk_editable_set_text(GTK_EDITABLE(entry), "");
}
static void find_changed(GtkEditable *entry, gpointer data) {
    bounded_query(data, "find-query", gtk_editable_get_text(entry));
}
static void find_enter(GtkSearchEntry *entry, gpointer data) {
    (void)entry; emit(data, "find-next", "");
}
static void find_stop(GtkSearchEntry *entry, gpointer data) {
    (void)entry; emit(data, "find-close", "");
}
static gboolean closing(GtkWindow *window, gpointer data) {
    (void)window; emit(data, "quit", ""); return TRUE;
}
static void set_binding(GtkWidget *widget, const char *event, const char *value) {
    g_object_set_data_full(G_OBJECT(widget), "help-event", g_strdup(event), g_free);
    g_object_set_data_full(G_OBJECT(widget), "help-value", g_strdup(value), g_free);
}
static void activate_binding(GtkWidget *widget, HelpShell *s) {
    const char *event = g_object_get_data(G_OBJECT(widget), "help-event");
    const char *value = g_object_get_data(G_OBJECT(widget), "help-value");
    if (event) emit(s, event, value);
}
static void button_binding(GtkButton *button, gpointer data) {
    activate_binding(GTK_WIDGET(button), data);
}
static void row_binding(GtkListBox *box, GtkListBoxRow *row, gpointer data) {
    (void)box; activate_binding(GTK_WIDGET(row), data);
}
static gboolean link_cb(GtkLabel *widget, const char *uri, gpointer data) {
    (void)widget; emit(data, "link", uri);
    return TRUE; /* Never invoke GTK's default external URI handler. */
}
static GtkWidget *bound_button(HelpShell *s, const char *title, const char *event, const char *value) {
    GtkWidget *button = gtk_button_new_with_label(title);
    set_binding(button, event, value);
    g_signal_connect(button, "clicked", G_CALLBACK(button_binding), s);
    return button;
}
static void update_icons(GtkIconTheme *theme, gpointer data);
static gboolean reader_input(GtkEventControllerLegacy *controller, GdkEvent *event, gpointer data) {
    (void)controller;
    switch (gdk_event_get_event_type(event)) {
    case GDK_SCROLL:
    case GDK_BUTTON_PRESS:
    case GDK_TOUCH_BEGIN:
    case GDK_KEY_PRESS:
        help_shell_cancel_scroll(data);
        break;
    default: break;
    }
    return FALSE;
}
extern void labwc_help_register_resource(void);
extern void labwc_help_unregister_resource(void);

HelpShell *help_shell_new(HelpApplication *app) {
    labwc_help_register_resource();
    HelpShell *s = g_new0(HelpShell, 1);
    s->app = app; s->zoom = 100;
    g_weak_ref_init(&s->find_focus, NULL);
    s->lines = g_ptr_array_new();
    s->reader_icons = g_ptr_array_new();
    s->sidebar_icons = g_ptr_array_new();
    s->icons = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    s->window = GTK_WINDOW(gtk_application_window_new(GTK_APPLICATION(app->application)));
    g_object_ref_sink(s->window);
    gtk_window_set_title(s->window, "Help");
    gtk_window_set_default_size(s->window, 1060, 760);
    gtk_widget_set_size_request(GTK_WIDGET(s->window), 320, 360);
    g_signal_connect(s->window, "close-request", G_CALLBACK(closing), s);
    s->provider = gtk_css_provider_new();
    gtk_css_provider_load_from_resource(s->provider, "/org/labwc/Help/help.css");
    GdkDisplay *display = gtk_widget_get_display(GTK_WIDGET(s->window));
    gtk_style_context_add_provider_for_display(display, GTK_STYLE_PROVIDER(s->provider),
                                                GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    s->icon_theme = gtk_icon_theme_get_for_display(display);
    s->toast = ADW_TOAST_OVERLAY(adw_toast_overlay_new());
    /* A regular GTK window negotiates the compositor's window frame.
     * Keep libadwaita responsive content inside it, not in an AdwWindow. */
    AdwBreakpointBin *responsive = ADW_BREAKPOINT_BIN(adw_breakpoint_bin_new());
    gtk_widget_set_size_request(GTK_WIDGET(responsive), 320, 360);
    gtk_window_set_child(s->window, GTK_WIDGET(responsive));
    adw_breakpoint_bin_set_child(responsive, GTK_WIDGET(s->toast));
    s->split = ADW_NAVIGATION_SPLIT_VIEW(adw_navigation_split_view_new());
    adw_navigation_split_view_set_min_sidebar_width(s->split, 240);
    adw_navigation_split_view_set_max_sidebar_width(s->split, 320);
    adw_navigation_split_view_set_sidebar_width_fraction(s->split, 0.30);
    adw_toast_overlay_set_child(s->toast, GTK_WIDGET(s->split));
    AdwBreakpoint *breakpoint = adw_breakpoint_new(adw_breakpoint_condition_parse("max-width: 720sp"));
    GValue collapse = G_VALUE_INIT;
    g_value_init(&collapse, G_TYPE_BOOLEAN); g_value_set_boolean(&collapse, TRUE);
    adw_breakpoint_add_setter(breakpoint, G_OBJECT(s->split), "collapsed", &collapse);
    g_value_unset(&collapse);
    adw_breakpoint_bin_add_breakpoint(responsive, breakpoint);

    AdwToolbarView *side = ADW_TOOLBAR_VIEW(adw_toolbar_view_new());
    adw_toolbar_view_add_top_bar(side, navigation_row("Help", "Offline Desktop Manual"));
    GtkWidget *nav = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_add_css_class(nav, "help-sidebar"); margins(nav, 8);
    s->search = GTK_SEARCH_ENTRY(search_entry("Search all guides…"));
    g_signal_connect(s->search, "changed", G_CALLBACK(query_changed), s);
    g_signal_connect(s->search, "activate", G_CALLBACK(query_enter), s);
    g_signal_connect(s->search, "stop-search", G_CALLBACK(query_stop), s);
    gtk_box_append(GTK_BOX(nav), GTK_WIDGET(s->search));
    s->caption = label("Library", "help-library-caption");
    gtk_box_append(GTK_BOX(nav), s->caption);
    s->list = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(s->list), GTK_SELECTION_SINGLE);
    gtk_list_box_set_activate_on_single_click(GTK_LIST_BOX(s->list), TRUE);
    gtk_widget_add_css_class(s->list, "navigation-sidebar");
    g_signal_connect(s->list, "row-activated", G_CALLBACK(row_binding), s);
    GtkWidget *nav_scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(nav_scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_widget_set_vexpand(nav_scroll, TRUE);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(nav_scroll), s->list);
    gtk_box_append(GTK_BOX(nav), nav_scroll);
    adw_toolbar_view_set_content(side, nav);
    adw_navigation_split_view_set_sidebar(s->split, adw_navigation_page_new(GTK_WIDGET(side), "Guides"));

    AdwToolbarView *content = ADW_TOOLBAR_VIEW(adw_toolbar_view_new());
    GtkWidget *bar = navigation_row("Help", "Reader");
    s->title = ADW_WINDOW_TITLE(gtk_widget_get_first_child(bar));
    s->browse = action_button("Guides", "app.search");
    s->back = action_button("Back", "app.back"); s->forward = action_button("Forward", "app.forward");
    s->home = action_button("Home", "app.home"); s->bookmark = action_button("Bookmark", "app.bookmark");
    gtk_accessible_update_state(GTK_ACCESSIBLE(s->bookmark), GTK_ACCESSIBLE_STATE_PRESSED,
                                GTK_ACCESSIBLE_TRISTATE_FALSE, -1);
    gtk_box_prepend(GTK_BOX(bar), s->home);
    gtk_box_prepend(GTK_BOX(bar), s->forward);
    gtk_box_prepend(GTK_BOX(bar), s->back);
    gtk_box_prepend(GTK_BOX(bar), s->browse);
    gtk_box_append(GTK_BOX(bar), s->bookmark);
    GMenu *menu = g_menu_new();
    const char *items[][2] = {{"Home","app.home"},{"Back","app.back"},{"Forward","app.forward"},
      {"Toggle Bookmark","app.bookmark"},{"Bookmarks","app.bookmarks"},{"Recent Guides","app.recents"},
      {"Find in Guide","app.find"},{"Copy Selected Text","app.copy"},{"Larger Text","app.zoom-in"},
      {"Smaller Text","app.zoom-out"},{"Reading Preferences","app.preferences"},
      {"Keyboard Shortcuts","app.shortcuts"},{"About Help","app.about"},{"Close Help","app.quit"}};
    for (unsigned i = 0; i < G_N_ELEMENTS(items); ++i) g_menu_append(menu, items[i][0], items[i][1]);
    s->menu = gtk_menu_button_new();
    gtk_menu_button_set_label(GTK_MENU_BUTTON(s->menu), "Menu");
    gtk_menu_button_set_menu_model(GTK_MENU_BUTTON(s->menu), G_MENU_MODEL(menu));
    gtk_widget_add_css_class(s->menu, "help-nav-btn");
    g_object_unref(menu);
    gtk_box_append(GTK_BOX(bar), s->menu);
    adw_toolbar_view_add_top_bar(content, bar);

    s->find_bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_widget_add_css_class(s->find_bar, "help-find-bar");
    s->find = GTK_SEARCH_ENTRY(search_entry("Find in this guide…"));
    g_signal_connect(s->find, "changed", G_CALLBACK(find_changed), s);
    g_signal_connect(s->find, "activate", G_CALLBACK(find_enter), s);
    g_signal_connect(s->find, "stop-search", G_CALLBACK(find_stop), s);
    gtk_box_append(GTK_BOX(s->find_bar), GTK_WIDGET(s->find));
    s->find_count = label("", "help-find-count");
    GtkWidget *find_controls = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_widget_set_hexpand(s->find_count, TRUE);
    gtk_box_append(GTK_BOX(find_controls), s->find_count);
    gtk_box_append(GTK_BOX(find_controls), bound_button(s, "Previous", "find-prev", ""));
    gtk_box_append(GTK_BOX(find_controls), bound_button(s, "Next", "find-next", ""));
    gtk_box_append(GTK_BOX(find_controls), bound_button(s, "Close", "find-close", ""));
    gtk_box_append(GTK_BOX(s->find_bar), find_controls);
    /* All hidden compact controls remain available through the action menu. */
    AdwBreakpoint *compact = adw_breakpoint_new(adw_breakpoint_condition_parse("max-width: 500sp"));
    GValue hidden = G_VALUE_INIT, vertical = G_VALUE_INIT;
    g_value_init(&hidden, G_TYPE_BOOLEAN); g_value_set_boolean(&hidden, FALSE);
    adw_breakpoint_add_setter(compact, G_OBJECT(s->home), "visible", &hidden);
    adw_breakpoint_add_setter(compact, G_OBJECT(s->back), "visible", &hidden);
    adw_breakpoint_add_setter(compact, G_OBJECT(s->forward), "visible", &hidden);
    adw_breakpoint_add_setter(compact, G_OBJECT(s->bookmark), "visible", &hidden);
    g_value_unset(&hidden);
    g_value_init(&vertical, GTK_TYPE_ORIENTATION);
    g_value_set_enum(&vertical, GTK_ORIENTATION_VERTICAL);
    adw_breakpoint_add_setter(compact, G_OBJECT(s->find_bar), "orientation", &vertical);
    g_value_unset(&vertical);
    adw_breakpoint_bin_add_breakpoint(responsive, compact);
    gtk_widget_set_visible(s->find_bar, FALSE);
    adw_toolbar_view_add_top_bar(content, s->find_bar);

    s->stack = gtk_stack_new();
    s->status = adw_status_page_new();
    s->spinner = gtk_spinner_new();
    adw_status_page_set_child(ADW_STATUS_PAGE(s->status), s->spinner);
    gtk_stack_add_named(GTK_STACK(s->stack), s->status, "status");
    s->scroll = GTK_SCROLLED_WINDOW(gtk_scrolled_window_new());
    gtk_scrolled_window_set_policy(s->scroll, GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    GtkEventController *input = gtk_event_controller_legacy_new();
    gtk_event_controller_set_propagation_phase(input, GTK_PHASE_CAPTURE);
    g_signal_connect(input, "event", G_CALLBACK(reader_input), s);
    gtk_widget_add_controller(GTK_WIDGET(s->scroll), input);
    s->reader = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
    gtk_widget_add_css_class(s->reader, "help-reader"); margins(s->reader, 24);
    GtkWidget *clamp = adw_clamp_new();
    adw_clamp_set_maximum_size(ADW_CLAMP(clamp), 850);
    adw_clamp_set_tightening_threshold(ADW_CLAMP(clamp), 600);
    adw_clamp_set_child(ADW_CLAMP(clamp), s->reader);
    gtk_scrolled_window_set_child(s->scroll, clamp);
    gtk_stack_add_named(GTK_STACK(s->stack), GTK_WIDGET(s->scroll), "reader");
    adw_toolbar_view_set_content(content, s->stack);
    adw_navigation_split_view_set_content(s->split, adw_navigation_page_new(GTK_WIDGET(content), "Reader"));
    s->icon_signal = g_signal_connect(s->icon_theme, "changed", G_CALLBACK(update_icons), s);
    update_icons(s->icon_theme, s);
    help_shell_status(s, "Loading offline guides…", "Preparing the local library.", TRUE);
    return s;
}
void help_shell_free(HelpShell *s) {
    if (!s) return;
    help_shell_cancel_scroll(s);
    help_shell_clear_selection(s);
    g_weak_ref_clear(&s->find_focus);
    g_signal_handler_disconnect(s->icon_theme, s->icon_signal);
    gtk_style_context_remove_provider_for_display(gtk_widget_get_display(GTK_WIDGET(s->window)),
                                                  GTK_STYLE_PROVIDER(s->provider));
    gtk_window_destroy(s->window);
    g_object_unref(s->window); g_object_unref(s->provider);
    g_ptr_array_unref(s->lines);
    g_ptr_array_unref(s->reader_icons); g_ptr_array_unref(s->sidebar_icons);
    g_hash_table_unref(s->icons); g_free(s);
    labwc_help_unregister_resource();
}
void help_shell_present(HelpShell *s) { gtk_window_present(s->window); }
static void clear_reader(HelpShell *s) {
    help_shell_cancel_scroll(s);
    help_shell_clear_selection(s);
    g_ptr_array_set_size(s->lines, 0);
    g_ptr_array_set_size(s->reader_icons, 0);
    GtkWidget *child;
    while ((child = gtk_widget_get_first_child(s->reader))) gtk_box_remove(GTK_BOX(s->reader), child);
}
void help_shell_status(HelpShell *s, const char *title, const char *body, int loading) {
    clear_reader(s);
    adw_window_title_set_title(s->title, "Help");
    adw_window_title_set_subtitle(s->title, title);
    gtk_widget_set_visible(s->find_bar, FALSE);
    adw_status_page_set_title(ADW_STATUS_PAGE(s->status), title);
    adw_status_page_set_description(ADW_STATUS_PAGE(s->status), body);
    gtk_widget_set_visible(s->spinner, loading != 0);
    if (loading) gtk_spinner_start(GTK_SPINNER(s->spinner)); else gtk_spinner_stop(GTK_SPINNER(s->spinner));
    gtk_stack_set_visible_child_name(GTK_STACK(s->stack), "status");
    adw_navigation_split_view_set_show_content(s->split, TRUE);
}
void help_shell_page(HelpShell *s, const char *title, const char *subtitle) {
    clear_reader(s);
    gtk_spinner_stop(GTK_SPINNER(s->spinner));
    gtk_widget_set_visible(s->spinner, FALSE);
    adw_window_title_set_title(s->title, title);
    adw_window_title_set_subtitle(s->title, subtitle);
    gtk_stack_set_visible_child_name(GTK_STACK(s->stack), "reader");
    adw_navigation_split_view_set_show_content(s->split, TRUE);
    help_shell_restore_scroll(s, 0);
}
void help_shell_heading(HelpShell *s, const char *title, const char *summary, int hero) {
    if (hero) {
        GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
        gtk_widget_add_css_class(box, "help-hero");
        GtkWidget *heading = label(title, "title-1");
        gtk_widget_add_css_class(heading, "help-hero-title");
        gtk_box_append(GTK_BOX(box), heading);
        if (*summary) gtk_box_append(GTK_BOX(box), label(summary, "help-hero-subtitle"));
        gtk_box_append(GTK_BOX(s->reader), box);
        return;
    }
    if (*summary) {
        GtkWidget *meta = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
        gtk_widget_add_css_class(meta, "help-meta-bar");
        GtkWidget *cat = label(title, "help-meta-category");
        gtk_widget_set_hexpand(cat, TRUE);
        gtk_box_append(GTK_BOX(meta), cat);
        gtk_box_append(GTK_BOX(meta), label(summary, "help-meta-updated"));
        gtk_box_append(GTK_BOX(s->reader), meta);
        return;
    }
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_widget_add_css_class(box, "help-section");
    GtkWidget *heading = label(title, "title-3");
    gtk_widget_add_css_class(heading, "help-section-title");
    gtk_box_append(GTK_BOX(box), heading);
    gtk_box_append(GTK_BOX(s->reader), box);
}
static void decorative_icon(HelpShell *s, GtkWidget *image) {
    const char *name = g_object_get_data(G_OBJECT(image), "help-icon-name");
    char candidate[160];
    const char *resolved = resolve_icon_name(s->icon_theme, name, candidate, sizeof candidate);
    gboolean available = resolved != NULL;
    if (available) gtk_image_set_from_icon_name(GTK_IMAGE(image), resolved);
    else gtk_image_clear(GTK_IMAGE(image));
    gtk_widget_set_visible(image, available);
    GtkWidget *badge = g_object_get_data(G_OBJECT(image), "help-icon-badge");
    if (badge) gtk_widget_set_visible(badge, available);
}
static GtkWidget *card_content(HelpShell *s, const char *title, const char *summary,
                               const char *icon, gboolean sidebar) {
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, sidebar ? 10 : 14);
    if (icon && *icon) {
        GtkWidget *badge = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
        gtk_widget_add_css_class(badge, "help-icon-badge");
        gtk_widget_add_css_class(badge, sidebar ? "help-sidebar-icon-badge" : "help-card-icon-badge");
        gtk_widget_set_halign(badge, GTK_ALIGN_CENTER);
        gtk_widget_set_valign(badge, sidebar ? GTK_ALIGN_CENTER : GTK_ALIGN_START);
        GtkWidget *image = gtk_image_new();
        g_object_set_data_full(G_OBJECT(image), "help-icon-name", g_strdup(icon), g_free);
        g_object_set_data(G_OBJECT(image), "help-icon-badge", badge);
        gtk_image_set_pixel_size(GTK_IMAGE(image), sidebar ? 16 : 22);
        gtk_widget_set_halign(image, GTK_ALIGN_CENTER);
        gtk_widget_set_valign(image, GTK_ALIGN_CENTER);
        gtk_widget_set_hexpand(image, TRUE);
        gtk_widget_set_vexpand(image, TRUE);
        gtk_accessible_update_state(GTK_ACCESSIBLE(image), GTK_ACCESSIBLE_STATE_HIDDEN, TRUE, -1);
        gtk_box_append(GTK_BOX(badge), image);
        gtk_box_append(GTK_BOX(row), badge);
        g_ptr_array_add(sidebar ? s->sidebar_icons : s->reader_icons, image);
        decorative_icon(s, image);
    }
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, sidebar ? 2 : 4);
    gtk_widget_set_hexpand(box, TRUE);
    gtk_widget_set_valign(box, GTK_ALIGN_CENTER);
    gtk_box_append(GTK_BOX(box), label(title, sidebar ? "help-row-title" : "help-card-title"));
    if (*summary) gtk_box_append(GTK_BOX(box), label(summary, sidebar ? "help-row-summary" : "help-card-summary"));
    gtk_box_append(GTK_BOX(row), box);
    return row;
}
void help_shell_card(HelpShell *s, const char *title, const char *summary, const char *icon,
                     const char *event, const char *value) {
    GtkWidget *button = gtk_button_new();
    set_binding(button, event, value);
    g_signal_connect(button, "clicked", G_CALLBACK(button_binding), s);
    gtk_button_set_child(GTK_BUTTON(button), card_content(s, title, summary, icon, FALSE));
    gtk_accessible_update_property(GTK_ACCESSIBLE(button), GTK_ACCESSIBLE_PROPERTY_LABEL, title,
                                   GTK_ACCESSIBLE_PROPERTY_DESCRIPTION, summary, -1);
    gtk_widget_add_css_class(button, "help-card");
    gtk_box_append(GTK_BOX(s->reader), button);
}
static void scale_widget(GtkWidget *widget, int percent) {
    double scale = percent / 100.0;
    if (GTK_IS_LABEL(widget)) {
        PangoAttrList *old = gtk_label_get_attributes(GTK_LABEL(widget));
        PangoAttrList *attrs = old ? pango_attr_list_copy(old) : pango_attr_list_new();
        pango_attr_list_change(attrs, pango_attr_scale_new(scale));
        gtk_label_set_attributes(GTK_LABEL(widget), attrs);
        pango_attr_list_unref(attrs);
    } else if (GTK_IS_TEXT_VIEW(widget)) {
        GtkTextBuffer *buffer = gtk_text_view_get_buffer(GTK_TEXT_VIEW(widget));
        GtkTextTag *tag = gtk_text_tag_table_lookup(gtk_text_buffer_get_tag_table(buffer), "help-scale");
        if (!tag) tag = gtk_text_buffer_create_tag(buffer, "help-scale", "scale", scale, NULL);
        else g_object_set(tag, "scale", scale, NULL);
        GtkTextIter first, last;
        gtk_text_buffer_get_bounds(buffer, &first, &last);
        gtk_text_buffer_apply_tag(buffer, tag, &first, &last);
    }
}
void help_shell_line(HelpShell *s, const char *text, const char *kind, const char *marker, int markup) {
    GtkWidget *widget;
    if (!strcmp(kind, "code")) {
        GtkWidget *frame = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
        gtk_widget_add_css_class(frame, "help-code");
        GtkWidget *top = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
        gtk_widget_add_css_class(top, "help-code-header");
        GtkWidget *caption = label("Command / Configuration", "help-code-caption");
        gtk_widget_set_hexpand(caption, TRUE);
        gtk_widget_set_valign(caption, GTK_ALIGN_CENTER);
        gtk_box_append(GTK_BOX(top), caption);
        GtkWidget *copy_btn = bound_button(s, "Copy", "copy-code", text);
        gtk_widget_add_css_class(copy_btn, "help-copy-btn");
        gtk_box_append(GTK_BOX(top), copy_btn);
        gtk_box_append(GTK_BOX(frame), top);
        widget = gtk_text_view_new();
        gtk_text_view_set_editable(GTK_TEXT_VIEW(widget), FALSE);
        gtk_text_view_set_monospace(GTK_TEXT_VIEW(widget), TRUE);
        gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(widget), GTK_WRAP_WORD_CHAR);
        gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(widget)), text, -1);
        gtk_widget_add_css_class(widget, "help-code-text");
        gtk_box_append(GTK_BOX(frame), widget);
        gtk_box_append(GTK_BOX(s->reader), frame);
    } else {
        widget = label("", NULL);
        if (markup) gtk_label_set_markup(GTK_LABEL(widget), text);
        else gtk_label_set_text(GTK_LABEL(widget), text);
        gtk_label_set_selectable(GTK_LABEL(widget), TRUE);
        g_signal_connect(widget, "activate-link", G_CALLBACK(link_cb), s);
        if (!strcmp(kind, "heading2")) {
            gtk_widget_add_css_class(widget, "title-2");
            gtk_widget_add_css_class(widget, "help-h2");
        }
        if (!strcmp(kind, "heading3")) {
            gtk_widget_add_css_class(widget, "title-3");
            gtk_widget_add_css_class(widget, "help-h3");
        }
        if (!strcmp(kind, "warning")) gtk_widget_add_css_class(widget, "help-warning");
        if (*marker) {
            GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
            GtkWidget *bullet = label(marker, "help-bullet");
            gtk_widget_set_valign(bullet, GTK_ALIGN_START);
            gtk_box_append(GTK_BOX(row), bullet);
            gtk_widget_set_hexpand(widget, TRUE);
            gtk_box_append(GTK_BOX(row), widget);
            gtk_box_append(GTK_BOX(s->reader), row);
        } else gtk_box_append(GTK_BOX(s->reader), widget);
    }
    g_ptr_array_add(s->lines, widget); /* Borrowed until clear_reader. */
    scale_widget(widget, s->zoom);
}
void help_shell_sidebar_clear(HelpShell *s, const char *caption) {
    g_ptr_array_set_size(s->sidebar_icons, 0);
    GtkWidget *row;
    while ((row = gtk_widget_get_first_child(s->list))) gtk_list_box_remove(GTK_LIST_BOX(s->list), row);
    gtk_label_set_text(GTK_LABEL(s->caption), caption);
}
void help_shell_sidebar_row(HelpShell *s, const char *title, const char *summary, const char *icon,
                            const char *event, const char *value) {
    GtkWidget *row = gtk_list_box_row_new();
    if (!g_strcmp0(event, "topic")) gtk_widget_add_css_class(row, "help-sidebar-topic");
    else if (!g_strcmp0(event, "category")) gtk_widget_add_css_class(row, "help-sidebar-category");
    else if (!g_strcmp0(event, "search-result")) gtk_widget_add_css_class(row, "help-sidebar-result");
    else gtk_widget_add_css_class(row, "help-sidebar-nav");
    GtkWidget *box = card_content(s, title, summary, icon, TRUE);
    margins(box, 8);
    gtk_list_box_row_set_child(GTK_LIST_BOX_ROW(row), box);
    set_binding(row, event, value);
    gtk_accessible_update_property(GTK_ACCESSIBLE(row), GTK_ACCESSIBLE_PROPERTY_LABEL, title,
                                   GTK_ACCESSIBLE_PROPERTY_DESCRIPTION, summary, -1);
    gtk_list_box_append(GTK_LIST_BOX(s->list), row);
}
void help_shell_sidebar_select(HelpShell *s, const char *event, const char *value) {
    for (GtkWidget *row = gtk_widget_get_first_child(s->list); row; row = gtk_widget_get_next_sibling(row)) {
        const char *kind = g_object_get_data(G_OBJECT(row), "help-event");
        const char *id = g_object_get_data(G_OBJECT(row), "help-value");
        if (!g_strcmp0(kind, event) && !g_strcmp0(id, value)) {
            if (gtk_list_box_get_selected_row(GTK_LIST_BOX(s->list)) != GTK_LIST_BOX_ROW(row))
                gtk_list_box_select_row(GTK_LIST_BOX(s->list), GTK_LIST_BOX_ROW(row));
            return;
        }
    }
    gtk_list_box_unselect_all(GTK_LIST_BOX(s->list));
}
void help_shell_focus_search(HelpShell *s) {
    adw_navigation_split_view_set_show_content(s->split, FALSE);
    gtk_widget_grab_focus(GTK_WIDGET(s->search));
}
void help_shell_show_find(HelpShell *s, int show, int restore_focus) {
    GtkWidget *focus = gtk_window_get_focus(s->window);
    gboolean was_visible = gtk_widget_get_visible(s->find_bar);
    if (show) {
        if (!was_visible)
            g_weak_ref_set(&s->find_focus, focus ? G_OBJECT(focus) : NULL);
        gtk_widget_set_visible(s->find_bar, TRUE);
        gtk_widget_grab_focus(GTK_WIDGET(s->find));
        return;
    }
    gboolean return_focus = restore_focus && was_visible &&
        (!focus || gtk_widget_is_ancestor(focus, s->find_bar));
    GtkWidget *previous = g_weak_ref_get(&s->find_focus);
    g_weak_ref_set(&s->find_focus, NULL);
    gtk_widget_set_visible(s->find_bar, FALSE);
    gtk_editable_set_text(GTK_EDITABLE(s->find), "");
    if (return_focus) {
        gboolean restored = previous &&
            gtk_widget_is_ancestor(previous, GTK_WIDGET(s->window)) &&
            gtk_widget_get_mapped(previous) && gtk_widget_is_sensitive(previous) &&
            gtk_widget_grab_focus(previous);
        for (guint i = 0; !restored && i < s->lines->len; ++i) {
            GtkWidget *line = g_ptr_array_index(s->lines, i);
            if (gtk_widget_get_mapped(line)) restored = gtk_widget_grab_focus(line);
        }
        if (!restored) gtk_widget_grab_focus(s->browse);
    }
    g_clear_object(&previous);
}
void help_shell_find_count(HelpShell *s, const char *count) { gtk_label_set_text(GTK_LABEL(s->find_count), count); }
/* Find decoration is independent of GtkLabel/TextBuffer user selection:
 * the match stays visible while focus remains in GtkSearchEntry. Only the
 * previous matching widget is changed, not the complete reader tree. */
void help_shell_clear_selection(HelpShell *s) {
    GtkWidget *widget = s->match_widget;
    s->match_widget = NULL;
    if (!widget) return;
    if (GTK_IS_LABEL(widget)) {
        PangoAttrList *attrs = pango_attr_list_new();
        pango_attr_list_insert(attrs, pango_attr_scale_new(s->zoom / 100.0));
        gtk_label_set_attributes(GTK_LABEL(widget), attrs);
        pango_attr_list_unref(attrs);
    } else if (GTK_IS_TEXT_VIEW(widget)) {
        GtkTextBuffer *buffer = gtk_text_view_get_buffer(GTK_TEXT_VIEW(widget));
        GtkTextTag *tag = gtk_text_tag_table_lookup(gtk_text_buffer_get_tag_table(buffer), "help-match");
        if (tag) {
            GtkTextIter first, last;
            gtk_text_buffer_get_bounds(buffer, &first, &last);
            gtk_text_buffer_remove_tag(buffer, tag, &first, &last);
        }
    }
}
static void range_attribute(PangoAttrList *attrs, PangoAttribute *attr, guint first, guint last) {
    attr->start_index = first;
    attr->end_index = last;
    pango_attr_list_insert(attrs, attr);
}
static guint16 color_component(float value) {
    return (guint16)(CLAMP(value, 0.0f, 1.0f) * 65535.0f);
}
void help_shell_select(HelpShell *s, int line, int first, int last) {
    if (line < 0 || (unsigned)line >= s->lines->len || first < 0 || last <= first) return;
    GtkWidget *widget = g_ptr_array_index(s->lines, (unsigned)line);
    help_shell_cancel_scroll(s);
    help_shell_clear_selection(s);
    /* Use libadwaita's supported system-accent API, not deprecated GTK
     * style-context queries. High contrast keeps the native text colors and
     * uses the double underline alone. No temporary color allocation. */
    GdkRGBA bg = {0}, fg = {1, 1, 1, 1};
    AdwStyleManager *style = adw_style_manager_get_for_display(gtk_widget_get_display(widget));
    gboolean colors = !adw_style_manager_get_high_contrast(style);
    if (colors)
        adw_accent_color_to_rgba(adw_style_manager_get_accent_color(style), &bg);
    graphene_point_t point = {0, 0};
    double height = 0;
    if (GTK_IS_LABEL(widget)) {
        GtkLabel *label = GTK_LABEL(widget);
        const char *text = gtk_label_get_text(label);
        if (last > g_utf8_strlen(text, -1)) return;
        guint a = (guint)(g_utf8_offset_to_pointer(text, first) - text);
        guint b = (guint)(g_utf8_offset_to_pointer(text, last) - text);
        PangoAttrList *attrs = pango_attr_list_new();
        pango_attr_list_insert(attrs, pango_attr_scale_new(s->zoom / 100.0));
        range_attribute(attrs, pango_attr_underline_new(PANGO_UNDERLINE_DOUBLE), a, b);
        if (colors) {
            range_attribute(attrs, pango_attr_background_new(color_component(bg.red),
                            color_component(bg.green), color_component(bg.blue)), a, b);
            range_attribute(attrs, pango_attr_foreground_new(color_component(fg.red),
                            color_component(fg.green), color_component(fg.blue)), a, b);
        }
        gtk_label_set_attributes(label, attrs);
        pango_attr_list_unref(attrs);
        int x, y;
        PangoRectangle position;
        gtk_label_get_layout_offsets(label, &x, &y);
        pango_layout_index_to_pos(gtk_label_get_layout(label), (int)a, &position);
        point.x = x + position.x / (float)PANGO_SCALE;
        point.y = y + position.y / (float)PANGO_SCALE;
        height = position.height / (double)PANGO_SCALE;
    } else if (GTK_IS_TEXT_VIEW(widget)) {
        GtkTextView *view = GTK_TEXT_VIEW(widget);
        GtkTextBuffer *buffer = gtk_text_view_get_buffer(view);
        if (last > gtk_text_buffer_get_char_count(buffer)) return;
        GtkTextTag *tag = gtk_text_tag_table_lookup(gtk_text_buffer_get_tag_table(buffer), "help-match");
        if (!tag) tag = gtk_text_buffer_create_tag(buffer, "help-match",
                                                   "underline", PANGO_UNDERLINE_DOUBLE, NULL);
        if (colors) g_object_set(tag, "background-rgba", &bg, "foreground-rgba", &fg, NULL);
        else g_object_set(tag, "background-set", FALSE, "foreground-set", FALSE, NULL);
        GtkTextIter a,b;
        gtk_text_buffer_get_iter_at_offset(buffer, &a, first);
        gtk_text_buffer_get_iter_at_offset(buffer, &b, last);
        gtk_text_buffer_apply_tag(buffer, tag, &a, &b);
        GdkRectangle position;
        int x, y;
        gtk_text_view_get_iter_location(view, &a, &position);
        gtk_text_view_buffer_to_window_coords(view, GTK_TEXT_WINDOW_WIDGET,
                                               position.x, position.y, &x, &y);
        point.x = x; point.y = y; height = position.height;
    } else return;
    s->match_widget = widget;
    /* Use the actual matching line, not the entire potentially tall block.
     * A scrolled window may have inserted a viewport around the clamp. */
    GtkWidget *child = gtk_scrolled_window_get_child(s->scroll);
    if (GTK_IS_VIEWPORT(child)) child = gtk_viewport_get_child(GTK_VIEWPORT(child));
    graphene_point_t target;
    if (child && gtk_widget_compute_point(widget, child, &point, &target)) {
        GtkAdjustment *adj = gtk_scrolled_window_get_vadjustment(s->scroll);
        gtk_adjustment_clamp_page(adj, MAX(0, target.y - 12),
                                  target.y + MAX(1, height) + 12);
    }
}
void help_shell_zoom(HelpShell *s, int percent) {
    int next = CLAMP(percent, 80, 180);
    if (next == s->zoom) return;
    s->zoom = next;
    for (unsigned i = 0; i < s->lines->len; ++i) scale_widget(g_ptr_array_index(s->lines, i), s->zoom);
}
void help_shell_scheme(HelpShell *s, const char *scheme) {
    (void)s;
    AdwColorScheme mode = ADW_COLOR_SCHEME_DEFAULT;
    if (!strcmp(scheme, "light")) mode = ADW_COLOR_SCHEME_FORCE_LIGHT;
    if (!strcmp(scheme, "dark")) mode = ADW_COLOR_SCHEME_FORCE_DARK;
    adw_style_manager_set_color_scheme(adw_style_manager_get_default(), mode);
}
static void icon_button(HelpShell *s, GtkWidget *widget, const char *role, const char *fallback) {
    const char *name = g_hash_table_lookup(s->icons, role);
    char candidate[160];
    const char *resolved = resolve_icon_name(s->icon_theme, name, candidate, sizeof candidate);
    gboolean available = resolved != NULL;
    if (GTK_IS_MENU_BUTTON(widget)) {
        if (available) gtk_menu_button_set_icon_name(GTK_MENU_BUTTON(widget), resolved);
        else gtk_menu_button_set_label(GTK_MENU_BUTTON(widget), fallback);
    } else {
        if (available) gtk_button_set_icon_name(GTK_BUTTON(widget), resolved);
        else gtk_button_set_label(GTK_BUTTON(widget), fallback);
    }
    gtk_widget_set_tooltip_text(widget, fallback);
    gtk_accessible_update_property(GTK_ACCESSIBLE(widget), GTK_ACCESSIBLE_PROPERTY_LABEL, fallback, -1);
}
static void update_icons(GtkIconTheme *theme, gpointer data) {
    (void)theme;
    HelpShell *s = data;
    icon_button(s, s->browse, "search", "Guides"); icon_button(s, s->back, "back", "Back");
    icon_button(s, s->forward, "forward", "Forward"); icon_button(s, s->home, "home", "Home");
    icon_button(s, s->bookmark, s->marked ? "bookmark" : "bookmark-empty",
                s->marked ? "Remove Bookmark" : "Bookmark");
    icon_button(s, s->menu, "menu", "Help Menu");
    for (guint i = 0; i < s->reader_icons->len; ++i)
        decorative_icon(s, g_ptr_array_index(s->reader_icons, i));
    for (guint i = 0; i < s->sidebar_icons->len; ++i)
        decorative_icon(s, g_ptr_array_index(s->sidebar_icons, i));
}
void help_shell_icon(HelpShell *s, const char *role, const char *name) {
    g_hash_table_replace(s->icons, g_strdup(role), g_strdup(name));
}
void help_shell_icons_commit(HelpShell *s) { update_icons(s->icon_theme, s); }
void help_shell_bookmark(HelpShell *s, int marked) {
    gboolean next = marked != 0;
    if (next == s->marked) return;
    s->marked = next;
    if (next) gtk_widget_add_css_class(s->bookmark, "help-bookmarked");
    else gtk_widget_remove_css_class(s->bookmark, "help-bookmarked");
    gtk_accessible_update_state(GTK_ACCESSIBLE(s->bookmark), GTK_ACCESSIBLE_STATE_PRESSED,
                                next ? GTK_ACCESSIBLE_TRISTATE_TRUE : GTK_ACCESSIBLE_TRISTATE_FALSE, -1);
    icon_button(s, s->bookmark, next ? "bookmark" : "bookmark-empty",
                next ? "Remove Bookmark" : "Bookmark");
}
void help_shell_toast(HelpShell *s, const char *message) { adw_toast_overlay_add_toast(s->toast, adw_toast_new(message)); }
void help_shell_copy(HelpShell *s, const char *text) {
    gdk_clipboard_set_text(gtk_widget_get_clipboard(GTK_WIDGET(s->window)), text);
}
static int copy_reader_widget(HelpShell *s, GtkWidget *focus) {
    if (GTK_IS_LABEL(focus)) {
        int first, last;
        if (!gtk_label_get_selection_bounds(GTK_LABEL(focus), &first, &last)) return 0;
        const char *text = gtk_label_get_text(GTK_LABEL(focus));
        if (first < 0 || last <= first || last > g_utf8_strlen(text, -1)) return 0;
        const char *a = g_utf8_offset_to_pointer(text, first);
        const char *b = g_utf8_offset_to_pointer(text, last);
        char *copy = g_strndup(a, b - a); help_shell_copy(s, copy); g_free(copy); return 1;
    }
    if (GTK_IS_TEXT_VIEW(focus)) {
        GtkTextBuffer *buffer = gtk_text_view_get_buffer(GTK_TEXT_VIEW(focus));
        GtkTextIter a,b;
        if (!gtk_text_buffer_get_selection_bounds(buffer, &a, &b)) return 0;
        char *copy = gtk_text_buffer_get_text(buffer, &a, &b, TRUE);
        help_shell_copy(s, copy); g_free(copy); return 1;
    }
    return 0;
}
int help_shell_copy_selection(HelpShell *s) {
    GtkWidget *focus = gtk_window_get_focus(s->window);
    if (focus && g_ptr_array_find(s->lines, focus, NULL) && copy_reader_widget(s, focus)) return 1;
    /* The menu may hold focus after the user selected reader text. Never
     * copy a search entry or another non-reader widget. */
    for (unsigned i = 0; i < s->lines->len; ++i) {
        GtkWidget *widget = g_ptr_array_index(s->lines, i);
        if (widget != focus && copy_reader_widget(s, widget)) return 1;
    }
    return 0;
}
double help_shell_scroll(HelpShell *s) { return gtk_adjustment_get_value(gtk_scrolled_window_get_vadjustment(s->scroll)); }
void help_shell_cancel_scroll(HelpShell *s) {
    if (s && s->restore_tick) {
        gtk_widget_remove_tick_callback(GTK_WIDGET(s->scroll), s->restore_tick);
        s->restore_tick = 0;
    }
}
int help_shell_scroll_pending(HelpShell *s) { return s->restore_tick != 0; }
static gboolean restore_frame(GtkWidget *widget, GdkFrameClock *clock, gpointer data) {
    (void)widget; (void)clock;
    HelpShell *s = data;
    GtkAdjustment *adj = gtk_scrolled_window_get_vadjustment(s->scroll);
    double upper = gtk_adjustment_get_upper(adj), page = gtk_adjustment_get_page_size(adj);
    gboolean stable = s->restore_frames && upper == s->restore_upper && page == s->restore_page && page > 0;
    s->restore_upper = upper; s->restore_page = page;
    if (++s->restore_frames < 4 && !stable) return G_SOURCE_CONTINUE;
    s->restore_tick = 0;
    gtk_adjustment_set_value(adj, s->restore_value);
    return G_SOURCE_REMOVE;
}
void help_shell_restore_scroll(HelpShell *s, double scroll) {
    help_shell_cancel_scroll(s);
    GtkAdjustment *adj = gtk_scrolled_window_get_vadjustment(s->scroll);
    if (scroll <= 0) { gtk_adjustment_set_value(adj, 0); return; }
    /* Wait for stable adjustment geometry after incremental widget creation,
     * at most four mapped frames. No wall-clock polling and no stale
     * restore after user interaction, navigation or teardown. */
    s->restore_value = scroll;
    s->restore_frames = 0;
    s->restore_tick = gtk_widget_add_tick_callback(GTK_WIDGET(s->scroll), restore_frame, s, NULL);
}
void help_shell_geometry(HelpShell *s, int *width, int *height, int *maximized) {
    *width = gtk_widget_get_width(GTK_WIDGET(s->window)); *height = gtk_widget_get_height(GTK_WIDGET(s->window));
    *maximized = gtk_window_is_maximized(s->window);
}
void help_shell_restore_geometry(HelpShell *s, int width, int height, int maximized) {
    gtk_window_set_default_size(s->window, width, height);
    if (maximized) gtk_window_maximize(s->window);
}
static GtkWindow *modal_window(HelpShell *s, const char *title, int width, int height) {
    GtkWindow *window = GTK_WINDOW(gtk_window_new());
    gtk_window_set_title(window, title);
    gtk_window_set_application(window, GTK_APPLICATION(s->app->application));
    gtk_window_set_transient_for(window, s->window);
    gtk_window_set_modal(window, TRUE);
    gtk_window_set_destroy_with_parent(window, TRUE);
    gtk_window_set_default_size(window, width, height);
    return window;
}
static void alert_confirm(GtkButton *button, gpointer data) {
    /* Copy the binding before destroying its owning modal widget. */
    char *event = g_strdup(g_object_get_data(G_OBJECT(button), "help-event"));
    char *value = g_strdup(g_object_get_data(G_OBJECT(button), "help-value"));
    GtkRoot *root = gtk_widget_get_root(GTK_WIDGET(button));
    if (GTK_IS_WINDOW(root)) gtk_window_destroy(GTK_WINDOW(root));
    if (event) emit(data, event, value);
    g_free(event); g_free(value);
}
void help_shell_alert(HelpShell *s, const char *title, const char *body,
                      const char *confirm, const char *event, const char *value) {
    GtkWindow *window = modal_window(s, title, 440, -1);
    GtkWidget *content = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    margins(content, 18);
    gtk_box_append(GTK_BOX(content), label(body, NULL));
    GtkWidget *actions = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_halign(actions, GTK_ALIGN_END);
    GtkWidget *close = gtk_button_new_with_label(*confirm ? "Cancel" : "Close");
    g_signal_connect_swapped(close, "clicked", G_CALLBACK(gtk_window_destroy), window);
    gtk_box_append(GTK_BOX(actions), close);
    if (*confirm) {
        GtkWidget *accept = gtk_button_new_with_label(confirm);
        gtk_widget_add_css_class(accept, "suggested-action");
        set_binding(accept, event, value);
        g_signal_connect(accept, "clicked", G_CALLBACK(alert_confirm), s);
        gtk_box_append(GTK_BOX(actions), accept);
    }
    gtk_box_append(GTK_BOX(content), actions);
    gtk_window_set_child(window, content);
    gtk_window_set_default_widget(window, close);
    gtk_window_present(window);
}
static void spin_changed(GObject *row, GParamSpec *pspec, gpointer data) {
    (void)pspec;
    HelpShell *s = data;
    const char *event = g_object_get_data(row, "help-event");
    char value[24];
    g_snprintf(value, sizeof value, "%d", (int)adw_spin_row_get_value(ADW_SPIN_ROW(row)));
    emit(s, event, value);
}
static void scheme_changed(GObject *row, GParamSpec *pspec, gpointer data) {
    (void)pspec;
    const char *values[] = {"system", "light", "dark"};
    guint index = adw_combo_row_get_selected(ADW_COMBO_ROW(row));
    if (index < G_N_ELEMENTS(values)) emit(data, "appearance", values[index]);
}
void help_shell_preferences(HelpShell *s, int size, int recents, const char *scheme) {
    GtkWindow *window = modal_window(s, "Reading Preferences", 560, 480);
    AdwPreferencesPage *page = ADW_PREFERENCES_PAGE(adw_preferences_page_new());
    adw_preferences_page_set_title(page, "Reading Preferences");
    AdwPreferencesGroup *reading = ADW_PREFERENCES_GROUP(adw_preferences_group_new());
    adw_preferences_group_set_title(reading, "Reading");
    AdwSpinRow *scale = ADW_SPIN_ROW(adw_spin_row_new_with_range(80, 180, 10));
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(scale), "Text size (%)");
    adw_spin_row_set_value(scale, size);
    g_object_set_data(G_OBJECT(scale), "help-event", "text-size");
    g_signal_connect(scale, "notify::value", G_CALLBACK(spin_changed), s);
    adw_preferences_group_add(reading, GTK_WIDGET(scale));
    AdwComboRow *color = ADW_COMBO_ROW(adw_combo_row_new());
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(color), "Appearance");
    const char *names[] = {"System", "Light", "Dark", NULL};
    GtkStringList *model = gtk_string_list_new(names);
    adw_combo_row_set_model(color, G_LIST_MODEL(model)); g_object_unref(model);
    adw_combo_row_set_selected(color, !strcmp(scheme,"light") ? 1 : !strcmp(scheme,"dark") ? 2 : 0);
    g_signal_connect(color, "notify::selected", G_CALLBACK(scheme_changed), s);
    adw_preferences_group_add(reading, GTK_WIDGET(color));
    adw_preferences_page_add(page, reading);
    AdwPreferencesGroup *privacy = ADW_PREFERENCES_GROUP(adw_preferences_group_new());
    adw_preferences_group_set_title(privacy, "History and privacy");
    adw_preferences_group_set_description(privacy, "A recent limit of 0 hides the recent list; last topic and reading history are still saved.");
    AdwSpinRow *limit = ADW_SPIN_ROW(adw_spin_row_new_with_range(0, 50, 1));
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(limit), "Recent Guides");
    adw_spin_row_set_value(limit, recents);
    g_object_set_data(G_OBJECT(limit), "help-event", "recent-limit");
    g_signal_connect(limit, "notify::value", G_CALLBACK(spin_changed), s);
    adw_preferences_group_add(privacy, GTK_WIDGET(limit));
    AdwActionRow *clear = ADW_ACTION_ROW(adw_action_row_new());
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(clear), "Clear reading history");
    adw_action_row_set_subtitle(clear, "Keep bookmarks and reading preferences");
    GtkWidget *button = bound_button(s, "Clear", "clear-request", "");
    gtk_widget_set_valign(button, GTK_ALIGN_CENTER);
    adw_action_row_add_suffix(clear, button);
    adw_preferences_group_add(privacy, GTK_WIDGET(clear));
    adw_preferences_page_add(page, privacy);
    GtkWidget *content = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_vexpand(GTK_WIDGET(page), TRUE);
    gtk_box_append(GTK_BOX(content), GTK_WIDGET(page));
    GtkWidget *close = gtk_button_new_with_label("Close");
    gtk_widget_set_halign(close, GTK_ALIGN_END);
    margins(close, 12);
    g_signal_connect_swapped(close, "clicked", G_CALLBACK(gtk_window_destroy), window);
    gtk_box_append(GTK_BOX(content), close);
    gtk_window_set_child(window, content);
    gtk_window_present(window);
}
