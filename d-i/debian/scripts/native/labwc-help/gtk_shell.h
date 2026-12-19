#ifndef LABWC_HELP_GTK_SHELL_H
#define LABWC_HELP_GTK_SHELL_H
#include <stdint.h>
typedef struct help_application HelpApplication;
typedef struct help_shell HelpShell;
/* Nim cstring callback ABI: strings are borrowed and strictly read-only. */
typedef void (*HelpEvent)(void *context, char *event, char *value);
typedef int (*HelpCommand)(void *context, int argc, char **argv);
typedef int (*HelpTick)(void *context);
HelpApplication *help_application_new(const char *id, HelpCommand command, HelpEvent event, void *context);
int help_application_register(HelpApplication *app);
int help_application_remote(HelpApplication *app);
int help_application_ready(HelpApplication *app);
int help_application_run(HelpApplication *app, int argc, char **argv);
void help_application_quit(HelpApplication *app);
void help_application_free(HelpApplication *app);
void help_action_add(HelpApplication *app, const char *name, const char *accel1, const char *accel2);
void help_action_enable(HelpApplication *app, const char *name, int enabled);
unsigned help_watch_fd(int fd, HelpTick tick, void *context);
unsigned help_idle(HelpTick tick, void *context);
unsigned help_timeout(unsigned ms, HelpTick tick, void *context);
unsigned help_signal(int signal, HelpTick tick, void *context);
void help_remove_source(unsigned id);
HelpShell *help_shell_new(HelpApplication *app);
void help_shell_free(HelpShell *shell);
void help_shell_present(HelpShell *shell);
void help_shell_status(HelpShell *shell, const char *title, const char *body, int loading);
void help_shell_page(HelpShell *shell, const char *title, const char *subtitle);
void help_shell_heading(HelpShell *shell, const char *title, const char *summary, int hero);
void help_shell_card(HelpShell *shell, const char *title, const char *summary, const char *icon, const char *event, const char *value);
void help_shell_line(HelpShell *shell, const char *text, const char *kind, const char *marker, int markup);
void help_shell_sidebar_clear(HelpShell *shell, const char *caption);
void help_shell_sidebar_row(HelpShell *shell, const char *title, const char *summary, const char *icon, const char *event, const char *value);
void help_shell_sidebar_select(HelpShell *shell, const char *event, const char *value);
void help_shell_focus_search(HelpShell *shell);
void help_shell_show_find(HelpShell *shell, int show, int restore_focus);
void help_shell_find_count(HelpShell *shell, const char *count);
void help_shell_clear_selection(HelpShell *shell);
void help_shell_select(HelpShell *shell, int line, int first, int last);
void help_shell_zoom(HelpShell *shell, int percent);
void help_shell_scheme(HelpShell *shell, const char *scheme);
void help_shell_icon(HelpShell *shell, const char *role, const char *name);
void help_shell_icons_commit(HelpShell *shell);
void help_shell_bookmark(HelpShell *shell, int marked);
void help_shell_toast(HelpShell *shell, const char *message);
void help_shell_copy(HelpShell *shell, const char *text);
int help_shell_copy_selection(HelpShell *shell);
double help_shell_scroll(HelpShell *shell);
void help_shell_restore_scroll(HelpShell *shell, double scroll);
void help_shell_cancel_scroll(HelpShell *shell);
int help_shell_scroll_pending(HelpShell *shell);
void help_shell_geometry(HelpShell *shell, int *width, int *height, int *maximized);
void help_shell_restore_geometry(HelpShell *shell, int width, int height, int maximized);
void help_shell_alert(HelpShell *shell, const char *title, const char *body,
                      const char *confirm, const char *event, const char *value);
void help_shell_preferences(HelpShell *shell, int size, int recents, const char *scheme);
#endif
