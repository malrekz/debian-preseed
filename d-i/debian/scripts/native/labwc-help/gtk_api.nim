## Header-backed ABI only. GObject casts, varargs and concrete GTK structures
## stay on the C side; callbacks are invoked on the captured GTK main context.
{.compile: "gtk_shell.c".}
{.compile: "help_resources.c".}
type
  HelpApplication* {.importc: "HelpApplication", header: "\"gtk_shell.h\"", incompleteStruct.} = object
  HelpShell* {.importc: "HelpShell", header: "\"gtk_shell.h\"", incompleteStruct.} = object
  HelpEvent* = proc(context: pointer; event, value: cstring) {.cdecl.}
  HelpCommand* = proc(context: pointer; argc: cint; argv: cstringArray): cint {.cdecl.}
  HelpTick* = proc(context: pointer): cint {.cdecl.}

{.push importc, cdecl, header: "\"gtk_shell.h\"".}
proc help_application_new*(id: cstring; command: HelpCommand; event: HelpEvent; context: pointer): ptr HelpApplication
proc help_application_register*(app: ptr HelpApplication): cint
proc help_application_remote*(app: ptr HelpApplication): cint
proc help_application_ready*(app: ptr HelpApplication): cint
proc help_application_run*(app: ptr HelpApplication; argc: cint; argv: cstringArray): cint
proc help_application_quit*(app: ptr HelpApplication)
proc help_application_free*(app: ptr HelpApplication)
proc help_action_add*(app: ptr HelpApplication; name, accel1, accel2: cstring)
proc help_action_enable*(app: ptr HelpApplication; name: cstring; enabled: cint)
proc help_watch_fd*(fd: cint; tick: HelpTick; context: pointer): cuint
proc help_idle*(tick: HelpTick; context: pointer): cuint
proc help_timeout*(ms: cuint; tick: HelpTick; context: pointer): cuint
proc help_signal*(signal: cint; tick: HelpTick; context: pointer): cuint
proc help_remove_source*(id: cuint)
proc help_shell_new*(app: ptr HelpApplication): ptr HelpShell
proc help_shell_free*(shell: ptr HelpShell)
proc help_shell_present*(shell: ptr HelpShell)
proc help_shell_status*(shell: ptr HelpShell; title, body: cstring; loading: cint)
proc help_shell_page*(shell: ptr HelpShell; title, subtitle: cstring)
proc help_shell_heading*(shell: ptr HelpShell; title, summary: cstring; hero: cint)
proc help_shell_card*(shell: ptr HelpShell; title, summary, icon, event, value: cstring)
proc help_shell_line*(shell: ptr HelpShell; text, kind, marker: cstring; markup: cint)
proc help_shell_sidebar_clear*(shell: ptr HelpShell; caption: cstring)
proc help_shell_sidebar_row*(shell: ptr HelpShell; title, summary, icon, event, value: cstring)
proc help_shell_sidebar_select*(shell: ptr HelpShell; event, value: cstring)
proc help_shell_focus_search*(shell: ptr HelpShell)
proc help_shell_show_find*(shell: ptr HelpShell; show, restoreFocus: cint)
proc help_shell_find_count*(shell: ptr HelpShell; count: cstring)
proc help_shell_clear_selection*(shell: ptr HelpShell)
proc help_shell_select*(shell: ptr HelpShell; line, first, last: cint)
proc help_shell_zoom*(shell: ptr HelpShell; percent: cint)
proc help_shell_scheme*(shell: ptr HelpShell; scheme: cstring)
proc help_shell_icon*(shell: ptr HelpShell; role, name: cstring)
proc help_shell_icons_commit*(shell: ptr HelpShell)
proc help_shell_bookmark*(shell: ptr HelpShell; marked: cint)
proc help_shell_toast*(shell: ptr HelpShell; message: cstring)
proc help_shell_copy*(shell: ptr HelpShell; text: cstring)
proc help_shell_copy_selection*(shell: ptr HelpShell): cint
proc help_shell_scroll*(shell: ptr HelpShell): cdouble
proc help_shell_restore_scroll*(shell: ptr HelpShell; scroll: cdouble)
proc help_shell_cancel_scroll*(shell: ptr HelpShell)
proc help_shell_scroll_pending*(shell: ptr HelpShell): cint
proc help_shell_geometry*(shell: ptr HelpShell; width, height, maximized: ptr cint)
proc help_shell_restore_geometry*(shell: ptr HelpShell; width, height, maximized: cint)
proc help_shell_alert*(shell: ptr HelpShell; title, body, confirm, event, value: cstring)
proc help_shell_preferences*(shell: ptr HelpShell; size, recents: cint; scheme: cstring)
{.pop.}
