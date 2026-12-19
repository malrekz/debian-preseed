# Inert GTK4 Layer Shell change checklist

Use only for the affected existing owner. Substitute real checked source names; do not install, execute or render this template.

Role setup sequence (source pattern: calendar/popup_gtk.c or tomat_surface_gtk4.c; not a generator):
- [ ] Confirm supported GTK4 layer-shell, pick real monitor and correct owner-specific namespace before mapping.
- [ ] Set layer, anchor, keyboard and exclusive-zone policy; popup reserves no workspace.
- [ ] Register exact outside/key/output/close events for calendar; use separate deliberate Tomat lock/countdown policy.
- [ ] Pair references, callbacks, surfaces and subscription teardown on normal dismissal, cancellation, failure and compositor loss. No persistent input blocker or duplicate owner.
