# Inert Waybar change checklist

Use only for the affected existing owner. Substitute real checked source names; do not install, execute or render this template.

## Native menu leaf pair (illustrative, not a render input)

Copy the existing leaf from modules/pulseaudio.tmpl and gtk/audio-menu.xml.tmpl. Replace the ordinary example leaf name with an existing authorized action; preserve the real accelerator group and renderer placeholders already present in those files.

```text
GtkBuilder object id: example_action
module menu-actions key: example_action
action value: existing fixed installed dispatcher + authorized arguments
```

- [ ] Confirm native menu event and distinct secondary action in current module.
- [ ] Bind the exact ID and fixed allowlist; update geometry/theme field, firstboot, staging and policy only where affected.
- [ ] For an authorized custom popup instead, verify a single route, actual lifecycle marker/class, all dismissal paths, and no competing owner. Never copy a marker into a native menu.
- [ ] Author the relevant fixture; do not render or execute.
