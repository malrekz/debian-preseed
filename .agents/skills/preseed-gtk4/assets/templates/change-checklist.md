# Inert GTK4 change checklist

Use only for the affected existing owner. Substitute real checked source names; do not install, execute or render this template.

Use the existing header-declared GTK callback and async owner, not a new generic GUI framework.

```nim
# Pattern from calendar/gtk_client.nim: match the owning header.
type CloseCb = proc(data: pointer): cint {.cdecl.}
```

- [ ] Establish ordinary GTK4 window/SSD and content controls before mapping; no headerbar.
- [ ] Associate signal with exact owner, request generation and cancellation.
- [ ] Copy borrowed values before background work. On main-context completion, ignore stale reads, retain mutation receipt, update only changed widgets.
- [ ] Disconnect source/signal and release job/references/holds on close or error; adopt the existing build-input/fixture family.
