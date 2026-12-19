# Labwc source contracts

## Source owners

- Configuration: `d-i/debian/hooks/target/etc/skel-desktop/.config/labwc/{rc.xml.tmpl,menu.xml.tmpl,autostart,shutdown,environment.tmpl}`; profile overrides under `d-i/debian/hosts/profiles/`. Follow `d-i/debian/scripts/desktop/components/{user-session.sh,core-renderers.sh.tmpl,desktop-config.sh,target-assets.sh}`.
- Session: `d-i/debian/scripts/native/labwc-session-supervisor.nim` and target `.config/systemd/user/{labwc-compositor.service,labwc-session.target,labwc-output-watch.service}`. Keep environment ownership, readiness and reverse logout dependencies. Healthy session waits indefinitely; retry only bounded startup/repair actions.
- Output: `d-i/debian/scripts/native/{labwc-output-engine,labwc-output-monitor,output-wayland,output-transaction,output-topology,output-state,output-workspace}.nim`. Check `d-i/debian/scripts/common/modules/target-publication.sh` for the live compiled output path; required native build fails closed rather than falling back to an interpreted script.
- Inventory compares actual outputs and state, not just serials. On loss/reconnect, re-establish observation and snapshot; uncertain transaction requires fresh connection. Keep current-output predicate read-only. Crystal-Dock starts after output READY; avoid waiting for a dependent start job before sending READY.

## Closure

Trace a changed `rc.xml` action to the exact command, profile and unit. Reconcile renderer, native publication, AppArmor `labwc-session`, and matching fixture sources under `d-i/debian/tests/` (`output_native_fixture.py`, `*output*`, `*multimonitor*`, `*session_followup*`, `*session_reliability*`). Cover duplicate observation, burst, disconnect, uncertain submission, DPMS restoration and cancellation.
