# btop input-framing candidate (not deployed)

> Source reference only. Follow root AGENTS.md; read only the affected section. Optional scoped non-executing syntax/lint/format checks are allowed. Operating procedures, tests, full validation, builds, generation and runtime acceptance are user/operator-only.

The existing btop package remains the runtime owner. In upstream v1.3.2 and
the reviewed current upstream input implementation, the TTY read batch is
treated as a single input value. A split ESC prefix can consequently become
Escape, and multiple SGR mouse reports can be combined. Escape and m open the
main menu. This is a credible cause of the reported wheel/menu symptom, not
yet proof from an installed-system capture.

The candidate is an independent bounded stream decoder for the existing
input owner. It adds no process, PTY proxy, input hook, or permission.
It preserves each complete SGR report, keyboard CSI/SS3 and UTF-8 code point.
The queue applies backpressure instead of evicting input. Malformed or
overlong control sequences, unsupported OSC/DCS and bracketed paste are
discarded as units. A real Escape is admitted after a short monotonic grace
period; there is no way to distinguish a lone Escape from a suffix delayed
beyond that grace without changing the terminal protocol.

## Integration required in the package

- Review the exact Debian source package for each supported suite, including
  Debian patches, not an arbitrary current upstream checkout.
- Give the existing input owner one InputFrames instance. Under its current
  polling lock, return one buffered frame at a time; make the existing
  get/dispatch path consume it exactly once.
- For pselect, preserve the existing signal mask and caller deadline. Use
  the earlier of that deadline and escape_deadline(). Check descriptor
  readiness before expire(); feed at most room() bytes and never read when
  the queue is full. A complete report is immediately available; only a
  standalone Escape waits. Keep partial state across EAGAIN/EINTR.
- Do not spin on EOF or a persistent read error. Clear parser state on
  terminal close, input-owner reset, and after changing terminal mode.
- Keep the existing btop key mapping and coordinate-based mouse dispatch.
  Do not disable mouse support to hide the failure.

No vendor package is built, replaced, diverted or installed by these files.
The repository's no-vendor-source-build rule remains in effect. The
standalone regression fixture must be run in the approved isolated guest;
the actual package integration and Foot/Kitty PTY replay are separate
acceptance requirements. Verify normal Escape, menu shortcuts, mouse click
and release, fast wheel bursts, every byte boundary, delayed fragments,
shutdown and resize under load.
