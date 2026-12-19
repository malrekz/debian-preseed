# Private HTTPS ingress for desktop Podman applications

> Source/operating reference only; read the affected section. Follow root AGENTS.md. Optional scoped non-executing syntax/lint/format checks are allowed; operating procedures, tests, full validation, builds, generation and runtime acceptance are user/operator-only.

## Scope and invariants

The desktop runs one shared rootless engine as the locked devops account.
Browser connections already traverse an application-veth namespace and a
local 3proxy CONNECT tunnel. Preserve both, the source anti-spoof checks,
existing DNS/Stubby policy, AppArmor enforcement, the Chromium sandbox and
all current web-port rules. No rootful engine, host-network container,
public listener, external ACME account, paid CA, DNS provider or proxy
service. Do not expose the Podman API over TCP, reverse-proxy the Unix
socket, mount it into Caddy, or treat a browser network lease as user
authentication. The service is not a multi-tenant security boundary.

## Design

1. Install the Debian Caddy package from the selected suite without a third
   party repository. Use a project-owned systemd unit under the dedicated
   caddy account; disable the vendor's default HTTP listener. The service
   binds only 127.0.0.2:443. Keep private CA state in a separate protected
   persistent service directory, not in the devops-owned Podman image or
   volume store. Caddy has no Podman socket or shared pool access. Disable
   public ACME, HTTP redirects/listeners and HTTP/3; TCP HTTP/1.1 and HTTP/2
   match the existing browser CONNECT policy. Caddy's internal CA renews
   certificates for exact names, not on-demand wildcard names.
2. Reserve the managed veth DNS address's TCP 443 as private ingress.
   dnsmasq owns home.arpa for this isolated DNS path, never forwards that
   private zone to Stubby, and resolves names to the existing virtual
   address. Reject unauthorized app leases before DNAT. Add a dedicated
   lease set for Chromium and Vivaldi (not Tor, privacy browsers or Podman).
   DNAT the exact virtual endpoint to 127.0.0.2:443; accept only the tracked
   authorized source/interface and matching original destination. Protect
   the private listener even against the existing broader host web-port
   rule. Preserve the base firewall's already allowed TCP 443 and its
   earlier broker source guard; no global forwarding or LAN exception.
   Keep the virtual address unreachable from physical/LAN interfaces.
3. Enroll the generated public CA certificate after explicit local identity
   verification. Store the fingerprint and fail closed on unexpected CA
   replacement. Import only the public root; never export private keys.
   Use system trust for native clients and the desktop user's actual NSS
   Shared DB for Chromium/Vivaldi. Chromium M146+ prefers
   ~/.local/share/pki/nssdb unless ~/.pki/nssdb already exists. Audit
   both browser AppArmor/profile mounts and run trust enrollment as the
   desktop account, not root against user-owned databases. Do not weaken
   SSLErrorOverrideAllowed or use --ignore-certificate-errors. Avoid
   restarting running browsers automatically; apply on a reviewed startup
   or enrollment boundary. A private CA is a trust authority; preserve its
   key, require explicit rotation, backup and removal procedures.
4. Use a bounded root-owned JSON registry. Each explicit single-label
   home.arpa name may point only to a reserved loopback backend port
   (18000–18999; SearXNG's existing 8888 is a compatibility exception).
   No wildcard host, arbitrary URL, dynamic upstream, engine labels as
   authority, or external network destination. A registered backend must
   be an explicitly reviewed Podman publication bound to 127.0.0.1; do
   not publish raw management APIs. Validate configuration as caddy,
   then reload through a private Unix admin socket. No change to active
   configuration when a candidate fails validation. Preserve active
   configuration on failed reload. Root-only route publication, no
   unauthenticated registration API.
5. Native Caddy reverse_proxy handles secure WebSocket upgrades and SSE.
   Keep the normal request streaming and connection reuse behavior, and
   bound dial and handshake/response-header timeouts. Do not rewrite
   Upgrade or Connection globally, buffer arbitrary large bodies, or
   retry non-idempotent requests. Preserve Host, regenerate trusted
   forwarding information and reject explicit foreign browser Origin.
   Backends still own authentication, CSRF, secure cookies and WebSocket
   authorization. Do not inject a global CSP, permissive CORS or
   TLS-verification bypass. Version-check optional stream-close delay
   because Debian Trixie's Caddy 2.6.2 does not support the modern
   stream_close_delay Caddyfile directive; plan reconnects for that version.
6. SearXNG is an explicit backend (current companion deployment with
   --ui publishes 127.0.0.1:8888). Set its external base URL to
   https://search.home.arpa and preserve the keyless engine policy.
   Reserve podman.home.arpa but leave it disabled until an authenticated
   management UI with verified support for the locked shared rootless
   engine is selected and tested. Existing native GTK Podman menu remains
   the management interface in the interim. A socket-bearing management
   component would have full devops authority and must be explicitly
   isolated, authenticated and reviewed; never expose it merely because
   an arbitrary service listens on a port. Future apps publish a
   loopback-only reserved port and receive an administrator-approved route.
7. For GitLab MCP, prefer verified TLS if crossing this gateway; retain
   the existing separately reviewed same-engine search bridge until the
   companion repository is migrated. Container trust must receive only
   the public CA and an explicit private network route. Never turn off
   verification or rely on host loopback inside a container.

## Phasing and acceptance

- Phase 1: bounded route renderer, default disabled names, isolated native
  Caddy unit, static contract tests. These assets alone do not enable a
  listener or install a package.
- Phase 2a: source ingress set and exact DNAT/deny paths in the existing
  lease transaction. The virtual address remains reserved even when Caddy
  is absent; dnsmasq keeps home.arpa local in every desktop role.
- Phase 2b: medium/full desktop package selection on both suites, pre-pkgsel
  vendor-service masks, late staging of the Caddy unit and AppArmor policy,
  and the modern NSS shared DB persistent sandbox paths. Browser CA trust
  enrollment remains a separate explicit administrative step. Native
  package, policy and boot acceptance remain required.
- Phase 3: companion SearXNG external URL and authenticated management
  backend, operator route registration/rollback and future application
  examples. No automatic privileged deployment from a browser.
- Phase 4: isolated target installation with immutable package versions;
  verify DNS A/AAAA/NXDOMAIN behavior and no public DNS leakage, exact
  authorized lease and deny paths, boot ordering, collision behavior,
  Caddy config adaptation/validation, certificate identity, renewal,
  negative trust tests, actual Vivaldi and Chromium TLS navigation,
  WSS echo and long-lived reconnect, SearXNG searches and application
  authentication/CSRF. Test wrong SNI/Host, unknown host, malicious
  forwarding headers, direct backend port, Podman API/admin socket and
  unauthorized app/LAN access. Check restart, reload failure, CA
  persistence, disk/CPU usage and WebSocket behavior across reload.
  Check all shared DNS, proxy, AppArmor, firewall and installer consumers.
- User acceptance: regenerate both suites with the existing pure make build command.
  The user runs source and native checks under the approved isolation boundary;
  agents never execute these procedures.

References: Caddy automatic HTTPS, reverse_proxy and global options docs;
Chromium Linux certificate management documentation; Debian suite-specific
Caddy package metadata. Implementation source is not proof of deployment.

## Local CA enrollment and recovery

The gateway creates its local CA in its private state directory. The initial
sites return 503 until explicitly registered. No public trust changes occur
during package installation or Caddy startup. On the actual installed
desktop, after checking the service and its protected state from a trusted
local console:

    sudo home-arpa-trust fingerprint
    sudo home-arpa-trust pin FULL_SHA256_FROM_THE_TRUSTED_CONSOLE

Use the fingerprint as a deliberate identity confirmation, not one obtained
from an untrusted browser or remote page. Add `--system` to the pin command
only if native system clients must trust the private CA. Then close Chromium
and Vivaldi normally and, as the primary desktop account (without sudo), run:

    home-arpa-trust browser

Reopen the browsers. Both legacy and current NSS locations are supported;
an existing modern store is not shadowed by a newly created legacy store.
The helper preserves other certificates and refuses a nickname collision.
A CA trusted via NSS or the system store is a general trust anchor, not a
DNS-name-constrained root. Protect its key as a signing authority; use the
browser-only enrollment when broader trust is unnecessary. The runtime
checks the root identity before startup/reload once enrolled. Missing or
different CA state is an error, never automatic re-enrollment.

To remove trust, run `home-arpa-trust remove-browser` as the desktop user
and `sudo home-arpa-trust remove-system` if system trust was enrolled.
The identity pin remains. For planned rotation, stop the gateway, export
the old public identity, remove old trust from every enrolled client,
back up the protected CA directory offline, and explicitly review a new
identity before replacing the pin. Do not delete the old state to repair a
routine startup error. The service never copies or publishes CA keys.

## Register SearXNG and future applications

Deploy the companion SearXNG on the same managed engine, as the existing
desktop DevOps operator. For its optional browser listener:

    bash prepare.sh deploy --ui

Then explicitly register the running, reviewed container with the host
administrator's route manager:

    bash prepare.sh ca-info
    sudo home-arpa-route register search.home.arpa --container searxng-podman --port 8888 \
      --ca-file "$HOME/.config/searxng-podman/tls/ca/cert.pem" \
      --ca-sha256 REVIEWED_CA_SHA256

Use the actual reviewed lowercase SHA-256 fingerprint from the SearXNG
operator's CA record. The registration probes the TLS health endpoint
with the supplied CA and the DNS identity `searxng`, then stores only the
public certificate in a root-owned fingerprint-addressed file. Caddy
uses the same CA and name for its HTTPS upstream at 127.0.0.1:8888;
it never trusts the system store or skips certificate verification for
this upstream. The browser-facing Caddy CA remains independent.
An old integer search route returns 503 until re-registered. Neither
SearXNG nor GitLab MCP is deployed by Debian preseed. Leaf renewal under
the same CA needs no gateway re-enrollment; a new CA requires explicit
review and registration. Retained old public CA files permit rollback.

The route manager confirms the exact managed engine Unix socket, running
state, and a single TCP port binding on 127.0.0.1. It refuses wildcard,
LAN, UDP, duplicated, stopped-container and raw management registrations.
It updates only the root-owned route registry and reloads the running
gateway. If the candidate is rejected, the previous registry and live
configuration are restored; if reconciliation fails, state is reported
uncertain. No implicit container or Caddy start is performed.

For an additional reviewed application, publish a free port in 18000-18999
using the existing managed Podman client, e.g. `-p 127.0.0.1:18001:8080/tcp`.
Then use:

    sudo home-arpa-route register notes.home.arpa --container notes --port 18001
    sudo home-arpa-route list
    sudo home-arpa-route remove notes.home.arpa

A port registration is an operator-owned durable mapping, not a proof of
the identity of all future workloads using that port. Remove the route
before releasing or reassigning the published port. Trusted DevOps group
members can control the rootless engine, including its loopback
publications; this is not multi-tenant isolation. Backends remain
responsible for their authentication and secure cookies. No Podman socket
is mounted into Caddy and no background container scans are necessary.

## Authenticated Podman lifecycle console

The reserved management hostname is implemented as a separate Debian-packaged
Gunicorn WSGI service, with a permission-controlled Unix socket shared only
with Caddy. It is disabled by default. It runs as the existing devops UID,
not root, and its own AppArmor/systemd policy is distinct from Caddy. The
service has engine authority, so treat it as a privileged DevOps component.
Caddy still cannot access the engine socket or pool. No raw API is proxied.

From a trusted local administrator terminal:

    sudo home-arpa-route enable-podman

Choose a strong unique password at the prompt. Only a salted scrypt hash
and random CSRF key are stored in a root-owned 0600 credential file; systemd
loads it into the service. Visit https://podman.home.arpa and authenticate as
admin. The responsive console provides container state, health, published ports, a
single-container resource snapshot, and read-only local image, named volume
and network inventories. Search, state filters and pagination run on bounded
server-side snapshots. Start, stop, restart, pause and resume require an
individual, state-bound confirmation. A shared runtime lock and short-lived
one-time receipts prevent overlapping or replayed lifecycle requests from
the web console. The confirmation is consumed before dispatch; an uncertain
API outcome must be reconciled against actual engine state, never retried
automatically. CLI operations can still race with a web confirmation.

The UI deliberately does not expose exec, environment, logs, arbitrary API
requests, image pulls, deletion, volume mounts or unrestricted deployment.
Continue using the existing managed Podman CLI/GTK menu for those operations.
Resource statistics are optional engine-reported values, not synthetic zeros
or a background monitoring service. No external scripts, fonts or CSS are
loaded. The single static stylesheet is authorized by its exact CSP hash.
Authentication keeps at most one short-lived keyed success digest per worker
and bounds failed checks; HTTP Basic credentials are retained by the browser,
so close its authenticated session or rotate the password to revoke access.

Authentication is enforced by the backend on every request; exact Origin,
short-lived CSRF tokens, input bounds, escaped HTML, restrictive CSP, and
fixed API paths protect the web surface. This is a private single-operator
console, not an Internet-facing or multi-tenant management service.

    sudo home-arpa-route disable-podman
    sudo home-arpa-route rotate-podman-password
    sudo home-arpa-route enable-podman

Disablement reconciles route removal before stopping the service. Enabling
validates the private backend socket, engine socket and durable systemd
enablement before publishing the route. If a new registration fails, the
previous backend selection is restored where possible; an existing working
registration is not silently stopped. For explicit recovery after a failed
or interrupted reload, inspect the service and run:

    sudo home-arpa-route reconcile

This reloads the durable registry without rewriting identical bytes or
starting optional services. Rotation requires the route and backend to be
disabled. No password is
passed in arguments, environment variables, Caddy config or logs. Native
credential loading, Gunicorn, Podman v1.40 compatibility and negative auth/
CSRF tests remain acceptance gates.

## Explicit installed-target acceptance

The staged `home-arpa-accept` is an explicit installed-target test, run
only after the administrator has pinned the CA. By default it is read-only,
does not alter routes, services, certificates or containers, and does not
contact an external DNS resolver. Only the separately selected disposable
lifecycle mode performs mutations. The default probe uses no credentials.
It validates pinned TLS identity, the
SearXNG health endpoint (or intentional 503), the management authentication
challenge (or intentional 503), mismatched SNI/Host and foreign Origin
rejection, and an unregistered TLS hostname. Run:

    home-arpa-accept

For explicit native validation on the approved disposable installed target,
run the following as its local administrator (never on the development host):

    sudo home-arpa-accept --native --require-search --podman-readonly

The native mode compiles both installed AppArmor profiles with the target's
native parser, without loading policy or using its cache. It verifies the
running Caddy invocation's successful native pre-start preparation, the
actual enforced AppArmor domain of Caddy and (when registered) the management
service, and managed Podman prerequisites. It does not start, stop, reload or
repair a service. Capture the printed kernel boot ID, then after a controlled
cold boot of the disposable target repeat with the recorded public CA
fingerprints and previous boot identity:

    sudo home-arpa-accept --native --require-search --podman-readonly \
      --previous-boot-id PREVIOUS_BOOT_ID \
      --expect-gateway-ca-sha256 PREVIOUS_GATEWAY_CA_SHA256 \
      --expect-search-ca-sha256 PREVIOUS_SEARCH_CA_SHA256

The previous boot ID must differ and the CA fingerprints must match.
A changed ID alone is not recovery evidence: the subsequent TLS, authenticated
inventory, browser and companion deployment probes must also pass.

For the coordinated companion deployment, require the SearXNG route:

    home-arpa-accept --require-search

This mode rejects an unconfigured or legacy route rather than accepting a 503.
When SearXNG is registered, the probe independently verifies the enrolled CA,
service hostname and direct HTTPS health at 127.0.0.1:8888 before testing
the Caddy-facing route with the separate browser CA. It does not submit a
public search query or deploy/restart either companion application.

To additionally verify the authenticated console on an installed target:

    home-arpa-accept --podman-readonly

The optional probe prompts for the administrator password only at a trusted
local terminal and uses pinned TLS. It verifies all four inventory views,
HTML/CSP consistency, no-store behavior and invalid-filter/foreign-origin/
invalid-confirmation rejection. It never submits a valid lifecycle request,
logs the password or prints raw engine output. Real start/stop/restart and
pause/resume acceptance requires the explicitly deployed disposable echo
workload described below. As the non-root DevOps operator, after recording its
full immutable ID, run:

    home-arpa-accept --require-search --podman-readonly --podman-lifecycle-fixture FULL_CONTAINER_ID

This is the only mutating mode of the acceptance utility. It refuses root,
non-fixture IDs, altered configuration or an incorrect port/route. It
performs pause, resume, stop, start and restart using the actual authenticated
UI confirmation flow, independently verifies engine state (including changed
start time), verifies origin/CSRF/replay rejection against that fixture and
checks WSS before and after. On an uncertain operation it stops the test
without retry or broad cleanup; inspect only the disposable container.
Do not run it against a real workload or concurrently with other lifecycle
operations. Remove the registered echo route before removing that fixture.

For WSS, use the reviewed `tools/home_arpa_echo_fixture.py` from the
Debian preseed checkout as a disposable **operator-deployed** workload
on the isolated installed target. It is not part of installer deployment.
Choose a reviewed, locally available immutable Python image ID (not a
mutable tag), and verify the managed engine's delegated cgroup parent.
For example, from that checkout as the trusted desktop DevOps operator:

    fixture_image=REVIEWED_LOCAL_IMAGE_ID
    parent=$(systemctl show -p ControlGroup --value podman-devops.service)
    podman run -d --name home-arpa-accept-echo \
      --label org.debian-preseed.home-arpa-accept=disposable-v1 \
      --user 65532:65532 --userns=keep-id:uid=65532,gid=65532 \
      --cap-drop=ALL --security-opt=no-new-privileges --read-only --init \
      --read-only-tmpfs=false --pids-limit=32 --memory=128m --cpus=1 \
      --cgroups=enabled --cgroup-parent "$parent" --restart=unless-stopped \
      --pull=never --timeout=7200 --publish=127.0.0.1:18099:8080/tcp \
      --env HOME_ARPA_ACCEPT_FIXTURE=disposable-v1 --entrypoint python3 \
      "$fixture_image" -I -B -c "$(cat tools/home_arpa_echo_fixture.py)"

Use the exact new container ID recorded by the engine; never reuse an existing
name or unrelated container. No host paths or engine sockets are mounted.
Verify the actual loopback binding and register it using the administrator:

    sudo home-arpa-route register echo.home.arpa --container home-arpa-accept-echo --port 18099

The browser page at https://echo.home.arpa/ performs three independent WSS
echoes with clean close, random per-connection test messages and bounded
deadlines. Open it separately in the normal managed Chromium and Vivaldi
launchers after enrolling the gateway CA. Record the browser version,
displayed PASS/FAIL and certificate identity. With the actual main browser
process IDs from that disposable desktop session, verify the kernel-side
lease independently (repeat separately if the browsers are not both open):

    sudo home-arpa-accept --native --require-search --echo \
      --browser-process chromium:CHROMIUM_MAIN_PID \
      --browser-process vivaldi:VIVALDI_MAIN_PID

This verifies the actual enforcing browser process, non-host network
namespace, exact veth peer and live HTTPS authorization sets without
changing routes or firewall rules. A browser page result and this
kernel-side result are both required. Do not use a raw vendor binary,
development debugging override, certificate exception, proxy bypass or
disabled sandbox. Also visit search.home.arpa
and podman.home.arpa in each browser; verify the search page and the
authenticated console, not only the echo fixture.

The fixture publishes only `127.0.0.1:18099` with TCP. The fixture
must accept a standard RFC 6455 handshake at `/`, negotiate no extensions
or subprotocols, and return a single complete text frame with the exact
payload. Register `echo.home.arpa` with the actual container name and port,
then run `home-arpa-accept --echo`. Remove the route before removing the
fixture. The probe verifies the actual TLS upgrade, masked client text
frame, exact server echo, and sends a normal close frame. It never uses an
arbitrary production WebSocket endpoint.

The host-side WSS probe by itself deliberately does not prove access through
the browser namespace. Require the browser page and kernel-side lease
checks above for both Chromium and Vivaldi, using the existing DNS/CONNECT
path.
Verify unregistered names resolve only locally (the private DNS zone uses
a wildcard address, not per-route NXDOMAIN), but cannot obtain valid TLS
or reach any backend. From disallowed namespaces and LAN interfaces,
verify the virtual ingress and direct private backend ports are unreachable.
Verify a missing/replaced CA, foreign-origin POST and CSRF rejection,
failed reload rollback, cold boot, service recovery, certificate renewal
and repeated WSS reconnects. Record measured CPU/memory and latency in the
fixture rather than assuming improvement from source inspection.

## Coordinated native acceptance record

Use one approved disposable installed target per suite (Forky and Trixie).
Before constructing the fixture, record the exact three source revisions,
suite image identity/digest, kernel and native package versions, installed
payload receipts, and the isolated boundary, time limits and cleanup plan.
Neither preseed nor the gateway creates the two companion applications.

1. Complete pure preseed generation, placeholder registry refresh and
   isolated source checks for the exact revision. Record actual results.
2. On the isolated installed target deploy SearXNG from its own reviewed
   checkout with the optional UI, then run its explicit acceptance:

       bash prepare.sh deploy --ui
       bash prepare.sh accept
       bash prepare.sh accept --search-test
       bash prepare.sh status

   Record the immutable container/image and CA/leaf identities, effective
   limits, TLS version and native Granian version. Public search is an
   independently reported best-effort upstream dependency.
3. Separately configure/deploy GitLab MCP Server using its own installer
   and reviewed SearXNG public CA pin. From the MCP checkout:

       bash prepare.sh --accept-private-search-tls
       python3 tools/smoke_mcp.py --expect-web-search searxng --search-test

   Require actual cross-container peer, CA/leaf, negative TLS and production
   client health verification, followed by authenticated MCP tool discovery.
4. Pin the separate gateway CA, enroll browser trust, register SearXNG,
   enable management and deploy/register only the disposable echo fixture
   using the preceding documented operator procedures. Run native gateway
   acceptance, both browser page/lease probes and the disposable lifecycle
   confirmation probe. Record actual AppArmor enforcement and each action.
5. On the isolated target only, exercise a controlled cold boot without
   regenerating CA material, re-registering routes, or rerunning the
   installers as a prerequisite to the post-boot probes. Require a new boot
   ID and unchanged CA fingerprints, repeat both companion acceptance
   commands and verify the same immutable deployed container identities,
   then repeat browser HTTPS/WSS and authenticated management checks.
   Record any intentionally replaced disposable fixture separately.
6. Exercise controlled gateway reload/reconciliation and service recovery
   with only disposable workloads. Verify failure retains the previous
   valid route and trust, successful recovery restores positive probes,
   and no unrelated workload or namespace changes. Test rejected traffic
   from disallowed namespaces/LAN and direct private backend access, not
   merely rejected certificates.
7. Record each gate as PASS, FAIL or NOT RUN (include exact command,
   bounded duration, evidence and any cleanup uncertainty). Do not publish
   private keys, passwords, raw credentials, browser profile data or
   engine metadata. Remove the echo route before deleting the exact
   disposable container; no broad prune or repair. Preserve failed
   fixtures for reviewed diagnostics. A source test or a recorded boot ID
   is never a substitute for an unexecuted native gate.

## Firstboot integration and failure isolation

Firstboot now checks the private gateway's installed files, vendor unit masks
and enablement link for medium/full desktop roles. Its existing selected-unit
collector verifies service state. CA pinning and backend registration remain
explicit post-install operations; missing optional containers or user trust
must not independently prevent a successful installation. Both gateway units
have bounded restart budgets. The optional Podman management service requires
the managed engine's bootstrap service, not just its listening socket.

Native installed-target validation of these checks remains required.
