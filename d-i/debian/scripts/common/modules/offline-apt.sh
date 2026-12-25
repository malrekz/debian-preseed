#!/bin/sh
# Native APT snapshot acquisition receipts. Record original archive identities
# and native index bytes, without changing package pins, source URIs or trust.
# This is not a qualified offline mirror; replay must authenticate Release
# and index contents and establish a complete dependency closure separately.

offline_apt_public_key() (
  url=$1
  case "$url" in http://*|https://*) ;; *) exit 1 ;; esac
  case "$url" in *'?'*|*'#'*|*'@'*|*[!A-Za-z0-9._~:/%+!\(\),=-]*) exit 1 ;; esac
  [ "${#url}" -le 2048 ] || exit 1
  host=$(source_url_authority "$url") || exit 1
  # Only public archives from the authored Debian/vendor source inventory.
  # Custom/private archives need their own protected snapshot policy.
  case "$host" in
    deb.debian.org|security.debian.org|ftp.debian.org|mirrors.glesys.net|\
    3proxy.org|apt.pop-os.org|apt.llvm.org|deb.xanmod.org|developer.download.nvidia.com|\
    downloadcontent.opensuse.org|mise.jdx.dev|packagecloud.io|packages.microsoft.com|\
    pkg.cloudflare.com|pkgs.tailscale.com|pkgs.zabbly.com|ppa.pika-os.com|\
    repo.mysql.com|repo.vivaldi.com|repository.mullvad.net|repository.spotify.com|wayscriber.com) ;;
    *) exit 1 ;;
  esac
  sum=$(printf 'apt-public-v1|%s\n' "$url" | source_sha256) || exit 1
  key=${sum%% *}
  external_digest_valid "$key" || exit 1
  printf '%s\n' "$key"
)

offline_apt_retention_dir() (
  offline=$(offline_private_child "$1" offline) || exit 1
  offline_private_child "$offline" apt-retained
)

offline_apt_pin_object() (
  umask 077
  retain=$1; digest=$2
  external_digest_valid "$digest" || exit 1
  marker=$retain/$digest
  if [ -e "$marker" ] || [ -L "$marker" ]; then
    external_private_file "$marker" || exit 1
  else
    temp=$(mktemp "$retain/.pin.XXXXXX") || exit 1
    trap 'rm -f "$temp"' 0
    printf '%s\n' "$digest" >"$temp" && mv -f "$temp" "$marker"
  fi
)

offline_apt_capture_dirs() (
  root=$1
  state=$(installer_runtime_state_dir) || exit 1
  records=$(offline_private_child "$state" offline-apt-archives) || exit 1
  retain=$(offline_apt_retention_dir "$root") || exit 1
  printf '%s|%s\n' "$records" "$retain"
)

# Called by native archive checkpoint workers. Receipts and retention pins
# are content-addressed and published by atomic rename; same-content writes
# commute. Do not hash archive bytes a second time merely to retain them.
offline_apt_record_archive() (
  umask 077
  root=$1; capture=$2; name=$3; digest=$4; size=$5; phase=$6
  [ -n "$capture" ] || exit 0
  external_apt_name_valid "$name" && external_digest_valid "$digest" || exit 1
  case "$phase" in bootstrap|target) ;; *) exit 1 ;; esac
  case "$size" in ''|*[!0-9]*) exit 1 ;; esac
  [ "${#size}" -le 10 ] && [ "$size" -gt 0 ] && [ "$size" -le 8589934592 ] || exit 1
  records=${capture%%|*}; retain=${capture#*|}
  # The callers resolved these private roots once before the capture loop.
  object=$root/apt/objects/$digest
  external_private_file "$object" &&
    [ "$(external_regular_size "$object")" = "$size" ] || exit 1
  offline_apt_pin_object "$retain" "$digest" || exit 1
  row="$phase|$name|$digest|$size"
  sum=$(printf '%s\n' "$row" | source_sha256) || exit 1
  key=${sum%% *}
  external_digest_valid "$key" || exit 1
  receipt=$records/$key
  if [ -e "$receipt" ] || [ -L "$receipt" ]; then
    external_private_file "$receipt" && [ "$(cat "$receipt")" = "$row" ] || exit 1
    exit 0
  fi
  temp=$(mktemp "$records/.archive.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  printf '%s\n' "$row" >"$temp" && mv -f "$temp" "$receipt"
)

offline_apt_manifest_header() (
  kind=$1; phase=$2
  plan=$(installer_plan_value input_key) || exit 1
  external_digest_valid "$plan" || exit 1
  case "${INSTALLER_SUITE:-}" in forky|trixie) ;; *) exit 1 ;; esac
  ready=${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}/bootstrap/payload.ready
  external_private_file "$ready" || exit 1
  IFS=' ' read -r version archive manifest origin <"$ready" || exit 1
  [ "$version" = verified-v1 ] && external_digest_valid "$archive" &&
    external_digest_valid "$manifest" || exit 1
  printf '%s|%s|%s|%s|%s|%s\n' "$kind" "$INSTALLER_SUITE" "$plan" "$archive" "$manifest" "$phase"
)

offline_apt_publish_manifest() (
  umask 077
  root=$1; input=$2; family=$3; component=$4
  case "$family:$component" in
    apt-index-receipts:apt-bootstrap|apt-index-receipts:apt-pre-pkgsel|apt-index-receipts:apt-finish|\
    apt-archive-receipts:apt-archives|target-package-receipts:target-packages|\
    bootstrap-package-receipts:bootstrap-packages|\
    dependency-receipts:npm-wrangler|dependency-receipts:packer-plugins|dependency-receipts:rustup-dist|dependency-receipts:bpf-linker-release|\
    dependency-receipts:cargo-dotslash|dependency-receipts:cargo-uv) ;;
    *) exit 1 ;;
  esac
  plan=$(installer_plan_value input_key) || exit 1
  external_digest_valid "$plan" || exit 1
  offline=$(offline_private_child "$root" offline) || exit 1
  catalog=$(offline_private_child "$offline" "$family") || exit 1
  directory=$(offline_private_child "$catalog" "$plan") || exit 1
  sum=$(source_sha256 <"$input") || exit 1
  digest=${sum%% *}
  external_digest_valid "$digest" || exit 1
  dest=$directory/$digest.tsv
  if [ -e "$dest" ] || [ -L "$dest" ]; then
    external_private_file "$dest" && cmp -s "$input" "$dest" || exit 1
  else
    temp=$(mktemp "$directory/.manifest.XXXXXX") || exit 1
    trap 'rm -f "$temp"' 0
    cp "$input" "$temp" && chmod 0600 "$temp" &&
      source_verify_sha256 "$temp" "$digest" 'APT receipt publication' &&
      mv -f "$temp" "$dest" || exit 1
  fi
  installer_offline_component_record "$component" "$digest" || exit 1
  installer_info "retained $family manifest_sha256=$digest" || :
)

installer_offline_publish_apt_archives() (
  source_network_acquisition_allowed || exit 0
  umask 077
  root=$(external_cache_mount_root) || exit 0
  state=$(installer_runtime_state_dir) || exit 1
  records=$state/offline-apt-archives
  [ -e "$records" ] || { [ ! -L "$records" ]; exit $?; }
  external_private_directory "$records" || exit 1
  temp=$(mktemp "$state/.apt-archives.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  offline_apt_manifest_header apt-archives-v1 all >"$temp" || exit 1
  count=0
  for record in "$records/"*; do
    external_private_file "$record" || continue
    [ "$(external_regular_size "$record")" -le 360 ] || exit 1
    IFS='|' read -r phase name digest size extra <"$record" || exit 1
    [ -z "$extra" ] && external_apt_name_valid "$name" &&
      external_digest_valid "$digest" || exit 1
    case "$phase" in bootstrap|target) ;; *) exit 1 ;; esac
    case "$size" in ''|*[!0-9]*) exit 1 ;; esac
    [ "${#size}" -le 10 ] && [ "$size" -gt 0 ] && [ "$size" -le 8589934592 ] || exit 1
    sum=$(printf '%s|%s|%s|%s\n' "$phase" "$name" "$digest" "$size" | source_sha256) || exit 1
    [ "${record##*/}" = "${sum%% *}" ] || exit 1
    object=$root/apt/objects/$digest
    external_private_file "$object" &&
      [ "$(external_regular_size "$object")" = "$size" ] || exit 1
    count=$((count+1)); [ "$count" -le 16384 ] || exit 1
    printf '%s|%s|%s|%s\n' "$phase" "$name" "$digest" "$size" >>"$temp" || exit 1
  done
  [ "$count" -gt 0 ] || exit 0
  offline_apt_publish_manifest "$root" "$temp" apt-archive-receipts apt-archives
)

offline_apt_index_leaf_valid() (
  [ "${#1}" -le 240 ] || exit 1
  case "$1" in ''|.*|*[!A-Za-z0-9_.%+~:-]*) exit 1 ;; esac
)

# APT stores indexes in its own compression format. Preserve these exact
# native bytes, not a fabricated upstream .xz/.gz archive. URI keys identify
# the uncompressed index; the future transport must use apt-helper to decode
# and APT to verify the result against the retained signed Release.
offline_apt_store_index() (
  umask 077
  root=$1; source=$2; retain=$3; identities=$4
  size=$(external_regular_size "$source") || exit 1
  [ "$size" -gt 0 ] && [ "$size" -le 1073741824 ] || exit 1
  [ -f "$source" ] && [ ! -L "$source" ] || exit 1
  identity=$(external_apt_archive_identity "$source") || exit 1
  leaf=${source##*/}
  offline_apt_index_leaf_valid "$leaf" || exit 1
  receipt=$identities/$leaf
  # Native APT publishes changed lists by rename. A same-install identity
  # hint avoids copying unchanged metadata at the next serial waypoint.
  if external_private_file "$receipt" &&
     [ "$(external_regular_size "$receipt")" -le 256 ]; then
    row=$(cat "$receipt") || exit 1
    digest=${row##*|}
    if [ "${row%|*}" = "$identity" ] && external_digest_valid "$digest" &&
       external_private_file "$root/apt/objects/$digest" &&
       [ "$(external_regular_size "$root/apt/objects/$digest")" = "$size" ]; then
      offline_apt_pin_object "$retain" "$digest" || exit 1
      printf '%s|%s\n' "$digest" "$size"
      exit 0
    fi
  fi
  # Copy/hash once on the persistent filesystem. On a full cache, existing
  # exact objects may still be used without a temporary second archive.
  if external_cache_space_allows "$root" "$size"; then
    temp=$(mktemp "$root/apt/objects/.index.XXXXXX") || exit 1
    trap 'rm -f "$temp"' 0
    cp "$source" "$temp" &&
      [ "$(external_regular_size "$temp")" = "$size" ] &&
      [ "$(external_apt_archive_identity "$source")" = "$identity" ] || exit 1
    sum=$(source_sha256 <"$temp") || exit 1
    digest=${sum%% *}
    external_digest_valid "$digest" || exit 1
    object=$root/apt/objects/$digest
    [ ! -L "$object" ] && { [ ! -e "$object" ] || external_private_file "$object"; } || exit 1
    chmod 0600 "$temp" && mv -f "$temp" "$object" || exit 1
  else
    sum=$(source_sha256 <"$source") || exit 1
    digest=${sum%% *}
    external_digest_valid "$digest" || exit 1
    object=$root/apt/objects/$digest
    external_private_file "$object" &&
      [ "$(external_regular_size "$object")" = "$size" ] &&
      external_artifact_digest_matches "$object" "$digest" || exit 1
  fi
  offline_apt_pin_object "$retain" "$digest" || exit 1
  temp=$(mktemp "$identities/.identity.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  printf '%s|%s\n' "$identity" "$digest" >"$temp" &&
    mv -f "$temp" "$receipt" || exit 1
  printf '%s|%s\n' "$digest" "$size"
)

# Optional capture failures leave ordinary native installation intact; an
# uncertain worker outcome must not permit the next APT mutation to start.
installer_offline_capture_apt_metadata() {
  [ "${EXTERNAL_CACHE_APT:-false}" = true ] || return 0
  source_network_acquisition_allowed || return 0
  case "${2:-}" in bootstrap|pre-pkgsel|finish) ;; *) return 1 ;; esac
  installer_info "APT metadata capture phase=$2 deadline_seconds=900" || :
  if installer_run_bounded 900 offline_apt_capture_metadata_worker "$@" </dev/null; then
    return 0
  else
    metadata_status=$?
    case "$metadata_status" in
      76|124|125|129|130|137|143)
        installer_fatal_status "$metadata_status" "offline APT metadata capture completion uncertain (phase=$2)" ;;
      *) return "$metadata_status" ;;
    esac
  fi
}

offline_apt_capture_metadata_worker() (
  umask 077
  # The bounded launcher disables pathname expansion for its own arguments.
  # Restore globbing here: all auth.conf.d members must be inspected.
  set +f
  target=$1; phase=$2
  case "$phase" in bootstrap|pre-pkgsel|finish) ;; *) exit 1 ;; esac
  [ "$target" = "${TARGET_ROOT:-/target}" ] && [ "$target" != / ] || exit 1
  root=$(external_cache_mount_root) || exit 0
  lists=$target$DIR_APT_LISTS
  installer_apt_safe_path "$lists" && [ -d "$lists" ] || exit 1
  # A credentialed APT source may hide authentication outside its URI.
  # Refuse public capture in that case, rather than copying private indexes.
  for auth in "$target$DIR_APT/auth.conf" "$target$DIR_APT/auth.conf.d/"*; do
    if [ -e "$auth" ] || [ -L "$auth" ]; then
      [ -f "$auth" ] && [ ! -L "$auth" ] && [ ! -s "$auth" ] || exit 0
    fi
  done
  external_private_directory "$root/apt/objects" || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  retain=$(offline_apt_retention_dir "$root") || exit 1
  identities=$(offline_private_child "$state" offline-apt-index-identities) || exit 1
  work=$(mktemp -d "$state/.offline-apt.XXXXXX") || exit 1
  trap 'rm -rf "$work"' 0
  trap 'exit 1' HUP INT TERM
  # These are data-only native APT queries, not update/install transactions.
  # Preserve uncertain query outcomes instead of downgrading them to misses.
  installer_info "APT metadata capture phase=$phase: enumerating trusted native indexes" || :
  LC_ALL=C installer_run_bounded 60 chroot "$target" "$DIR_USR_BIN/apt-get" \
    indextargets --format '$(URI)|$(FILENAME)|$(REPO_URI)|$(METAKEY)' 'Trusted: yes' \
    >"$work/indexes" || exit "$?"
  LC_ALL=C installer_run_bounded 60 chroot "$target" "$DIR_USR_BIN/apt-get" \
    --print-uris update >"$work/uris" || exit "$?"
  [ "$(external_regular_size "$work/indexes")" -le 2097152 ] &&
    [ "$(external_regular_size "$work/uris")" -le 2097152 ] || exit 1
  : >"$work/plan" || exit 1
  while IFS='|' read -r uri filename repo metakey extra; do
    [ -z "$extra" ] && [ -n "$metakey" ] || continue
    case "$filename" in "$DIR_APT_LISTS"/*) ;; *) continue ;; esac
    leaf=${filename#"$DIR_APT_LISTS"/}
    offline_apt_index_leaf_valid "$leaf" || continue
    offline_apt_public_key "$repo" >/dev/null || continue
    key=$(offline_apt_public_key "$uri") || continue
    [ -f "$lists/$leaf" ] && installer_apt_safe_path "$lists/$leaf" || continue
    printf 'index|%s|%s\n' "$key" "$leaf" >>"$work/plan" || exit 1
  done <"$work/indexes"
  # APT prints its own URI-to-local-filename mapping; never reconstruct it
  # using filename escaping assumptions. Preserve detached signatures too.
  while IFS=' ' read -r quoted leaf rest; do
    case "$quoted" in \'*\') uri=${quoted#\'}; uri=${uri%\'} ;; *) continue ;; esac
    case "$uri:$leaf" in */InRelease:*_InRelease|*/Release:*_Release|*/Release.gpg:*_Release.gpg) ;; *) continue ;; esac
    offline_apt_index_leaf_valid "$leaf" || continue
    key=$(offline_apt_public_key "$uri") || continue
    if [ -f "$lists/$leaf" ] && installer_apt_safe_path "$lists/$leaf"; then
      printf 'release|%s|%s\n' "$key" "$leaf" >>"$work/plan" || exit 1
    elif [ "${uri##*/}" = InRelease ]; then
      # InRelease fallback names use the same native prefix.
      base_uri=${uri%InRelease}; base_leaf=${leaf%InRelease}
      for suffix in Release Release.gpg; do
        member=$base_leaf$suffix
        [ -f "$lists/$member" ] && installer_apt_safe_path "$lists/$member" || continue
        key=$(offline_apt_public_key "$base_uri$suffix") || continue
        printf 'release|%s|%s\n' "$key" "$member" >>"$work/plan" || exit 1
      done
    fi
  done <"$work/uris"
  LC_ALL=C sort -u "$work/plan" >"$work/unique" || exit 1
  total=$(wc -l <"$work/unique") || exit 1
  [ "$total" -le 2048 ] || exit 1
  [ "$total" -gt 0 ] || exit 0
  installer_info "APT metadata capture phase=$phase: retaining $total native index/release records" || :
  offline_apt_manifest_header apt-indexes-v1 "$phase" >"$work/manifest" || exit 1
  count=0; releases=0
  while IFS='|' read -r kind key leaf; do
    record=$(offline_apt_store_index "$root" "$lists/$leaf" "$retain" "$identities") || exit 1
    printf '%s|%s|%s|%s\n' "$kind" "$key" "$leaf" "$record" >>"$work/manifest" || exit 1
    count=$((count+1))
    [ "$kind" != release ] || releases=$((releases+1))
    if [ "$((count % 16))" -eq 0 ] && [ "$count" -lt "$total" ]; then
      installer_info "APT metadata capture phase=$phase: processed=$count total=$total" || :
    fi
  done <"$work/unique"
  [ "$count" -gt 0 ] && [ "$releases" -gt 0 ] || exit 0
  offline_apt_publish_manifest "$root" "$work/manifest" apt-index-receipts "apt-$phase" || exit 1
  installer_info "captured native APT metadata phase=$phase files=$count release_files=$releases" || :
)

# The resolved plan owns public repository keys, including the final slot
# numbers. Legacy CUDA deliberately has no /key answer here: its shared
# pre-pkgsel/late publisher owns optional fingerprint-pinned key acquisition.
offline_apt_repository_key_plan() (
  plan=$(installer_class_plan_path) || exit 1
  [ -f "$plan" ] && [ ! -L "$plan" ] || exit 1
  LC_ALL=C awk -F '\t' '
    $1=="answer" && $3 ~ /^apt-setup\/local[0-9]+\/key$/ {
      if(NF!=5 || $2!="d-i" || $4!="string" || seen[$3]++) exit 1
      if($5!="") print $3 "|" $5
    }' "$plan"
)

# Bound key bytes before handing them to native apt-setup. This is only
# transport validation; apt-setup still imports the repository key and APT
# authenticates the signed Release and indexes using its native policy.
offline_apt_key_size_valid() (
  [ -f "$1" ] && [ ! -L "$1" ] || exit 1
  size=$(external_regular_size "$1") || exit 1
  [ "$size" -gt 0 ] && [ "$size" -le 32768 ]
)

# The debootstrapped target already has Python 3; both suites install its CA
# bundle at base-installer time. Do not depend on d-i's wget TLS capabilities,
# install packages from inside apt-setup, or use a non-verifying downloader.
offline_apt_target_https_key() (
  umask 077
  url=$1
  destination=$2
  wall_timeout=$3
  read_timeout=$4
  source_network_acquisition_allowed || exit 1
  target=${TARGET_ROOT:-/target}
  [ "$target" != / ] && installer_apt_safe_path "$target" || exit 1
  ca=$DIR_ETC/ssl/certs/ca-certificates.crt
  [ -s "$target$ca" ] && installer_apt_safe_path "$target$ca" || exit 1
  [ -x "$target$DIR_USR_BIN/python3" ] || exit 1
  temp=$(mktemp "$destination.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  if installer_run_bounded "$wall_timeout" chroot "$target" \
      "$DIR_USR_BIN/python3" -I -B -c '
import http.client
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

MAX_BYTES = 32768

def verify_url(url):
    parsed = urllib.parse.urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname
            or parsed.username is not None or parsed.password is not None
            or any(ord(char) < 33 or ord(char) == 127 for char in url)):
        raise ValueError("repository key requires credential-free HTTPS")
    return url

class HTTPSRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 5
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        verify_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def build_handler(context, deadline, read_timeout):
    class BoundedHTTPSConnection(http.client.HTTPSConnection):
        def connect(self):
            remaining = deadline - time.monotonic()
            if remaining <= 0.1:
                raise TimeoutError("repository key HTTPS deadline expired")
            infos = socket.getaddrinfo(self.host, self.port, 0, socket.SOCK_STREAM)
            if not infos:
                raise OSError("repository key host resolution returned no addresses")
            last_error = None
            per_addr_cap = min(read_timeout, 4.0) if len(infos) > 1 else read_timeout
            for family, socktype, proto, _, sockaddr in infos:
                remaining = deadline - time.monotonic()
                if remaining <= 0.1:
                    break
                sock = None
                try:
                    sock = socket.socket(family, socktype, proto)
                    sock.settimeout(min(remaining, per_addr_cap))
                    sock.connect(sockaddr)
                    if self._tunnel_host:
                        self.sock = sock
                        self._tunnel()
                    wrapped = self._context.wrap_socket(sock, server_hostname=self.host)
                    rem_read = deadline - time.monotonic()
                    if rem_read <= 0.1:
                        wrapped.close()
                        raise TimeoutError("repository key HTTPS deadline expired")
                    wrapped.settimeout(min(read_timeout, rem_read))
                    self.sock = wrapped
                    return
                except OSError as error:
                    last_error = error
                    if sock is not None:
                        try:
                            sock.close()
                        except OSError:
                            pass
            raise last_error or TimeoutError("repository key HTTPS connect failed")

    class BoundedHTTPSHandler(urllib.request.HTTPSHandler):
        def https_open(self, req):
            return self.do_open(BoundedHTTPSConnection, req, context=context)

    return BoundedHTTPSHandler(context=context)

try:
    url, ca, read_timeout_s, wall_timeout_s = sys.argv[1:]
    read_timeout = max(1.0, float(int(read_timeout_s)))
    wall_timeout = max(read_timeout, float(int(wall_timeout_s)))
    deadline = time.monotonic() + max(1.0, wall_timeout - 2.0)
    context = ssl.create_default_context(cafile=ca)
    opener = urllib.request.build_opener(
        build_handler(context, deadline, read_timeout), HTTPSRedirect())
    request = urllib.request.Request(verify_url(url),
                                     headers={"User-Agent": "debian-preseed/apt-key"})
    last_error = None
    key = None
    for attempt in range(2):
        remaining = deadline - time.monotonic()
        if remaining <= 0.25:
            break
        try:
            with opener.open(request, timeout=min(read_timeout, remaining)) as response:
                verify_url(response.geturl())
                if response.status != 200:
                    raise ValueError("unexpected repository key HTTP status")
                key = response.read(MAX_BYTES + 1)
            break
        except urllib.error.HTTPError as error:
            if 400 <= error.code < 500:
                raise
            last_error = error
        except (OSError, http.client.HTTPException, urllib.error.URLError) as error:
            last_error = error
        if attempt == 0 and deadline - time.monotonic() >= 2.0:
            time.sleep(0.25)
    if key is None:
        raise last_error or TimeoutError("repository key HTTPS acquisition timed out")
    if not 0 < len(key) <= MAX_BYTES:
        raise ValueError("invalid repository key size")
    sys.stdout.buffer.write(key)
except (OSError, ValueError, http.client.HTTPException) as error:
    print("repository key HTTPS acquisition failed: " + type(error).__name__,
          file=sys.stderr)
    sys.exit(1)
' "$url" "$ca" "$read_timeout" "$wall_timeout" >"$temp"; then
    offline_apt_key_size_valid "$temp" || exit 1
    mv -f "$temp" "$destination"
  else
    exit "$?"
  fi
)

# A distinct vendor-specific last attempt uses the documented upstream key,
# not a guessed mirror, a different signing key or a hard-coded debconf slot.
# Allow a longer bounded read only for this known endpoint.
offline_apt_wayscriber_key_fallback() (
  installer_warn 'retrying Wayscriber signing key directly from its HTTPS upstream'
  offline_apt_target_https_key \
    'https://wayscriber.com/apt/WAYSCRIBER-GPG-KEY.asc' "$1" 40 15
)

offline_apt_fetch_online_key() (
  umask 077
  url=$1
  destination=$2
  err_log=$(mktemp "$destination.err.XXXXXX") || exit 1
  trap 'rm -f "$err_log"' 0
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  # The target transport has an authenticated CA bundle even when d-i only
  # supplies BusyBox wget. Buffer primary stderr so a recovered fallback does
  # not pollute syslog with transient transport errors.
  if offline_apt_target_https_key "$url" "$destination" 20 8 2>"$err_log"; then
    exit 0
  else
    status=$?
    case "$status" in
      76|129|130|137|143)
        [ ! -s "$err_log" ] || cat "$err_log" >&2
        exit "$status"
        ;;
    esac
  fi
  # Retain the existing verified installer transport as an independent
  # fallback. Limit its time and output instead of multiplying the default
  # artifact-download timeout by the number of repository keys.
  if (ulimit -f 64; INSTALLER_FETCH_TIMEOUT=8 INSTALLER_FETCH_WALL_TIMEOUT=20 \
      source_http_get "$url" "$destination" "" external); then
    if offline_apt_key_size_valid "$destination"; then exit 0; fi
  else
    status=$?
    case "$status" in
      76|129|130|137|143)
        [ ! -s "$err_log" ] || cat "$err_log" >&2
        exit "$status"
        ;;
    esac
  fi
  rm -f "$destination" || exit 1
  case "$url" in
    https://wayscriber.com/apt/WAYSCRIBER-GPG-KEY.asc)
      if offline_apt_wayscriber_key_fallback "$destination"; then
        exit 0
      else
        status=$?
        [ ! -s "$err_log" ] || cat "$err_log" >&2
        exit "$status"
      fi
      ;;
    *)
      [ ! -s "$err_log" ] || cat "$err_log" >&2
      exit 1
      ;;
  esac
)

# Each lane owns disjoint request identities. Only the coordinator writes
# debconf answers and cache receipts, after all workers are reaped. No APT
# process, key import or external-cache mutation runs concurrently here.
offline_apt_key_worker() (
  work=$1
  shard=$2
  trap 'exit 76' HUP INT TERM
  while IFS='|' read -r key url; do
    file=$work/$key
    status=0
    offline_apt_fetch_online_key "$url" "$file" </dev/null || status=$?
    case "$status" in 76|129|130|137|143) exit 76 ;; esac
    if [ "$status" -eq 0 ] && offline_apt_key_size_valid "$file"; then
      : >"$file.ready" || exit 76
    else
      rm -f "$file" && : >"$file.miss" || exit 76
    fi
  done <"$shard"
)

# Give native apt-setup the exact prepared key bytes via its base64://
# transport. In either network-enabled mode fetch the current signing keys:
# a cached, unpinned key may be obsolete or revoked. Misses are independent;
# publish successful answers and leave unresolved URLs to native apt-setup.
# Strict offline replay uses its separately qualified keys and no network.
installer_offline_stage_repository_keys() (
  umask 077
  mode=$1
  case "$mode" in
    online|prefer-offline) source_network_acquisition_allowed || exit 1 ;;
    offline) ;;
    *) exit 1 ;;
  esac
  state=$(installer_runtime_state_dir) || exit 1
  work=$(mktemp -d "$state/.apt-keys.XXXXXX") || exit 1
  pids=
  finish_key_preparation() {
    rc=$?
    trap - 0
    trap '' HUP INT TERM
    if [ -n "$pids" ]; then
      for pid in $pids; do
        installer_stop_tree "$pid" || :
        wait "$pid" 2>/dev/null || :
      done
      rc=76
    fi
    rm -rf "$work" || :
    exit "$rc"
  }
  trap finish_key_preparation 0
  trap 'exit 76' HUP INT TERM
  offline_apt_repository_key_plan >"$work/plan" || exit 1
  : >"$work/answers" && : >"$work/unique" || exit 1
  prepared=0
  missed=0
  unique=0
  # The resolved plan can map multiple native repository slots to one URL.
  # Resolve the identity once per distinct URL; preserve original slot order.
  LC_ALL=C awk '
    {
      split_at=index($0,"|")
      question=substr($0,1,split_at-1)
      url=substr($0,split_at+1)
      if (!(url in ids)) { ids[url]=++n; print n "|" url > (dir "/urls") }
      print question "|" ids[url]
    }
  ' dir="$work" "$work/plan" >"$work/questions" || exit 1
  if [ -s "$work/plan" ]; then
    while IFS='|' read -r request url; do
      if key=$(offline_public_request_key metadata "$url"); then
        printf '%s|%s\n' "$key" "$url" >>"$work/unique" || exit 1
        printf '%s\n' "$key" >"$work/request.$request" || exit 1
        unique=$((unique + 1))
      else
        [ "$mode" != offline ] || exit 1
        : >"$work/request.$request" || exit 1
      fi
    done <"$work/urls"
  fi
  capture=false
  if [ "$mode" != offline ]; then
    # Retain the existing hardware/operator ceiling. This is I/O-bound work;
    # persistent lanes avoid a batch barrier after every few downloads.
    workers=$(external_prefetch_workers) || workers=1
    case "$workers" in 1|2|3|4) ;; *) workers=1 ;; esac
    if [ "$unique" -lt "$workers" ]; then workers=$unique; fi
    if [ "$workers" -gt 0 ]; then
      lane=1
      while [ "$lane" -le "$workers" ]; do
        : >"$work/shard.$lane" || exit 1
        lane=$((lane + 1))
      done
      LC_ALL=C awk -v work="$work" -v workers="$workers" '
        { print $0 >> (work "/shard." ((NR-1)%workers+1)) }
      ' "$work/unique" || exit 1
      installer_info "APT key acquisition: mode=$mode source=current-repository-keys unique_urls=$unique workers=$workers" || :
      if [ "$workers" -eq 1 ]; then
        offline_apt_key_worker "$work" "$work/shard.1" || exit 76
      else
        lane=1
        while [ "$lane" -le "$workers" ]; do
          offline_apt_key_worker "$work" "$work/shard.$lane" </dev/null &
          pids="${pids:+$pids }$!"
          lane=$((lane + 1))
        done
        while [ -n "$pids" ]; do
          pid=${pids%% *}
          status=0
          wait "$pid" || status=$?
          if [ "$pids" = "$pid" ]; then pids=; else pids=${pids#* }; fi
          [ "$status" -eq 0 ] || exit 76
        done
      fi
    fi
    # Mount discovery is not part of acquisition. With no cache, do not probe
    # removable storage again for every successful key.
    if [ "${EXTERNAL_CACHE_ARTIFACTS:-true}" = true ] && external_cache_mount_root >/dev/null 2>&1; then
      capture=true
    fi
  fi
  # One encoding and optional receipt per distinct key, not per source slot.
  while IFS='|' read -r key url; do
    file=$work/$key
    if [ "$mode" = offline ]; then
      offline_public_restore_pinned metadata "$url" "$file" || exit 1
      offline_apt_key_size_valid "$file" || exit 1
    else
      if [ -f "$file.miss" ]; then continue; fi
      [ -f "$file.ready" ] && [ -f "$file" ] && [ ! -L "$file" ] || exit 76
      if [ "$capture" = true ]; then
        installer_offline_record_public metadata "$url" "$file" ||
          installer_warn 'optional public APT key capture failed' || :
      fi
    fi
    base64 <"$file" >"$work/encoded" || exit 1
    tr -d '\n\r' <"$work/encoded" >"$file.b64" || exit 1
  done <"$work/unique"
  while IFS='|' read -r question request; do
    key=$(cat "$work/request.$request") || exit 1
    if [ -z "$key" ] || [ -f "$work/$key.miss" ]; then
      installer_warn "APT key preparation missed $question; retaining native answer" || :
      missed=$((missed + 1))
      continue
    fi
    [ -s "$work/$key.b64" ] || exit 1
    {
      printf 'd-i %s string base64://' "$question"
      cat "$work/$key.b64"
      printf '\n'
    } >>"$work/answers" || exit 1
    prepared=$((prepared + 1))
  done <"$work/questions"
  chmod 0600 "$work/answers" &&
    mv -f "$work/answers" "$state/offline-apt-keys.cfg" || exit 1
  installer_info "APT key preparation: mode=$mode unique_urls=$unique prepared=$prepared native_fallback=$missed" || :
)

installer_offline_apply_repository_keys() (
  state=$(installer_runtime_state_dir) || exit 1
  answers=$state/offline-apt-keys.cfg
  external_private_file "$answers" || exit 1
  [ ! -s "$answers" ] || installer_debconf_apply_file "$answers"
)
