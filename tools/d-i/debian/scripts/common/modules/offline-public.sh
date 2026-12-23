#!/bin/sh
# Installer-only capture of public vendor bytes for future offline replay.
# A transport receipt is NOT an upstream signature or a complete snapshot.
# No private repository, enrollment response, credential or signed URL is
# eligible for this store. Keep only a hash of the public request identity.

offline_public_request_key() (
  set -f
  kind=$1; url=$2
  case "$kind" in artifact|metadata|signature) ;; *) exit 1 ;; esac
  case "$url" in https://*) ;; *) exit 1 ;; esac
  # Only this authored public query endpoint is eligible. Arbitrary query strings,
  # userinfo and fragments can carry credentials and remain excluded.
  case "$kind:$url" in
    'artifact:https://bitwarden.com/download/?app=desktop&platform=linux&variant=deb') ;;
    *) case "$url" in *'?'*|*'#'*|*'@'*|*[!A-Za-z0-9._~:/%+!\(\),=-]*) exit 1 ;; esac ;;
  esac
  [ "${#url}" -le 2048 ] || exit 1
  source_url_authority "$url" >/dev/null || exit 1
  sum=$(printf 'public-https-v1|%s|%s\n' "$kind" "$url" | source_sha256) || exit 1
  key=${sum%% *}
  external_digest_valid "$key" || exit 1
  printf '%s\n' "$key"
)

offline_private_child() (
  umask 077
  parent=$1; name=$2
  external_private_directory "$parent" || exit 1
  case "$name" in ''|.|..|*[!A-Za-z0-9._-]*) exit 1 ;; esac
  child=$parent/$name
  if [ ! -e "$child" ] && [ ! -L "$child" ]; then
    mkdir -m 0700 "$child" || external_private_directory "$child" || exit 1
  fi
  external_private_directory "$child" || exit 1
  printf '%s\n' "$child"
)

# A retained object is protected from age and pressure eviction. These
# retention markers are advisory only, never a source of expected hashes.
# They are deliberately independent of the mutable normal URL/hint index.
offline_public_retention_dir() (
  root=$1
  offline=$(offline_private_child "$root" offline) || exit 1
  offline_private_child "$offline" retained
)

# Verified object retention does not confer any new trust. Its consumer
# must still supply an authenticated pin or trusted component receipt.
installer_offline_retain_artifact_digest() (
  source_network_acquisition_allowed || exit 0
  root=$1; digest=$2
  external_digest_valid "$digest" || exit 1
  external_private_file "$root/artifacts/objects/$digest" || exit 1
  retain=$(offline_public_retention_dir "$root") || exit 1
  offline_apt_pin_object "$retain" "$digest"
)

installer_offline_record_public() (
  source_network_acquisition_allowed || exit 0
  umask 077
  [ "${EXTERNAL_CACHE_ARTIFACTS:-true}" = true ] || exit 0
  kind=$1; url=$2; input=$3; pin=${4:-}
  root=$(external_cache_mount_root) || exit 0
  key=$(offline_public_request_key "$kind" "$url") || exit 0
  # Only direct regular files created by the native public downloader enter
  # this boundary. Metadata is bounded separately from release archives.
  [ -f "$input" ] && [ ! -L "$input" ] || exit 1
  size=$(external_regular_size "$input") || exit 1
  case "$kind" in artifact) maximum=2147483648 ;; *) maximum=8388608 ;; esac
  [ "$size" -gt 0 ] && [ "$size" -le "$maximum" ] || exit 1
  if [ -n "$pin" ]; then
    external_digest_valid "$pin" || exit 1
    digest=$pin
  else
    sum=$(source_sha256 <"$input") || exit 1
    digest=${sum%% *}
    external_digest_valid "$digest" || exit 1
  fi
  # The publication owner validates either the existing object or the
  # exact private copy before its atomic rename. Do not reread a large
  # object before and after that same authenticated operation.
  installer_artifact_publish_verified "$digest" "$input" "$maximum" || exit 1
  offline_public_record_verified_object "$root" "$key" "$digest" "$size" "$kind" || exit 1
  # Persist independently acquired artifacts immediately, not only after
  # successful finish-install. This index grants no trust beyond the existing
  # explicit prefer-offline media policy and cannot select a strict snapshot.
  if [ "$kind" = artifact ]; then
    offline_public_request_publish "$root" "$key" "$digest" "$size" || :
  fi
)

# A pinned restore/publication has already authenticated its private copy
# or existing CAS object. This internal adapter records only its public URL
# association; strict replay remains read-only.
installer_offline_record_cached_artifact() (
  source_network_acquisition_allowed || exit 0
  root=$1; url=$2; digest=$3; size=$4
  key=$(offline_public_request_key artifact "$url") || exit 1
  offline_public_record_verified_object "$root" "$key" "$digest" "$size" artifact || exit 1
  offline_public_request_publish "$root" "$key" "$digest" "$size"
)

offline_public_request_publish() (
  umask 077
  root=$1; key=$2; digest=$3; size=$4
  external_digest_valid "$key" && external_digest_valid "$digest" || exit 1
  external_private_file "$root/artifacts/objects/$digest" &&
    [ "$(external_regular_size "$root/artifacts/objects/$digest")" = "$size" ] || exit 1
  offline=$(offline_private_child "$root" offline) || exit 1
  index=$(offline_private_child "$offline" public-requests) || exit 1
  destination=$index/$key
  if [ -e "$destination" ] || [ -L "$destination" ]; then
    external_private_file "$destination" || exit 1
  fi
  temp=$(mktemp "$index/.request.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  printf '%s|%s|%s|artifact\n' "$key" "$digest" "$size" >"$temp" &&
    chmod 0600 "$temp" && mv -fT "$temp" "$destination"
)

# Internal receipt writer: callers must have just verified the object or its
# private restored copy. No content hash is repeated solely to record reuse.
offline_public_record_verified_object() (
  source_network_acquisition_allowed || exit 0
  umask 077
  [ "${EXTERNAL_CACHE_ARTIFACTS:-true}" = true ] || exit 0
  root=$1; key=$2; digest=$3; size=$4; kind=$5
  external_digest_valid "$key" && external_digest_valid "$digest" || exit 1
  case "$kind" in artifact) maximum=2147483648 ;; metadata|signature) maximum=8388608 ;; *) exit 1 ;; esac
  case "$size" in ''|*[!0-9]*) exit 1 ;; esac
  [ "${#size}" -le 10 ] && [ "$size" -gt 0 ] && [ "$size" -le "$maximum" ] || exit 1
  external_private_file "$root/artifacts/objects/$digest" &&
    [ "$(external_regular_size "$root/artifacts/objects/$digest")" = "$size" ] || exit 1
  retain=$(offline_public_retention_dir "$root") || exit 1
  marker=$retain/$digest
  if [ -e "$marker" ] || [ -L "$marker" ]; then
    external_private_file "$marker" || exit 1
  else
    temp=$(mktemp "$retain/.retain.XXXXXX") || exit 1
    trap 'rm -f "$temp"' 0
    printf '%s\n' "$digest" >"$temp" && mv -f "$temp" "$marker" || exit 1
    trap - 0
  fi
  state=$(installer_runtime_state_dir) || exit 1
  records=$(offline_private_child "$state" offline-public-receipts) || exit 1
  receipt=$records/$key
  row="$key|$digest|$size|$kind"
  if [ -e "$receipt" ] || [ -L "$receipt" ]; then
    external_private_file "$receipt" && [ "$(cat "$receipt")" = "$row" ] || exit 1
    exit 0
  fi
  temp=$(mktemp "$records/.receipt.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  printf '%s\n' "$row" >"$temp" && mv -f "$temp" "$receipt"
)

# Seal only the public transport receipts, not an assertion that the
# installation can run offline. Completeness of the APT, boot and other
# acquisition graphs must be established by the separate snapshot owner.
installer_offline_publish_public_receipts() (
  source_network_acquisition_allowed || exit 0
  umask 077
  root=$(external_cache_mount_root) || exit 0
  state=$(installer_runtime_state_dir) || exit 1
  records=$state/offline-public-receipts
  [ -e "$records" ] || { [ ! -L "$records" ]; exit $?; }
  external_private_directory "$records" || exit 1
  plan=$(installer_plan_value input_key) || exit 1
  external_digest_valid "$plan" || exit 1
  case "${INSTALLER_SUITE:-}" in forky|trixie) ;; *) exit 1 ;; esac
  ready=${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}/bootstrap/payload.ready
  external_private_file "$ready" || exit 1
  IFS=' ' read -r version archive manifest origin <"$ready" || exit 1
  [ "$version" = verified-v1 ] && external_digest_valid "$archive" &&
    external_digest_valid "$manifest" || exit 1
  offline=$(offline_private_child "$root" offline) || exit 1
  catalog=$(offline_private_child "$offline" public-receipts) || exit 1
  releases=$(offline_private_child "$catalog" "$plan") || exit 1
  temp=$(mktemp "$releases/.incoming.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  trap 'exit 1' HUP INT TERM
  printf 'public-receipts-v1|%s|%s|%s|%s\n' "$INSTALLER_SUITE" "$plan" "$archive" "$manifest" >"$temp" || exit 1
  count=0
  for receipt in "$records/"*; do
    key=${receipt##*/}
    external_digest_valid "$key" || continue
    external_private_file "$receipt" || exit 1
    [ "$(external_regular_size "$receipt")" -le 160 ] || exit 1
    IFS='|' read -r recorded_key digest size kind extra <"$receipt" || exit 1
    [ "$recorded_key" = "$key" ] && [ -z "$extra" ] &&
      external_digest_valid "$digest" || exit 1
    case "$size" in ''|*[!0-9]*) exit 1 ;; esac
    [ "${#size}" -le 10 ] && [ "$size" -gt 0 ] && [ "$size" -le 2147483648 ] || exit 1
    case "$kind" in artifact|metadata|signature) ;; *) exit 1 ;; esac
    external_private_file "$root/artifacts/objects/$digest" &&
      [ "$(external_regular_size "$root/artifacts/objects/$digest")" = "$size" ] || exit 1
    count=$((count+1))
    [ "$count" -le 4096 ] || exit 1
    printf '%s|%s|%s|%s\n' "$key" "$digest" "$size" "$kind" >>"$temp" || exit 1
  done
  [ "$count" -gt 0 ] || exit 0
  sum=$(source_sha256 <"$temp") || exit 1
  digest=${sum%% *}
  external_digest_valid "$digest" || exit 1
  destination=$releases/$digest.tsv
  [ ! -L "$destination" ] || exit 1
  if [ -e "$destination" ]; then
    external_private_file "$destination" && cmp -s "$temp" "$destination" || exit 1
  else
    mv "$temp" "$destination" || exit 1
  fi
  installer_offline_component_record public "$digest" || exit 1
  # The latest complete public receipt is useful even when a native APT or
  # bootstrap export could not be prepared. It is not a strict selection.
  offline_cache_publish_current "$releases" "$digest" || exit 1
  installer_info "retained public vendor acquisition receipt entries=$count manifest_sha256=$digest" || :
)


# The complete snapshot selector supplies a trusted digest of this component.
# The receipt alone is not trust: never select an arbitrary/latest manifest
# from removable storage. Bind the receipt to the exact plan and payload.
installer_offline_prepare_public() (
  umask 077
  expected=$1; policy=${2:-strict}; verified=${3:-}
  case "$policy" in strict|prefer) ;; *) exit 1 ;; esac
  external_digest_valid "$expected" || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  root=$(external_cache_mount_root) || exit 1
  plan=$(installer_plan_value input_key) || exit 1
  external_digest_valid "$plan" || exit 1
  for directory in "$root/offline" "$root/offline/public-receipts" "$root/offline/public-receipts/$plan"; do
    external_private_directory "$directory" || exit 1
  done
  input=$root/offline/public-receipts/$plan/$expected.tsv
  external_private_file "$input" || exit 1
  size=$(external_regular_size "$input") || exit 1
  [ "$size" -gt 0 ] && [ "$size" -le 1048576 ] || exit 1
  ready=${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}/bootstrap/payload.ready
  external_private_file "$ready" || exit 1
  IFS=' ' read -r version archive manifest origin <"$ready" || exit 1
  [ "$version" = verified-v1 ] && external_digest_valid "$archive" &&
    external_digest_valid "$manifest" || exit 1
  stage=$(mktemp "$state/.offline-public.XXXXXX") || exit 1
  trap 'rm -f "$stage"' 0
  cp "$input" "$stage" &&
    source_verify_sha256 "$stage" "$expected" 'offline public receipt' || exit 1
  awk -F '|' -v header="public-receipts-v1|$INSTALLER_SUITE|$plan|$archive|$manifest" '
    NR==1 {if($0!=header) exit 2; next}
    NF!=4 || length($1)!=64 || $1~/[^0-9a-f]/ ||
      length($2)!=64 || $2~/[^0-9a-f]/ ||
      $3!~/^[1-9][0-9]*$/ || length($3)>10 || $3>2147483648 ||
      $4!~/^(artifact|metadata|signature)$/ ||
      ($4!="artifact" && $3>8388608) || seen[$1]++ {exit 2}
    NR>4097 {exit 2}
    END {if(NR<2) exit 2}
  ' "$stage" || exit 1
  # Strict replay is selected before partitioning. Verify content as well
  # as structural presence; prefer-offline remains opportunistic and its
  # consumers verify each private copy only when actually requested.
  case "$policy" in
    strict)
      while IFS='|' read -r key digest bytes kind; do
        [ "$key" != public-receipts-v1 ] || continue
        object=$root/artifacts/objects/$digest
        external_private_file "$object" &&
          [ "$(external_regular_size "$object")" = "$bytes" ] &&
          { if [ -n "$verified" ]; then
              offline_selection_require_artifact "$root" "$digest" "$bytes" "$verified"
            else
              external_artifact_digest_matches "$object" "$digest"
            fi; } || {
            installer_warn "strict offline public object missing or corrupt: $digest" || :
            exit 1
          }
      done <"$stage"
      receipt=$state/offline-public.tsv ;;
    prefer)
      # A missing unrelated object must not invalidate useful cached inputs.
      receipt=$state/offline-prefer-public.tsv ;;
  esac
  chmod 0600 "$stage" && mv -f "$stage" "$receipt"
)

installer_offline_restore_public() (
  [ "$(source_installation_mode_effective)" = offline ] || exit 1
  offline_public_restore_pinned "$@"
)

# Prefer-offline always uses the recoverable native acquisition path and can
# replay individual public release inputs. A receipt-selected digest is not independent proof:
# require the same explicit removable-media trust policy as automatic replay.
# Call only for independent artifacts or groups with independent native pins.
installer_prefer_cache_allowed() (
  [ "$(source_installation_mode_effective)" = prefer-offline ] &&
    [ "${EXTERNAL_CACHE_OFFLINE_TRUST:-false}" = true ]
)

# These helpers operate only in an already validated private receipt directory.
# A pointer is an index, not independent authority over the selected receipt.
offline_cache_publish_current() (
  umask 077
  directory=$1; digest=$2; name=${3:-current}
  external_private_directory "$directory" && external_digest_valid "$digest" || exit 1
  case "$name" in current|current-*) ;; *) exit 1 ;; esac
  case "$name" in *[!a-z0-9-]*) exit 1 ;; esac
  pointer=$directory/$name
  if [ -e "$pointer" ] || [ -L "$pointer" ]; then
    external_private_file "$pointer" || exit 1
    [ "$(cat "$pointer")" != "$digest" ] || exit 0
  fi
  temp=$(mktemp "$directory/.current.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  printf '%s\n' "$digest" >"$temp" && chmod 0600 "$temp" &&
    mv -f "$temp" "$pointer"
)

offline_cache_read_current() (
  directory=$1; name=${2:-current}
  external_private_directory "$directory" || exit 1
  case "$name" in current|current-*) ;; *) exit 1 ;; esac
  case "$name" in *[!a-z0-9-]*) exit 1 ;; esac
  pointer=$directory/$name
  external_private_file "$pointer" &&
    [ "$(external_regular_size "$pointer")" = 65 ] || exit 1
  IFS= read -r digest <"$pointer" || exit 1
  external_digest_valid "$digest" || exit 1
  printf '%s\n' "$digest"
)

installer_prefer_cached_public() (
  installer_prefer_cache_allowed || exit 1
  kind=$1; url=$2; destination=$3; pin=${4:-}
  # A current URL receipt survives failed runs and harmless plan/payload
  # changes. Only independent artifact callers opt into this path; metadata
  # and signatures must still follow their original acquisition policy.
  if [ "$kind" = artifact ] &&
     offline_public_restore_request "$url" "$destination" "$pin"; then
    exit 0
  fi
  state=$(installer_runtime_state_dir) || exit 1
  if ! external_private_file "$state/offline-prefer-public.tsv"; then
    root=$(external_cache_mount_root) || exit 1
    plan=$(installer_plan_value input_key) || exit 1
    external_digest_valid "$plan" || exit 1
    for parent in "$root/offline" "$root/offline/public-receipts" "$root/offline/public-receipts/$plan"; do
      external_private_directory "$parent" || exit 1
    done
    pointer=$parent/current
    external_private_file "$pointer" &&
      [ "$(external_regular_size "$pointer")" = 65 ] || exit 1
    IFS= read -r expected <"$pointer" || exit 1
    installer_offline_prepare_public "$expected" prefer || exit 1
  fi
  kind=$1; url=$2; destination=$3; pin=${4:-}
  offline_public_restore_pinned "$kind" "$url" "$destination" "$pin" prefer
)

# The caller must explicitly allow independent artifact reuse. A mutable
# URL receipt is never an upstream signature, nor an offline snapshot pin.
offline_public_restore_request() (
  umask 077
  installer_prefer_cache_allowed || exit 1
  url=$1; destination=$2; pin=${3:-}
  key=$(offline_public_request_key artifact "$url") || exit 1
  root=$(external_cache_mount_root) || exit 1
  external_private_directory "$root/offline" &&
    external_private_directory "$root/offline/public-requests" || exit 1
  receipt=$root/offline/public-requests/$key
  external_private_file "$receipt" &&
    [ "$(external_regular_size "$receipt")" -le 160 ] || exit 1
  IFS='|' read -r recorded_key digest bytes kind extra <"$receipt" || exit 1
  [ "$recorded_key" = "$key" ] && [ "$kind" = artifact ] && [ -z "$extra" ] || exit 1
  offline_public_restore_object "$key" "$digest" "$bytes" "$kind" "$destination" "$pin" prefer
)

# Also used by the selector before committing the effective mode. The receipt
# must already have been staged against the explicitly trusted snapshot pin.
offline_public_restore_pinned() (
  umask 077
  kind=$1; url=$2; destination=$3; pin=${4:-}; policy=${5:-strict}
  state=$(installer_runtime_state_dir) || exit 1
  case "$policy" in
    strict) receipt=$state/offline-public.tsv ;;
    prefer) receipt=$state/offline-prefer-public.tsv ;;
    *) exit 1 ;;
  esac
  external_private_file "$receipt" || exit 1
  key=$(offline_public_request_key "$kind" "$url") || exit 1
  row=$(awk -F '|' -v key="$key" -v kind="$kind" '
    NR>1 && $1==key && $4==kind {count++; row=$2 "|" $3}
    END {if(count!=1) exit 1; print row}
  ' "$receipt") || exit 1
  digest=${row%%|*}; bytes=${row#*|}
  offline_public_restore_object "$key" "$digest" "$bytes" "$kind" "$destination" "$pin" "$policy"
)

offline_public_restore_object() (
  umask 077
  key=$1; digest=$2; bytes=$3; kind=$4; destination=$5; pin=$6; policy=$7
  external_digest_valid "$key" && external_digest_valid "$digest" || exit 1
  [ -z "$pin" ] || [ "$pin" = "$digest" ] || exit 1
  case "$bytes" in ''|*[!0-9]*) exit 1 ;; esac
  [ "${#bytes}" -le 10 ] && [ "$bytes" -gt 0 ] && [ "$bytes" -le 2147483648 ] || exit 1
  root=$(external_cache_mount_root) || exit 1
  external_private_directory "$root/artifacts" &&
    external_private_directory "$root/artifacts/objects" || exit 1
  object=$root/artifacts/objects/$digest
  external_private_file "$object" &&
    [ "$(external_regular_size "$object")" = "$bytes" ] || exit 1
  temp=$(mktemp "$destination.offline.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  cp "$object" "$temp" &&
    [ "$(external_regular_size "$temp")" = "$bytes" ] &&
    source_verify_sha256 "$temp" "$digest" 'offline artifact' &&
    chmod 0600 "$temp" && mv -f "$temp" "$destination" || exit 1
  # Only prefer mode records reuse for a future snapshot. Strict replay
  # remains read-only, including its initial selector checks.
  if [ "$policy" = prefer ]; then
    offline_public_record_verified_object "$root" "$key" "$digest" "$bytes" "$kind" || :
  fi
)


# Private same-install component ledger. Only completed receipt publishers
# enter it; a candidate catalog is never a claim of full offline coverage.
installer_offline_component_record() (
  umask 077
  kind=$1; digest=$2
  case "$kind" in public|apt-archives|apt-bootstrap|apt-pre-pkgsel|apt-finish|python-digital-assets|python-waypaper|target-packages|bootstrap-packages|payload|npm-wrangler|packer-plugins|rustup-dist|bpf-linker-release|cargo-dotslash|cargo-uv) ;; *) exit 1 ;; esac
  external_digest_valid "$digest" || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  directory=$(offline_private_child "$state" offline-components) || exit 1
  dest=$directory/$kind
  if [ -e "$dest" ] || [ -L "$dest" ]; then
    external_private_file "$dest" && [ "$(cat "$dest")" = "$digest" ] || exit 1
  else
    temp=$(mktemp "$directory/.component.XXXXXX") || exit 1
    trap 'rm -f "$temp"' 0
    printf '%s\n' "$digest" >"$temp" && mv -f "$temp" "$dest" || exit 1
  fi
)
