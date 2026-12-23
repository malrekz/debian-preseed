#!/bin/sh
# Native target APT replay. A snapshot selector supplies independently pinned
# phase catalogs; this module never turns a cache marker into authorization.
# Only the public catalog export is exposed inside the target, read-only.
# The shared cache root and all credential data remain outside the chroot.

offline_apt_replay_phase_valid() (
  case "$1" in bootstrap|pre-pkgsel|finish) ;; *) exit 1 ;; esac
)

offline_apt_replay_public_dir() (
  [ -d "$1" ] && [ ! -L "$1" ] &&
    [ "$(installer_metadata_value "$1" uid_gid_mode)" = 0:0:755 ]
)

offline_apt_replay_public_file() (
  [ -f "$1" ] && [ ! -L "$1" ] &&
    [ "$(installer_metadata_value "$1" uid_gid_mode_links)" = 0:0:444:1 ]
)

offline_apt_replay_source() (
  root=$1; phase=$2; pin=$3
  offline_apt_replay_phase_valid "$phase" && external_digest_valid "$pin" || exit 1
  plan=$(installer_plan_value input_key) || exit 1
  external_digest_valid "$plan" || exit 1
  parent=$root
  for leaf in offline replay "$plan" "$phase"; do
    parent=$parent/$leaf
    external_private_directory "$parent" || exit 1
  done
  input=$parent/$pin
  offline_apt_replay_public_dir "$input" &&
    offline_apt_replay_public_dir "$input/objects" &&
    offline_apt_replay_public_file "$input/catalog.tsv" || exit 1
  printf '%s\n' "$input"
)

# Both exporters produce immutable, trusted-pin-bound manifests. Check
# actual bytes in a single native checksum process instead of spawning one
# hashing process per .deb. Callers first validate the entire manifest and
# verify that its relative paths identify regular members of a read-only tree.
offline_verify_public_tree() (
  directory=$1; checks=$2; label=$3
  [ -d "$directory" ] && [ ! -L "$directory" ] &&
    [ -s "$checks" ] && [ -f "$checks" ] && [ ! -L "$checks" ] || exit 1
  case "$checks" in /*) ;; *) exit 1 ;; esac
  cd "$directory" || exit 1
  installer_info "verifying offline $label content before disk selection" || :
  # BusyBox and GNU sha256sum both support the standard checksum-list
  # grammar. Do not retain potentially enormous per-file success output.
  if command -v sha256sum >/dev/null 2>&1; then
    installer_run_bounded 900 sha256sum -c "$checks" >/dev/null
  else
    installer_run_bounded 900 busybox sha256sum -c "$checks" >/dev/null
  fi
)

# Receipt inventory is authenticated by the selected manifest. A matching
# Btrfs generation is checked by the selector on the exclusively mounted
# read-only cache, after cold publication and its final transaction commit.
# This works with the restricted d-i applet set. If the seal is missing or
# stale, check actual bytes; never substitute coarse inode timestamps.
offline_verify_tree_proof() (
  umask 077
  root=$1; directory=$2; inventory=$3; pin=$4; proof=$5; label=$6
  access=${7:-public}; sealed=${8:-false}
  case "$access:$sealed" in public:true|public:false|private:true|private:false) ;; *) exit 1 ;; esac
  external_digest_valid "$pin" && external_digest_valid "$proof" || exit 1
  for parent in "$root/offline" "$root/offline/tree-proofs" "$root/offline/tree-proofs/$pin"; do
    external_private_directory "$parent" || exit 1
  done
  receipt=$parent/$proof.tsv
  external_private_file "$receipt" &&
    [ "$(external_regular_size "$receipt")" -le 67108864 ] &&
    source_verify_sha256 "$receipt" "$proof" 'offline tree verification receipt' || exit 1
  LC_ALL=C awk -F '|' -v header="cache-tree-proof-v1|$pin" -v access="$access" '
    FILENAME==ARGV[1] {
      if(NF!=3 || length($1)!=64 || $1~/[^a-f0-9]/ ||
         $2!~/^[1-9][0-9]*$/ || length($2)>11 || $2>17179869184 ||
         length($3)>512 || $3!~/^(objects|dists|pool)\/[A-Za-z0-9_+.%~\/:-]+$/ ||
         $3~/(^|\/)\.\.?($|\/)/ || $3~/\/\// || ($3 in expected)) exit 2
      if(access=="private" && $3!="objects/" $1) exit 2
      expected[$3]=$2; next
    }
    FNR==1 {if($0!=header) exit 2; next}
    NF!=9 || !($1 in expected) || seen[$1]++ ||
      $2!=expected[$1] || $3!~/^[1-9][0-9]*$/ || $4!="0" ||
      $5!="0" || (access=="public" ? $6!="444" : ($6!="400" && $6!="600")) ||
      $7!="1" || length($8)!=35 || length($9)!=35 {exit 2}
    {n++}
    END{for(path in expected) if(!seen[path]) exit 2; if(!n) exit 2}
  ' "$inventory" "$receipt" || exit 1
  if [ "$sealed" = true ]; then
    installer_info "offline $label cache verified at publication; Btrfs generation unchanged" || :
    exit 0
  fi
  # The generation is not known to be unchanged. The caller has validated
  # public tree structure; private CAS members require direct-file checks.
  if [ "$access" = private ]; then
    while IFS='|' read -r digest bytes relative; do
      external_private_file "$directory/$relative" &&
        [ "$(external_regular_size "$directory/$relative")" = "$bytes" ] || exit 1
    done <"$inventory"
  fi
  state=$(installer_runtime_state_dir) || exit 1
  checks=$(mktemp "$state/.tree-checks.XXXXXX") || exit 1
  trap 'rm -f "$checks"' 0
  trap 'exit 1' HUP INT TERM
  LC_ALL=C awk -F '|' '{print $1 "  " $3}' "$inventory" >"$checks" || exit 1
  offline_verify_public_tree "$directory" "$checks" "$label"
)

offline_verify_tree_inventory() (
  root=$1; directory=$2; inventory=$3; pin=$4; proof=$5; label=$6; sealed=${7:-false}
  if [ -n "$proof" ]; then
    offline_verify_tree_proof "$root" "$directory" "$inventory" "$pin" "$proof" "$label" public "$sealed"
  else
    state=$(installer_runtime_state_dir) || exit 1
    checks=$(mktemp "$state/.legacy-tree-checks.XXXXXX") || exit 1
    trap 'rm -f "$checks"' 0
    LC_ALL=C awk -F '|' '{print $1 "  " $3}' "$inventory" >"$checks" || exit 1
    offline_verify_public_tree "$directory" "$checks" "$label"
  fi
)

# Called once for each phase before authorizing offline installation. The
# consuming method verifies object bytes and the native APT owner independently
# checks Release signatures, package hashes, expiry and dependency policy.
installer_offline_prepare_apt_replay() (
  umask 077
  phase=$1; pin=$2; candidate=$3; proof=${4:-}; sealed=${5:-false}
  external_digest_valid "$candidate" || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  root=$(external_cache_mount_root) || exit 1
  input=$(offline_apt_replay_source "$root" "$phase" "$pin") || exit 1
  [ "$(external_regular_size "$input/catalog.tsv")" -le 8388608 ] || exit 1
  header=$(offline_apt_manifest_header apt-replay-v1 "$phase") || exit 1
  source_verify_sha256 "$input/catalog.tsv" "$pin" 'offline APT replay catalog' || exit 1
  LC_ALL=C awk -F '|' -v header="$header|$candidate" '
    NR==1 {if($0!=header) exit 2; next}
    NF!=4 || $1!~/^(package|index|release)$/ ||
      length($2)!=64 || $2~/[^0-9a-f]/ ||
      length($3)!=64 || $3~/[^0-9a-f]/ ||
      $4!~/^[1-9][0-9]*$/ || length($4)>10 || $4>8589934592 ||
      ($1!="package" && $4>1073741824) ||
      ($1=="package" && $2!=$3) || seen[$1 SUBSEP $2]++ {exit 2}
    $1=="release" {release=1}
    $1=="index" {index_row=1}
    $1=="package" {package=1}
    NR>32768 {exit 2}
    END {if(!release || !index_row || !package) exit 2}
  ' "$input/catalog.tsv" || exit 1
  # Verify structural presence and the actual exported bytes before
  # partitioning. The native APT method still verifies size/hash on use.
  objects=$(mktemp "$state/.apt-replay-objects.XXXXXX") || exit 1
  temp=$(mktemp "$state/.apt-replay-pin.XXXXXX") || { rm -f "$objects"; exit 1; }
  trap 'rm -f "$objects" "$temp"' 0
  # A sealed inventory has already been checked using no-follow native
  # metadata APIs at publication. Avoid enumerating the package directory.
  if [ "$sealed" != true ] || [ -z "$proof" ]; then
    sealed=false
    find "$input/objects" -maxdepth 1 ! -type d ! -type f >"$objects" || exit 1
    [ ! -s "$objects" ] || exit 1
    find "$input/objects" -maxdepth 1 -type f >"$objects" || exit 1
  fi
  LC_ALL=C awk -F '|' -v sealed="$sealed" '
    FILENAME==ARGV[1] {name=$0; sub(/^.*\//,"",name)
      if(length(name)!=64 || name~/[^a-f0-9]/ || ++count>32768) exit 2
      present[name]=1; next}
    FNR>1 {
      if((sealed!="true" && !present[$3]) || ($3 in lengths && lengths[$3]!=$4)) exit 2
      lengths[$3]=$4
    }
    END {for(digest in lengths) printf "%s|%s|objects/%s\n", digest, lengths[digest], digest}
  ' "$objects" "$input/catalog.tsv" >"$temp" || exit 1
  offline_verify_tree_inventory "$root" "$input" "$temp" "$pin" "$proof" "APT $phase" "$sealed" || exit $?
  receipt=$state/offline-apt-replay-$phase
  if [ -e "$receipt" ] || [ -L "$receipt" ]; then
    external_private_file "$receipt" && [ "$(cat "$receipt")" = "$pin|$candidate" ] || exit 1
    exit 0
  fi
  printf '%s|%s\n' "$pin" "$candidate" >"$temp" &&
    mv "$temp" "$receipt"
)

offline_apt_replay_target_base() (
  target=$1
  [ "$target" = "${TARGET_ROOT:-/target}" ] && [ "$target" != / ] || exit 1
  case "${DIR_APT:-}" in /*) ;; *) exit 1 ;; esac
  case "$DIR_APT" in *[!A-Za-z0-9/_.-]*) exit 1 ;; esac
  base=$target$DIR_APT/.installer-offline-apt
  installer_apt_safe_path "$base" || exit 1
  awk -v target="$target" '$2==target {found=1} END{exit !found}' /proc/mounts || exit 1
  printf '%s\n' "$base"
)

offline_apt_replay_mounted() (
  awk -v path="$1" '
    $2==path {n++; if($4~/(^|,)ro(,|$)/ && $4~/(^|,)nodev(,|$)/ &&
      $4~/(^|,)nosuid(,|$)/ && $4~/(^|,)noexec(,|$)/) secure++}
    END {exit !(n==1 && secure==1)}
  ' /proc/mounts
)

# APT executes the trusted program from the target filesystem, not the USB.
# Only native local methods and the replaced http(s) methods are discoverable.
offline_apt_replay_methods() (
  umask 022
  target=$1; base=$2
  state=$(installer_runtime_state_dir) || exit 1
  ready=$state/offline-apt-methods.ready
  if [ -e "$ready" ] || [ -L "$ready" ]; then
    external_private_file "$ready" && [ "$(cat "$ready")" = "$base" ] &&
      offline_apt_replay_public_dir "$base" &&
      offline_apt_replay_public_dir "$base/methods" || exit 1
    exit 0
  fi
  [ ! -e "$base" ] && [ ! -L "$base" ] || exit 1
  [ -x "$target$DIR_USR_BIN/python3" ] || {
    installer_error 'offline native APT requires Python 3 in the selected bootstrap package closure' || :
    exit 1
  }
  mkdir -m 0755 "$base" || exit 1
  mkdir -m 0755 "$base/methods" || exit 1
  installer_fetch_file "$(installer_seed_base '')" \
    "$(installer_repo_file_value scripts/common/offline-apt-method.py)" "$base/methods/http" 0755 || exit 1
  ln -s http "$base/methods/https" || exit 1
  for name in file copy store gpgv sqv rred cdrom; do
    path=$DIR_USR_LIB/apt/methods/$name
    [ -x "$target$path" ] || continue
    ln -s "$path" "$base/methods/$name" || exit 1
  done
  [ -L "$base/methods/file" ] && [ -L "$base/methods/store" ] &&
    { [ -L "$base/methods/gpgv" ] || [ -L "$base/methods/sqv" ]; } || exit 1
  temp=$(mktemp "$state/.apt-replay-methods.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  printf '%s\n' "$base" >"$temp" && chmod 0600 "$temp" && mv "$temp" "$ready"
)

installer_offline_apt_stage_phase() (
  umask 077
  target=$1; phase=$2
  offline_apt_replay_phase_valid "$phase" || exit 1
  [ "$(source_installation_mode_effective)" = offline ] || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  receipt=$state/offline-apt-replay-$phase
  external_private_file "$receipt" || exit 1
  IFS='|' read -r pin candidate extra <"$receipt" || exit 1
  [ -z "$extra" ] && external_digest_valid "$pin" &&
    external_digest_valid "$candidate" || exit 1
  root=$(external_cache_mount_root) || exit 1
  input=$(offline_apt_replay_source "$root" "$phase" "$pin") || exit 1
  base=$(offline_apt_replay_target_base "$target") || exit 1
  offline_apt_replay_methods "$target" "$base" || exit 1
  mountpoint=$base/$phase
  owned=$state/offline-apt-mounted-$phase
  if [ -e "$owned" ] || [ -L "$owned" ]; then
    external_private_file "$owned" &&
      [ "$(cat "$owned")" = "$pin" ] &&
      offline_apt_replay_mounted "$mountpoint" || exit 1
  else
    [ ! -e "$mountpoint" ] && [ ! -L "$mountpoint" ] || exit 1
    mkdir -m 0755 "$mountpoint" || exit 1
    mount --bind "$input" "$mountpoint" || { rmdir "$mountpoint"; exit 1; }
    if ! mount -o remount,bind,ro,nodev,nosuid,noexec "$mountpoint" ||
       ! offline_apt_replay_mounted "$mountpoint" ||
       ! source_verify_sha256 "$mountpoint/catalog.tsv" "$pin" 'mounted offline APT catalog'; then
      umount "$mountpoint" || exit 76
      rmdir "$mountpoint" || :
      exit 1
    fi
    temp=$(mktemp "$state/.apt-replay-mounted.XXXXXX") || exit 76
    trap 'rm -f "$temp"' 0
    printf '%s\n' "$pin" >"$temp" && mv "$temp" "$owned" || exit 76
    trap - 0
  fi
  active=$state/offline-apt-active
  temp=$(mktemp "$state/.apt-replay-active.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  printf '%s|%s\n' "$phase" "$pin" >"$temp" && mv "$temp" "$active"
)

# Render the current phase into a caller-owned config transaction. Do not
# overwrite package preference, trust, signing-key or freshness settings.
installer_offline_apt_render_config() (
  target=$1
  state=$(installer_runtime_state_dir) || exit 1
  active=$state/offline-apt-active
  external_private_file "$active" || exit 1
  IFS='|' read -r phase pin extra <"$active" || exit 1
  [ -z "$extra" ] && offline_apt_replay_phase_valid "$phase" &&
    external_digest_valid "$pin" || exit 1
  base=$(offline_apt_replay_target_base "$target") || exit 1
  offline_apt_replay_mounted "$base/$phase" || exit 1
  inside=${base#"$target"}
  printf 'Dir::Bin::Methods "%s/methods";\n' "$inside"
  printf 'Acquire::OfflineReplay::Catalog "%s/%s/catalog.tsv";\n' "$inside" "$phase"
  printf 'Acquire::OfflineReplay::CatalogSHA256 "%s";\n' "$pin"
  printf '%s\n' 'Acquire::By-Hash "false";' 'Acquire::PDiffs "false";' \
    '#clear Acquire::CompressionTypes::Order;' \
    'Acquire::CompressionTypes::Order { "uncompressed"; };' \
    'Acquire::Retries "0";'
)

# Advance at a supervised native phase boundary, where no APT owner is
# active. The policy publisher also recreates this leaf on directory swaps.
installer_offline_apt_activate_phase() (
  umask 077
  target=$1; phase=$2
  installer_offline_apt_stage_phase "$target" "$phase" || exit "$?"
  dest=$target$DIR_APT_CONF_D/97installer-offline-replay
  installer_apt_safe_path "$dest" || exit 1
  temp=$(mktemp "$target$DIR_APT_CONF_D/.offline-replay.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  installer_offline_apt_render_config "$target" >"$temp" &&
    chmod 0644 "$temp" && mv "$temp" "$dest"
)

installer_offline_apt_finish() (
  umask 077
  state=$(installer_runtime_state_dir) || exit 1
  ready=$state/offline-apt-methods.ready
  [ -e "$ready" ] || { [ ! -L "$ready" ]; exit $?; }
  external_private_file "$ready" || exit 1
  target=$1
  base=$(offline_apt_replay_target_base "$target") || exit 1
  [ "$(cat "$ready")" = "$base" ] || exit 1
  # Keep a no-network acquire policy in effect until the later final policy
  # publication. Remove media binds first, leaving no accessible catalog.
  # Any unexpected acquisition after this point fails locally.
  for phase in bootstrap pre-pkgsel finish; do
    owned=$state/offline-apt-mounted-$phase
    [ -e "$owned" ] || { [ ! -L "$owned" ] || exit 1; continue; }
    external_private_file "$owned" &&
      offline_apt_replay_mounted "$base/$phase" || exit 1
    umount "$base/$phase" || exit 76
    rmdir "$base/$phase" && rm -f "$owned" || exit 1
  done
)

# Final policy publication removes the temporary replay leaf and its trusted
# method directory after all cache mounts have already been released.
installer_offline_apt_cleanup_methods() (
  state=$(installer_runtime_state_dir) || exit 1
  ready=$state/offline-apt-methods.ready
  [ -e "$ready" ] || { [ ! -L "$ready" ]; exit $?; }
  external_private_file "$ready" || exit 1
  target=$1
  base=$(offline_apt_replay_target_base "$target") || exit 1
  [ "$(cat "$ready")" = "$base" ] &&
    offline_apt_replay_public_dir "$base" &&
    offline_apt_replay_public_dir "$base/methods" || exit 1
  for phase in bootstrap pre-pkgsel finish; do
    [ ! -e "$base/$phase" ] && [ ! -L "$base/$phase" ] || exit 1
  done
  for name in http https file copy store gpgv sqv rred cdrom; do
    rm -f "$base/methods/$name" || exit 1
  done
  rmdir "$base/methods" && rmdir "$base" || exit 1
  rm -f "$ready" "$state/offline-apt-active"
)
