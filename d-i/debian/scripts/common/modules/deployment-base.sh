#!/bin/sh
# A native bootstrap checkpoint is built from public Debian packages in an
# independent subvolume. It is not a clone of the installed target, and it
# never contains the final account, rendered payload or private enrollment.
# Opt-in until the native installer matrix has been qualified.

deployment_base_policy() (
  [ "${EXTERNAL_CACHE_DEPLOYMENT_BASE:-false}:${EXTERNAL_CACHE_ENABLE:-false}:${EXTERNAL_CACHE_OFFLINE_TRUST:-false}" = true:true:true ] || exit 1
  case "$(source_installation_mode_effective)" in online|prefer-offline|offline) ;; *) exit 1 ;; esac
  [ "$(installer_plan_value mode)" = fresh ] || exit 1
  case "$(installer_plan_value filesystem)" in btrfs|f2fs|ext4|xfs|vm) ;; *) exit 1 ;; esac
  [ "${INSTALLER_ARCH_CLASS:-}" = amd64 ] || exit 1
  # A reused base is not a substitute for the native security upgrade.
  plan=$(installer_class_plan_path) || exit 1
  LC_ALL=C awk -F '\t' '
    $1=="answer" && $3=="pkgsel/upgrade" && $4=="select" {
      if($5!="safe-upgrade" && $5!="full-upgrade") exit 2
      count++
    }
    END {if(count!=1) exit 2}
  ' "$plan" || exit 1
  # The stage deliberately never inherits a proxy or its credentials.
  [ -z "${http_proxy:-}${https_proxy:-}${HTTP_PROXY:-}${HTTPS_PROXY:-}${all_proxy:-}${ALL_PROXY:-}" ] || exit 1
  for tool in btrfs unshare mount umount chroot blkid env debootstrap gpgv; do
    command -v "$tool" >/dev/null 2>&1 || exit 1
  done
  [ -r /usr/share/keyrings/archive.gpg ] || exit 1
  external_cache_mount_root >/dev/null
)

# Translate only the known native argument contract. The original native
# command is untouched on unfamiliar flags, custom scripts or mirrors.
# Keep the exact components, include/exclude and variant in the cache key.
deployment_base_arguments() (
  suite=$1; shift
  case "$suite" in forky|trixie) ;; *) exit 1 ;; esac
  components=; includes=; excludes=; variant=; mirror=
  installer=0; resolve=0
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --components=*) [ -z "$components" ] || exit 1; components=${1#*=} ;;
      --include=*) [ -z "$includes" ] || exit 1; includes=${1#*=} ;;
      --exclude=*) [ -z "$excludes" ] || exit 1; excludes=${1#*=} ;;
      --variant=*) [ -z "$variant" ] || exit 1; variant=${1#*=} ;;
      --debian-installer) [ "$installer" = 0 ] || exit 1; installer=1 ;;
      --resolve-deps) [ "$resolve" = 0 ] || exit 1; resolve=1 ;;
      --keyring=/usr/share/keyrings/archive.gpg|--force-check-gpg|--no-check-gpg)
        # Reconstruct the public stage using mandatory Debian archive
        # signature validation even if native HTTPS bootstrap uses TLS.
        : ;;
      "$suite")
        [ "$#" -ge 3 ] && [ "$#" -le 4 ] && [ "$2" = "$TARGET_ROOT" ] || exit 1
        mirror=$3
        # The native optional trailing script may name only the exact
        # distribution-owned default. A custom bootstrap remains native.
        if [ "$#" -eq 4 ]; then
          [ "$4" = "/usr/share/debootstrap/scripts/$suite" ] || exit 1
        fi
        break ;;
      *) exit 1 ;;
    esac
    shift
  done
  [ "$installer:$resolve" = 1:1 ] && [ -n "$mirror" ] || exit 1
  case "$variant" in ''|minbase) ;; *) exit 1 ;; esac
  case "$components" in ''|*[!a-z,-]*) exit 1 ;; esac
  case ",$components," in *,main,*) ;; *) exit 1 ;; esac
  # Only distribution components and the approved public bootstrap
  # additions are permitted in an independently generated checkpoint.
  LC_ALL=C awk -F ',' '
    {for(i=1;i<=NF;i++) if($i!~/^(main|contrib|non-free|non-free-firmware)$/ || seen[$i]++) exit 2}
  ' <<EOF || exit 1
$components
EOF
  for list in "$includes" "$excludes"; do
    case "$list" in *[!a-z0-9+.,-]*) exit 1 ;; esac
    [ "${#list}" -le 4096 ] || exit 1
  done
  # Native HTTPS bootstrap may append apt-transport-https and a second
  # ca-certificates entry. Treat repeated public additions as a set, while
  # refusing unreviewed includes or empty comma-delimited members.
  includes=$(LC_ALL=C awk -F ',' '
    NF==0 {next}
    {
      for(i=1;i<=NF;i++) {
        if($i!~/^(initramfs-tools|busybox|mokutil|openssl|libssl3t64|libssl3|shim-signed|cryptsetup|kmod|gzip|zstd|gpg|gpgv|python3|ca-certificates|apt-transport-https|debian-archive-keyring)$/) exit 2
        if(!seen[$i]++) {printf "%s%s", sep, $i; sep=","}
      }
    }
    END {printf "\n"}
  ' <<EOF
$includes
EOF
  ) || exit 1
  # Only public Debian mirrors explicitly used/supported by this installer;
  # never serialize arbitrary URLs, query strings, proxies or auth material.
  mirror=${mirror%/}
  case "$mirror" in
    https://mirrors.glesys.net/debian|https://deb.debian.org/debian|http://deb.debian.org/debian|https://ftp.debian.org/debian|http://ftp.debian.org/debian)
      source_network_acquisition_allowed || exit 1 ;;
    file:///*)
      [ "$(source_installation_mode_effective)" = offline ] &&
        [ "$mirror" = "$(installer_offline_bootstrap_mirror "$suite")" ] || exit 1 ;;
    *) exit 1 ;;
  esac
  printf '%s\n%s\n%s\n%s\n%s\n' "$components" "$includes" "$excludes" "$variant" "$mirror"
)

# Normalize only the known native bootstrap invocation. This is a pure argv
# transformation: the caller owns the verified selected suite and mirror.
# Media's codename and unsigned CD flags must never select a network archive.
deployment_bootstrap_retarget() (
  selected=$1; native=$2; mirror=$3; shift 3
  case "$selected:$native" in forky:forky|forky:trixie|trixie:forky|trixie:trixie) ;; *) exit 1 ;; esac
  case "$mirror" in
    https://mirrors.glesys.net/debian|https://deb.debian.org/debian|http://deb.debian.org/debian|https://ftp.debian.org/debian|http://ftp.debian.org/debian)
      source_network_acquisition_allowed || exit 1 ;;
    file:///*)
      [ "$(source_installation_mode_effective)" = offline ] &&
        [ "$mirror" = "$(installer_offline_bootstrap_mirror "$selected")" ] || exit 1 ;;
    *) exit 1 ;;
  esac
  installer=0; resolve=0; components=0
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --debian-installer) [ "$installer" = 0 ] || exit 1; installer=1 ;;
      --resolve-deps) [ "$resolve" = 0 ] || exit 1; resolve=1 ;;
      --components=*)
        [ "$components" = 0 ] || exit 1; components=1
        value=${1#*=}
        case "$value" in main|main,contrib|main,non-free-firmware|main,contrib,non-free,non-free-firmware) ;; *) exit 1 ;; esac ;;
      --include=*|--exclude=*)
        value=${1#*=}
        case "$value" in ''|*[!a-z0-9+.,-]*) exit 1 ;; esac
        [ "${#value}" -le 4096 ] || exit 1 ;;
      --variant=minbase) ;;
      --keyring=/usr/share/keyrings/archive.gpg|--force-check-gpg|--no-check-gpg)
        shift; continue ;;
      "$native")
        [ "$installer:$resolve:$components" = 1:1:1 ] || exit 1
        [ "$#" -ge 3 ] && [ "$#" -le 4 ] && [ "$2" = "$TARGET_ROOT" ] || exit 1
        case "$3" in
          file:///cdrom|file:///cdrom/|"$mirror"|"$mirror/") ;;
          https://mirrors.glesys.net/debian|https://mirrors.glesys.net/debian/|https://deb.debian.org/debian|https://deb.debian.org/debian/|http://deb.debian.org/debian|http://deb.debian.org/debian/|https://ftp.debian.org/debian|https://ftp.debian.org/debian/|http://ftp.debian.org/debian|http://ftp.debian.org/debian/) 
            source_network_acquisition_allowed || exit 1 ;;
          *) exit 1 ;;
        esac
        if [ "$#" -eq 4 ]; then
          [ "$4" = "/usr/share/debootstrap/scripts/$native" ] || exit 1
        fi
        printf '%s\n' --keyring=/usr/share/keyrings/archive.gpg --force-check-gpg "$selected" "$2" "$mirror"
        if [ "$#" -eq 4 ]; then
          printf '%s\n' "/usr/share/debootstrap/scripts/$selected"
        fi
        exit 0 ;;
      *) exit 1 ;;
    esac
    printf '%s\n' "$1"
    shift
  done
  exit 1
)

# Reuse only explicitly selected, distribution-provided public data packages
# during independent bootstrap. Do not move services, drivers, vendor builds,
# release-qualified selectors or generated configuration into this phase.
# A package with any non-bare selection is deferred to the current APT solver.
deployment_base_public_packages() (
  plan=$1; excludes=$2; scope=${3:-standard}
  case "$scope" in standard|extended|native) ;; *) exit 1 ;; esac
  external_private_file "$plan" || exit 1
  LC_ALL=C awk -F '\t' -v excludes="$excludes" -v scope="$scope" '
    BEGIN {
      n=split(excludes,items,",")
      for(i=1;i<=n;i++) excluded[items[i]]=1
      # Exact reviewed names shared by the supported desktop class plans.
      n=split("fonts-noto-core fonts-noto-mono fonts-noto-cjk fonts-noto-color-emoji fonts-font-awesome fonts-dejavu-extra fonts-crosextra-carlito fonts-crosextra-caladea qttranslations5-l10n qt6-translations-l10n poppler-data tesseract-ocr-eng tesseract-ocr-swe",items," ")
      if(scope!="native") for(i=1;i<=n;i++) allowed[items[i]]=1
      # Keep the original data cohort independently discoverable. The
      # extended cohort contains explicit public font/icon/keyboard data
      # requests found in both desktop suite plans, never wildcard matches.
      if(scope=="extended") {
        n=split("fonts-symbola fonts-texgyre fonts-dejavu fonts-liberation2 xkb-data adwaita-icon-theme breeze-icon-theme papirus-icon-theme gnome-human-icon-theme moka-icon-theme numix-icon-theme oxygen-icon-theme dmz-cursor-theme breeze-cursor-theme",items," ")
        for(i=1;i<=n;i++) allowed[items[i]]=1
      }
    }
    $1=="package" {
      if(NF!=2 || ++count>16384 ||
         $2 !~ /^[a-z0-9][a-z0-9+.-]*(:[a-z0-9-]+)?(=[A-Za-z0-9.+:~%-]+|\/[a-zA-Z0-9.+-]+)?$/) {bad=1; exit 2}
      name=$2; sub(/[:=\/].*$/,"",name)
      if(name in allowed) {
        if($2==name) selected[name]=1
        else qualified[name]=1
      }
    }
    END {
      if(bad || !count) exit 2
      for(name in selected) if(!qualified[name] && !excluded[name]) print name
    }
  ' "$plan"
)

# Normalize the effective additions before computing the checkpoint key.
# Preserve the original native invocation for all misses and failures.
deployment_base_expand_arguments() (
  args=$1; scope=${2:-standard}
  {
    IFS= read -r components &&
    IFS= read -r includes &&
    IFS= read -r excludes &&
    IFS= read -r variant &&
    IFS= read -r mirror
  } <<EOF || exit 1
$args
EOF
  plan=$(installer_class_plan_path) || exit 1
  extra=$(deployment_base_public_packages "$plan" "$excludes" "$scope") || exit 1
  if [ -n "$extra" ]; then
    extra=$(printf '%s\n' "$extra" | LC_ALL=C sort | LC_ALL=C awk 'NF {printf "%s%s", sep, $0; sep=","} END {printf "\n"}') || exit 1
    includes=${includes:+$includes,}$extra
  fi
  # Offline native bootstrap always includes python3 for local APT replay.
  # Ensure public cold checkpoints contain it as well; normalize the exact
  # package set, independent of argument order and duplicate additions.
  case ",$includes," in *,python3,*) ;; *) includes=${includes:+$includes,}python3 ;; esac
  case ",$excludes," in *,python3,*) exit 1 ;; esac
  includes=$(printf '%s\n' "$includes" | tr ',' '\n' | LC_ALL=C sort -u |
    LC_ALL=C awk 'NF {printf "%s%s", sep, $0; sep=","} END {printf "\n"}') || exit 1
  printf '%s\n%s\n%s\n%s\n%s\n' "$components" "$includes" "$excludes" "$variant" "$mirror"
)

# The installed dpkg status is authoritative. Never construct status records
# or claim an included package merely because its name appears in the plan.
deployment_base_packages_installed() (
  base=$1; args=$2; volume_stage=${3:-}; volume_map=${4:-}
  deployment_base_tree_owned "$base" "$volume_stage" "$volume_map" || exit 1
  {
    IFS= read -r components &&
    IFS= read -r includes
  } <<EOF || exit 1
$args
EOF
  [ -n "$includes" ] || exit 0
  [ -x "$base/usr/bin/dpkg-query" ] || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  work=$(mktemp "$state/.base-installed.XXXXXX") || exit 1
  trap 'rm -f "$work"' 0
  LC_ALL=C deployment_stage_command 60 chroot "$base" /usr/bin/dpkg-query \
    -W -f='${Package}\t${Architecture}\t${Status}\n' >"$work" || exit "$?"
  LC_ALL=C awk -F '\t' -v includes="$includes" '
    BEGIN {n=split(includes,items,","); for(i=1;i<=n;i++) wanted[items[i]]=1}
    NF!=3 {bad=1; exit 2}
    $1 in wanted && ($2=="amd64" || $2=="all") && $3=="install ok installed" {present[$1]++}
    END {
      if(bad) exit 2
      for(name in wanted) if(present[name]!=1) exit 2
    }
  ' "$work"
)

# Strict disconnected replay may reuse a public checkpoint ONLY when its
# entire installed package inventory equals the pinned bootstrap receipt.
# The receipt is bound to the prepared offline selection's authenticated
# payload and exact offline candidate; a missing receipt is an optional miss.
deployment_base_offline_inventory() (
  root=$1
  [ "$(source_installation_mode_effective)" = offline ] || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  selection=$state/offline-selection.tsv
  external_private_file "$selection" &&
    [ "$(external_regular_size "$selection")" -le 4096 ] || exit 1
  header=$(offline_apt_manifest_header offline-selection-v1 prepared) || exit 1
  [ "$(sed -n '1p' "$selection")" = "$header" ] || exit 1
  candidate=$(offline_selection_field "$selection" candidate) || exit 1
  plan=$(installer_plan_value input_key) || exit 1
  external_digest_valid "$candidate" && external_digest_valid "$plan" || exit 1
  for directory in "$root/offline" "$root/offline/snapshots" "$root/offline/snapshots/$plan" \
    "$root/offline/bootstrap-package-receipts" "$root/offline/bootstrap-package-receipts/$plan"; do
    external_private_directory "$directory" || exit 1
  done
  record=$root/offline/snapshots/$plan/$candidate.tsv
  external_private_file "$record" &&
    [ "$(external_regular_size "$record")" -le 16384 ] &&
    [ "$(deployment_digest "$record")" = "$candidate" ] || exit 1
  header=$(offline_apt_manifest_header offline-candidate-v1 unqualified) || exit 1
  [ "$(sed -n '1p' "$record")" = "$header" ] || exit 1
  pin=$(LC_ALL=C awk -F '|' '
    $1=="component" && $2=="bootstrap-packages" && NF==3 {n++; d=$3}
    END {if(n!=1) exit 2; print d}
  ' "$record") || exit 1
  external_digest_valid "$pin" || exit 1
  inventory=$root/offline/bootstrap-package-receipts/$plan/$pin.tsv
  external_private_file "$inventory" &&
    [ "$(external_regular_size "$inventory")" -le 8388608 ] &&
    [ "$(deployment_digest "$inventory")" = "$pin" ] || exit 1
  header=$(offline_apt_manifest_header bootstrap-packages-v1 all) || exit 1
  [ "$(sed -n '1p' "$inventory")" = "$header" ] || exit 1
  printf '%s\n' "$inventory"
)

deployment_base_offline_compare() (
  raw=$1; inventory=$2
  # Compare exact installed package, version and architecture sets. Reject
  # duplicate, incomplete or unexpected status data; do not compare only
  # explicitly requested names or infer success from the base key.
  LC_ALL=C awk -F '|' '
    FILENAME==ARGV[1] {
      if(FNR==1) next
      if(NF!=3 || $1!~/^[a-z0-9][a-z0-9+.-]*$/ ||
        $2!~/^[A-Za-z0-9.+:~%-]+$/ || $3!~/^[a-z0-9][a-z0-9-]*$/ ||
        ++expected>16384 || wanted[$1 SUBSEP $3]++) {bad=1; next}
      versions[$1 SUBSEP $3]=$2
      next
    }
    NF!=4 {bad=1; next}
    $1!="installed" {bad=1; next}
    {
      key=$2 SUBSEP $4
      if(!(key in wanted) || seen[key]++ || versions[key]!=$3) bad=1
      actual++
    }
    END {exit (bad || expected<1 || expected!=actual)}
  ' "$inventory" "$raw"
)

deployment_base_offline_match() (
  base=$1; volume_stage=${2:-}; volume_map=${3:-}
  mode=$(source_installation_mode_effective) || exit 1
  [ "$mode" = offline ] || exit 0
  deployment_base_tree_owned "$base" "$volume_stage" "$volume_map" || exit 1
  root=$(external_cache_mount_root) || exit 1
  inventory=$(deployment_base_offline_inventory "$root") || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  work=$(mktemp "$state/.base-offline.XXXXXX") || exit 1
  trap 'rm -f "$work"' 0
  LC_ALL=C deployment_stage_command 60 chroot "$base" /usr/bin/dpkg-query \
    -W -f='${db:Status-Status}|${Package}|${Version}|${Architecture}\n' >"$work" || exit "$?"
  [ "$(external_regular_size "$work")" -le 8388608 ] &&
    [ "$(external_cache_mount_root)" = "$root" ] &&
    deployment_base_offline_compare "$work" "$inventory"
)

deployment_base_key() (
  suite=$1; args=$2
  compatibility=$(deployment_compatibility_key) || exit 1
  # A signed public archive mirror is transport, not package-system
  # identity. A validated offline local mirror may therefore discover the
  # same key as online, but it must additionally prove the pinned inventory.
  # Native tool, suite script, keyring and exact package arguments remain
  # part of the compatibility identity.
  for file in /usr/sbin/debootstrap /usr/share/debootstrap/functions \
    "/usr/share/debootstrap/scripts/$suite" /usr/share/keyrings/archive.gpg; do
    [ -f "$file" ] || exit 1
  done
  tools=$(for file in /usr/sbin/debootstrap /usr/share/debootstrap/functions \
    "/usr/share/debootstrap/scripts/$suite" /usr/share/keyrings/archive.gpg; do
    source_sha256 <"$file" || exit 1
  done) || exit 1
  canonical=$(printf '%s\n' "$args" | LC_ALL=C awk 'NR<5 {print} END {if(NR!=5) exit 2}') || exit 1
  sum=$(printf 'deployment-public-base-v3\n%s\n%s\n%s\n%s\n' \
    "$compatibility" "$suite" "$canonical" "$tools" | source_sha256) || exit 1
  digest=${sum%% *}
  external_digest_valid "$digest" || exit 1
  printf '%s\n' "$digest"
)

deployment_base_target_device() (
  # Only the already-created, mounted, fresh target may supply scratch.
  [ -n "${TARGET_ROOT:-}" ] && [ "$TARGET_ROOT" != / ] &&
    [ -d "$TARGET_ROOT" ] && [ "$(readlink -f "$TARGET_ROOT")" = "$TARGET_ROOT" ] || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  external_private_directory "$state" &&
    [ -f "$state/storage-layout.done" ] && [ ! -L "$state/storage-layout.done" ] || exit 1
  installer_mounts_find_record "$TARGET_ROOT" /proc/mounts || exit 1
  fs=$INSTALLER_MOUNT_FSTYPE
  case "$(installer_plan_value filesystem):$fs" in
    btrfs:btrfs|vm:btrfs|f2fs:f2fs|ext4:ext4|xfs:xfs) ;;
    *) exit 1 ;;
  esac
  case ",$INSTALLER_MOUNT_OPTIONS," in *,rw,*) ;; *) exit 1 ;; esac
  device=$(readlink -f "$INSTALLER_MOUNT_SOURCE") || exit 1
  case "$device" in /dev/*) ;; *) exit 1 ;; esac
  [ -b "$device" ] || exit 1
  metadata=$(blkid -p -o export "$device" 2>/dev/null) || exit 1
  [ "$(printf '%s\n' "$metadata" | sed -n 's/^TYPE=//p')" = "$fs" ] || exit 1
  label=$(printf '%s\n' "$metadata" | sed -n 's/^LABEL=//p')
  case "$label" in DEBIAN_CACHE|DEBIAN_SECRETS) exit 1 ;; esac
  uuid=$(printf '%s\n' "$metadata" | sed -n 's/^UUID=//p')
  external_uuid_valid "$uuid" || exit 1
  if [ "$fs" = btrfs ]; then
    external_mounted_single_device "$TARGET_ROOT" "$device" "$uuid" || exit 1
  fi
  printf '%s|%s|%s\n' "$device" "$fs" "$uuid"
)

# Every live target mount must be an entry created by the current layout.
# Do not traverse d-i device/proc/sys trees, unrelated bind mounts or a
# previously installed system when looking for pristine target state.
deployment_base_mount_plan() (
  fstab=$1; mounts=$2; target=$3; mode=${4:-validate}
  case "$mode" in validate|records|personal) ;; *) exit 1 ;; esac
  LC_ALL=C awk -v target="$target" -v mode="$mode" '
    function subvolume(options, fields,n,i,v) {
      n=split(options,fields,","); v=""
      for(i=1;i<=n;i++) if(fields[i]~/^subvol=/) {
        if(v!="") return "invalid"
        v=substr(fields[i],8)
        sub(/^\//,"",v)
        if(v!~/^[A-Za-z0-9_.\/+@-]+$/ || v~/\/\/|(^|\/)[.][.]?(\/|$)/) return "invalid"
      }
      return v
    }
    function subid(options, fields,n,i,v) {
      n=split(options,fields,","); v=""
      for(i=1;i<=n;i++) if(fields[i]~/^subvolid=/) {
        if(v!="" || fields[i]!~/^subvolid=[0-9]+$/) return "invalid"
        v=substr(fields[i],10)
      }
      return v
    }
    FILENAME==ARGV[1] {
      if($0~/^[[:space:]]*#/ || NF==0) next
      if($2!~/^\/[A-Za-z0-9_.\/+@-]*$/ || $2~/\/\/|(^|\/)[.][.]?(\/|$)/) next
      if($3!~/^(btrfs|xfs|f2fs|ext4|vfat|tmpfs)$/) next
      path=($2=="/"?target:target $2)
      if(path in fs) {bad=1; next}
      if($3=="tmpfs") {
        if($1!="tmpfs") {bad=1; next}
      } else if($1!~/^(UUID=[A-Fa-f0-9-]+|\/dev\/[A-Za-z0-9_.\/+-]+)$/) {bad=1; next}
      fs[path]=$3
      source[path]=$1
      if($3=="btrfs") {
        subvol[path]=subvolume($4)
        subvolid[path]=subid($4)
        if(subvol[path]=="invalid" || subvolid[path]=="invalid") bad=1
      }
      next
    }
    $2==target || index($2,target "/")==1 {
      if(!($2 in fs) || fs[$2]!=$3 || seen[$2]++ ||
         ($4!~/(^|,)rw(,|$)/ && !(mode=="personal" && $3=="btrfs" && $4~/(^|,)ro(,|$)/))) {bad=1; next}
      if($3=="tmpfs") {
        if($1!="tmpfs") bad=1
      } else if($1!~/^\/dev\/[A-Za-z0-9_.\/+-]+$/) {bad=1; next}
      if($3=="btrfs") {
        actualid=subid($4)
        if(actualid=="invalid" || (subvolid[$2]!="" && actualid!=subvolid[$2]) ||
           ((mode!="personal" || subvolid[$2]=="" || subvol[$2]!="") &&
            (subvolume($4)=="invalid" || subvolume($4)!=subvol[$2]))) {bad=1; next}
      }
      if($2==target) root++
      if(mode=="records" || mode=="personal") print source[$2] "|" $1 "|" $3 "|" $2
    }
    END {
      for(path in fs) if(fs[path]!="tmpfs" && seen[path]!=1) bad=1
      exit !(root==1 && !bad)
    }
  ' "$fstab" "$mounts"
)

# Match the current partman fstab source to each live persistent device.
# Device paths are canonicalized; UUID sources are probed on the actual
# mounted device rather than resolved via a potentially stale symlink.
deployment_base_mount_sources() (
  fstab=$1; mounts=$2; target=$3
  records=$(deployment_base_mount_plan "$fstab" "$mounts" "$target" "${4:-records}") || exit 1
  [ -n "$records" ] || exit 1
  while IFS='|' read -r expected actual fs path; do
    case "$fs" in tmpfs) continue ;; esac
    device=$(readlink -f "$actual") || exit 1
    case "$device" in /dev/*) ;; *) exit 1 ;; esac
    [ -b "$device" ] || exit 1
    case "$expected" in
      UUID=*)
        uuid=$(blkid -s UUID -o value "$device" 2>/dev/null) || exit 1
        [ -n "$uuid" ] && [ "$uuid" = "${expected#UUID=}" ] || exit 1 ;;
      /dev/*)
        [ "$(readlink -f "$expected")" = "$device" ] || exit 1 ;;
      *) exit 1 ;;
    esac
    label=$(blkid -s LABEL -o value "$device" 2>/dev/null || :)
    case "$label" in DEBIAN_CACHE|DEBIAN_SECRETS) exit 1 ;; esac
    # A Btrfs mount must not draw data from an unrelated additional device.
    if [ "$fs" = btrfs ]; then
      uuid=$(blkid -s UUID -o value "$device" 2>/dev/null) || exit 1
      external_uuid_valid "$uuid" &&
        external_mounted_single_device "$path" "$device" "$uuid" || exit 1
    fi
  done <<EOF
$records
EOF
)

deployment_base_tree_owned() (
  base=$1; stage=${2:-}; map=${3:-}
  if [ -n "$stage" ]; then
    [ -n "$map" ] && deployment_stage_public_bound "$stage" "$base" "$map"
  else
    [ -z "$map" ] && deployment_base_stage_unmounted "$base"
  fi
)

deployment_base_target_pristine() (
  # Native check_target has already run. Only the current layout and
  # proven owned scratch allocations may be present before activation.
  target=$TARGET_ROOT; scratch=${1:-}; volume_stage=${2:-}
  deployment_base_target_device >/dev/null || exit 1
  fstab=$target$DIR_ETC/fstab.layout-cache
  [ -f "$fstab" ] && [ ! -L "$fstab" ] &&
    installer_apt_safe_path "$fstab" &&
    deployment_base_mount_sources "$fstab" /proc/mounts "$target" || exit 1
  if [ -n "$scratch" ]; then
    case "$scratch" in "$target"/.deployment-base-scratch.??????) ;; *) exit 1 ;; esac
    external_private_file "$scratch" && [ "$(readlink -f "$scratch")" = "$scratch" ] || exit 1
  fi
  state=$(installer_runtime_state_dir) || exit 1
  work=$(mktemp "$state/.base-target.XXXXXX") || exit 1
  trap 'rm -f "$work" "$work.allowed"' 0
  : >"$work.allowed" || exit 1
  if [ -n "$volume_stage" ]; then
    deployment_stage_backing_files "$volume_stage" restore >"$work.allowed" || exit 1
  fi
  find "$target" -mindepth 1 ! -type d -print >"$work" || exit 1
  LC_ALL=C awk -v t="$target" -v scratch="$scratch" -v etc="$DIR_ETC" '
    FILENAME==ARGV[1] {allowed[$0]=1; next}
    $0!=t etc "/fstab" && $0!=t etc "/fstab.orig" &&
    $0!=t etc "/fstab.layout-cache" && $0!=t etc "/crypttab" &&
    $0!=scratch && !($0 in allowed) {bad=1}
    END {exit bad}
  ' "$work.allowed" "$work" || exit 1
  for path in "$target$DIR_ETC/fstab" "$target$DIR_ETC/fstab.orig" "$target$DIR_ETC/fstab.layout-cache" "$target$DIR_ETC/crypttab"; do
    [ -e "$path" ] || [ -L "$path" ] || continue
    [ -f "$path" ] && [ ! -L "$path" ] || exit 1
  done
)

# A private mount namespace alone is not proof that a subprocess released
# its mounts. No capture, copy or subvolume deletion may cross one.
deployment_base_stage_unmounted() (
  [ -d "$1" ] && [ ! -L "$1" ] || exit 1
  LC_ALL=C awk -v prefix="$1" '
    $5==prefix || index($5,prefix "/")==1 {bad=1}
    END {exit bad}
  ' /proc/self/mountinfo
)

deployment_base_unmount_bind() (
  base=$1
  # Mountpoints originate from the native target layout, not the image.
  # Reject escaped or unexpected names rather than decoding arbitrary paths.
  mounts=$(LC_ALL=C awk -v prefix="$base" '
    $5==prefix || index($5,prefix "/")==1 {
      if($5!~/^\/[A-Za-z0-9_.\/+@-]+$/ || seen[$5]++) {bad=1; next}
      print length($5) "\t" $5
    }
    END {if(bad) exit 2}
  ' /proc/self/mountinfo) || exit 1
  [ -n "$mounts" ] || exit 0
  ordered=$(printf '%s\n' "$mounts" | LC_ALL=C sort -rn) || exit 1
  printf '%s\n' "$ordered" | while read -r size path; do
    case "$path" in "$base"|"$base"/*) ;; *) exit 1 ;; esac
    umount "$path" || exit 1
  done || exit 1
  deployment_base_stage_unmounted "$base"
)

deployment_base_account_public() (
  base=$1
  [ -d "$base/etc" ] && [ "$(readlink -f "$base/etc")" = "$base/etc" ] || exit 1
  for leaf in passwd shadow group gshadow; do
    [ -f "$base/etc/$leaf" ] && [ ! -L "$base/etc/$leaf" ] || exit 1
  done
  # No non-system users or usable password hashes are allowed. The clean
  # debootstrap image contains only distribution package system accounts.
  LC_ALL=C awk -F ':' '
    NF!=7 || $3!~/^[0-9]+$/ || ($3>=1000 && $3!=65534) ||
    ($3==0 && $1!="root") {bad=1}
    $1=="root" && $3==0 {root++}
    END {exit !(root==1 && !bad)}
  ' "$base/etc/passwd" || exit 1
  LC_ALL=C awk -F ':' 'NF!=9 || $2!~/^[!*]+$/ {bad=1} END {exit bad}' "$base/etc/shadow" || exit 1
  LC_ALL=C awk -F ':' 'NF!=4 || $2!~/^[!*]+$/ {bad=1} END {exit bad}' "$base/etc/gshadow"
)

deployment_base_sanitize() (
  base=$1; purpose=${2:-capture}; volume_stage=${3:-}; volume_map=${4:-}
  case "$purpose" in capture|activation) ;; *) exit 1 ;; esac
  deployment_base_tree_owned "$base" "$volume_stage" "$volume_map" || exit 1
  deployment_base_account_public "$base" || exit 1
  [ -d "$base/etc" ] && [ "$(readlink -f "$base/etc")" = "$base/etc" ] || exit 1
  [ ! -e "$base/etc/apt/auth.conf" ] && [ ! -L "$base/etc/apt/auth.conf" ] || exit 1
  # The source was independently built with a clean environment and signed
  # public packages. Remove transport, identity and transient data from that
  # stage only. This is intentionally NOT a sanitizer for an arbitrary root.
  for leaf in etc/fstab etc/fstab.orig etc/fstab.layout-cache etc/crypttab \
    etc/hostname etc/hosts etc/resolv.conf etc/machine-id \
    var/lib/dbus/machine-id var/lib/systemd/random-seed \
    etc/passwd- etc/shadow- etc/group- etc/gshadow-; do
    path=$base/$leaf
    [ -e "$path" ] || [ -L "$path" ] || continue
    parent=${path%/*}
    [ -d "$parent" ] && [ "$(readlink -f "$parent")" = "$parent" ] || exit 1
    [ -f "$path" ] || [ -L "$path" ] || exit 1
    rm -f "$path" || exit 1
  done
  # Reject a generated private key, enrolment or boot signing state rather
  # than assume deleting an arbitrary package's files is sufficient.
  for dir in etc/ssh etc/ssl/private var/lib/shim-signed var/lib/shsigned \
    var/lib/dkms var/lib/private etc/apt/auth.conf.d root/.ssh root/.gnupg home; do
    path=$base/$dir
    [ -e "$path" ] || [ -L "$path" ] || continue
    [ -d "$path" ] && [ "$(readlink -f "$path")" = "$path" ] || exit 1
    unexpected=$(find "$path" -mindepth 1 ! -type d -print) || exit 1
    [ -z "$unexpected" ] || exit 1
  done
  # No installer logs or cached package transfer data are necessary in the
  # image. They remain in the native target on the initial installation.
  set -- tmp var/tmp run
  # A cold independent bootstrap supplies native package transfer data to
  # the real target's existing APT/bootstrap capture owner. Only the
  # persistent image removes those public archives, indexes and logs.
  [ "$purpose" != capture ] || set -- "$@" var/log var/cache/apt/archives var/lib/apt/lists
  for dir do
    path=$base/$dir
    [ -e "$path" ] || continue
    [ -d "$path" ] && [ "$(readlink -f "$path")" = "$path" ] || exit 1
    # Keep package-owned directories and their modes. Remove only leaves
    # from the verified, unmounted, independently built staging subvolume.
    find "$path" -mindepth 1 ! -type d -exec rm -f '{}' ';' || exit 1
    remaining=$(find "$path" -mindepth 1 ! -type d -print) || exit 1
    [ -z "$remaining" ] || exit 1
  done
  # machine-id remains empty for native generation, not a copied ID.
  (umask 022; : >"$base/etc/machine-id") || exit 1
  [ ! -e "$base/.installer-target" ] && [ ! -L "$base/.installer-target" ] || exit 1
)

deployment_base_record_validate() (
  directory=$1; key=$2; generation=$3; validation=${4:-full}
  case "$validation" in full|metadata) ;; *) exit 1 ;; esac
  external_digest_valid "$key" && external_digest_valid "$generation" || exit 1
  external_private_directory "$directory" || exit 1
  record=$directory/record.tsv
  external_private_file "$record" &&
    [ "$(external_regular_size "$record")" -le 512 ] &&
    [ "$(deployment_digest "$record")" = "$generation" ] || exit 1
  fields=$(LC_ALL=C awk -F '\t' -v key="$key" '
    NR==1 && $0=="deployment-public-base-v1" {next}
    NR==2 && NF==2 && $1=="key" && $2==key {next}
    NR==3 && NF==3 && $1=="stream" && $2~/^[1-9][0-9]*$/ && length($2)<=15 &&
      $3~/^[a-f0-9]+$/ && length($3)==64 {bytes=$2; digest=$3; next}
    {bad=1}
    END {if(bad || NR!=3 || !bytes || !digest) exit 2; print bytes "|" digest}
  ' "$record") || exit 1
  stream=$directory/image.btrfs
  external_private_file "$stream" &&
    [ "$(external_regular_size "$stream")" = "${fields%%|*}" ] || exit 1
  if [ "$validation" = full ]; then
    actual=$(deployment_stream_digest "$stream") || exit "$?"
    [ "$actual" = "${fields#*|}" ] || exit 1
  fi
)

# A pointer is an exact pair of immutable generation/inventory digests.
# This parser is also the retention boundary; never trust a pathname
# derived from a malformed or dangling pointer.
deployment_base_pointer() (
  root=$1; key=$2; compatibility=$3; name=$4; validation=${5:-metadata}
  case "$name" in latest|previous) ;; *) exit 1 ;; esac
  external_digest_valid "$key" && external_digest_valid "$compatibility" || exit 1
  index=$root/deployment-base/$key
  external_private_directory "$root/deployment-base" &&
    external_private_directory "$index" &&
    external_private_directory "$root/deployments" &&
    external_private_directory "$root/deployments/$compatibility" || exit 1
  pointer=$index/$name
  external_private_file "$pointer" &&
    [ "$(external_regular_size "$pointer")" -eq 130 ] || exit 1
  IFS=' ' read -r generation inventory extra <"$pointer" || exit 1
  [ -z "$extra" ] && external_digest_valid "$generation" &&
    external_digest_valid "$inventory" || exit 1
  deployment_inventory_validate "$root/deployments/$compatibility/$inventory" "$compatibility" "$inventory" || exit 1
  deployment_base_record_validate "$index/$generation" "$key" "$generation" "$validation" || exit "$?"
  printf '%s %s\n' "$generation" "$inventory"
)

deployment_base_select() (
  root=$1; key=$2
  external_digest_valid "$key" || exit 1
  index=$root/deployment-base/$key
  compatibility=$(deployment_compatibility_key) || exit 1
  for name in latest previous; do
    [ "$(external_cache_mount_root)" = "$root" ] || exit 1
    if pair=$(deployment_base_pointer "$root" "$key" "$compatibility" "$name" full); then :; else
      status=$?
      [ "$status" -ne 76 ] || exit 76
      continue
    fi
    printf '%s\n' "$index/${pair%% *}"
    exit 0
  done
  exit 1
)

deployment_base_capture_candidate() (
  umask 077
  root=$1; key=$2; stage=$3; pending_leaf=${4:-deployment-base.pending}
  case "$pending_leaf" in deployment-base.pending|deployment-desktop.pending) ;; *) exit 1 ;; esac
  [ "$(external_cache_mount_root)" = "$root" ] || exit 1
  external_digest_valid "$key" || exit 1
  deployment_base_sanitize "$stage/base" || exit 1
  deployment_base_stage_unmounted "$stage/base" || exit 1
  deployment_stage_command 120 btrfs subvolume snapshot -r "$stage/base" "$stage/image" >/dev/null || exit "$?"
  parent=$(offline_private_child "$root" deployment-base) || exit 1
  index=$(offline_private_child "$parent" "$key") || exit 1
  work=$(mktemp -d "$index/.candidate.XXXXXX") || exit 1
  trap '
    rc=$?
    trap - 0
    trap "" HUP INT TERM
    [ "$rc" -ne 76 ] || exit 76
    [ "$(external_cache_mount_root)" = "$root" ] || exit 76
    if [ -d "$work" ]; then
      rm -f "$work/record.tsv" "$work/image.btrfs" && rmdir "$work" || exit 76
    fi
    exit "$rc"
  ' 0
  trap 'exit 76' HUP INT TERM
  budget=$(deployment_stream_budget "$root") || exit 1
  (ulimit -f "$budget" && deployment_stage_command 900 btrfs send --proto 1 -f "$work/image.btrfs" "$stage/image") || exit "$?"
  chmod 0600 "$work/image.btrfs" || exit 1
  bytes=$(external_regular_size "$work/image.btrfs") || exit 1
  digest=$(deployment_stream_digest "$work/image.btrfs") || exit "$?"
  printf 'deployment-public-base-v1\nkey\t%s\nstream\t%s\t%s\n' \
    "$key" "$bytes" "$digest" >"$work/record.tsv" || exit 1
  generation=$(deployment_digest "$work/record.tsv") || exit 1
  destination=$index/$generation
  [ "$(external_cache_mount_root)" = "$root" ] || exit 1
  if [ -e "$destination" ] || [ -L "$destination" ]; then
    deployment_base_record_validate "$destination" "$key" "$generation" || exit 1
  else
    sync || exit 1
    mv "$work" "$destination" || exit 1
  fi
  # Do not publish a discovery pointer until the finish hook has captured
  # the current installation's final package and payload inventory.
  state=$(installer_runtime_state_dir) || exit 1
  (set -C; printf '%s %s %s\n' "$INSTALLER_RELEASE_ID" "$key" "$generation" >"$state/$pending_leaf") || exit 1
  installer_info "public base checkpoint retained generation=$generation; pending finish" || :
)

deployment_base_finish() (
  umask 077
  [ "${EXTERNAL_CACHE_DEPLOYMENT_BASE:-false}" = true ] || exit 0
  source_network_acquisition_allowed || exit 0
  state=$(installer_runtime_state_dir) || exit 1
  pending_leaf=${1:-deployment-base.pending}
  case "$pending_leaf" in deployment-base.pending|deployment-desktop.pending) ;; *) exit 1 ;; esac
  pending=$state/$pending_leaf
  [ -e "$pending" ] || exit 0
  external_private_file "$pending" || exit 1
  [ "$(external_regular_size "$pending")" -eq 195 ] || exit 1
  IFS=' ' read -r release key generation extra <"$pending" || exit 1
  [ -z "$extra" ] && [ "$release" = "$INSTALLER_RELEASE_ID" ] &&
    external_digest_valid "$key" && external_digest_valid "$generation" || exit 1
  root=$(external_cache_mount_root) || exit 1
  compatibility=$(deployment_compatibility_key) || exit 1
  receipt=$state/deployment-inventory.complete
  external_private_file "$receipt" &&
    [ "$(external_regular_size "$receipt")" -eq 130 ] || exit 1
  IFS=' ' read -r completed inventory_digest extra <"$receipt" || exit 1
  [ -z "$extra" ] && [ "$completed" = "$INSTALLER_RELEASE_ID" ] &&
    external_digest_valid "$inventory_digest" || exit 1
  external_private_directory "$root/deployments" &&
    external_private_directory "$root/deployments/$compatibility" || exit 1
  inventory=$root/deployments/$compatibility/$inventory_digest
  deployment_inventory_validate "$inventory" "$compatibility" "$inventory_digest" || exit 1
  current=${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}/bootstrap/payload.manifest
  [ "$(deployment_digest "$inventory/payload.manifest")" = "$(deployment_digest "$current")" ] || exit 1
  index=$root/deployment-base/$key
  external_private_directory "$root/deployment-base" &&
    external_private_directory "$index" &&
    deployment_base_record_validate "$index/$generation" "$key" "$generation" || exit 1
  pointer=$index/latest
  temp=$(mktemp "$index/.latest.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  trap 'exit 1' HUP INT TERM
  if [ -e "$pointer" ] || [ -L "$pointer" ]; then
    external_private_file "$pointer" || exit 1
    IFS=' ' read -r old old_inventory extra <"$pointer" || exit 1
    if [ -z "$extra" ] && [ "$old" != "$generation" ] &&
       external_digest_valid "$old_inventory" &&
       deployment_base_record_validate "$index/$old" "$key" "$old" &&
       deployment_inventory_validate "$root/deployments/$compatibility/$old_inventory" "$compatibility" "$old_inventory"; then
      if [ -e "$index/previous" ] || [ -L "$index/previous" ]; then
        external_private_file "$index/previous" || exit 1
      fi
      cp "$pointer" "$temp" && sync && mv -f "$temp" "$index/previous" || exit 1
      temp=$(mktemp "$index/.latest.XXXXXX") || exit 1
    fi
  fi
  printf '%s %s\n' "$generation" "${inventory##*/}" >"$temp" || exit 1
  [ "$(external_cache_mount_root)" = "$root" ] || exit 1
  sync && mv -f "$temp" "$pointer" && sync || exit 1
  rm -f "$pending" || exit 1
  installer_info "public base checkpoint published generation=$generation" || :
)

# Copy from the staged base using its own GNU coreutils, retaining numeric
# owners, ACLs, xattrs and sparse data. The recursive bind and all staging
# mounts live ONLY in the private mount namespace owned by the caller.
deployment_base_activate() (
  deployment_base_activate_tree "$1/base" "${2:-}" "" ""
)

# Both checkpoint formats share the guarded target copy.
deployment_base_activate_tree() (
  umask 077
  base=$1; scratch=$2; volume_stage=$3; volume_map=$4; copy_timeout=${5:-900}
  personal_inventory=${6:-}; personal_topology=${7:-}; personal_packages=${8:-}; personal_ownership=${9:-}
  case "$copy_timeout" in 900|3600) ;; *) exit 1 ;; esac
  personal_identity=
  if [ -n "$personal_inventory" ]; then
    [ "$copy_timeout" = 3600 ] &&
      deployment_packages_validate "$personal_inventory/packages.tsv" || exit 1
    personal_identity=$(deployment_personal_account_identity "$base") || exit 1
  fi
  state=$(installer_runtime_state_dir) || exit 1
  deployment_base_target_pristine "$scratch" "$volume_stage" || exit 1
  deployment_base_tree_owned "$base" "$volume_stage" "$volume_map" || exit 1
  [ -x "$base/usr/bin/cp" ] && [ -x "$base/bin/sh" ] || exit 1
  [ -d "$base/etc" ] && [ "$(readlink -f "$base/etc")" = "$base/etc" ] || exit 1
  # The physical staging namespace is valid only for a personal topology
  # whose current helper validates its exact contents before activation.
  if [ -e "$base/.installer-personal-physical" ] || [ -L "$base/.installer-personal-physical" ]; then
    [ -n "$personal_topology" ] || exit 1
  fi
  for leaf in fstab fstab.orig fstab.layout-cache crypttab; do
    path=$base/etc/$leaf
    [ -e "$path" ] || [ -L "$path" ] || continue
    [ -f "$path" ] || [ -L "$path" ] || exit 1
    rm -f "$path" || exit 1
  done
  mkdir -m 0700 "$base/.installer-target" || exit 1
  if deployment_stage_command 60 mount --rbind "$TARGET_ROOT" "$base/.installer-target"; then :; else
    status=$?
    deployment_base_unmount_bind "$base/.installer-target" &&
      rmdir "$base/.installer-target" || exit 76
    exit "$status"
  fi
  reflink=auto
  native_views=no
  if [ -n "$personal_topology" ]; then
    if native_views=$(deployment_personal_topology_command "$base" views "$personal_topology"); then
      case "$native_views" in
        yes)
          if deployment_personal_top_views_open "$base"; then :; else
            status=$?
            [ "$status" -ne 76 ] || exit 76
            if [ -d "$base/.installer-native-top" ]; then
              deployment_personal_top_views_close "$base" || exit 76
            fi
            deployment_base_unmount_bind "$base/.installer-target" &&
              rmdir "$base/.installer-target" || exit 76
            exit "$status"
          fi ;;
        no) ;;
        *) exit 76 ;;
      esac
    else
      status=$?
      deployment_base_unmount_bind "$base/.installer-target" &&
        rmdir "$base/.installer-target" || exit 76
      exit "$status"
    fi
    if deployment_personal_topology_command "$base" validate "$personal_topology"; then :; else
      status=$?
      [ "$native_views" = no ] || deployment_personal_top_views_close "$base" || exit 76
      deployment_base_unmount_bind "$base/.installer-target" &&
        rmdir "$base/.installer-target" || exit 76
      exit "$status"
    fi
    if reflink=$(deployment_personal_topology_command "$base" copy-policy "$personal_topology"); then
      case "$reflink" in auto|never) ;; *) exit 76 ;; esac
    else
      status=$?
      [ "$native_views" = no ] || deployment_personal_top_views_close "$base" || exit 76
      deployment_base_unmount_bind "$base/.installer-target" &&
        rmdir "$base/.installer-target" || exit 76
      exit "$status"
    fi
  fi
  # After this receipt, no ordinary native fallback is allowed. A failed
  # copy or subvolume creation might have modified the real target.
  (set -C; printf '%s\n' "$INSTALLER_RELEASE_ID" >"$state/deployment-base.running") || exit 76
  if [ -n "$personal_topology" ]; then
    if [ "$native_views" = yes ]; then
      (set -C; deployment_personal_topology_command "$base" create "$personal_topology" \
        >"$state/deployment-personal.mounts") || exit 76
      deployment_personal_top_views_close "$base" || exit 76
      deployment_personal_mount_apply "$state/deployment-personal.mounts" "$base/.installer-target" || exit 76
    else
      deployment_personal_topology_command "$base" create "$personal_topology" || exit 76
    fi
  fi
  runner=installer_run_bounded
  [ "$copy_timeout" != 3600 ] || runner=installer_run_bounded_deployment
  "$runner" "$copy_timeout" chroot "$base" /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C \
    /bin/sh -eu -c '
      reflink=$1
      set --
      for entry in /* /.[!.]* /..?*; do
        [ -e "$entry" ] || [ -L "$entry" ] || continue
        [ "$entry" != /.installer-target ] && [ "$entry" != /lost+found ] &&
          [ "$entry" != /.installer-personal-physical ] || continue
        set -- "$@" "$entry"
      done
      exec /usr/bin/cp -dR --preserve=mode,ownership,timestamps,links,xattr --reflink="$reflink" --sparse=always -- "$@" /.installer-target/
    ' sh "$reflink" </dev/null || exit 76
  # The namespace owns all bind mounts. Release children before the bind
  # root; failure is uncertain and cannot publish or re-enter bootstrap.
  deployment_base_unmount_bind "$base/.installer-target" || exit 76
  rmdir "$base/.installer-target" || exit 76
  if [ "$native_views" = yes ]; then
    deployment_personal_mount_apply "$state/deployment-personal.mounts" "$TARGET_ROOT" || exit 76
  fi
  # Reapply current resolver/host data, not the previous installation's.
  for leaf in resolv.conf hosts hostname; do
    [ -f "/etc/$leaf" ] || continue
    path=$TARGET_ROOT/etc/$leaf
    [ ! -L "$path" ] || exit 76
    cp -L "/etc/$leaf" "$path" || exit 76
  done
  [ -x "$TARGET_ROOT/bin/sh" ] && [ -s "$TARGET_ROOT/var/lib/dpkg/status" ] || exit 76
  if [ -n "$personal_inventory" ]; then
    # Compare independently collected installed state, not just the received
    # scratch tree. A partial target copy must never publish completion.
    deployment_personal_verify_packages "$TARGET_ROOT" "$personal_inventory" &&
      [ "$(deployment_personal_account_identity "$TARGET_ROOT")" = "$personal_identity" ] || exit 76
  else
    installer_run_bounded 60 chroot "$TARGET_ROOT" /usr/bin/dpkg --audit >"$state/deployment-base.audit" || exit 76
    [ ! -s "$state/deployment-base.audit" ] || exit 76
  fi
  if [ -n "$personal_ownership" ]; then
    (set -C; cat "$personal_ownership" >"$state/deployment-personal.ownership" &&
      cat "$personal_inventory/payload.manifest" >"$state/deployment-personal.old-payload") || exit 76
  fi
  if [ -n "$personal_packages" ]; then
    deployment_personal_metadata_command "$TARGET_ROOT" package-verify "$personal_packages" || exit 76
    (set -C; cat "$personal_packages" >"$state/deployment-personal.package-state") || exit 76
  fi
  if [ -n "$personal_topology" ]; then
    (set -C; cat "$personal_topology" >"$state/deployment-personal.topology") || exit 76
  fi
  mv "$state/deployment-base.running" "$state/deployment-base.complete" || exit 76
)


# A portable Btrfs scratch image provides the same metadata-preserving
# checkpoint representation on fresh non-Btrfs targets. Format ONLY an
# owned regular file, never the target disk or an existing block device.
deployment_base_scratch_size() (
  LC_ALL=C df -Pk "$1" | LC_ALL=C awk '
    NR==2 && $4~/^[0-9]+$/ {
      mib=int($4/3072)
      if(mib>8192) mib=8192
      if(mib<2048) exit 1
      printf "%d\n",mib; ok=1
    }
    END {if(!ok) exit 1}
  '
)

deployment_base_mark_restored() (
  umask 077
  root=$1; key=$2; generation=$3; volume=$4; pending_leaf=${5:-deployment-base.pending}
  case "$pending_leaf" in deployment-base.pending|deployment-desktop.pending) ;; *) exit 76 ;; esac
  state=$(installer_runtime_state_dir) || exit 76
  external_digest_valid "$generation" || exit 76
  (set -C; printf '%s\n' "$INSTALLER_RELEASE_ID" >"$state/deployment-base.restored") || exit 76
  if [ "$volume" = true ]; then
    (set -C; printf '%s %s\n' "$INSTALLER_RELEASE_ID" "$generation" >"$state/deployment-volume.restored") || exit 76
  fi
  if source_network_acquisition_allowed &&
     external_private_directory "$root/deployment-base" &&
     external_private_directory "$root/deployment-base/$key" &&
     deployment_base_record_validate "$root/deployment-base/$key/$generation" "$key" "$generation" metadata; then
    (set -C; printf '%s %s %s\n' "$INSTALLER_RELEASE_ID" "$key" "$generation" >"$state/$pending_leaf") ||
      installer_warn 'optional public base reuse receipt unavailable'
  fi
  installer_info 'verified public base restored; native debootstrap acquisition bypassed' || :
)

# The outer native helper invokes this in a fresh mount namespace. No host
# mounts or package operations are performed by the development workflow.
# The native single-stream transport may live on the freshly partitioned
# Btrfs top level, rather than a disposable loop filesystem. Only its
# exact owned subvolumes can be removed between completed attempts.
deployment_base_stage_reset() (
  top=$1; stage=$2
  case "$stage" in "$top"/.deployment-base.??????) ;; *) exit 76 ;; esac
  external_private_directory "$stage" &&
    [ "$(readlink -f "$stage")" = "$stage" ] &&
    deployment_base_stage_unmounted "$stage" || exit 76
  # Prove the complete member set before deleting anything. Never follow
  # an unexpected path or recursively remove an unfamiliar subvolume.
  for child in "$stage"/* "$stage"/.[!.]* "$stage"/..?*; do
    [ -e "$child" ] || [ -L "$child" ] || continue
    case "$child" in "$stage/base"|"$stage/image") ;; *) exit 76 ;; esac
    deployment_base_stage_unmounted "$child" &&
      [ "$(readlink -f "$child")" = "$child" ] || exit 76
  done
  for leaf in base image; do
    path=$stage/$leaf
    [ -e "$path" ] || [ -L "$path" ] || continue
    deployment_stage_command 120 btrfs subvolume delete "$path" >/dev/null || exit 76
  done
)

# Configured checkpoints are a separate cohort of the same public base.
# Native package selection still owns every unmatched package or version.
deployment_desktop_key() (
  external_digest_valid "$1" || exit 1
  deployment_multivolume_policy restore && source_network_acquisition_allowed || exit 1
  plan=$(installer_class_plan_path) || exit 1
  desired=$(deployment_desired_packages "$plan") || exit 1
  sum=$(printf 'deployment-desktop-scriptless-v1\n%s\n%s\n' "$1" "$desired" | source_sha256) || exit 1
  key=${sum%% *}
  external_digest_valid "$key" || exit 1
  printf '%s\n' "$key"
)

deployment_desktop_verify_tree() (
  base=$1; key=$2
  external_private_file "$base/.installer-desktop-key" &&
    [ "$(cat "$base/.installer-desktop-key")" = "$key" ] &&
    deployment_packages_validate "$base/.installer-desktop-packages.tsv" || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  work=$(mktemp "$state/.desktop-packages.XXXXXX") || exit 1
  trap 'rm -f "$work" "$work.sorted"' 0
  LC_ALL=C deployment_stage_command 60 chroot "$base" /usr/bin/dpkg-query \
    -W -f='${db:Status-Status}\t${Package}\t${Version}\t${Architecture}\n' >"$work" || exit "$?"
  [ "$(external_regular_size "$work")" -le 8388608 ] || exit 1
  LC_ALL=C awk -F '\t' 'NF!=4 || $1!="installed" {bad=1; exit 2}
    {print $2 "\t" $3 "\t" $4} END {if(bad) exit 2}' "$work" >"$work.sorted" || exit 1
  LC_ALL=C sort -o "$work.sorted" "$work.sorted" || exit 1
  cmp -s "$work.sorted" "$base/.installer-desktop-packages.tsv" || exit 1
  rm -f "$base/.installer-desktop-key" "$base/.installer-desktop-packages.tsv" || exit 1
)

# The same exact-state gate applies to single-stream and mapped native
# volume restoration. The marker is consumed before target mutation.
deployment_base_verify_checkpoint_kind() (
  base=$1; desktop=$2
  if [ -n "$desktop" ]; then
    deployment_desktop_verify_tree "$base" "$desktop" || exit "$?"
  else
    [ ! -e "$base/.installer-desktop-key" ] &&
      [ ! -L "$base/.installer-desktop-key" ] &&
      [ ! -e "$base/.installer-desktop-packages.tsv" ] &&
      [ ! -L "$base/.installer-desktop-packages.tsv" ] || exit 1
  fi
)

# A finish-time producer starts from the independent readonly base stream.
# It never reads installed target files, debconf, passwords or service state.
deployment_desktop_finish_namespace() (
  umask 077
  original_ns=$1
  [ "$(readlink /proc/self/ns/mnt)" != "$original_ns" ] || exit 1
  deployment_stage_command 60 mount --make-rprivate / || exit "$?"
  deployment_multivolume_policy && source_network_acquisition_allowed || exit 0
  state=$(installer_runtime_state_dir) || exit 1
  root=$(external_cache_mount_root) || exit 1
  pending=$state/deployment-base.pending
  external_private_file "$pending" &&
    [ "$(external_regular_size "$pending")" -eq 195 ] || exit 0
  IFS=' ' read -r release base_key generation extra <"$pending" || exit 1
  [ "$release" = "$INSTALLER_RELEASE_ID" ] && [ -z "$extra" ] &&
    external_digest_valid "$base_key" && external_digest_valid "$generation" || exit 1
  key=$(deployment_desktop_key "$base_key") || exit 1
  compatibility=$(deployment_compatibility_key) || exit 1
  # Do not recreate an already discoverable configured checkpoint on each
  # install. Native current APT policy will reconcile its package versions.
  deployment_base_pointer "$root" "$key" "$compatibility" latest metadata >/dev/null && exit 0
  receipt=$state/deployment-inventory.complete
  external_private_file "$receipt" && [ "$(external_regular_size "$receipt")" -eq 130 ] || exit 1
  IFS=' ' read -r release inventory extra <"$receipt" || exit 1
  [ "$release" = "$INSTALLER_RELEASE_ID" ] && [ -z "$extra" ] &&
    external_digest_valid "$inventory" || exit 1
  catalog=$root/deployments/$compatibility/$inventory
  deployment_inventory_validate "$catalog" "$compatibility" "$inventory" &&
    external_private_file "$catalog/pkgsel.tsv" || exit 1
  case "$(head -n 1 "$catalog/pkgsel.tsv" | cut -f 1)" in
    deployment-pkgsel-v2|deployment-pkgsel-v3) ;;
    *) exit 1 ;;
  esac
  directory=$root/deployment-base/$base_key/$generation
  deployment_base_record_validate "$directory" "$base_key" "$generation" metadata || exit 1
  fields=$(LC_ALL=C awk -F '\t' '$1=="stream" {print $2 "|" $3}' "$directory/record.tsv") || exit 1
  bytes=${fields%%|*}; digest=${fields#*|}
  external_digest_valid "$digest" || exit 1
  external_private_directory "$root/apt" && external_private_directory "$root/apt/objects" || exit 1
  work=$(mktemp -d "$state/.desktop-source.XXXXXX") || exit 1
  stage=; base=; capture=; volume=; objects_mounted=false
  cleanup_desktop() {
    rc=$?
    trap - 0
    trap '' HUP INT TERM
    [ "$rc" -ne 76 ] || exit 76
    if [ "$objects_mounted" = true ]; then
      deployment_stage_command 60 umount "$base/.installer-desktop-work/objects" || exit 76
    fi
    if [ -n "$capture" ]; then
      deployment_base_stage_reset "$volume" "$capture" && rmdir "$capture" || exit 76
    fi
    [ -z "$stage" ] || deployment_stage_release "$stage" restore || exit 76
    rm -f "$work/layout" "$work/demand" && rmdir "$work" || exit 76
    exit "$rc"
  }
  trap cleanup_desktop 0
  trap 'exit 76' HUP INT TERM
  # Include bounded headroom for archive staging and expanded package data.
  demand=$(LC_ALL=C awk -v bytes="$bytes" 'BEGIN {printf "%.0f\n",bytes+4294967296}') || exit 1
  printf 'root\tbtrfs\n' >"$work/layout" &&
    printf 'root\t%s\n' "$demand" >"$work/demand" || exit 1
  stage=$(deployment_multivolume_open restore "$work/layout") || exit "$?"
  deployment_stage_allocate "$stage" restore "$work/demand" "$original_ns" || exit "$?"
  [ "$(external_cache_mount_root)" = "$root" ] || exit 1
  deployment_volume_restore "$stage" root btrfs "$directory/image.btrfs" "$bytes" "$digest" >/dev/null || exit "$?"
  base=$(deployment_stage_public_root "$stage" restore) || exit 1
  volume=$(deployment_stage_volume "$stage" restore root btrfs) || exit 1
  deployment_base_stage_unmounted "$base" || exit 1
  target_work=$base/.installer-desktop-work
  mkdir -m 0700 "$target_work" "$target_work/objects" || exit 1
  seed=$(installer_seed_base "") || exit 1
  source_fetch "$seed" "$(installer_repo_file_value scripts/common/deployment-desktop.py)" "$target_work/helper.py" 0600 || exit 1
  cp "$catalog/pkgsel.tsv" "$target_work/pkgsel.tsv" || exit 1
  # Only the public APT object directory is visible to the collector.
  # The native package-manager phase has no cache or host bind mounts.
  deployment_stage_command 60 mount --bind "$root/apt/objects" "$target_work/objects" || exit "$?"
  objects_mounted=true
  deployment_stage_command 60 mount -o remount,bind,ro,nodev,nosuid,noexec "$target_work/objects" || exit "$?"
  deployment_stage_command 900 unshare -n -p -f chroot "$base" /usr/bin/env -i \
    PATH=/usr/bin:/bin LC_ALL=C HOME=/root /usr/bin/python3 -I -B \
    /.installer-desktop-work/helper.py collect /.installer-desktop-work "$key" </dev/null || exit "$?"
  deployment_stage_command 60 umount "$target_work/objects" || exit 76
  objects_mounted=false
  deployment_base_stage_unmounted "$base" || exit 76
  deployment_stage_command 900 unshare -n -p -f chroot "$base" /usr/bin/env -i \
    PATH=/usr/bin:/bin LC_ALL=C HOME=/root /usr/bin/python3 -I -B \
    /.installer-desktop-work/helper.py configure /.installer-desktop-work "$key" </dev/null || exit "$?"
  # Discard only the exact independently owned workspace, before any send.
  [ "$(readlink -f "$target_work")" = "$target_work" ] &&
    external_private_directory "$target_work" &&
    deployment_base_stage_unmounted "$base" || exit 76
  rm -rf "$target_work" || exit 76
  external_private_file "$base/.installer-desktop-key" &&
    [ "$(cat "$base/.installer-desktop-key")" = "$key" ] &&
    deployment_packages_validate "$base/.installer-desktop-packages.tsv" || exit 1
  deployment_base_sanitize "$base" || exit 1
  capture=$(mktemp -d "$volume/.deployment-base.XXXXXX") || exit 1
  deployment_stage_command 120 btrfs subvolume snapshot "$base" "$capture/base" >/dev/null || exit "$?"
  deployment_base_capture_candidate "$root" "$key" "$capture" deployment-desktop.pending || exit "$?"
  # Project the same proven package tree through the native role backends.
  # Do not rereceive the just-captured stream or disturb another pending
  # candidate. A normal projection miss retains the single-stream cohort.
  image_pending=$state/deployment-image.pending
  if [ ! -e "$image_pending" ] && [ ! -L "$image_pending" ]; then
    IFS=' ' read -r desktop_release desktop_key desktop_generation extra <"$state/deployment-desktop.pending" || exit 1
    [ "$desktop_release" = "$INSTALLER_RELEASE_ID" ] && [ "$desktop_key" = "$key" ] &&
      [ -z "$extra" ] && external_digest_valid "$desktop_generation" || exit 1
    if deployment_multivolume_capture "$original_ns" "$base" "$key" "$desktop_generation" "$state/deployment-layout.tsv"; then :; else
      status=$?
      [ "$status" -ne 76 ] || exit 76
      installer_warn 'optional configured volume projection unavailable'
    fi
  fi
)

installer_deployment_desktop_finish() (
  helper=$1
  deployment_multivolume_policy && source_network_acquisition_allowed || exit 0
  state=$(installer_runtime_state_dir) || exit 1
  if [ -e "$state/deployment-base.pending" ]; then
    [ -f "$helper" ] && [ ! -L "$helper" ] || exit 1
    original_ns=$(readlink /proc/self/ns/mnt) || exit 1
    deployment_stage_namespace_command unshare -m /bin/sh -eu "$helper" "$INSTALLER_SUITE" desktop-finish "$original_ns" || exit "$?"
  fi
  if [ -e "$state/deployment-desktop.pending" ]; then
    # A previous single-stream hit can populate missing native volumes.
    # The producer may already have projected and sealed the role streams.
    if installer_deployment_multivolume_finish "$helper" deployment-desktop.pending; then :; else
      status=$?
      [ "$status" -ne 76 ] || exit 76
      installer_warn 'optional configured volume checkpoint publication unavailable'
    fi
    deployment_base_finish deployment-desktop.pending
  fi
)

deployment_base_receive_candidate() (
  root=$1; cached=$2; top=$3; stage=$4; args=$5; desktop=${6:-}
  [ "$(external_cache_mount_root)" = "$root" ] || exit 1
  deployment_stage_command 900 btrfs receive -C -m "$top" -f "$cached/image.btrfs" "$stage" >/dev/null || exit "$?"
  [ -d "$stage/image" ] && [ ! -L "$stage/image" ] || exit 76
  for child in "$stage"/* "$stage"/.[!.]* "$stage"/..?*; do
    [ -e "$child" ] || [ -L "$child" ] || continue
    [ "$child" = "$stage/image" ] || exit 76
  done
  readonly=$(deployment_stage_command 60 btrfs property get -ts "$stage/image" ro) || exit "$?"
  [ "$readonly" = ro=true ] || exit 1
  deployment_stage_command 120 btrfs subvolume snapshot "$stage/image" "$stage/base" >/dev/null || exit "$?"
  deployment_base_packages_installed "$stage/base" "$args" || exit "$?"
  deployment_base_offline_match "$stage/base" || exit "$?"
  deployment_base_sanitize "$stage/base" activation || exit "$?"
  deployment_base_verify_checkpoint_kind "$stage/base" "$desktop" || exit "$?"
)

deployment_base_restore_candidates() (
  root=$1; key=$2; top=$3; stage=$4; args=$5; desktop=${6:-}
  compatibility=$(deployment_compatibility_key) || exit 1
  last=
  for name in latest previous; do
    [ "$(external_cache_mount_root)" = "$root" ] || exit 1
    if pair=$(deployment_base_pointer "$root" "$key" "$compatibility" "$name" metadata); then :; else
      status=$?
      [ "$status" -ne 76 ] || exit 76
      continue
    fi
    generation=${pair%% *}
    external_digest_valid "$generation" || exit 76
    [ "$generation" != "$last" ] || continue
    last=$generation
    cached=$root/deployment-base/$key/$generation
    if deployment_base_record_validate "$cached" "$key" "$generation" full; then :; else
      status=$?
      [ "$status" -ne 76 ] || exit 76
      continue
    fi
    if deployment_base_receive_candidate "$root" "$cached" "$top" "$stage" "$args" "$desktop"; then
      # Keep the exact inventory selected with this generation, even if
      # latest/previous pointers are later advanced. Offline is read-only
      # on external media, but this private runtime receipt is still valid.
      state=$(installer_runtime_state_dir) || exit 76
      inventory=${pair#* }
      external_digest_valid "$inventory" || exit 76
      (set -C; printf 'deployment-base-reference-v1\t%s\t%s\t%s\t%s\t%s\n' \
        "$INSTALLER_RELEASE_ID" "$compatibility" "$key" "$generation" "$inventory" \
        >"$state/deployment-base.reference") || exit 76
      printf '%s\n' "$generation"
      exit 0
    else
      status=$?
      [ "$status" -ne 76 ] || exit 76
      deployment_base_stage_reset "$top" "$stage" || exit 76
    fi
  done
  exit 1
)

deployment_base_namespace() (
  umask 077
  original_ns=$1; suite=$2; key=$3; args=$4; mode=$5
  case "$mode" in restore|restore-desktop|build) ;; *) exit 1 ;; esac
  [ "$(readlink /proc/self/ns/mnt)" != "$original_ns" ] || exit 1
  deployment_stage_command 60 mount --make-rprivate / || exit "$?"
  deployment_base_policy && deployment_base_target_pristine || exit 1
  native_key=$(deployment_base_key "$suite" "$args") || exit 1
  desktop=; pending_leaf=deployment-base.pending
  if [ "$mode" = restore-desktop ]; then
    [ "$(deployment_desktop_key "$native_key")" = "$key" ] || exit 1
    desktop=$key; pending_leaf=deployment-desktop.pending
  else
    [ "$native_key" = "$key" ] || exit 1
  fi
  root=$(external_cache_mount_root) || exit 1
  identity=$(deployment_base_target_device) || exit 1
  IFS='|' read -r device fs uuid <<EOF
$identity
EOF
  state=$(installer_runtime_state_dir) || exit 1
  external_private_directory "$state" || exit 1
  # The dispatcher tries each discoverable cohort only once. Build mode
  # must not reread a rejected generation before ordinary cold bootstrap.
  if [ "$mode" != build ] && generation=$(deployment_multivolume_activate "$original_ns" "$key" "$args" "$desktop"); then
    deployment_base_mark_restored "$root" "$key" "$generation" true "$pending_leaf" || exit 76
    exit 0
  else
    status=$?
    [ "$status" -ne 76 ] &&
      [ ! -e "$state/deployment-base.running" ] && [ ! -L "$state/deployment-base.running" ] &&
      [ ! -e "$state/deployment-base.complete" ] && [ ! -L "$state/deployment-base.complete" ] || exit 76
  fi
  workspace=$(mktemp -d "$state/.public-base.XXXXXX") || exit 1
  mkdir -m 0700 "$workspace/top" || { rmdir "$workspace"; exit 1; }
  top=$workspace/top; stage=; mounted=false; scratch=; loop=
  cleanup_base() {
    rc=$?
    trap - 0
    trap '' HUP INT TERM
    if [ "$rc" = 76 ]; then exit 76; fi
    if [ -n "$stage" ]; then
      deployment_base_stage_reset "$top" "$stage" && rmdir "$stage" || exit 76
    fi
    if [ "$mounted" = true ]; then installer_run_bounded 60 umount "$top" || exit 76; fi
    if [ -n "$loop" ]; then
      deployment_loop_identity "$loop" "$scratch" || exit 76
      installer_run_bounded 30 losetup -d "$loop" || exit 76
      [ ! -e "/sys/class/block/${loop##*/}/loop/backing_file" ] || exit 76
    fi
    if [ -n "$scratch" ]; then
      [ "$(deployment_base_target_device)" = "$identity" ] &&
        external_private_file "$scratch" || exit 76
      rm -f "$scratch" || exit 76
    fi
    rmdir "$top" "$workspace" || exit 76
    exit "$rc"
  }
  trap cleanup_base 0
  trap 'exit 76' HUP INT TERM
  stage_device=$device
  if [ "$fs" != btrfs ]; then
    for tool in losetup mkfs.btrfs dd; do command -v "$tool" >/dev/null 2>&1 || exit 1; done
    size=$(deployment_base_scratch_size "$TARGET_ROOT") || exit 1
    scratch=$(mktemp "$TARGET_ROOT/.deployment-base-scratch.XXXXXX") || exit 1
    external_private_file "$scratch" || exit 76
    # Sparse allocation limits the temporary logical image to one third
    # of available root capacity; keep room for activation and native APT.
    deployment_stage_command 60 dd if=/dev/zero of="$scratch" bs=1048576 count=0 seek="$size" >/dev/null 2>&1 || exit "$?"
    [ "$(deployment_base_target_device)" = "$identity" ] &&
      external_private_file "$scratch" || exit 76
    deployment_stage_command 120 mkfs.btrfs "$scratch" >/dev/null || exit "$?"
    candidate=$(losetup -f) || exit 1
    deployment_loop_free "$candidate" || exit 1
    if deployment_stage_command 30 losetup "$candidate" "$scratch"; then
      loop=$candidate
      deployment_loop_identity "$loop" "$scratch" || exit 76
    else
      status=$?
      if deployment_loop_identity "$candidate" "$scratch"; then loop=$candidate; exit 76; fi
      [ "$status" -ne 76 ] || exit 76
      # Never detach a loop device owned by another operation.
      deployment_loop_free "$candidate" || exit 76
      exit 1
    fi
    stage_device=$loop
  fi
  if deployment_stage_command 60 mount -t btrfs -o rw,subvolid=5,noatime,nosuid "$stage_device" "$top"; then :; else
    status=$?
    [ "$status" -ne 76 ] && deployment_base_stage_unmounted "$top" || exit 76
    exit 1
  fi
  mounted=true
  [ "$(deployment_base_target_device)" = "$identity" ] || exit 76
  installer_mounts_find_record "$top" /proc/mounts &&
    [ "$INSTALLER_MOUNT_FSTYPE" = btrfs ] &&
    [ "$(readlink -f "$INSTALLER_MOUNT_SOURCE")" = "$stage_device" ] || exit 76
  [ -z "$loop" ] || deployment_loop_identity "$loop" "$scratch" || exit 76
  stage=$(mktemp -d "$top/.deployment-base.XXXXXX") || exit 1
  restored=false; restored_generation=
  if [ "$mode" = restore ] || [ "$mode" = restore-desktop ]; then
    if restored_generation=$(deployment_base_restore_candidates "$root" "$key" "$top" "$stage" "$args" "$desktop"); then
      restored=true
    else
      status=$?
      exit "$status"
    fi
  else
    # Strict offline is restore-only. Never start an independent bootstrap
    # or consult an online mirror on a cache miss.
    source_network_acquisition_allowed || exit 1
    # Build exactly the known native package request from public Debian
    # archives, not from final target contents or credential-bearing state.
    {
      IFS= read -r components &&
      IFS= read -r includes &&
      IFS= read -r excludes &&
      IFS= read -r variant &&
      IFS= read -r mirror
    } <<EOF
$args
EOF
    deployment_stage_command 120 btrfs subvolume create "$stage/base" >/dev/null || exit "$?"
    set -- "--components=$components" --debian-installer --resolve-deps \
      --keyring=/usr/share/keyrings/archive.gpg --force-check-gpg
    [ -z "$includes" ] || set -- "$@" "--include=$includes"
    [ -z "$excludes" ] || set -- "$@" "--exclude=$excludes"
    [ -z "$variant" ] || set -- "$@" "--variant=$variant"
    deployment_stage_command 900 env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C \
      DEBIAN_FRONTEND=noninteractive HOME=/root \
      /usr/sbin/debootstrap "$@" "$suite" "$stage/base" "$mirror" \
      </dev/null 3>/dev/null || exit "$?"
    # A cold and every warm candidate must prove the real included package
    # state and pass the same sanitization before any target write.
    deployment_base_packages_installed "$stage/base" "$args" || exit "$?"
    deployment_base_offline_match "$stage/base" || exit "$?"
    deployment_base_sanitize "$stage/base" activation || exit "$?"
  fi
  deployment_base_activate "$stage" "$scratch" || { rc=$?; exit "$rc"; }
  if [ "$restored" = false ]; then
    # Stage no longer needs to preserve the native first-run transfer data.
    if deployment_base_capture_candidate "$root" "$key" "$stage"; then
      # Reuse the still-owned public base instead of receiving its newly
      # written stream again at finish. Publication remains deferred.
      if deployment_multivolume_capture_from_base "$original_ns" "$stage/base" "$key"; then :; else
        status=$?
        [ "$status" -ne 76 ] || exit 76
        installer_warn 'optional early volume projection unavailable; finish may retry'
      fi
    else
      status=$?
      [ "$status" -ne 76 ] || exit 76
      installer_warn 'optional public base capture unavailable'
    fi
  else
    deployment_base_mark_restored "$root" "$key" "$restored_generation" false "$pending_leaf" || exit 76
  fi
)

# Cheap discovery precedes allocation. Verify metadata only here; the
# owning restore process verifies stream bytes and package evidence.
deployment_base_discoverable() (
  root=$1; key=$2
  [ "$(external_cache_mount_root)" = "$root" ] || exit 1
  if deployment_multivolume_policy restore; then
    state=$(installer_runtime_state_dir) || exit 1
    if deployment_image_candidates "$state/deployment-layout.tsv" "$key" >/dev/null; then exit 0; fi
  fi
  compatibility=$(deployment_compatibility_key) || exit 1
  for name in latest previous; do
    if deployment_base_pointer "$root" "$key" "$compatibility" "$name" metadata >/dev/null; then exit 0; fi
  done
  exit 1
)

# A fallback is permitted only after the previous isolated namespace has
# exited and released all owned staging resources without target writes.
deployment_base_dispatch() (
  helper=$1; suite=$2; original_ns=$3; key=$4; args=$5; mode=$6
  state=$(installer_runtime_state_dir) || exit 1
  [ ! -e "$state/deployment-base.running" ] && [ ! -L "$state/deployment-base.running" ] &&
    [ ! -e "$state/deployment-base.complete" ] && [ ! -L "$state/deployment-base.complete" ] || exit 76
  if deployment_stage_namespace_command unshare -m /bin/sh -eu "$helper" "$suite" namespace "$original_ns" "$key" "$args" "$mode"; then
    external_private_file "$state/deployment-base.complete" &&
      [ "$(cat "$state/deployment-base.complete")" = "$INSTALLER_RELEASE_ID" ] || exit 76
    exit 0
  else
    status=$?
    case "$status" in 76|124|125) exit 76 ;; esac
    [ "$status" -lt 128 ] || exit 76
    [ ! -e "$state/deployment-base.running" ] && [ ! -L "$state/deployment-base.running" ] &&
      [ ! -e "$state/deployment-base.complete" ] && [ ! -L "$state/deployment-base.complete" ] || exit 76
    exit 1
  fi
)

installer_deployment_base_try() (
  helper=$1; suite=$2; shift 2
  deployment_base_policy && deployment_base_target_pristine || exit 1
  native=$(deployment_base_arguments "$suite" "$@") || exit 1
  original_ns=$(readlink /proc/self/ns/mnt) || exit 1
  root=$(external_cache_mount_root) || exit 1
  seen=
  cold_args=; cold_key=
  for scope in extended standard native; do
    args=$(deployment_base_expand_arguments "$native" "$scope") || exit 1
    key=$(deployment_base_key "$suite" "$args") || exit 1
    case " $seen " in *" $key "*) continue ;; esac
    seen="${seen:+$seen }$key"
    if [ -z "$cold_key" ]; then cold_args=$args; cold_key=$key; fi
    # A configured cohort is considered before its unconfigured public
    # base, but only on the matching current package request.
    if desktop=$(deployment_desktop_key "$key") &&
       deployment_base_discoverable "$root" "$desktop"; then
      if deployment_base_dispatch "$helper" "$suite" "$original_ns" "$desktop" "$args" restore-desktop; then
        exit 0
      else
        status=$?
        [ "$status" -ne 76 ] || exit 76
      fi
    fi
    deployment_base_discoverable "$root" "$key" || continue
    if deployment_base_dispatch "$helper" "$suite" "$original_ns" "$key" "$args" restore; then
      exit 0
    else
      status=$?
      [ "$status" -ne 76 ] || exit 76
    fi
  done
  # A cold install gets one independent signed-bootstrap attempt, not
  # repeated expensive full downloads for optional data cohorts. A clean
  # failure returns to the original native bootstrap. Strict offline never
  # builds and never uses an online mirror.
  source_network_acquisition_allowed || exit 1
  [ -n "$cold_key" ] || exit 1
  deployment_base_dispatch "$helper" "$suite" "$original_ns" "$cold_key" "$cold_args" build
)
