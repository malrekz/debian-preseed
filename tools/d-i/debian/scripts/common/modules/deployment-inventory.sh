#!/bin/sh
# Deployment inventory: only public source identity, frozen class selection and
# installed package names/versions enter DEBIAN_CACHE. This is not a bootable
# image or authority to bypass Debian's native installer.
# The same validated cache mount is the sole local trust boundary; no key input.

deployment_digest() (
  digest=$(source_sha256 <"$1") || exit 1
  digest=${digest%% *}
  external_digest_valid "$digest" || exit 1
  printf '%s\n' "$digest"
)

deployment_compatibility_key() (
  # Historical suite selection is private-image discovery only; callers that
  # acquire public packages continue to use the current frozen suite.
  suite=${1:-${INSTALLER_SUITE:-}}
  # Discovery is optional: never call the fatal phase assertion on a miss.
  plan=$(installer_class_plan_path) || exit 1
  external_private_file "$plan" && external_private_file "$plan.ready" || exit 1
  [ "$(installer_plan_value suite)" = "${INSTALLER_SUITE:-}" ] &&
    [ "$(installer_plan_value release)" = "${INSTALLER_RELEASE_ID:-}" ] || exit 1
  case "$suite:${INSTALLER_ARCH_CLASS:-}" in forky:amd64|trixie:amd64) ;; *) exit 1 ;; esac
  # The release and input_key intentionally do not enter the compatibility
  # selector: they change even for a single source configuration edit.
  # This is only a catalog lookup, never proof that two images are compatible.
  identity=$(LC_ALL=C awk -F '\t' '
    $1 ~ /^(profile|filesystem|mode|snapshots|crypto_root|crypto_home|role|class|selection)$/ {
      if(NF!=2 || $2 !~ /^[A-Za-z0-9_.\/+:-]+$/ || ++count>1000) exit 2
      if(seen[$0]++) exit 2
      print
    }
    END {if(!count) exit 2}
  ' "$plan") || exit 1
  sorted=$(printf '%s\n' "$identity" | LC_ALL=C sort) || exit 1
  hash=$(printf 'deployment-inventory-v1\n%s\n%s\n%s\n' "$suite" "$INSTALLER_ARCH_CLASS" "$sorted" | source_sha256) || exit 1
  hash=${hash%% *}
  external_digest_valid "$hash" || exit 1
  printf '%s\n' "$hash"
)

# format=3 is source identity, not an installed-file publication manifest.
# Reject malformed/duplicate rows; never interpret members as target paths.
# Use the same parser for capture validation and comparison.
deployment_payload_delta() (
  [ "$#" -eq 2 ] || exit 1
  for manifest in "$1" "$2"; do
    external_private_file "$manifest" || exit 1
    size=$(external_regular_size "$manifest") || exit 1
    [ "$size" -gt 0 ] && [ "$size" -le 8388608 ] || exit 1
  done
  LC_ALL=C awk -F '\t' '
    function invalid() {bad=1; exit 2}
    FNR==1 {
      file++
      if ($0!="format=3" || file>2) invalid()
      next
    }
    NF!=3 || $1 !~ /^(0|[1-9][0-9]*)$/ || length($1)>12 ||
      length($2)!=64 || $2 !~ /^[0-9a-f]+$/ || length($3)>1024 ||
      $3=="" || $3 ~ /[[:cntrl:]]/ || $3 ~ /^\/|\/$|\/\/|(^|\/)[.][.]?(\/|$)/ {invalid()}
    {
      if (++count[file]>65536 || seen[file,$3]++) invalid()
      if (file==1) old[$3]=$1 "\t" $2
      else current[$3]=$1 "\t" $2
    }
    END {
      if (bad || file!=2 || !count[1] || !count[2]) exit 2
      for (path in old) {
        if (!(path in current)) print "removed\t" path
        else if (old[path]!=current[path]) print "modified\t" path
      }
      for (path in current) if (!(path in old)) print "added\t" path
    }
  ' "$1" "$2"
)

# The pack is an ordinary content-addressed public artifact. The inventory
# references its exact digest and length; eviction is an ordinary miss.
deployment_assets_policy() (
  [ "${EXTERNAL_CACHE_ENABLE:-false}:${EXTERNAL_CACHE_DEPLOYMENT_BASE:-false}:${EXTERNAL_CACHE_DEPLOYMENT_VOLUMES:-false}:${EXTERNAL_CACHE_OFFLINE_TRUST:-false}" = true:true:true:true ] &&
    [ "$(installer_plan_value mode)" = fresh ] &&
    external_artifact_directory >/dev/null
)

# Both callers own an exact private workspace. Never run helper code from
# the removable medium; stage the current authenticated payload member.
deployment_assets_helper() (
  work=$1
  seed=$(installer_seed_base "") || exit 1
  source_fetch "$seed" "$(installer_repo_file_value scripts/common/deployment-assets.py)" "$work/helper.py" 0600 || exit 1
  external_private_file "$work/helper.py"
)

deployment_assets_capture() (
  umask 077
  inventory=$1; key=$2
  deployment_assets_policy && source_network_acquisition_allowed || exit 1
  installer_target_context_init || exit 1
  parent=$TARGET_ROOT$DIR_VAR_TMP
  [ -d "$parent" ] && installer_apt_safe_path "$parent" || exit 1
  [ -x "$TARGET_ROOT$DIR_USR_BIN/python3" ] || exit 1
  work=$(mktemp -d "$parent/.deployment-assets.XXXXXX") || exit 1
  trap '
    rc=$?
    trap - 0
    trap "" HUP INT TERM
    [ "$rc" -ne 76 ] || exit 76
    external_private_directory "$work" || exit 76
    rm -f "$work/helper.py" "$work/payload.manifest" "$work/ownership.tsv" "$work/overlay.tar" &&
      rmdir "$work" || exit 76
    exit "$rc"
  ' 0
  trap 'exit 76' HUP INT TERM
  deployment_assets_helper "$work" || exit 1
  cp "$inventory/payload.manifest" "$work/payload.manifest" &&
    cp "$inventory/ownership.tsv" "$work/ownership.tsv" || exit 1
  target_work=${work#"$TARGET_ROOT"}
  deployment_stage_command 300 chroot "$TARGET_ROOT" "$DIR_USR_BIN/env" -i \
    PATH="$DIR_USR_BIN:$DIR_BIN" HOME="$target_work" LC_ALL=C \
    "$DIR_USR_BIN/python3" -I -B "$target_work/helper.py" capture "$target_work" "$key" \
    </dev/null >&2 || exit "$?"
  external_private_file "$work/overlay.tar" || exit 1
  bytes=$(external_regular_size "$work/overlay.tar") || exit 1
  [ "$bytes" -gt 0 ] && [ "$bytes" -le 285212672 ] || exit 1
  digest=$(deployment_stream_digest "$work/overlay.tar") || exit "$?"
  installer_artifact_publish_verified "$digest" "$work/overlay.tar" 285212672 || exit 1
  printf '%s %s\n' "$digest" "$bytes"
)

# Only stage objects into the current renderer's private input directory.
# The historical ownership file and old payload are revalidated by the
# inventory owner; the current renderer will authorize each real path.
installer_deployment_assets_restore() (
  umask 077
  target_work=$1
  deployment_assets_policy || exit 0
  root=$(external_cache_mount_root) || exit 0
  key=$(deployment_compatibility_key) || exit 1
  inventory=$(deployment_reconciliation_reference "$root" "$key") || exit 0
  fields=$(LC_ALL=C awk -F '\t' '$1=="assets" && NF==3 {print $2 " " $3; n++} END {if(n!=1) exit 2}' \
    "$inventory/record.tsv") || exit 0
  digest=${fields%% *}; bytes=${fields#* }
  external_digest_valid "$digest" || exit 1
  case "$bytes" in ''|*[!0-9]*) exit 1 ;; esac
  [ "${#bytes}" -le 9 ] && [ "$bytes" -gt 0 ] && [ "$bytes" -le 285212672 ] || exit 1
  case "$target_work" in "$TARGET_ROOT"/*) ;; *) exit 1 ;; esac
  external_private_directory "$target_work" &&
    external_private_directory "$target_work/inputs" || exit 1
  destination=$target_work/inputs/deployment-assets
  [ ! -e "$destination" ] && [ ! -L "$destination" ] || exit 1
  work=$(mktemp -d "$target_work/inputs/.deployment-assets.XXXXXX") || exit 1
  trap '
    rc=$?
    trap - 0
    trap "" HUP INT TERM
    [ "$rc" -ne 76 ] || exit 76
    external_private_directory "$work" || exit 76
    # Remove only the exact isolated helper workspace, never any target
    # path from archive metadata. No native mounts are created here.
    rm -rf "$work" || exit 76
    exit "$rc"
  ' 0
  trap 'exit 76' HUP INT TERM
  deployment_assets_helper "$work" || exit 1
  cp "$inventory/payload.manifest" "$work/old.manifest" &&
    cp "$inventory/ownership.tsv" "$work/ownership.tsv" &&
    cp "$target_work/inputs/payload.manifest" "$work/current.manifest" || exit 1
  installer_artifact_restore "$digest" "$work/overlay.tar" "$bytes" || exit 0
  [ "$(external_regular_size "$work/overlay.tar")" = "$bytes" ] || exit 1
  relative=${work#"$TARGET_ROOT"}
  deployment_stage_command 300 chroot "$TARGET_ROOT" "$DIR_USR_BIN/env" -i \
    PATH="$DIR_USR_BIN:$DIR_BIN" HOME="$relative" LC_ALL=C \
    "$DIR_USR_BIN/python3" -I -B "$relative/helper.py" restore "$relative" "$key" "$relative/restored" \
    </dev/null || exit "$?"
  if [ -e "$work/restored" ] || [ -L "$work/restored" ]; then
    external_private_directory "$work/restored" || exit 76
    mv "$work/restored" "$destination" || exit 76
  fi
)

deployment_inventory_validate() (
  directory=$1; key=$2; digest=$3
  external_private_directory "$directory" || exit 1
  external_digest_valid "$key" && external_digest_valid "$digest" || exit 1
  for leaf in record.tsv payload.manifest packages.tsv; do
    external_private_file "$directory/$leaf" || exit 1
    size=$(external_regular_size "$directory/$leaf") || exit 1
    [ "$size" -gt 0 ] && [ "$size" -le 8388608 ] || exit 1
  done
  [ "$(external_regular_size "$directory/record.tsv")" -le 1024 ] || exit 1
  [ "$(deployment_digest "$directory/record.tsv")" = "$digest" ] || exit 1
  # Parse a fixed record, with no executable data or path-selected files.
  expected=$(LC_ALL=C awk -F '\t' -v key="$key" '
    NR==1 && $0~/^deployment-inventory-v[12345]$/ {format=$0; next}
    NR==2 && $1=="compatibility" && NF==2 && $2==key {next}
    NR==3 && $1=="payload" && NF==2 && length($2)==64 && $2~/^[0-9a-f]+$/ {payload=$2; next}
    NR==4 && $1=="packages" && NF==2 && length($2)==64 && $2~/^[0-9a-f]+$/ {packages=$2; next}
    NR==5 && (format!="deployment-inventory-v1") && $1=="ownership" && NF==2 && length($2)==64 && $2~/^[0-9a-f]+$/ {ownership=$2; next}
    NR==6 && (format=="deployment-inventory-v3" || format=="deployment-inventory-v4" || format=="deployment-inventory-v5") && $1=="archive" && NF==2 && length($2)==64 && $2~/^[0-9a-f]+$/ {archive=$2; next}
    NR==7 && (format=="deployment-inventory-v4" || format=="deployment-inventory-v5") && $1=="pkgsel" && NF==2 &&
      ((length($2)==64 && $2~/^[0-9a-f]+$/) || (format=="deployment-inventory-v5" && $2=="-")) {pkgsel=$2; next}
    NR==8 && format=="deployment-inventory-v5" && $1=="assets" && NF==3 &&
      length($2)==64 && $2~/^[0-9a-f]+$/ && $3~/^[1-9][0-9]*$/ && length($3)<=9 && $3<=285212672 {assets=$2; bytes=$3; next}
    {bad=1}
    END {
      if(bad || !payload || !packages || (format=="deployment-inventory-v1" && NR!=4) ||
         (format=="deployment-inventory-v2" && (NR!=5 || !ownership)) ||
         (format=="deployment-inventory-v3" && (NR!=6 || !ownership || !archive)) ||
         (format=="deployment-inventory-v4" && (NR!=7 || !ownership || !archive || !pkgsel)) ||
         (format=="deployment-inventory-v5" && (NR!=8 || !ownership || !archive || !pkgsel || !assets || !bytes))) exit 2
      print payload "|" packages "|" (ownership?ownership:"-") "|" (archive?archive:"-") "|" (pkgsel?pkgsel:"-")
    }
  ' "$directory/record.tsv") || exit 1
  tail=${expected#*|}
  [ "$(deployment_digest "$directory/payload.manifest")" = "${expected%%|*}" ] &&
    [ "$(deployment_digest "$directory/packages.tsv")" = "${tail%%|*}" ] || exit 1
  deployment_payload_delta "$directory/payload.manifest" "$directory/payload.manifest" >/dev/null || exit 1
  deployment_packages_validate "$directory/packages.tsv" || exit 1
  owner_digest=${tail#*|}; owner_digest=${owner_digest%%|*}
  if [ "$owner_digest" != - ]; then
    external_private_file "$directory/ownership.tsv" &&
      deployment_public_ownership_validate "$directory/ownership.tsv" "$directory/payload.manifest" &&
      [ "$(deployment_digest "$directory/ownership.tsv")" = "$owner_digest" ] || exit 1
  else
    [ ! -e "$directory/ownership.tsv" ] && [ ! -L "$directory/ownership.tsv" ] || exit 1
  fi
  pkgsel_digest=${expected##*|}
  if [ "$pkgsel_digest" != - ]; then
    deployment_pkgsel_catalog_validate "$directory/pkgsel.tsv" "$key" "${expected%%|*}" &&
      [ "$(deployment_digest "$directory/pkgsel.tsv")" = "$pkgsel_digest" ] || exit 1
    if [ "$(head -n 1 "$directory/pkgsel.tsv" | cut -f 1)" = deployment-pkgsel-v3 ]; then
      deployment_pkgsel_final_matches "$directory/packages.tsv" "$directory/pkgsel.tsv" || exit 1
    fi
  else
    [ ! -e "$directory/pkgsel.tsv" ] && [ ! -L "$directory/pkgsel.tsv" ] || exit 1
  fi
)

deployment_packages_validate() (
  external_private_file "$1" || exit 1
  bytes=$(external_regular_size "$1") || exit 1
  [ "$bytes" -gt 0 ] && [ "$bytes" -le 8388608 ] || exit 1
  LC_ALL=C awk -F '\t' '
    NF!=3 || $1 !~ /^[a-z0-9][a-z0-9+.-]*$/ || length($1)>128 ||
      $2 !~ /^[A-Za-z0-9.+:~%-]+$/ || length($2)>180 ||
      $3 !~ /^[a-z0-9][a-z0-9-]*$/ || length($3)>32 ||
      seen[$1,$3]++ || ++count>16384 {bad=1; exit 2}
    END {if(bad || !count) exit 2}
  ' "$1"
)

# Capture the actual configured package set once at a native phase boundary.
# The caller owns a private output candidate. Do not query or copy debconf,
# conffile values, control scripts, installation logs or other private data.
deployment_packages_collect() (
  target=$1; destination=$2
  [ "$target" = "$TARGET_ROOT" ] && [ "$target" != / ] || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  raw=$(mktemp "$state/.deployment-packages.XXXXXX") || exit 1
  trap 'rm -f "$raw"' 0
  trap 'exit 1' HUP INT TERM
  LC_ALL=C installer_run_bounded 60 chroot "$target" "$DIR_USR_BIN/dpkg-query" \
    -W -f='${db:Status-Status}\t${Package}\t${Version}\t${Architecture}\n' >"$raw" || exit 1
  [ "$(external_regular_size "$raw")" -le 8388608 ] || exit 1
  LC_ALL=C awk -F '\t' '
    NF!=4 {bad=1; exit 2}
    $1=="installed" {print $2 "\t" $3 "\t" $4}
    END {if(bad) exit 2}
  ' "$raw" >"$destination" || exit 1
  LC_ALL=C sort -o "$destination" "$destination" || exit 1
  deployment_packages_validate "$destination"
)

# Record native package selection evidence, not a package database or
# permission to skip an installer component. Every field is public metadata.
deployment_pkgsel_phase_validate() (
  directory=$1; phase=$2; identity=$3
  case "$phase" in before|after) ;; *) exit 1 ;; esac
  external_private_directory "$directory" &&
    external_private_file "$directory/identity" &&
    [ "$(external_regular_size "$directory/identity")" -le 512 ] || exit 1
  [ "$(cat "$directory/identity")" = "$identity" ] || exit 1
  deployment_packages_validate "$directory/packages.tsv" || exit 1
  external_private_file "$directory/manual.tsv" &&
    [ "$(external_regular_size "$directory/manual.tsv")" -le 8388608 ] || exit 1
  LC_ALL=C awk -F '\t' '
    FNR==NR {names[$1]=1; arch[$1 ":" $3]=1; next}
    NF!=1 || length($0)>161 ||
      $0 !~ /^[a-z0-9][a-z0-9+.-]*(:[a-z0-9][a-z0-9-]*)?$/ ||
      ++n>16384 || seen[$0]++ ||
      (index($0,":") ? !($0 in arch) : !($0 in names)) {bad=1; exit 2}
    END {if(bad) exit 2}
  ' "$directory/packages.tsv" "$directory/manual.tsv"
)

deployment_pkgsel_identity() (
  phase=$1
  case "$phase" in before|after) ;; *) exit 1 ;; esac
  key=$(deployment_compatibility_key) || exit 1
  plan=$(installer_plan_value input_key) || exit 1
  external_digest_valid "$plan" && external_digest_valid "$INSTALLER_RELEASE_ID" || exit 1
  manifest=${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}/bootstrap/payload.manifest
  external_private_file "$manifest" || exit 1
  digest=$(deployment_digest "$manifest") || exit 1
  printf 'deployment-pkgsel-phase-v1\t%s\t%s\t%s\t%s\t%s\n' \
    "$phase" "$INSTALLER_RELEASE_ID" "$key" "$plan" "$digest"
)

installer_deployment_pkgsel_capture() (
  umask 077
  phase=$1
  case "$phase" in before|after) ;; *) exit 1 ;; esac
  [ "${EXTERNAL_CACHE_DEPLOYMENT_BASE:-false}" = true ] ||
    [ "${EXTERNAL_CACHE_DEPLOYMENT_PERSONAL:-false}" = true ] || exit 0
  [ "${EXTERNAL_CACHE_ENABLE:-false}:${EXTERNAL_CACHE_OFFLINE_TRUST:-false}" = true:true ] || exit 0
  source_network_acquisition_allowed || exit 0
  external_cache_mount_root >/dev/null || exit 0
  state=$(installer_runtime_state_dir) || exit 1
  external_private_directory "$state" || exit 1
  # The guard alone calls this while the native component is running.
  [ -d "$state/hook-component-pkgsel.postinst.running" ] &&
    [ ! -L "$state/hook-component-pkgsel.postinst.running" ] || exit 1
  identity=$(deployment_pkgsel_identity "$phase") || exit 1
  if [ "$phase" = after ]; then
    before=$(deployment_pkgsel_identity before) || exit 1
    deployment_pkgsel_phase_validate "$state/deployment-pkgsel.before" before "$before" || exit 1
  fi
  installer_target_context_init || exit 1
  destination=$state/deployment-pkgsel.$phase
  [ ! -e "$destination" ] && [ ! -L "$destination" ] || exit 1
  work=$(mktemp -d "$state/.deployment-pkgsel.XXXXXX") || exit 1
  trap 'rm -f "$work/identity" "$work/packages.tsv" "$work/manual.tsv"; rmdir "$work" 2>/dev/null || :' 0
  trap 'exit 1' HUP INT TERM
  printf '%s\n' "$identity" >"$work/identity" || exit 1
  deployment_packages_collect "$TARGET_ROOT" "$work/packages.tsv" || exit 1
  LC_ALL=C installer_run_bounded 60 chroot "$TARGET_ROOT" "$DIR_USR_BIN/apt-mark" showmanual >"$work/manual.tsv" || exit 1
  LC_ALL=C sort -o "$work/manual.tsv" "$work/manual.tsv" || exit 1
  deployment_pkgsel_phase_validate "$work" "$phase" "$identity" || exit 1
  mv "$work" "$destination"
)

# Record the exact archive names for newly configured or changed packages,
# including resolved dependencies. An epoch is escaped as in native APT.
# The dpkg state is evidence of what was installed, not archive authority.
deployment_pkgsel_archive_names() (
  before=$1; after=$2
  deployment_packages_validate "$before" && deployment_packages_validate "$after" || exit 1
  LC_ALL=C awk -F '\t' '
    FNR==NR {previous[$1,$3]=$2; next}
    previous[$1,$3]!=$2 {
      version=$2; gsub(/:/,"%3a",version)
      name=$1 "_" version "_" $3 ".deb"
      if(length(name)<=240 && name~/^[a-z0-9][a-z0-9+.-]*_[a-zA-Z0-9.+~:%-]+_[a-z0-9][a-z0-9-]*\.deb$/) print name
    }
  ' "$before" "$after"
)

# Names for the full installed closure, including unchanged base packages.
deployment_full_archive_names() (
  deployment_packages_validate "$1" || exit 1
  LC_ALL=C awk -F '\t' '
    {
      version=$2; gsub(/:/,"%3a",version)
      name=$1 "_" version "_" $3 ".deb"
      if(length(name)<=240 && name~/^[a-z0-9][a-z0-9+.-]*_[a-zA-Z0-9.+~:%-]+_[a-z0-9][a-z0-9-]*\.deb$/) print name
    }
  ' "$1"
)

# Match the final catalog closure against the independently collected
# inventory. Catalog receipts are hints, not authority to install packages.
deployment_pkgsel_final_matches() (
  deployment_packages_validate "$1" || exit 1
  LC_ALL=C awk -F '\t' '
    FILENAME==ARGV[1] {packages[$1,$3]=$2; expected++; next}
    $1=="final" {
      key=$2 SUBSEP $4
      if(NF!=4 || !(key in packages) || packages[key]!=$3 || seen[key]++) {bad=1; exit 2}
      matched++
    }
    END {if(bad || !expected || expected!=matched) exit 2}
  ' "$1" "$2"
)

# Capture after native archive collection, while the current trusted APT
# indexes are still available. No repository URLs or private state leave
# the installer; the next use will independently validate current metadata.
installer_deployment_pkgsel_archive_capture() (
  umask 077
  [ "${EXTERNAL_CACHE_DEPLOYMENT_BASE:-false}" = true ] ||
    [ "${EXTERNAL_CACHE_DEPLOYMENT_PERSONAL:-false}" = true ] || exit 0
  [ "${EXTERNAL_CACHE_APT:-false}:${EXTERNAL_CACHE_OFFLINE_TRUST:-false}" = true:true ] || exit 0
  source_network_acquisition_allowed || exit 0
  root=$(external_cache_mount_root) || exit 0
  state=$(installer_runtime_state_dir) || exit 1
  external_private_file "$state/hook-component-pkgsel.postinst.done" &&
    [ "$(cat "$state/hook-component-pkgsel.postinst.done")" = "$(printf 'phase=hook-component-pkgsel.postinst\nstate=complete\n')" ] &&
    [ ! -e "$state/hook-component-pkgsel.postinst.running" ] &&
    [ ! -L "$state/hook-component-pkgsel.postinst.running" ] || exit 1
  for phase in before after; do
    identity=$(deployment_pkgsel_identity "$phase") || exit 1
    deployment_pkgsel_phase_validate "$state/deployment-pkgsel.$phase" "$phase" "$identity" || exit 1
  done
  work=$(mktemp -d "$state/.deployment-pkgsel-archives.XXXXXX") || exit 1
  trap 'rm -f "$work/names" "$work/indexes" "$work/records" "$work/index-status" "$work/available" "$work/catalog" "$work/final.tsv"; rmdir "$work" 2>/dev/null || :' 0
  trap 'exit 1' HUP INT TERM
  deployment_packages_collect "$TARGET_ROOT" "$work/final.tsv" || exit 1
  deployment_full_archive_names "$work/final.tsv" >"$work/names" || exit 1
  deployment_pkgsel_archive_names "$state/deployment-pkgsel.before/packages.tsv" \
    "$state/deployment-pkgsel.after/packages.tsv" >>"$work/names" || exit 1
  LC_ALL=C sort -u -o "$work/names" "$work/names" || exit 1
  [ -s "$work/names" ] || exit 0
  : >"$work/records" || exit 1
  external_apt_records "$TARGET_ROOT" "$work" || exit 1
  : >"$work/available" || exit 1
  while IFS='|' read -r name digest size extra; do
    [ -z "$extra" ] && external_apt_name_valid "$name" && external_digest_valid "$digest" || exit 1
    object=$root/apt/objects/$digest
    external_private_file "$object" &&
      [ "$(external_regular_size "$object")" = "$size" ] || continue
    printf 'archive\t%s\t%s\t%s\n' "$name" "$digest" "$size" >>"$work/available" || exit 1
  done <"$work/records"
  printf '%s\n' "$identity" >"$work/catalog" || exit 1
  LC_ALL=C awk '{print "final\t" $0}' "$work/final.tsv" >>"$work/catalog" || exit 1
  LC_ALL=C sort "$work/available" >>"$work/catalog" || exit 1
  [ "$(external_cache_mount_root)" = "$root" ] || exit 1
  destination=$state/deployment-pkgsel.archives
  [ ! -e "$destination" ] && [ ! -L "$destination" ] || exit 1
  mv "$work/catalog" "$destination"
)

# The portable catalog contains no pathname, script, package configuration,
# account, debconf answer, machine identity, or maintainer script output.
deployment_pkgsel_catalog_validate() (
  file=$1; key=$2; payload=$3
  external_private_file "$file" || exit 1
  size=$(external_regular_size "$file") || exit 1
  [ "$size" -gt 0 ] && [ "$size" -le 16777216 ] || exit 1
  external_digest_valid "$key" && external_digest_valid "$payload" || exit 1
  LC_ALL=C awk -F '\t' -v key="$key" -v payload="$payload" '
    NR==1 {
      if(NF!=4 || $1!~/^deployment-pkgsel-v[123]$/ || $2!=key ||
         length($3)!=64 || $3!~/^[0-9a-f]+$/ || $4!=payload) {bad=1; exit 2}
      format=$1
      next
    }
    $1=="before" || $1=="after" || ($1=="final" && format=="deployment-pkgsel-v3") {
      if(NF!=4 || $2!~/^[a-z0-9][a-z0-9+.-]*$/ || length($2)>128 ||
         $3!~/^[A-Za-z0-9.+:~%-]+$/ || length($3)>180 ||
         $4!~/^[a-z0-9][a-z0-9-]*$/ || length($4)>32 ||
         seen[$1,$2,$4]++ || ++count[$1]>16384) {bad=1; exit 2}
      installed[$1,$2]=1; architecture[$1,$2 ":" $4]=1
      version=$3; gsub(/:/,"%3a",version)
      basename=$2 "_" version "_" $4 ".deb"
      if($1=="before") old[basename]=1
      else if($1=="after") current[basename]=1
      else final[basename]=1
      next
    }
    $1=="manual-before" || $1=="manual-after" {
      phase=substr($1,8)
      if(NF!=2 || length($2)>161 ||
         $2!~/^[a-z0-9][a-z0-9+.-]*(:[a-z0-9][a-z0-9-]*)?$/ ||
         seenmanual[phase,$2]++ || ++manualcount[phase]>16384) {bad=1; exit 2}
      next
    }
    $1=="request" {
      if(NF!=2 || length($2)>350 ||
         $2!~/^[a-z0-9][a-z0-9+.-]*(:[a-z0-9-]+)?(=[A-Za-z0-9.+:~%-]+|\/[a-zA-Z0-9.+-]+)?$/ ||
         request[$2]++ || ++requests>16384) {bad=1; exit 2}
      next
    }
    $1=="archive" {
      if((format!="deployment-pkgsel-v2" && format!="deployment-pkgsel-v3") || NF!=4 || length($2)>240 ||
         $2!~/^[a-z0-9][a-z0-9+.-]*_[a-zA-Z0-9.+~:%-]+_[a-z0-9][a-z0-9-]*\.deb$/ ||
         length($3)!=64 || $3!~/^[0-9a-f]+$/ ||
         $4!~/^[1-9][0-9]*$/ || length($4)>10 || $4>8589934592 ||
         archives[$2]++ || ++archivecount>16384) {bad=1; exit 2}
      next
    }
    {bad=1; exit 2}
    END {
      if(bad || !count["before"] || !count["after"] || !requests ||
         (format=="deployment-pkgsel-v2" && !archivecount) ||
         (format=="deployment-pkgsel-v3" && !count["final"])) exit 2
      for(name in archives) {
        if(format=="deployment-pkgsel-v3" && name in final) continue
        if(!(name in current) || name in old) exit 2
      }
      for(k in seenmanual) {
        split(k,a,SUBSEP)
        if(index(a[2],":") ? !(k in architecture) : !(k in installed)) exit 2
      }
    }
  ' "$file"
)

deployment_pkgsel_catalog_capture() (
  key=$1; payload=$2; destination=$3; final_packages=${4:-}
  state=$(installer_runtime_state_dir) || exit 1
  # A nonzero native component result must never authorize publication.
  external_private_file "$state/hook-component-pkgsel.postinst.done" &&
    [ "$(cat "$state/hook-component-pkgsel.postinst.done")" = "$(printf 'phase=hook-component-pkgsel.postinst\nstate=complete\n')" ] &&
    [ ! -e "$state/hook-component-pkgsel.postinst.running" ] &&
    [ ! -L "$state/hook-component-pkgsel.postinst.running" ] || exit 1
  plan=$(installer_plan_value input_key) || exit 1
  external_digest_valid "$plan" || exit 1
  for phase in before after; do
    identity=$(deployment_pkgsel_identity "$phase") || exit 1
    deployment_pkgsel_phase_validate "$state/deployment-pkgsel.$phase" "$phase" "$identity" || exit 1
  done
  {
    format=deployment-pkgsel-v1
    if [ -n "$final_packages" ]; then
      deployment_packages_validate "$final_packages" || exit 1
      format=deployment-pkgsel-v3
    fi
    printf '%s\t%s\t%s\t%s\n' "$format" "$key" "$plan" "$payload" || exit 1
    if [ -n "$final_packages" ]; then
      LC_ALL=C awk '{print "final\t" $0}' "$final_packages" || exit 1
    fi
    for phase in before after; do
      LC_ALL=C awk -v phase="$phase" '{print phase "\t" $0}' "$state/deployment-pkgsel.$phase/packages.tsv" || exit 1
      LC_ALL=C awk -v phase="$phase" '{print "manual-" phase "\t" $0}' "$state/deployment-pkgsel.$phase/manual.tsv" || exit 1
    done
    # The frozen selector list, never a package-manager command line.
    plan_path=$(installer_class_plan_path) || exit 1
    desired=$(mktemp "$state/.deployment-pkgsel-request.XXXXXX") || exit 1
    trap 'rm -f "$desired"' 0
    deployment_desired_packages "$plan_path" >"$desired" || exit 1
    LC_ALL=C sort -o "$desired" "$desired" || exit 1
    LC_ALL=C awk '{print "request\t" $0}' "$desired" || exit 1
  } >"$destination" || exit 1
  deployment_pkgsel_catalog_validate "$destination" "$key" "$payload" || exit 1
  # The complete inventory remains useful even with zero reusable archives.
  # Only attach archive evidence captured for the same final installed set.
  archives=$state/deployment-pkgsel.archives
  if external_private_file "$archives" &&
     [ "$(external_regular_size "$archives")" -le 8388608 ] &&
     [ "$(sed -n '1p' "$archives")" = "$identity" ]; then
    augmented=$(mktemp "$state/.deployment-pkgsel-catalog.XXXXXX") || exit 0
    trap 'rm -f "$desired" "$augmented"' 0
    if [ -n "$final_packages" ]; then
      deployment_pkgsel_final_matches "$final_packages" "$archives" || exit 0
      cp "$destination" "$augmented" || exit 1
      LC_ALL=C awk -F '\t' '$1=="archive" {print}' "$archives" >>"$augmented" || exit 1
    else
      LC_ALL=C awk 'NR==1 {sub(/^deployment-pkgsel-v1/, "deployment-pkgsel-v2")} {print}' \
        "$destination" >"$augmented" || exit 1
      sed '1d' "$archives" >>"$augmented" || exit 1
    fi
    if deployment_pkgsel_catalog_validate "$augmented" "$key" "$payload"; then
      # The destination may be on removable storage. Copy into the
      # private inventory candidate; its owner hashes before publication.
      cp "$augmented" "$destination" || exit 1
    fi
  fi
)

deployment_current_inventory() (
  root=$1; key=$2
  for directory in "$root/deployments" "$root/deployments/$key"; do
    external_private_directory "$directory" || exit 1
  done
  index=$root/deployments/$key
  external_private_file "$index/latest" || exit 1
  [ "$(external_regular_size "$index/latest")" = 65 ] || exit 1
  IFS= read -r digest <"$index/latest" || exit 1
  external_digest_valid "$digest" || exit 1
  directory=$index/$digest
  deployment_inventory_validate "$directory" "$key" "$digest" || exit 1
  printf '%s\n' "$directory"
)

installer_deployment_inventory_capture() (
  umask 077
  [ "${EXTERNAL_CACHE_ENABLE:-false}" = true ] || exit 0
  [ "${EXTERNAL_CACHE_OFFLINE_TRUST:-false}" = true ] || exit 0
  root=$(external_cache_mount_root) || exit 0
  key=$(deployment_compatibility_key) || exit 1
  external_cache_space_allows "$root" 16777216 || exit 0
  parent=$(offline_private_child "$root" deployments) || exit 1
  index=$(offline_private_child "$parent" "$key") || exit 1
  installer_target_context_init || exit 1
  work=$(mktemp -d "$index/.candidate.XXXXXX") || exit 1
  pointer=
  trap 'rm -f "$work/record.tsv" "$work/payload.manifest" "$work/packages.tsv" "$work/ownership.tsv" "$work/pkgsel.tsv" "$work/raw"; rmdir "$work" 2>/dev/null || :; [ -z "$pointer" ] || rm -f "$pointer"' 0
  trap 'exit 1' HUP INT TERM
  manifest=${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}/bootstrap/payload.manifest
  external_private_file "$manifest" || exit 1
  deployment_payload_delta "$manifest" "$manifest" >/dev/null || exit 1
  cp "$manifest" "$work/payload.manifest" || exit 1
  deployment_packages_collect "$TARGET_ROOT" "$work/packages.tsv" || exit 1
  payload_digest=$(deployment_digest "$work/payload.manifest") || exit 1
  # The authenticated source receipt names the exact archive and manifest.
  # Store only hashes, never its transport URI, credentials, or payload data.
  ready=${manifest%/*}/payload.ready
  external_private_file "$ready" || exit 1
  [ "$(external_regular_size "$ready")" -le 16384 ] || exit 1
  IFS=' ' read -r verification archive_digest manifest_digest origin <"$ready" || exit 1
  [ "$verification" = verified-v1 ] && external_digest_valid "$archive_digest" &&
    [ "$manifest_digest" = "$payload_digest" ] || exit 1
  packages_digest=$(deployment_digest "$work/packages.tsv") || exit 1
  # The complete private ownership journal never enters the removable cache.
  # Filter it on installer-owned scratch before writing public path metadata.
  state=$(installer_runtime_state_dir) || exit 1
  journal=$(mktemp "$state/.deployment-ownership.XXXXXX") || exit 1
  trap 'rm -f "$journal" "$work/record.tsv" "$work/payload.manifest" "$work/packages.tsv" "$work/ownership.tsv" "$work/pkgsel.tsv" "$work/raw"; rmdir "$work" 2>/dev/null || :; [ -z "$pointer" ] || rm -f "$pointer"' 0
  installer_target_ownership_snapshot >"$journal" || exit 1
  if [ -s "$journal" ]; then
    deployment_public_ownership "$work/payload.manifest" "$journal" >"$work/ownership.tsv" || exit 1
  else
    : >"$work/ownership.tsv" || exit 1
  fi
  LC_ALL=C sort -o "$work/ownership.tsv" "$work/ownership.tsv" || exit 1
  deployment_public_ownership_validate "$work/ownership.tsv" "$work/payload.manifest" || exit 1
  owner_digest=$(deployment_digest "$work/ownership.tsv") || exit 1
  format=3
  pkgsel_digest=
  if { [ "${EXTERNAL_CACHE_DEPLOYMENT_BASE:-false}" = true ] ||
       [ "${EXTERNAL_CACHE_DEPLOYMENT_PERSONAL:-false}" = true ]; } &&
     deployment_pkgsel_catalog_capture "$key" "$payload_digest" "$work/pkgsel.tsv" "$work/packages.tsv"; then
    pkgsel_digest=$(deployment_digest "$work/pkgsel.tsv") || exit 1
    format=4
  else
    rm -f "$work/pkgsel.tsv" || exit 1
  fi
  assets=
  if assets=$(deployment_assets_capture "$work" "$key"); then
    format=5
  else
    status=$?
    [ "$status" -ne 76 ] || exit 76
  fi
  printf 'deployment-inventory-v%s\ncompatibility\t%s\npayload\t%s\npackages\t%s\nownership\t%s\narchive\t%s\n' \
    "$format" "$key" "$payload_digest" "$packages_digest" "$owner_digest" "$archive_digest" >"$work/record.tsv" || exit 1
  if [ "$format" = 4 ] || [ "$format" = 5 ]; then
    printf 'pkgsel\t%s\n' "${pkgsel_digest:--}" >>"$work/record.tsv" || exit 1
  fi
  if [ "$format" = 5 ]; then
    printf 'assets\t%s\t%s\n' "${assets%% *}" "${assets#* }" >>"$work/record.tsv" || exit 1
  fi
  digest=$(deployment_digest "$work/record.tsv") || exit 1
  deployment_inventory_validate "$work" "$key" "$digest" || exit 1
  [ "$(external_cache_mount_root)" = "$root" ] || exit 1
  destination=$index/$digest
  if [ -e "$destination" ] || [ -L "$destination" ]; then
    deployment_inventory_validate "$destination" "$key" "$digest" || exit 1
  else
    # The validated device is exclusively mounted by this installer. Publish
    # an immutable generation before atomically updating the discovery index.
    mv "$work" "$destination" || exit 1
  fi
  if [ -e "$index/latest" ] || [ -L "$index/latest" ]; then
    external_private_file "$index/latest" || exit 1
  fi
  pointer=$(mktemp "$index/.latest.XXXXXX") || exit 1
  printf '%s\n' "$digest" >"$pointer" || exit 1
  sync || exit 1
  mv -f "$pointer" "$index/latest" || exit 1
  pointer=
  sync || exit 1
  # Per-install receipt, not a mutable cache hint: the finish owner must
  # not link a new base generation to an inventory from a skipped capture.
  (set -C; printf '%s %s\n' "$INSTALLER_RELEASE_ID" "$digest" >"$state/deployment-inventory.complete") || exit 1
  installer_info "deployment inventory retained compatibility=$key record_sha256=$digest" || :
)
