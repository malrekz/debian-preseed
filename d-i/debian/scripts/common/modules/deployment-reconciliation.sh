#!/bin/sh
# Data-only reconciliation. The current authenticated payload, profile and
# native APT solver remain authoritative. Never treat a cached selector or
# source member as a command, package removal or target pathname.

deployment_desired_packages() (
  plan=$1
  LC_ALL=C awk -F '\t' '
    $1=="package" {
      if(NF!=2 || length($2)>350 || $2 !~ /^[a-z0-9][a-z0-9+.-]*(:[a-z0-9-]+)?(=[A-Za-z0-9.+:~%-]+|\/[a-zA-Z0-9.+-]+)?$/ ||
         seen[$2]++ || ++n>16384) {bad=1; exit 2}
      print $2
    }
    END {if(bad || !n) exit 2}
  ' "$plan"
)

deployment_package_reconciliation() (
  old=$1; desired=$2; architecture=$3
  case "$architecture" in amd64) ;; *) exit 1 ;; esac
  deployment_packages_validate "$old" || exit 1
  external_private_file "$desired" || exit 1
  [ "$(external_regular_size "$desired")" -le 8388608 ] || exit 1
  # The first file contains actual installed name/version/architecture rows.
  # A release selector still requires APT provenance/pin resolution. A bare
  # name or exact version match is only evidence that a package is present.
  LC_ALL=C awk -F '\t' -v native="$architecture" '
    FNR==NR {
      version[$1,$3]=$2
      if ($3=="all" || $3==native) {
        nativeversion[$1]=$2
        nativecount[$1]++
      }
      if (++count[$1]==1) anyversion[$1]=$2
      else anyversion[$1]=""
      next
    }
    {
      selector=$0
      if (length(selector)>350 || selector !~ /^[a-z0-9][a-z0-9+.-]*(:[a-z0-9-]+)?(=[A-Za-z0-9.+:~%-]+|\/[a-zA-Z0-9.+-]+)?$/ ||
          seen[selector]++ || ++n>16384) {bad=1; exit 2}
      name=selector; wanted=""; release=""; arch=native
      pos=index(name,"=")
      if(pos) {wanted=substr(name,pos+1); name=substr(name,1,pos-1)}
      pos=index(name,"/")
      if(pos) {release=substr(name,pos+1); name=substr(name,1,pos-1)}
      pos=index(name,":")
      if(pos) {arch=substr(name,pos+1); name=substr(name,1,pos-1)}
      if(arch=="native") arch=native
      actual=""
      if(arch==native) actual=nativeversion[name]
      else if(arch=="any") actual=anyversion[name]
      else actual=version[name,arch]
      if (release!="") action="solver-required"
      else if ((arch=="any" && count[name]>1) || (arch==native && nativecount[name]>1)) {
        action="solver-required"; actual=""
      }
      else if (actual=="") action="missing"
      else if (wanted!="" && wanted!=actual) action="version-change"
      else action="present"
      if(actual=="") actual="-"
      printf "%s\t%s\t%s\n", action,selector,actual
    }
    END {if(bad || !n) exit 2}
  ' "$old" "$desired"
)

deployment_installed_package_delta() (
  old=$1; current=$2
  deployment_packages_validate "$old" &&
    deployment_packages_validate "$current" || exit 1
  LC_ALL=C awk -F '\t' '
    FNR==NR {previous[$1,$3]=$2; next}
    {current[$1,$3]=$2}
    END {
      for(key in previous) {
        split(key,a,SUBSEP)
        if (!(key in current)) print "removed\t" a[1] "\t" a[2] "\t" previous[key] "\t-"
        else if (previous[key]!=current[key]) print "changed\t" a[1] "\t" a[2] "\t" previous[key] "\t" current[key]
      }
      for(key in current) if (!(key in previous)) {
        split(key,a,SUBSEP)
        print "added\t" a[1] "\t" a[2] "\t-\t" current[key]
      }
    }
  ' "$old" "$current"
)

# Only public, repository-owned target namespaces enter the cache. In
# particular never serialize /home, /root, /data, /pool, rendered secrets,
# generated inputs, debconf, machine identity, private service state or hashes
# of rendered credential-bearing content. A source member hash is public.
deployment_public_ownership() (
  manifest=$1; journal=$2
  installer_target_ownership_filter validate "$journal" || exit 1
  LC_ALL=C awk -F '\t' '
    FNR==NR {if(FNR>1) member[$3]=$2; next}
    $1 ~ /^\/usr\/local\/(bin|sbin|lib|libexec|share)\// ||
    $1 ~ /^\/etc\/(apparmor[.]d|systemd|xdg|skel-base|skel-desktop|skel-server)\// {
      if ($2 in member && $3 ~ /^(plain|scalar|scalar-blocks|appearance-registry|resources|map)$/)
        print $1 "\t" $2 "\t" $3 "\t" $4 "\t" $5 "\t" member[$2]
    }
  ' "$manifest" "$journal"
)

deployment_public_ownership_validate() (
  ownership=$1; manifest=$2
  external_private_file "$ownership" || exit 1
  [ "$(external_regular_size "$ownership")" -le 8388608 ] || exit 1
  LC_ALL=C awk -F '\t' '
    FNR==NR {if(FNR>1) member[$3]=$2; next}
    NF!=6 || ++n>20000 || seen[$1]++ ||
      $1 !~ /^\/(usr\/local\/(bin|sbin|lib|libexec|share)|etc\/(apparmor[.]d|systemd|xdg|skel-base|skel-desktop|skel-server))\// ||
      $1 ~ /\/\/|\/([.][.]?)(\/|$)|[^A-Za-z0-9_.\/@+ -]/ ||
      !($2 in member) || $3 !~ /^(plain|scalar|scalar-blocks|appearance-registry|resources|map)$/ ||
      $4 !~ /^[A-Za-z0-9_.\/@+:-]+$/ || $5 !~ /^0?[0-7][0-7][0-7]$/ ||
      $6!=member[$2] {bad=1; exit 2}
    END {if(bad) exit 2}
  ' "$manifest" "$ownership"
)

deployment_asset_reconciliation() (
  ownership=$1; old_manifest=$2; current_manifest=$3
  deployment_payload_delta "$old_manifest" "$current_manifest" >/dev/null || exit 1
  deployment_public_ownership_validate "$ownership" "$old_manifest" || exit 1
  # Source equality does not imply equality of rendered output. All current
  # sources still go through their normal renderer and profile inputs.
  LC_ALL=C awk -F '\t' '
    FNR==NR {if(FNR>1) current[$3]=$2; next}
    {
      if (!($2 in current)) action="retired-review"
      else if (current[$2]!=$6) action="republish"
      else action="render-and-compare"
      print action "\t" $1 "\t" $2
    }
  ' "$current_manifest" "$ownership"
)

# A restored checkpoint can be the previous generation when the latest
# stream is corrupt. Compare against its validated linked inventory, not
# an unrelated latest inventory. Without a restored checkpoint, the
# general latest inventory remains useful as advisory historical context.
# Independent from the optional publication receipt. The exact immutable
# base generation and inventory were selected before activation, and the
# native target activation must have completed before using the reference.
deployment_base_restored_inventory() (
  root=$1; key=$2
  state=$(installer_runtime_state_dir) || exit 1
  reference=$state/deployment-base.reference
  external_private_file "$reference" &&
    [ "$(external_regular_size "$reference")" -le 400 ] || exit 1
  IFS="$(printf '\t')" read -r version release compatibility base_key generation inventory extra <"$reference" || exit 1
  [ "$version" = deployment-base-reference-v1 ] &&
    [ "$release" = "$INSTALLER_RELEASE_ID" ] &&
    [ "$compatibility" = "$key" ] &&
    [ "$key" = "$(deployment_compatibility_key)" ] && [ -z "$extra" ] || exit 1
  for digest in "$key" "$base_key" "$generation" "$inventory"; do
    external_digest_valid "$digest" || exit 1
  done
  [ "$(external_cache_mount_root)" = "$root" ] || exit 1
  external_private_directory "$root/deployment-base" &&
    external_private_directory "$root/deployment-base/$base_key" &&
    deployment_base_record_validate "$root/deployment-base/$base_key/$generation" "$base_key" "$generation" metadata || exit 1
  external_private_directory "$root/deployments" &&
    external_private_directory "$root/deployments/$key" &&
    deployment_inventory_validate "$root/deployments/$key/$inventory" "$key" "$inventory" || exit 1
  printf '%s\n' "$root/deployments/$key/$inventory"
)

deployment_reconciliation_reference() (
  root=$1; key=$2
  state=$(installer_runtime_state_dir) || exit 1
  personal_receipt=$state/deployment-personal.restored
  if [ -e "$personal_receipt" ] || [ -L "$personal_receipt" ]; then
    deployment_personal_reference "$root" "$key"
    exit "$?"
  fi
  image_receipt=$state/deployment-image.restored
  if [ -e "$image_receipt" ] || [ -L "$image_receipt" ]; then
    fields=$(deployment_image_restored_fields "$root" "$key") || exit 1
    IFS=' ' read -r image base_key base_generation layout_digest inventory extra <<EOF || exit 1
$fields
EOF
    [ -z "$extra" ] && external_digest_valid "$inventory" || exit 1
    printf '%s\n' "$root/deployments/$key/$inventory"
    exit 0
  fi
  receipt=$state/deployment-base.restored
  if [ -e "$receipt" ] || [ -L "$receipt" ]; then
    external_private_file "$receipt" && [ "$(cat "$receipt")" = "$INSTALLER_RELEASE_ID" ] &&
      external_private_file "$state/deployment-base.complete" &&
      [ "$(cat "$state/deployment-base.complete")" = "$INSTALLER_RELEASE_ID" ] &&
      [ ! -e "$state/deployment-base.running" ] && [ ! -L "$state/deployment-base.running" ] || exit 1
    deployment_base_restored_inventory "$root" "$key"
    exit "$?"
  fi
  deployment_current_inventory "$root" "$key"
)

installer_deployment_reconciliation_prepare() (
  umask 077
  [ "${EXTERNAL_CACHE_ENABLE:-false}:${EXTERNAL_CACHE_OFFLINE_TRUST:-false}" = true:true ] || exit 0
  root=$(external_cache_mount_root) || exit 0
  key=$(deployment_compatibility_key) || exit 1
  previous=$(deployment_reconciliation_reference "$root" "$key") || exit 0
  state=$(installer_runtime_state_dir) || exit 1
  external_private_directory "$state" || exit 1
  current=${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}/bootstrap/payload.manifest
  work=$(mktemp -d "$state/.deployment-reconciliation.XXXXXX") || exit 1
  trap 'rm -f "$work/desired.tsv" "$work/packages.tsv" "$work/current-packages.tsv" "$work/historical-packages.tsv" "$work/package-delta.tsv" "$work/assets.tsv" "$work/source.tsv" "$work/identity"; rmdir "$work" 2>/dev/null || :' 0
  trap 'exit 1' HUP INT TERM
  plan=$(installer_class_plan_path) || exit 1
  deployment_desired_packages "$plan" >"$work/desired.tsv" || exit 1
  # The associated historical inventory describes the completed prior
  # installation, not the public base that was actually restored. Never
  # confuse historical presence with the current configured dpkg set.
  installer_target_context_init || exit 1
  deployment_packages_collect "$TARGET_ROOT" "$work/current-packages.tsv" || exit 1
  deployment_package_reconciliation "$work/current-packages.tsv" "$work/desired.tsv" "$INSTALLER_ARCH_CLASS" >"$work/packages.tsv" || exit 1
  deployment_package_reconciliation "$previous/packages.tsv" "$work/desired.tsv" "$INSTALLER_ARCH_CLASS" >"$work/historical-packages.tsv" || exit 1
  deployment_installed_package_delta "$previous/packages.tsv" "$work/current-packages.tsv" >"$work/package-delta.tsv" || exit 1
  deployment_payload_delta "$previous/payload.manifest" "$current" >"$work/source.tsv" || exit 1
  : >"$work/assets.tsv" || exit 1
  if [ -e "$previous/ownership.tsv" ] || [ -L "$previous/ownership.tsv" ]; then
    # The inventory validator authenticates this optional v2 member.
    deployment_asset_reconciliation "$previous/ownership.tsv" "$previous/payload.manifest" "$current" >"$work/assets.tsv" || exit 1
  fi
  for leaf in desired.tsv packages.tsv historical-packages.tsv package-delta.tsv assets.tsv source.tsv; do
    LC_ALL=C sort -o "$work/$leaf" "$work/$leaf" || exit 1
  done
  current_packages_digest=$(deployment_digest "$work/current-packages.tsv") || exit 1
  printf 'deployment-reconciliation-v2\n%s\n%s\n%s\n' "$INSTALLER_RELEASE_ID" "${previous##*/}" \
    "$current_packages_digest" >"$work/identity" || exit 1
  destination=$state/deployment-reconciliation
  # The first base-stage hook is the sole publisher. An old partial plan must
  # not be replaced or interpreted as a phase completion receipt.
  [ ! -e "$destination" ] && [ ! -L "$destination" ] || exit 1
  mv "$work" "$destination" || exit 1
  counts=$(LC_ALL=C awk -F '\t' '{n[$1]++} END {
    printf "present=%d missing=%d version-change=%d solver-required=%d",n["present"],n["missing"],n["version-change"],n["solver-required"]
  }' "$destination/packages.tsv") || exit 1
  installer_info "deployment current package reconciliation: $counts; native APT remains authoritative" || :
  historical=$(LC_ALL=C awk -F '\t' '{n[$1]++} END {
    printf "present=%d missing=%d version-change=%d solver-required=%d",n["present"],n["missing"],n["version-change"],n["solver-required"]
  }' "$destination/historical-packages.tsv") || exit 1
  installer_info "deployment historical package reconciliation: $historical (prior final inventory)" || :
  changes=$(LC_ALL=C awk -F '\t' '
    {n[$1]++} END {printf "added=%d modified=%d removed=%d",n["added"],n["modified"],n["removed"]}
  ' "$destination/source.tsv") || exit 1
  installer_info "deployment payload reconciliation: $changes" || :
)


# No cached package list can authorize dropping an installer transaction.
# Reconcile the actual native include answer with the current frozen plan,
# then prove that every requested package is installed and manually selected.
deployment_pkgsel_requested() (
  plan=$1; answer=$2
  [ -n "$answer" ] && [ "${#answer}" -le 131072 ] || exit 1
  LC_ALL=C awk -F '\t' '
    $1=="answer" && $3=="pkgsel/run_tasksel" && $4=="boolean" {tasksel++; if($5!="false") bad=1}
    $1=="answer" && $3=="pkgsel/install-recommends" && $4=="boolean" {recommends++; if($5!="false") bad=1}
    END {if(bad || tasksel!=1 || recommends!=1) exit 2}
  ' "$plan" || exit 1
  desired=$(deployment_desired_packages "$plan") || exit 1
  # Only native, explicit package selectors; virtual names, aliases,
  # architecture qualifiers and resolver patterns must fall back.
  requested=$(printf '%s\n' "$answer" | LC_ALL=C awk '
    {
      n=split($0,a,/[ ,\t]+/)
      for(i=1;i<=n;i++) {
        if(a[i]=="") continue
        if(a[i]!~/^[a-z0-9][a-z0-9+.-]*(=[A-Za-z0-9.+:~%-]+|\/[a-zA-Z0-9.+-]+)?$/ ||
           length(a[i])>350 || seen[a[i]]++ || ++count>16384) {bad=1; exit 2}
        print a[i]
      }
    }
    END {if(bad || !count) exit 2}
  ') || exit 1
  expected=$(printf '%s\n' "$desired" | LC_ALL=C sort) || exit 1
  actual=$(printf '%s\n' "$requested" | LC_ALL=C sort) || exit 1
  [ "$expected" = "$actual" ] || exit 1
  printf '%s\n' "$requested"
)

deployment_pkgsel_manual() (
  requested=$1; installed=$2; manual=$3
  deployment_packages_validate "$installed" || exit 1
  LC_ALL=C awk -F '\t' -v native="$INSTALLER_ARCH_CLASS" '
    FILENAME==ARGV[1] {
      if($3==native || $3=="all") {versions[$1]=$2; count[$1]++}
      next
    }
    FILENAME==ARGV[2] {
      name=$0
      if(name!~/^[a-z0-9][a-z0-9+.-]*(:[a-z0-9-]+)?$/) {bad=1; exit 2}
      if(index(name,":")) {
        split(name,a,":"); if(a[2]!=native && a[2]!="all") next
        name=a[1]
      }
      manual[name]=1
      next
    }
    {
      name=$0; sub(/[=\/].*$/,"",name)
      if(count[name]!=1 || !manual[name]) {bad=1; exit 2}
      if(index($0,"=") && substr($0,index($0,"=")+1)!=versions[name]) {bad=1; exit 2}
      n++
    }
    END {if(bad || !n) exit 2}
  ' "$installed" "$manual" "$requested"
)

deployment_pkgsel_solver_noop() (
  # LC_ALL=C apt-get -s must report a complete zero-change transaction.
  # Anything unexpected, including pending configuration, is a miss.
  LC_ALL=C awk '
    /^(Inst|Conf|Remv|Purg)[[:space:]]/ {bad=1}
    /^(E:|W:)/ {bad=1}
    /^0 upgraded, 0 newly installed, 0 to remove and [0-9]+ not upgraded[.]$/ {summary++}
    END {if(bad || summary!=1) exit 2}
  ' "$1"
)

installer_deployment_pkgsel_noop() (
  umask 077
  [ "${EXTERNAL_CACHE_ENABLE:-false}:${EXTERNAL_CACHE_OFFLINE_TRUST:-false}" = true:true ] || exit 1
  if [ "${EXTERNAL_CACHE_DEPLOYMENT_BASE:-false}" != true ]; then
    deployment_personal_policy || exit 1
  fi
  source_network_acquisition_allowed || exit 1
  [ "${INSTALLER_ARCH_CLASS:-}" = amd64 ] || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  receipt=$state/deployment-base.restored
  external_private_file "$receipt" &&
    [ "$(cat "$receipt")" = "$INSTALLER_RELEASE_ID" ] || exit 1
  plan=$(installer_class_plan_path) || exit 1
  external_private_file "$plan" && external_private_file "$plan.ready" || exit 1
  [ "$(installer_plan_value release)" = "$INSTALLER_RELEASE_ID" ] || exit 1
  [ "$(installer_plan_value mode)" = fresh ] || exit 1
  [ "$TARGET_ROOT" = /target ] || exit 1
  installer_mounts_find_record "$TARGET_ROOT" /proc/mounts || exit 1
  work=$(mktemp -d "$state/.pkgsel-noop.XXXXXX") || exit 1
  trap 'rm -f "$work/requested" "$work/raw" "$work/installed" "$work/manual" "$work/audit" "$work/solver"; rmdir "$work" 2>/dev/null || :' 0
  trap 'exit 1' HUP INT TERM
  deployment_pkgsel_requested "$plan" "$1" >"$work/requested" || exit 1
  LC_ALL=C installer_run_bounded 60 chroot "$TARGET_ROOT" /usr/bin/dpkg --audit >"$work/audit" 2>&1 || exit 1
  [ ! -s "$work/audit" ] || exit 1
  LC_ALL=C installer_run_bounded 60 chroot "$TARGET_ROOT" /usr/bin/dpkg-query \
    -W -f='${db:Status-Status}\t${Package}\t${Version}\t${Architecture}\n' >"$work/raw" || exit 1
  LC_ALL=C awk -F '\t' 'NF!=4 {bad=1; exit 2} $1=="installed" {print $2 "\t" $3 "\t" $4} END {if(bad) exit 2}' \
    "$work/raw" >"$work/installed" || exit 1
  LC_ALL=C installer_run_bounded 60 chroot "$TARGET_ROOT" /usr/bin/apt-mark showmanual >"$work/manual" || exit 1
  deployment_pkgsel_manual "$work/requested" "$work/installed" "$work/manual" || exit 1
  set -f
  # Selectors have already been validated and each line is one package.
  set -- $(cat "$work/requested")
  LC_ALL=C installer_run_bounded 120 chroot "$TARGET_ROOT" /usr/bin/apt-get \
    -s -q -y --no-remove install -- "$@" >"$work/solver" 2>&1 || exit 1
  deployment_pkgsel_solver_noop "$work/solver" || exit 1
  installer_info "deployment pkgsel: verified no-op for $# requested packages; native upgrade and completion retained" || :
)


# Retire only explicit old installer requests that no longer appear in the
# current plan. The full historical dpkg database is evidence of installed
# state, not permission to remove every dependency or user-installed package.
# Explicit native provider requests, including already-installed paths.
# Missing evidence disables retirement, not the native package operation.
installer_deployment_late_requests_start() (
  [ "${EXTERNAL_CACHE_DEPLOYMENT_PERSONAL:-false}" = true ] || exit 0
  umask 077
  state=$(installer_runtime_state_dir) || exit 1
  external_private_directory "$state" || exit 1
  # A resumed late dispatch cannot prove every request from a partial
  # prior journal. Do not truncate/reuse it and accidentally retire data.
  if [ -e "$state/deployment-late-requests.tsv" ] || [ -L "$state/deployment-late-requests.tsv" ] ||
     [ -e "$state/deployment-late-requests.complete" ] || [ -L "$state/deployment-late-requests.complete" ]; then
    installer_deployment_late_requests_disable || exit 1
    exit 1
  fi
  (set -C; : >"$state/deployment-late-requests.tsv") || exit 1
)

installer_deployment_late_requests_disable() (
  [ "${EXTERNAL_CACHE_DEPLOYMENT_PERSONAL:-false}" = true ] || exit 0
  state=$(installer_runtime_state_dir) || exit 1
  external_private_directory "$state" || exit 1
  rm -f "$state/deployment-late-requests.tsv" "$state/deployment-late-requests.complete"
)

deployment_late_request_rows() (
  owner=$1; shift
  case "$owner" in desktop-archives|desktop-adopted|mullvad|tor-media|dbus-broker|network-sharing|kanshi|server-scx|secure-boot|grub-chain|dualboot|crowdsec) ;; *) exit 1 ;; esac
  for selector do
    case "$selector" in
      /*.deb)
        identity=$(capture_target_deb_identity "$selector") || exit 1
        IFS='|' read -r name version architecture <<EOF
$identity
EOF
        [ -n "$version" ] && [ -n "$architecture" ] || exit 1
        selector=$name:$architecture ;;
    esac
    printf '%s\t%s\n' "$owner" "$selector"
  done
)

deployment_late_requests_validate() (
  external_private_file "$1" &&
    [ "$(external_regular_size "$1")" -le 8388608 ] || exit 1
  LC_ALL=C awk -F '\t' '
    NF!=2 || $1!~/^(desktop-archives|desktop-adopted|mullvad|tor-media|dbus-broker|network-sharing|kanshi|server-scx|secure-boot|grub-chain|dualboot|crowdsec)$/ ||
      length($2)>350 || $2!~/^[a-z0-9][a-z0-9+.-]*(:[a-z0-9-]+)?(=[A-Za-z0-9.+:~%-]+|\/[a-zA-Z0-9.+-]+)?$/ ||
      ++n>65536 {bad=1; exit 2}
    END {exit bad+0}
  ' "$1"
)

installer_deployment_late_requests_record() (
  [ "${EXTERNAL_CACHE_DEPLOYMENT_PERSONAL:-false}" = true ] || exit 0
  umask 077
  state=$(installer_runtime_state_dir) || exit 1
  journal=$state/deployment-late-requests.tsv
  [ -e "$journal" ] || exit 0
  external_private_file "$journal" || exit 1
  candidate=$(mktemp "$state/.late-requests.XXXXXX") || {
    rm -f "$journal" || exit 1
    installer_warn 'late package ownership evidence unavailable'
    exit 0
  }
  trap 'rm -f "$candidate"' 0
  if deployment_late_request_rows "$@" >"$candidate" &&
     deployment_late_requests_validate "$candidate" &&
     cat "$candidate" >>"$journal"; then
    exit 0
  fi
  rm -f "$journal" || exit 1
  installer_warn 'late package ownership evidence incomplete; preserving previous packages'
  exit 0
)

installer_deployment_late_requests_finish() (
  [ "${EXTERNAL_CACHE_DEPLOYMENT_PERSONAL:-false}" = true ] || exit 0
  umask 077
  state=$(installer_runtime_state_dir) || exit 1
  journal=$state/deployment-late-requests.tsv
  [ -e "$journal" ] || exit 0
  if ! deployment_late_requests_validate "$journal"; then
    installer_deployment_late_requests_disable || exit 1
    installer_warn 'late package ownership evidence unavailable; preserving installed packages'
    exit 0
  fi
  completed=$state/deployment-late-requests.complete
  [ ! -e "$completed" ] && [ ! -L "$completed" ] || exit 1
  candidate=$(mktemp "$state/.late-requests-complete.XXXXXX") || exit 1
  trap 'rm -f "$candidate"' 0
  LC_ALL=C sort -u "$journal" >"$candidate" &&
    deployment_late_requests_validate "$candidate" &&
    mv "$candidate" "$completed" || exit 1
  # Only now do we know the current late-provider requests.
  if installer_deployment_retire_requests "$completed"; then exit 0; else status=$?; fi
  [ "$status" -ne 76 ] || exit 76
  installer_warn 'optional package retirement unavailable; retaining installed packages'
)

deployment_retired_requests() (
  catalog=$1; desired=$2; installed=$3; native=$4; current_manual=$5; current_hold=$6
  deployment_packages_validate "$installed" || exit 1
  for evidence in "$current_manual" "$current_hold"; do
    external_private_file "$evidence" &&
      [ "$(external_regular_size "$evidence")" -le 8388608 ] || exit 1
  done
  LC_ALL=C awk -F '\t' -v native="$native" '
    FILENAME==ARGV[1] {
      name=$0; sub(/[=\/].*$/,"",name); sub(/:.*/,"",name)
      wanted[name]=1; next
    }
    FILENAME==ARGV[2] {
      count[$1]++
      if($3==native || $3=="all") present[$1]=$2 SUBSEP $3
      next
    }
    FILENAME==ARGV[3] || FILENAME==ARGV[4] {
      if(NF!=1 || length($0)>161 ||
         $0 !~ /^[a-z0-9][a-z0-9+.-]*(:[a-z0-9][a-z0-9-]*)?$/ ||
         ++selection_count[FILENAME]>16384 || selection_seen[FILENAME,$0]++) {bad=1; exit 2}
      name=$0
      if(FILENAME==ARGV[4]) {
        sub(/:.*/,"",name); held[name]=1
      } else {
        if(name ~ /:/ && name !~ (":" native "$|:all$")) next
        sub(/:.*/,"",name); manual_now[name]=1
      }
      next
    }
    $1=="after" && ($4==native || $4=="all") {previous[$2]=$3 SUBSEP $4; next}
    $1=="final" {
      has_final=1
      if($4==native || $4=="all") final[$2]=$3 SUBSEP $4
      next
    }
    $1=="manual-after" {
      name=$2
      if(name ~ /:/ && name !~ (":" native "$|:all$")) next
      sub(/:.*/,"",name); manual[name]=1; next
    }
    $1=="protect" {protected[$2]=1; next}
    $1=="request" {
      name=$2; sub(/[=\/].*$/,"",name)
      # Foreign/multiarch/virtual selections are deliberately not inferred.
      if(name ~ /:/ && name !~ (":" native "$|:native$|:all$")) next
      sub(/:.*/,"",name)
      if(name ~ /^[a-z0-9][a-z0-9+.-]*$/) requested[name]=1
    }
    END {
      if(bad) exit 2
      for(name in requested)
        if(!(name in wanted) && !(name in held) && !(name in protected) && count[name]==1 &&
           name in previous && manual[name] && manual_now[name] &&
           (has_final ? (name in final && final[name]==present[name]) :
                        previous[name]==present[name])) print name
    }
  ' "$desired" "$installed" "$current_manual" "$current_hold" "$catalog"
)

deployment_retirement_matches() (
  # The committed transaction may remove only the approved native identities.
  # Compare every installed name/version/architecture, not merely absence.
  deployment_packages_validate "$2" && deployment_packages_validate "$3" || exit 1
  LC_ALL=C awk -F '\t' '
    FILENAME==ARGV[1] {retired[$0]=1; next}
    FILENAME==ARGV[2] {
      if($1 in retired) {removed[$1]++; next}
      expected[$1,$3]=$2; next
    }
    {
      if(!(($1 SUBSEP $3) in expected) || expected[$1,$3]!=$2) bad=1
      delete expected[$1,$3]
    }
    END {
      for(key in expected) bad=1
      for(name in retired) if(removed[name]!=1) bad=1
      exit bad+0
    }
  ' "$1" "$2" "$3"
)

deployment_retirement_solver_safe() (
  # Only an exact removal set may be committed. Reject upgrades, additions,
  # configuration of pending packages, essential warnings or removals of
  # retained dependencies. The caller supplies only validated literal names.
  LC_ALL=C awk -v native="$3" '
    FILENAME==ARGV[1] {wanted[$0]=1; n++; next}
    /^(Inst|Conf|Purg)[[:space:]]|^(E:|W:)/ {bad=1}
    /^Remv[[:space:]]/ {
      name=$2; sub((":" native "$|:all$"),"",name)
      if(!(name in wanted) || seen[name]++) bad=1
      removed++
    }
    /^0 upgraded, 0 newly installed, [0-9]+ to remove and [0-9]+ not upgraded[.]$/ {
      if($6+0!=n) bad=1
      summary++
    }
    END {if(bad || !n || removed!=n || summary!=1) exit 2}
  ' "$1" "$2"
)

installer_deployment_retire_requests() (
  umask 077
  [ "$#" -eq 1 ] || exit 1
  late=$1
  deployment_late_requests_validate "$late" || exit 1
  [ "${EXTERNAL_CACHE_DEPLOYMENT_PERSONAL:-false}:${EXTERNAL_CACHE_OFFLINE_TRUST:-false}" = true:true ] || exit 0
  state=$(installer_runtime_state_dir) || exit 1
  external_private_file "$state/deployment-personal.restored" || exit 0
  root=$(external_cache_mount_root) || exit 1
  key=$(deployment_compatibility_key) || exit 1
  previous=$(deployment_personal_reference "$root" "$key") || exit 1
  # In recovery modes preserve the previously configured package set.
  # An omitted selector is not consent to remove an installed application.
  case "$(source_installation_mode_effective)" in prefer-offline|offline) exit 0 ;; esac
  # The personal reference already validated the historical inventory;
  # recheck its own compatibility key, not the current public plan key.
  historical=${previous%/*}; historical=${historical##*/}
  external_digest_valid "$historical" &&
    deployment_inventory_validate "$previous" "$historical" "${previous##*/}" || exit 1
  plan=$(installer_class_plan_path) || exit 1
  installer_target_context_init || exit 1
  work=$(mktemp -d "$state/.deployment-retire.XXXXXX") || exit 1
  trap 'status=$?; trap - 0; if [ "$status" -ne 76 ]; then rm -f "$work/desired" "$work/installed" "$work/retired" "$work/solver" "$work/audit" "$work/manual" "$work/hold" "$work/after" "$work/catalog" "$work/late-catalog"; rmdir "$work" || :; fi; exit "$status"' 0
  trap 'exit 76' HUP INT TERM
  deployment_desired_packages "$plan" >"$work/desired" || exit 1
  cut -f 2 "$late" >>"$work/desired" || exit 1
  : >"$work/catalog" || exit 1
  if external_private_file "$previous/pkgsel.tsv"; then
    cat "$previous/pkgsel.tsv" >"$work/catalog" || exit 1
  fi
  if external_private_file "$state/deployment-personal.package-state"; then
    deployment_personal_metadata_command "$TARGET_ROOT" late-catalog "$state/deployment-personal.package-state" \
      >"$work/late-catalog" || exit "$?"
    cat "$work/late-catalog" >>"$work/catalog" || exit 1
  fi
  [ -s "$work/catalog" ] || exit 0
  deployment_packages_collect "$TARGET_ROOT" "$work/installed" || exit 1
  for selection in manual hold; do
    LC_ALL=C installer_run_bounded 60 chroot "$TARGET_ROOT" "$DIR_USR_BIN/apt-mark" \
      -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= "show$selection" >"$work/$selection" || exit 1
  done
  deployment_retired_requests "$work/catalog" "$work/desired" "$work/installed" \
    "$INSTALLER_ARCH_CLASS" "$work/manual" "$work/hold" >"$work/retired" || exit 1
  [ -s "$work/retired" ] || exit 0
  # A single batched APT simulation and transaction. No autoremove, no
  # downloads, no forced essential removal and no dependency cascade.
  [ "$(wc -l <"$work/retired")" -le 256 ] || exit 1
  set -f
  set -- $(cat "$work/retired")
  LC_ALL=C installer_run_bounded 120 chroot "$TARGET_ROOT" "$DIR_USR_BIN/apt-get" \
    -s -q -o APT::Get::AutomaticRemove=false remove -- "$@" >"$work/solver" 2>&1 || exit 1
  if ! deployment_retirement_solver_safe "$work/retired" "$work/solver" "$INSTALLER_ARCH_CLASS"; then
    installer_warn 'retired package selection still needed by installed dependencies; retaining it without cascade'
    exit 0
  fi
  installer_info "reconciling $# retired installer package requests" || :
  # Once mutation begins, an uncertain or failed transaction is not optional.
  LC_ALL=C DEBIAN_FRONTEND=noninteractive installer_run_bounded 900 chroot "$TARGET_ROOT" "$DIR_USR_BIN/apt-get" \
    -q -y --no-download -o APT::Get::AutomaticRemove=false remove -- "$@" || exit 76
  LC_ALL=C installer_run_bounded 60 chroot "$TARGET_ROOT" "$DIR_USR_BIN/dpkg" --audit >"$work/audit" || exit 76
  [ ! -s "$work/audit" ] || exit 76
  deployment_packages_collect "$TARGET_ROOT" "$work/after" || exit 76
  deployment_retirement_matches "$work/retired" "$work/installed" "$work/after" || exit 76
)
