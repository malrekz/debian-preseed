#!/bin/sh
# Installer-only APT archive acceleration. Native APT retains responsibility
# for repository authentication, dependency resolution and final acquisition.
# Never publish externally supplied bytes directly to the final archives dir.

external_apt_name_valid() (
  [ "${#1}" -le 240 ] || exit 1
  case "$1" in ''|*[!a-zA-Z0-9._+~:%-]*) exit 1 ;; esac
  printf '%s\n' "$1" | LC_ALL=C grep -Eq '^[a-z0-9][a-z0-9+.-]*_[a-zA-Z0-9.+~:%-]+_[a-z0-9][a-z0-9-]*\.deb$'
)


# Retain a native archive under a private sibling directory before APT or
# pkgsel cleans archives. Only the installer owns this helper and spool.
installer_external_apt_spool_prepare() (
  source_network_acquisition_allowed || exit 0
  umask 077
  [ "${EXTERNAL_CACHE_APT:-false}" = true ] || exit 0
  external_cache_mount_root >/dev/null || exit 0
  target=$1
  [ "$target" = "${TARGET_ROOT:-/target}" ] && [ "$target" != / ] || exit 1
  [ -n "${DIR_INSTALLER_STATE:-}" ] && [ -n "${DIR_VAR_CACHE:-}" ] || exit 1
  state=$target$DIR_INSTALLER_STATE
  parent=$target$DIR_VAR_CACHE/apt
  spool=$parent/.installer-archive-spool
  helper=$state/apt-archive-spool.pl
  installer_apt_safe_path "$state" && installer_apt_safe_path "$parent" || exit 1
  external_private_directory "$state" || exit 1
  [ -d "$parent" ] || (umask 022; mkdir -p "$parent") || exit 1
  if [ ! -e "$spool" ] && [ ! -L "$spool" ]; then
    mkdir -m 0700 "$spool" || exit 1
  fi
  external_private_directory "$spool" || exit 1
  if [ ! -e "$helper" ] && [ ! -L "$helper" ]; then
    installer_fetch_seed_path "$(installer_seed_base '')" \
      "$(installer_repo_file_value scripts/common/apt-archive-spool.pl)" "$helper" 0600 || exit 1
  fi
  external_private_file "$helper" || exit 1
)

# A spool file is a native archive hint, never a package selection authority.
# After successful capture its extra link is no longer needed. At finish
# discard only known direct members, leaving unexpected entries untouched.
installer_external_apt_spool_finish() (
  target=$1
  [ "$target" = "${TARGET_ROOT:-/target}" ] && [ "$target" != / ] || exit 1
  [ -n "${DIR_INSTALLER_STATE:-}" ] && [ -n "${DIR_VAR_CACHE:-}" ] || exit 0
  helper=$target$DIR_INSTALLER_STATE/apt-archive-spool.pl
  spool=$target$DIR_VAR_CACHE/apt/.installer-archive-spool
  if [ -e "$spool" ] || [ -L "$spool" ]; then
    installer_apt_safe_path "$spool" && external_private_directory "$spool" || exit 1
    for file in "$spool/"*.deb; do
      [ -e "$file" ] || [ -L "$file" ] || continue
      external_apt_name_valid "${file##*/}" && [ -f "$file" ] && [ ! -L "$file" ] || continue
      rm -f "$file" || exit 1
    done
    rmdir "$spool" || exit 1
  fi
  if [ -e "$helper" ] || [ -L "$helper" ]; then
    installer_apt_safe_path "$helper" && external_private_file "$helper" || exit 1
    rm -f "$helper" || exit 1
  fi
)

# Read the current trusted package indexes only for restoration. Capture
# needs no package authority: it stores byte identities, never selects them.
# Conflicting package/version/architecture records are deliberately omitted.
# Optional lookup errors may fall back to ordinary acquisition. Interrupted
# or uncertain subprocess outcomes must never be treated as cache misses.
external_apt_query_uncertain() (
  case "$1" in 76|124|125|129|130|137|143) exit 0 ;; *) exit 1 ;; esac
)

external_apt_records() (
  target=$1; work=$2
  installer_apt_safe_path "$target$DIR_APT_LISTS" || exit 1
  LC_ALL=C installer_run_bounded 45 chroot "$target" "$DIR_USR_BIN/apt-get" \
    indextargets --format '$(FILENAME)' 'Identifier: Packages' 'Trusted: yes' \
    >"$work/indexes" || {
      query_status=$?
      if external_apt_query_uncertain "$query_status"; then exit 76; fi
      exit 1
    }
  set --
  while IFS= read -r index; do
    case "$index" in "$DIR_APT_LISTS"/*) ;; *) exit 1 ;; esac
    leaf=${index#"$DIR_APT_LISTS"/}
    case "$leaf" in ''|*/*|*[!a-zA-Z0-9_.%+~:-]*) exit 1 ;; esac
    # An unacquired optional index must not suppress all other cache hits.
    if [ ! -e "$target$index" ] && [ ! -L "$target$index" ]; then continue; fi
    [ -f "$target$index" ] && installer_apt_safe_path "$target$index" || exit 1
    [ "$#" -lt 256 ] || exit 1
    set -- "$@" "$index"
  done <"$work/indexes"
  [ "$#" -gt 0 ] || exit 0
  # The producer exit status is recorded separately: a truncated index stream
  # must not be used, even if the final awk process itself succeeds.
  (
    query_status=0
    LC_ALL=C installer_run_bounded 120 chroot "$target" "$DIR_USR_LIB/apt/apt-helper" cat-file "$@" ||
      query_status=$?
    printf '%s\n' "$query_status" >"$work/index-status"
  ) | LC_ALL=C awk -v names="$work/names" '
    BEGIN {
      while ((getline name < names) > 0) {
        wanted[name]=1
        package=name; sub(/_.*/, "", package); packages[package]=1
      }
      close(names)
      RS=""; FS="\n"
    }
    {
      # Debian package records normally put Package first. Avoid walking
      # every field of unrelated records in large multi-suite indexes.
      if($1 ~ /^Package: / && !(substr($1,10) in packages)) next
      p=v=a=h=s=""; np=nv=na=nh=ns=0
      for(i=1;i<=NF;i++) {
        if($i ~ /^Package: /) {p=substr($i,10); np++}
        else if($i ~ /^Version: /) {v=substr($i,10); nv++}
        else if($i ~ /^Architecture: /) {a=substr($i,15); na++}
        else if($i ~ /^SHA256: /) {h=substr($i,9); nh++}
        else if($i ~ /^Size: /) {s=substr($i,7); ns++}
      }
      if(np!=1 || nv!=1 || na!=1) next
      gsub(/:/,"%3a",v)
      n=p "_" v "_" a ".deb"
      if(!(n in wanted)) next
      if(nh!=1 || ns!=1 || length(h)!=64 || h ~ /[^0-9a-f]/ ||
         s !~ /^[0-9]+$/ || s<=0 || s>8589934592) {bad[n]=1; next}
      value=h "|" s
      if(n in records && records[n]!=value) bad[n]=1
      records[n]=value
    }
    END {for(n in records) if(!bad[n]) print n "|" records[n]}
  ' >"$work/records" && parse_status=0 || parse_status=$?
  # Check the producer even when parsing fails: partial bytes never authorize
  # restore, and a missing/uncertain completion receipt is not a cache miss.
  external_private_file "$work/index-status" || exit 76
  query_status=$(cat "$work/index-status") || exit 76
  if external_apt_query_uncertain "$query_status"; then exit 76; fi
  [ "$query_status:$parse_status" = 0:0 ] || exit 1
)

# The hint is a discovery index only. Refresh it atomically when the same
# archive name is downloaded with different bytes. Restore ignores its value.
external_apt_publish_hint() (
  umask 077
  root=$1; name=$2; digest=$3; directory=${4:-$root/apt/index}
  external_apt_name_valid "$name" && external_digest_valid "$digest" || exit 1
  case "$directory" in
    "$root/apt/index"|"$root/bootstrap/forky"|"$root/bootstrap/trixie") ;;
    *) exit 1 ;;
  esac
  hint=$directory/$name
  if external_private_file "$hint"; then
    if [ "$(external_regular_size "$hint")" = 65 ] &&
       [ "$(cat "$hint")" = "$digest" ]; then
      touch -m -c "$hint" 2>/dev/null || :
      exit 0
    fi
  else
    [ ! -e "$hint" ] && [ ! -L "$hint" ] || exit 1
  fi
  temp=$(mktemp "$directory/.hint.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  trap 'exit 1' HUP INT TERM
  printf '%s\n' "$digest" >"$temp" && chmod 0600 "$temp" &&
    mv -f "$temp" "$hint"
)

# Local installation-only receipts avoid processing the same native inode
# again at subsequent checkpoints (including its spool hardlink). They are
# performance hints, never authorization to restore an external archive.
external_apt_archive_identity() (
  [ -f "$1" ] && [ ! -L "$1" ] || exit 1
  set -f
  record=$(LC_ALL=C ls -ldin "$1" 2>/dev/null) || exit 1
  set -- $record
  [ "$#" -ge 10 ] || exit 1
  case "$1:$6" in *[!0-9:]*|:*|*:) exit 1 ;; esac
  case "$2" in -*) ;; *) exit 1 ;; esac
  [ "$6" -gt 0 ] && [ "$6" -le 8589934592 ] || exit 1
  printf '%s|%s|%s|%s|%s\n' "$1" "$6" "$7" "$8" "$9"
)

external_apt_receipt_dir() (
  umask 077
  state=$(installer_runtime_state_dir) || exit 1
  external_private_directory "$state" || exit 1
  receipts=$state/apt-archive-receipts
  if [ ! -e "$receipts" ] && [ ! -L "$receipts" ]; then
    mkdir -m 0700 "$receipts" || exit 1
  fi
  external_private_directory "$receipts" || exit 1
  printf '%s\n' "$receipts"
)

external_apt_receipt_set() (
  umask 077
  receipts=$1; name=$2; identity=$3; digest=$4
  [ -n "$receipts" ] || exit 0
  external_apt_name_valid "$name" && external_digest_valid "$digest" || exit 1
  temp=$(mktemp "$receipts/.receipt.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  printf '%s|%s\n' "$identity" "$digest" >"$temp" &&
    mv -f "$temp" "$receipts/$name"
)

# Return the matched digest directly so callers need not reopen the receipt.
external_apt_receipt_digest() (
  root=$1; receipts=$2; name=$3; identity=$4; size=$5
  [ -n "$receipts" ] || exit 1
  external_private_file "$receipts/$name" &&
    [ "$(external_regular_size "$receipts/$name")" -le 256 ] || exit 1
  # A receipt is not a substitute for an extant discovery record.
  external_private_file "$root/apt/index/$name" &&
    [ "$(external_regular_size "$root/apt/index/$name")" = 65 ] || exit 1
  row=$(cat "$receipts/$name") || exit 1
  digest=${row##*|}
  [ "${row%|*}" = "$identity" ] && external_digest_valid "$digest" || exit 1
  object=$root/apt/objects/$digest
  external_private_file "$object" && [ "$(external_regular_size "$object")" = "$size" ] || exit 1
  printf '%s\n' "$digest"
)

# Capture acquired native bytes without depending on indexes surviving
# pkgsel or a temporary source's retirement. Hash the copied bytes exactly
# once; they can be used only against independently obtained APT metadata.
external_apt_capture_native() (
  umask 077
  root=$1; source=$2; name=$3; size=$4
  external_apt_name_valid "$name" || exit 1
  [ -f "$source" ] && [ ! -L "$source" ] || exit 1
  [ "$size" -gt 0 ] && [ "$size" -le 8589934592 ] || exit 1
  external_cache_space_allows "$root" "$size" || exit 1
  temp=$(mktemp "$root/apt/objects/.incoming.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  trap 'exit 1' HUP INT TERM
  cp "$source" "$temp" &&
    [ "$(external_regular_size "$temp")" = "$size" ] || exit 1
  sum=$(sha256sum "$temp") || exit 1
  digest=${sum%% *}
  external_digest_valid "$digest" || exit 1
  object=$root/apt/objects/$digest
  [ ! -L "$object" ] && { [ ! -e "$object" ] || external_private_file "$object"; } || exit 1
  # The newly hashed copy is complete; replacing the digest object also
  # repairs a stale/corrupt previous object without reading it a second time.
  chmod 0600 "$temp" && mv -f "$temp" "$object" || exit 1
  external_apt_publish_hint "$root" "$name" "$digest" || exit 1
  printf '%s\n' "$digest"
)

external_apt_restore_candidate() (
  root=$1; archives=$2; name=$3; digest=$4; size=$5; owner=$6; receipts=${7:-}; publication=${8:-partial}
  external_apt_name_valid "$name" && external_digest_valid "$digest" || exit 1
  [ ! -e "$archives/$name" ] && [ ! -L "$archives/$name" ] || exit 1
  partial=$archives/partial
  [ ! -e "$partial/$name" ] && [ ! -L "$partial/$name" ] || exit 1
  # Only the current trusted-index intersection can authorize a completed
  # native APT archive. Bootstrap discovery hints never have that authority.
  case "$publication" in
    archive) destination=$archives/$name; owner=0:0; mode=0644 ;;
    partial) destination=$partial/$name; mode=0600 ;;
    *) exit 1 ;;
  esac
  installer_apt_safe_path "$archives" || exit 1
  # A failed restore must not leave a receipt that suppresses recapture
  # of the replacement archive subsequently acquired by native APT.
  if [ -n "$receipts" ]; then rm -f "$receipts/$name" || exit 1; fi
  object=$root/apt/objects/$digest
  external_private_file "$object" &&
    [ "$(external_regular_size "$object")" = "$size" ] || exit 1
  # Leave at least 1 GiB available to the installation itself.
  LC_ALL=C df -Pk "$archives" | awk -v size="$size" '
    NR==2 {ok=($4*1024-size>=1073741824)} END {exit !ok}
  ' || exit 1
  temp=$(mktemp "$partial/.installer-cache.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  trap 'exit 1' HUP INT TERM
  cp "$object" "$temp" &&
    [ "$(external_regular_size "$temp")" = "$size" ] &&
    external_artifact_digest_matches "$temp" "$digest" || exit 1
  # Current-index hits are already fully size/hash verified. Publishing
  # into archives/ prevents APT treating complete objects as HTTP resumes.
  # Untrusted bootstrap hints remain in partial/ for native verification.
  chown "$owner" "$temp" && chmod "$mode" "$temp" || exit 1
  [ ! -e "$archives/$name" ] && [ ! -L "$archives/$name" ] &&
    [ ! -e "$partial/$name" ] && [ ! -L "$partial/$name" ] &&
    mv -fT -- "$temp" "$destination" || exit 1
  if [ -n "$receipts" ] && identity=$(external_apt_archive_identity "$destination"); then
    external_apt_receipt_set "$receipts" "$name" "$identity" "$digest" || :
  fi
  # Retention is authoritative; touching a retained CAS inode invalidates
  # its persistent native admission without extending its retention.
  if ! external_private_file "$root/offline/apt-retained/$digest"; then
    touch -m -c "$object" 2>/dev/null || :
  fi
  if external_private_file "$root/apt/index/$name"; then
    touch -m -c "$root/apt/index/$name" 2>/dev/null || :
  fi
)

# Process one name-partitioned shard. Same-named spool and native archives
# remain in order on one worker, so receipt replacement never races. CAS
# publications of the same digest use independent temporary files and commute.
external_apt_capture_worker() (
  root=$1; receipts=$2; offline_capture=$3; spool=$4; plan=$5; result=$6
  captured=0; captured_bytes=0; unchanged=0; rejected=0
  trap 'exit 76' HUP INT TERM
  while IFS= read -r source; do
    [ -f "$source" ] && [ ! -L "$source" ] || continue
    name=${source##*/}
    external_apt_name_valid "$name" || continue
    identity=$(external_apt_archive_identity "$source") || continue
    fields=${identity#*|}; size=${fields%%|*}
    if digest=$(external_apt_receipt_digest "$root" "$receipts" "$name" "$identity" "$size"); then
      unchanged=$((unchanged+1))
    elif digest=$(external_apt_capture_native "$root" "$source" "$name" "$size"); then
      captured=$((captured+1)); captured_bytes=$((captured_bytes+size))
      external_apt_receipt_set "$receipts" "$name" "$identity" "$digest" || :
    else
      rejected=$((rejected+1))
      continue
    fi
    offline_apt_record_archive "$root" "$offline_capture" "$name" "$digest" "$size" target ||
      installer_warn 'optional offline APT archive receipt capture failed'
    # Drop only our extra link, never the canonical native archive.
    if [ -n "$spool" ] && [ "$source" = "$spool/$name" ]; then rm -f "$source" || :; fi
  done <"$plan"
  printf '%s|%s|%s|%s\n' "$captured" "$captured_bytes" "$unchanged" "$rejected" >"$result"
)

# Restore only distinct, admitted names. The current-index checkpoint publishes
# complete archives; debootstrap receives partials and verifies its own indexes.
# A corrupt/missing object is an ordinary miss, not a package failure.
external_apt_restore_worker() (
  root=$1; archives=$2; owner=$3; receipts=$4; hints=$5; plan=$6; result=$7
  reused=0; restored_bytes=0
  # A suite hint directory identifies the bootstrap-only caller.
  publication=archive
  [ -z "$hints" ] || publication=partial
  trap 'exit 76' HUP INT TERM
  while IFS='|' read -r name digest size; do
    if external_apt_restore_candidate "$root" "$archives" "$name" "$digest" "$size" "$owner" "$receipts" "$publication"; then
      reused=$((reused+1)); restored_bytes=$((restored_bytes+size))
      if [ -n "$hints" ]; then touch -m -c "$hints/$name" 2>/dev/null || :; fi
    fi
  done <"$plan"
  printf '%s|%s|0|0\n' "$reused" "$restored_bytes" >"$result"
)

external_apt_worker_group() (
  work=$1; workers=$2; mode=$3; shift 3
  case "$mode" in
    capture) worker=external_apt_capture_worker ;;
    restore) worker=external_apt_restore_worker ;;
    *) exit 1 ;;
  esac
  pids=; group_owner=
  # In ash and dash $$ is the original shell's PID even in this subshell.
  # Capture the actual worker-group owner from procfs when available, so a
  # reaped and reused PID is never mistaken for a still-owned worker.
  if [ -r /proc/self/stat ]; then
    IFS=' ' read -r group_owner group_identity </proc/self/stat || exit 1
    case "$group_owner" in ''|*[!0-9]*|0|1) exit 1 ;; esac
  fi
  group_worker_running() {
    kill -0 "$1" 2>/dev/null || return 1
    if [ -n "$group_owner" ]; then
      LC_ALL=C awk -v owner="$group_owner" '
        /^PPid:/ {parent=$2}
        /^State:/ {state=$2}
        END {exit !(parent==owner && state!="" && state!="Z" && state!="X")}
      ' "/proc/$1/status" 2>/dev/null
    else
      ! installer_process_zombie "$1"
    fi
  }
  finish_capture_group() {
    group_status=$?
    trap - 0
    trap '' HUP INT TERM
    if [ -n "$pids" ]; then
      for pid in $pids; do
        if group_worker_running "$pid"; then installer_stop_tree "$pid" || :; fi
        wait "$pid" 2>/dev/null || :
      done
      group_status=76
    fi
    exit "$group_status"
  }
  trap finish_capture_group 0
  trap 'exit 76' HUP INT TERM
  # Initialize every result before spawning any workers. A failed
  # result allocation must not leave an unowned child.
  i=1
  while [ "$i" -le "$workers" ]; do
    printf '0|0|0|0\n' >"$work/result.$i" || exit 1
    i=$((i+1))
  done
  i=1
  while [ "$i" -le "$workers" ]; do
    if [ -s "$work/shard.$i" ]; then
      "$worker" "$@" "$work/shard.$i" "$work/result.$i" </dev/null &
      pids="${pids:+$pids }$!"
    fi
    i=$((i+1))
  done
  # Reap whichever lane has finished. Waiting in launch order can hide a
  # later lane's failure behind a slow first lane for the entire deadline.
  # The outer supervisor still owns the single hard deadline and cancellation.
  while [ -n "$pids" ]; do
    case "$pids" in
      *' '*) ;;
      *)
        pid=$pids
        if wait "$pid"; then pids=; exit 0; else status=$?; fi
        pids=
        installer_warn "APT $mode worker returned status=$status" || :
        exit 76
        ;;
    esac
    pending=
    for pid in $pids; do
      if group_worker_running "$pid"; then
        pending="${pending:+$pending }$pid"
        continue
      fi
      if wait "$pid"; then :; else
        status=$?
        installer_warn "APT $mode worker returned status=$status; stopping remaining workers" || :
        exit 76
      fi
    done
    pids=$pending
    # With one remaining lane use a direct wait; with none return now.
    # No watchdog is left sleeping for the unused part of the 900s budget.
    case "$pids" in *' '*) sleep 1 || exit 76 ;; esac
  done
  exit 0
)

# Reserve a bounded aggregate of distinct candidates before any worker starts.
# Assign large copies to the lightest current lane without sharing output paths.
external_apt_restore_shards() (
  work=$1; workers=$2; budget=$3
  i=1
  while [ "$i" -le "$workers" ]; do
    : >"$work/shard.$i" || exit 1
    i=$((i+1))
  done
  LC_ALL=C awk -F '|' -v work="$work" -v workers="$workers" -v budget="$budget" '
    NF==3 && !seen[$1]++ && $3>0 && $3<=budget-total {
      w=1
      for(i=2;i<=workers;i++) if(bytes[i]<bytes[w]) w=i
      print $0 >> (work "/shard." w)
      bytes[w]+=$3; total+=$3
    }
  ' "$work/records"
)

# A single lane can reuse admission budget after corrupt/missing objects.
# Run under the same deadline as parallel workers and publish a private summary.
external_apt_restore_serial() (
  work=$1; budget=$2; root=$3; archives=$4; owner=$5; receipts=$6; hints=$7
  reused=0; restored_bytes=0
  publication=archive
  [ -z "$hints" ] || publication=partial
  while IFS='|' read -r name digest size; do
    [ "$size" -le "$((budget-restored_bytes))" ] || continue
    if external_apt_restore_candidate "$root" "$archives" "$name" "$digest" "$size" "$owner" "$receipts" "$publication"; then
      reused=$((reused+1)); restored_bytes=$((restored_bytes+size))
      if [ -n "$hints" ]; then touch -m -c "$hints/$name" 2>/dev/null || :; fi
    fi
  done <"$work/records"
  printf '%s|%s\n' "$reused" "$restored_bytes" >"$work/restore-summary"
)

# Workers are reaped before returning to native APT or debootstrap. Keep the
# owned plan and results when completion cannot be proved.
external_apt_restore_group() (
  work=$1; workers=$2; budget=$3; shift 3
  if [ "$workers" -eq 1 ]; then
    if installer_run_bounded 900 external_apt_restore_serial "$work" "$budget" "$@"; then
      exit 0
    else
      group_status=$?
      [ "$group_status" -ne 1 ] || exit 1
      installer_warn "APT serial restore completion uncertain; retained checkpoint $work" || :
      exit 76
    fi
  fi
  external_apt_restore_shards "$work" "$workers" "$budget" || exit 1
  if installer_run_bounded 900 external_apt_worker_group "$work" "$workers" restore "$@"; then
    :
  else
    group_status=$?
    [ "$group_status" -ne 1 ] || exit 1
    installer_warn "APT restore worker completion uncertain; retained checkpoint $work" || :
    exit 76
  fi
  reused=0; restored_bytes=0
  i=1
  while [ "$i" -le "$workers" ]; do
    IFS='|' read -r n b u r extra <"$work/result.$i" || exit 1
    [ -z "$extra" ] && [ "$u:$r" = 0:0 ] || exit 1
    case "$n:$b" in *[!0-9:]*|:*|*:) exit 1 ;; esac
    reused=$((reused+n)); restored_bytes=$((restored_bytes+b))
    i=$((i+1))
  done
  printf '%s|%s\n' "$reused" "$restored_bytes" >"$work/restore-summary"
)

# Cache misses are optional; unknown worker completion is not. All production
# checkpoint owners use this adapter before proceeding to another mutation.
installer_external_apt_checkpoint_optional() {
  if installer_external_apt_checkpoint "$@"; then
    return 0
  else
    checkpoint_status=$?
    case "$checkpoint_status" in
      76|124|125|129|130|137|143)
        installer_fatal_status "$checkpoint_status" 'external APT cache worker completion uncertain' ;;
      *) installer_warn 'optional external APT cache checkpoint failed; using ordinary acquisition' ;;
    esac
  fi
}

# Only call at serial installer-owned APT boundaries. The checkpoint may
# parallelize independent private cache copies; never parallelize APT itself.
# No APT update, package installation, preference modification or external
# archives bind mount is performed. Errors degrade to ordinary acquisition.
# restore [packages...] optionally limits staging to specific package names;
# Untargeted restores avoid copying exact already-installed versions back
# into partial/ merely because their cache hints exist. Explicit reinstall
# owners retain the targeted restore path.
# apt-get --print-uris does not fetch or install packages. The native
# solver supplies its selected archive names, including dependencies,
# release-qualified requests, foreign architectures and upgrades. Never
# retain its raw stdout: URLs can contain transport credentials.
external_apt_transaction_rows() (
  LC_ALL=C awk '
    /^[ \t]*\047/ {
      line=$0
      sub(/^[ \t]*\047/,"",line)
      end=index(line,"\047")
      if(!end) {bad=1; next}
      line=substr(line,end+1)
      if(line!~/^[ \t]+/) {bad=1; next}
      sub(/^[ \t]+/,"",line)
      sub(/[ \t]+$/,"",line)
      n=split(line,a,/[ \t]+/)
      name=a[1]; size=a[2]; hash="-"
      if(n<2 || n>3 || length(name)>240 ||
         name!~/^[a-z0-9][a-z0-9+.-]*_[a-zA-Z0-9.+~:%-]+_[a-z0-9][a-z0-9-]*\.deb$/ ||
         size!~/^[1-9][0-9]*$/ || length(size)>19) {bad=1; next}
      # The solver hash is only a consistency check. SHA256 authority
      # comes from the current trusted Packages indexes, not MD5 or URI.
      if(n==3 && a[3]~/^SHA256:/) {
        hash=substr(a[3],8)
        if(length(hash)!=64 || hash!~/^[0-9a-f]+$/) {bad=1; next}
      } else if(n==3 && a[3]!~/^(MD5Sum|SHA1|SHA512):[0-9a-fA-F]+$/) {
        bad=1; next
      }
      # An oversized but syntactically valid package is a cache miss, not
      # a reason to discard the entire otherwise reusable transaction.
      if(length(size)>10 || size>8589934592) next
      value=size "|" hash
      if(name in rows) {
        if(rows[name]!=value) bad=1
        next
      }
      if(++count>16384) {bad=1; exit 2}
      rows[name]=value
      print name "|" value
      next
    }
    # Do not silently interpret an unfamiliar archive row as a zero
    # download transaction. Ordinary apt progress text is not retained.
    /\.deb[ \t]+[0-9]+([ \t]|$)/ {bad=1}
    END {if(bad) exit 2}
  '
)

external_apt_transaction_plan() (
  target=$1; work=$2
  plan=$(installer_class_plan_path) || exit 1
  external_private_file "$plan" && external_private_file "$plan.ready" || exit 1
  [ "$(installer_plan_value release)" = "$INSTALLER_RELEASE_ID" ] || exit 1
  deployment_desired_packages "$plan" >"$work/transaction.request" || exit 1
  # The only selectors passed here are the current frozen class package
  # records. APT itself resolves virtual packages and version/suite pins.
  set -f
  set -- $(cat "$work/transaction.request")
  [ "$#" -gt 0 ] || exit 1
  (
    status=0
    LC_ALL=C installer_run_bounded 90 chroot "$target" "$DIR_USR_BIN/apt-get" \
      -q -y --no-remove --download-only --print-uris \
      -o Debug::NoLocking=true install -- "$@" </dev/null 2>/dev/null || status=$?
    printf '%s\n' "$status" >"$work/transaction.status"
  ) | external_apt_transaction_rows >"$work/transaction.rows" && parse_status=0 || parse_status=$?
  # Even a malformed parser result must not hide an uncertain native
  # subprocess outcome. Inspect the producer receipt first.
  external_private_file "$work/transaction.status" || exit 76
  status=$(cat "$work/transaction.status") || exit 1
  case "$status" in
    0) ;;
    76|124|125|129|130|137|143) exit 76 ;;
    *) exit 1 ;;
  esac
  [ "$parse_status" -eq 0 ] || exit 1
  # No mutable archive hint or previous package inventory is needed:
  # resolve current package SHA256 records, then probe CAS by digest.
  : >"$work/names" || exit 1
  while IFS='|' read -r name size hash; do
    [ ! -e "$target$DIR_VAR_CACHE/apt/archives/$name" ] &&
      [ ! -L "$target$DIR_VAR_CACHE/apt/archives/$name" ] &&
      [ ! -e "$target$DIR_VAR_CACHE/apt/archives/partial/$name" ] &&
      [ ! -L "$target$DIR_VAR_CACHE/apt/archives/partial/$name" ] || continue
    printf '%s\n' "$name" >>"$work/names" || exit 1
  done <"$work/transaction.rows"
)

# A previous successful native package closure is an advisory fallback
# when the current solver cannot describe its download transaction. Never
# use historical package state to skip the current native install.
external_apt_historical_plan() (
  target=$1; work=$2; root=$3
  [ "${EXTERNAL_CACHE_DEPLOYMENT_BASE:-false}" = true ] ||
    [ "${EXTERNAL_CACHE_DEPLOYMENT_PERSONAL:-false}" = true ] || exit 1
  [ "${EXTERNAL_CACHE_OFFLINE_TRUST:-false}" = true ] || exit 1
  key=$(deployment_compatibility_key) || exit 1
  directory=$(deployment_reconciliation_reference "$root" "$key") || exit 1
  catalog=$directory/pkgsel.tsv
  external_private_file "$catalog" || exit 1
  [ "$(external_regular_size "$catalog")" -le 16777216 ] || exit 1
  # The reference owner validates the complete inventory and catalog digest.
  case "$(head -n 1 "$catalog" | cut -f 1)" in
    deployment-pkgsel-v2|deployment-pkgsel-v3) ;;
    *) exit 1 ;;
  esac
  plan=$(installer_class_plan_path) || exit 1
  deployment_desired_packages "$plan" >"$work/historical.current" || exit 1
  LC_ALL=C sort -o "$work/historical.current" "$work/historical.current" || exit 1
  LC_ALL=C awk -F '\t' '$1=="request" {print $2}' "$catalog" >"$work/historical.previous" || exit 1
  LC_ALL=C sort -o "$work/historical.previous" "$work/historical.previous" || exit 1
  # A package/payload change does not invalidate every cached dependency.
  # Historical rows remain hints only; external_apt_transaction_records
  # intersects size and SHA256 with the current native index. Never install
  # from this catalog directly or claim that a changed closure is complete.
  if ! cmp -s "$work/historical.current" "$work/historical.previous"; then
    installer_info 'changed package selection; considering reusable historical archives against current APT indexes' || :
  fi
  # Never stage an exact version already configured in this installation.
  deployment_packages_collect "$target" "$work/historical.installed" || exit 1
  LC_ALL=C awk -F '\t' '
    FILENAME==ARGV[1] {
      name=$0; sub(/[=\/].*$/,"",name); sub(/:.*/,"",name); requested[name]=1; next
    }
    FILENAME==ARGV[2] {
      name=$0; sub(/[=\/].*$/,"",name); sub(/:.*/,"",name)
      if(!(name in requested)) retired[name]=1
      next
    }
    FILENAME==ARGV[3] {v=$2; gsub(/:/,"%3a",v); present[$1 "_" v "_" $3 ".deb"]=1; next}
    $1=="archive" && !($2 in present) {
      name=$2; sub(/_.*/,"",name)
      if(!(name in retired)) print $2 "|" $4 "|" $3
    }
  ' "$work/historical.current" "$work/historical.previous" "$work/historical.installed" "$catalog" >"$work/historical.rows" || exit 1
  : >"$work/names" && : >"$work/transaction.rows" || exit 1
  while IFS='|' read -r name size hash; do
    external_apt_name_valid "$name" && external_digest_valid "$hash" || exit 1
    [ ! -e "$target$DIR_VAR_CACHE/apt/archives/$name" ] &&
      [ ! -L "$target$DIR_VAR_CACHE/apt/archives/$name" ] &&
      [ ! -e "$target$DIR_VAR_CACHE/apt/archives/partial/$name" ] &&
      [ ! -L "$target$DIR_VAR_CACHE/apt/archives/partial/$name" ] || continue
    printf '%s\n' "$name" >>"$work/names" &&
      printf '%s|%s|%s\n' "$name" "$size" "$hash" >>"$work/transaction.rows" || exit 1
  done <"$work/historical.rows"
  [ -s "$work/names" ]
)

external_apt_transaction_records() (
  work=$1; root=$2
  # Size and any solver-provided SHA256 must agree with the signed-index
  # record. MD5, URL and mutable hints never supply the expected digest.
  LC_ALL=C awk -F '|' '
    FILENAME==ARGV[1] {size[$1]=$2; hash[$1]=$3; next}
    NF==3 && $1 in size && $3==size[$1] &&
      (hash[$1]=="-" || hash[$1]==$2) {print}
  ' "$work/transaction.rows" "$work/records" >"$work/transaction.matches" || exit 1
  : >"$work/transaction.available" || exit 1
  while IFS='|' read -r name digest size; do
    external_digest_valid "$digest" || exit 1
    object=$root/apt/objects/$digest
    external_private_file "$object" &&
      [ "$(external_regular_size "$object")" = "$size" ] || continue
    printf '%s|%s|%s\n' "$size" "$name" "$digest" >>"$work/transaction.available" || exit 1
  done <"$work/transaction.matches"
  # Largest archives first within the established byte budget. The
  # existing balanced worker shards spread large copies across workers.
  LC_ALL=C sort -rn "$work/transaction.available" >"$work/transaction.sorted" || exit 1
  LC_ALL=C awk -F '|' '{print $2 "|" $3 "|" $1}' "$work/transaction.sorted" >"$work/records"
)

installer_external_apt_checkpoint() (
  source_network_acquisition_allowed || exit 0
  umask 077
  [ "${EXTERNAL_CACHE_APT:-false}" = true ] || exit 0
  target=$1; action=$2; shift 2
  case "$action" in both|capture|restore|late|selection|selection-both) ;; *) exit 1 ;; esac
  [ "$target" = "${TARGET_ROOT:-/target}" ] && [ "$target" != / ] || exit 1
  root=$(external_cache_mount_root) || exit 0
  external_private_directory "$root/apt" &&
    external_private_directory "$root/apt/objects" &&
    external_private_directory "$root/apt/index" || exit 1
  archives=$target$DIR_VAR_CACHE/apt/archives
  [ -d "$archives" ] && installer_apt_safe_path "$archives" || exit 0
  receipts=$(external_apt_receipt_dir) || receipts=
  work=$(mktemp -d "$(installer_runtime_state_dir)/.apt-cache.XXXXXX") || exit 1
  retained=false
  trap '[ "$retained" = true ] || rm -rf "$work"' 0
  trap 'retained=true; exit 76' HUP INT TERM
  : >"$work/requested" || exit 1
  requested_names=
  if [ "$#" -gt 0 ]; then
    [ "$action" = restore ] || exit 1
    for request do
      request=${request%%/*}; request=${request%%=*}; request=${request%%:*}
      case "$request" in ''|*[!a-z0-9+.-]*) exit 1 ;; esac
      requested_names="$requested_names $request"
      printf '%s\n' "$request" >>"$work/requested" || exit 1
    done
  fi
  captured=0; captured_bytes=0; unchanged=0; rejected=0
  aliases=0; reused=0; restored_bytes=0
  # The same hardware-aware ceiling applies to both cache copy directions.
  workers=1
  if command -v external_prefetch_workers >/dev/null 2>&1; then
    workers=$(external_prefetch_workers) || workers=1
  fi
  case "$workers" in 1|2|3|4) ;; *) workers=1 ;; esac
  if [ "$action" != restore ] && [ "$action" != selection ]; then
    offline_capture=$(offline_apt_capture_dirs "$root") || offline_capture=
    spool=$target$DIR_VAR_CACHE/apt/.installer-archive-spool
    if ! external_private_directory "$spool" || ! installer_apt_safe_path "$spool"; then spool=; fi
    set -- "$archives/"*.deb
    if [ -n "$spool" ]; then set -- "$spool/"*.deb "$@"; fi
    count=0
    : >"$work/capture-plan" || exit 1
    for source do
      [ -f "$source" ] && [ ! -L "$source" ] || continue
      # The private pre-install spool retains hardlinks. At this serial
      # waypoint the native transaction has ended; identical device/inode
      # pairs need one receipt, copy/hash and offline provenance record.
      # Keep spool-before-native order for different inodes of the same name.
      # If the optional -ef comparison is unavailable, process both as before.
      if [ -n "$spool" ] && [ "${source%/*}" = "$archives" ]; then
        spool_peer=$spool/${source##*/}
        if [ -f "$spool_peer" ] && [ ! -L "$spool_peer" ] &&
           [ "$source" -ef "$spool_peer" ]; then
          aliases=$((aliases+1))
          continue
        fi
      fi
      [ "$count" -lt 8192 ] || break
      count=$((count+1))
      printf '%s\n' "$source" >>"$work/capture-plan" || exit 1
    done
    # No worker or shard is needed when native APT has no archives to capture.
    if [ -s "$work/capture-plan" ]; then
      # Partition by archive basename, keeping duplicates in their original
      # spool-before-archive order. No worker opens another worker's receipt.
      i=1
      while [ "$i" -le "$workers" ]; do
        : >"$work/shard.$i" || exit 1
        i=$((i+1))
      done
      LC_ALL=C awk -v work="$work" -v workers="$workers" '
        {name=$0; sub(/^.*\//,"",name)
         if (!(name in shard)) {shard[name]=(n++ % workers)+1}
         print $0 >> (work "/shard." shard[name])}
      ' "$work/capture-plan" || exit 1
      installer_info "APT archive capture workers=$workers candidates=$count deadline_seconds=900" || :
      if installer_run_bounded 900 external_apt_worker_group "$work" "$workers" capture \
          "$root" "$receipts" "$offline_capture" "$spool"; then
        :
      else
        group_status=$?
        [ "$group_status" -ne 1 ] || exit 1
        retained=true
        installer_warn "APT cache worker completion uncertain; retained checkpoint $work" || :
        exit 76
      fi
      i=1
      while [ "$i" -le "$workers" ]; do
        IFS='|' read -r n b u r extra <"$work/result.$i" || exit 1
        [ -z "$extra" ] || exit 1
        case "$n:$b:$u:$r" in *[!0-9:]*|:*|*:) exit 1 ;; esac
        captured=$((captured+n)); captured_bytes=$((captured_bytes+b))
        unchanged=$((unchanged+u)); rejected=$((rejected+r))
        i=$((i+1))
      done
    fi
  fi
  # A cold archive store cannot satisfy any restore, including a precise
  # transaction plan. Avoid the solver and index reads until some actual
  # content exists. A digest object without a filename hint still qualifies.
  have_objects=false
  if [ "$action" != capture ]; then
    for cache_object in "$root/apt/objects/"*; do
      [ -f "$cache_object" ] && [ ! -L "$cache_object" ] || continue
      cache_leaf=${cache_object##*/}
      case "$cache_leaf" in ''|*[!0-9a-f]*) continue ;; esac
      [ "${#cache_leaf}" -eq 64 ] || continue
      have_objects=true
      break
    done
  fi
  if [ "$action" != capture ] && [ "$have_objects" = true ] &&
     [ -d "$archives/partial" ] && [ ! -L "$archives/partial" ]; then
    # The canonical partial directory is owned by native APT. Do not
    # override a sandbox ownership/mode we do not recognize.
    partial_owner=$(installer_metadata_value "$archives/partial" uid_gid_mode) || exit 1
    owner=
    case "$partial_owner" in
      0:0:700) owner=0:0 ;;
      *)
        # No NSS lookup is needed for a root-owned partial directory.
        if sandbox_uid=$(LC_ALL=C installer_run_bounded 15 chroot "$target" "$DIR_USR_BIN/id" -u _apt 2>/dev/null); then
          case "$sandbox_uid" in ''|*[!0-9]*) sandbox_uid= ;; esac
        else
          query_status=$?
          if external_apt_query_uncertain "$query_status"; then retained=true; exit 76; fi
          sandbox_uid=
        fi
        case "$partial_owner" in
          "$sandbox_uid":0:700) [ -z "$sandbox_uid" ] || owner=$sandbox_uid:0 ;;
          "$sandbox_uid":"$sandbox_uid":700) [ -z "$sandbox_uid" ] || owner=$sandbox_uid:$sandbox_uid ;;
        esac ;;
    esac
    if [ -n "$owner" ]; then
      precise=false
      case "$action" in
        selection|selection-both)
          installer_info "APT cache: resolving frozen package selection action=$action deadline_seconds=90" || :
          if external_apt_transaction_plan "$target" "$work"; then
            precise=true
          else
            plan_status=$?
            if [ "$plan_status" -eq 76 ]; then retained=true; exit 76; fi
            if external_apt_historical_plan "$target" "$work" "$root"; then
              precise=true
              installer_info 'exact APT selection unavailable; using prior native closure as archive hint' || :
            else
              installer_info 'exact APT selection unavailable; using existing archive hints' || :
            fi
          fi ;;
      esac
      if [ "$precise" = false ]; then
      : >"$work/candidates" || exit 1
      : >"$work/installed" || exit 1
      count=0
      for file in "$root/apt/index/"*.deb; do
        name=${file##*/}
        case "$name" in ''|*[!a-zA-Z0-9._+~:%-]*) continue ;; esac
        # Exclude unrelated hints before filesystem probes and the candidate
        # limit. Otherwise a large warm cache can hide an explicit reinstall.
        if [ -n "$requested_names" ]; then
          case "$requested_names " in
            *" ${name%%_*} "*) ;;
            *) continue ;;
          esac
        fi
        [ -f "$file" ] && [ ! -L "$file" ] || continue
        [ ! -e "$archives/$name" ] && [ ! -L "$archives/$name" ] &&
          [ ! -e "$archives/partial/$name" ] && [ ! -L "$archives/partial/$name" ] || continue
        printf '%s\n' "$name" >>"$work/candidates" || exit 1
        count=$((count+1))
        [ "$count" -lt 8192 ] || break
      done
      if [ -s "$work/candidates" ] && [ ! -s "$work/requested" ]; then
        # An installed exact version is not a useful candidate for a normal
        # install/upgrade. Query once per untargeted restore, at every phase.
        # Targeted restores are reserved for explicit reinstall owners.
        LC_ALL=C installer_run_bounded 20 chroot "$target" "$DIR_USR_BIN/dpkg-query" \
          -W -f='${db:Status-Status}|${Package}|${Version}|${Architecture}\n' \
          >"$work/installed" || {
            query_status=$?
            if external_apt_query_uncertain "$query_status"; then retained=true; exit 76; fi
            : >"$work/installed" || exit 1
          }
      fi
      # Filter and deduplicate in one process instead of running grep for
      # every cache hint before even knowing whether it is useful.
      LC_ALL=C awk -v req="$work/requested" -v installed="$work/installed" '
        BEGIN {
          while ((getline p < req)>0) {wanted[p]=1; targeted=1}
          close(req)
          while ((getline row < installed)>0) {
            if(split(row,f,"|")==4 && f[1]=="installed") {
              gsub(/:/,"%3a",f[3]); present[f[2] "_" f[3] "_" f[4] ".deb"]=1
            }
          }
          close(installed)
        }
        length($0)<=240 && /^[a-z0-9][a-z0-9+.-]*_[a-zA-Z0-9.+~:%-]+_[a-z0-9][a-z0-9-]*\.deb$/ {
          p=$0; sub(/_.*/,"",p)
          if ((!targeted || p in wanted) && !($0 in present) && !seen[$0]++) print
        }
      ' "$work/candidates" >"$work/names" || exit 1
      fi
      if [ -s "$work/names" ]; then
        : >"$work/records" || exit 1
        installer_info 'APT cache: matching candidates against trusted native package indexes' || :
        external_apt_records "$target" "$work" || {
          query_status=$?
          if external_apt_query_uncertain "$query_status"; then retained=true; exit 76; fi
          exit 1
        }
        if [ "$precise" = true ]; then
          external_apt_transaction_records "$work" "$root" || exit 1
        fi
        # Adaptive admission leaves room for unpacking and caps staged bytes
        # per waypoint. Actual free space is rechecked by the restore helper.
        budget=$(LC_ALL=C df -Pk "$archives" | awk '
          NR==2 && $4 ~ /^[0-9]+$/ {
            n=int(($4*1024-4294967296)/2)
            if(n<0)n=0
            if(n>34359738368)n=34359738368
            printf "%.0f\n",n
          }') || budget=0
        case "$budget" in ''|*[!0-9]*) budget=0 ;; esac
        if [ ! -s "$work/records" ]; then
          :
        else
          installer_info "APT archive restore workers=$workers budget_bytes=$budget deadline_seconds=900" || :
          if external_apt_restore_group "$work" "$workers" "$budget" \
              "$root" "$archives" "$owner" "$receipts" ""; then
            IFS='|' read -r reused restored_bytes <"$work/restore-summary" || exit 1
          else
            group_status=$?
            [ "$group_status" -ne 1 ] || exit 1
            retained=true
            exit 76
          fi
        fi
      fi
    fi
  fi
  installer_info "external APT checkpoint: action=$action captured=$captured captured_bytes=$captured_bytes unchanged=$unchanged capture_misses=$rejected staged=$reused staged_bytes=$restored_bytes coalesced_aliases=$aliases"
)

# Bootstrap candidates do not participate in selection. Native debootstrap
# authenticates its own indexes and verifies the checksum of partial files
# against current package metadata before promotion.
installer_external_debootstrap_checkpoint() (
  source_network_acquisition_allowed || exit 0
  umask 077
  [ "${EXTERNAL_CACHE_DEBOOTSTRAP:-false}" = true ] || exit 0
  [ "${EXTERNAL_CACHE_APT:-false}" = true ] || exit 0
  target=$1; action=$2; suite=$3
  case "$suite" in forky|trixie) ;; *) exit 0 ;; esac
  case "$action" in restore|capture) ;; *) exit 1 ;; esac
  [ "$target" = "${TARGET_ROOT:-/target}" ] && [ "$target" != / ] || exit 1
  root=$(external_cache_mount_root) || exit 0
  external_private_directory "$root/bootstrap" &&
    external_private_directory "$root/apt" &&
    external_private_directory "$root/apt/objects" &&
    external_private_directory "$root/apt/index" || exit 1
  hints=$root/bootstrap/$suite
  archives=$target$DIR_VAR_CACHE/apt/archives
  awk -v target="$target" '$2==target {found=1} END {exit !found}' /proc/mounts || exit 1
  installer_apt_safe_path "$archives/partial" || exit 1
  count=0; reused=0; total_bytes=0
  case "$action" in
    restore)
      external_private_directory "$hints" || exit 0
      [ -d "$archives" ] || (umask 022; mkdir -p "$archives") || exit 1
      [ -d "$archives/partial" ] || mkdir -m 0700 "$archives/partial" || exit 1
      installer_apt_safe_path "$archives/partial" || exit 1
      [ "$(installer_metadata_value "$archives/partial" uid_gid_mode)" = 0:0:700 ] || exit 0
      receipts=$(external_apt_receipt_dir) || receipts=
      work=$(mktemp -d "$(installer_runtime_state_dir)/.bootstrap-cache.XXXXXX") || exit 1
      retained=false
      trap '[ "$retained" = true ] || rm -rf "$work"' 0
      trap 'retained=true; exit 76' HUP INT TERM
      : >"$work/records" || exit 1
      for hint in "$hints/"*.deb; do
        external_private_file "$hint" || continue
        count=$((count+1))
        [ "$count" -le 1024 ] || break
        name=${hint##*/}
        external_apt_name_valid "$name" || continue
        [ "$(external_regular_size "$hint")" = 65 ] || continue
        IFS= read -r digest <"$hint" || continue
        external_digest_valid "$digest" || continue
        object=$root/apt/objects/$digest
        external_private_file "$object" || continue
        size=$(external_regular_size "$object") || continue
        [ "$size" -gt 0 ] && [ "$size" -le 8589934592 ] || continue
        [ ! -e "$archives/$name" ] && [ ! -L "$archives/$name" ] &&
          [ ! -e "$archives/partial/$name" ] && [ ! -L "$archives/partial/$name" ] || continue
        printf '%s|%s|%s\n' "$name" "$digest" "$size" >>"$work/records" || exit 1
      done
      [ -s "$work/records" ] || exit 0
      workers=1
      if command -v external_prefetch_workers >/dev/null 2>&1; then
        workers=$(external_prefetch_workers) || workers=1
      fi
      case "$workers" in 1|2|3|4) ;; *) workers=1 ;; esac
      # Keep the existing 2 GiB bootstrap ceiling, further reduced by free
      # target space. Native APT retains the final integrity/selection check.
      budget=$(LC_ALL=C df -Pk "$archives" | awk '
        NR==2 && $4 ~ /^[0-9]+$/ {
          n=int($4*1024-1073741824)
          if(n<0)n=0
          if(n>2147483648)n=2147483648
          printf "%.0f\n",n
        }') || budget=0
      case "$budget" in ''|*[!0-9]*) budget=0 ;; esac
      [ "$budget" -gt 0 ] || exit 0
      installer_info "bootstrap archive restore workers=$workers budget_bytes=$budget deadline_seconds=900" || :
      if external_apt_restore_group "$work" "$workers" "$budget" \
          "$root" "$archives" 0:0 "$receipts" "$hints"; then
        IFS='|' read -r reused total_bytes <"$work/restore-summary" || exit 1
      else
        group_status=$?
        [ "$group_status" -ne 1 ] || exit 1
        retained=true
        exit 76
      fi
      installer_info "external bootstrap checkpoint: suite=$suite candidates=$reused bytes=$total_bytes"
      ;;
    capture)
      # First native base-stage hook after successful debootstrap. The locally
      # computed digest identifies CAS bytes only, not repository authority.
      [ -d "$archives" ] || exit 0
      if [ ! -e "$hints" ] && [ ! -L "$hints" ]; then mkdir -m 0700 "$hints" || exit 1; fi
      external_private_directory "$hints" || exit 1
      receipts=$(external_apt_receipt_dir) || receipts=
      offline_capture=$(offline_apt_capture_dirs "$root") || offline_capture=
      unchanged=0
      trap 'exit 1' HUP INT TERM
      for file in "$archives/"*.deb; do
        [ -f "$file" ] && [ ! -L "$file" ] || continue
        count=$((count+1))
        [ "$count" -le 1024 ] || break
        name=${file##*/}
        external_apt_name_valid "$name" || continue
        identity=$(external_apt_archive_identity "$file") || identity=
        if [ -n "$identity" ]; then
          fields=${identity#*|}; size=${fields%%|*}
        else
          size=$(external_regular_size "$file") || continue
        fi
        [ "$size" -gt 0 ] && [ "$size" -le "$((2147483648-total_bytes))" ] || continue
        # A native promotion of an already verified partial archive normally
        # retains the inode. Avoid rereading it and the external CAS object.
        # Receipts are local hints only; native bootstrap and future restores
        # still authenticate archive contents against repository metadata.
        if [ -n "$identity" ] &&
           digest=$(external_apt_receipt_digest "$root" "$receipts" "$name" "$identity" "$size"); then
          unchanged=$((unchanged+1))
        else
          # Share the target capture path: authenticate the exact private CAS
          # candidate once instead of hashing the native archive and then
          # rereading the copied bytes (or an existing object).
          digest=$(external_apt_capture_native "$root" "$file" "$name" "$size") || continue
          if [ -n "$receipts" ] && [ -n "$identity" ]; then
            external_apt_receipt_set "$receipts" "$name" "$identity" "$digest" || :
          fi
        fi
        offline_apt_record_archive "$root" "$offline_capture" "$name" "$digest" "$size" bootstrap ||
          installer_warn 'optional offline bootstrap archive receipt capture failed'
        external_apt_publish_hint "$root" "$name" "$digest" "$hints" || continue
        reused=$((reused+1)); total_bytes=$((total_bytes+size))
      done
      installer_info "external bootstrap checkpoint: suite=$suite captured=$reused unchanged=$unchanged bytes=$total_bytes"
      ;;
  esac
)
