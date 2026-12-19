#!/bin/sh
# Native Debian bootstrap mirror: explicitly pinned public data, separate
# from the target's phase-specific APT replay method. Never infer readiness
# from cache discovery alone. Native debootstrap verifies Debian signatures.

offline_bootstrap_source() (
  root=$1; suite=$2; arch=$3; pin=$4
  case "$suite" in forky|trixie) ;; *) exit 1 ;; esac
  case "$arch" in amd64) ;; *) exit 1 ;; esac
  external_digest_valid "$pin" || exit 1
  parent=$root
  for leaf in offline bootstrap "$suite" "$arch"; do
    parent=$parent/$leaf
    external_private_directory "$parent" || exit 1
  done
  input=$parent/$pin
  [ -d "$input" ] && [ ! -L "$input" ] || exit 1
  offline_apt_replay_public_file "$input/.offline-bootstrap.tsv" || exit 1
  printf '%s\n' "$input"
)

installer_offline_prepare_bootstrap() (
  umask 077
  pin=$1; bundle=$2; proof=${3:-}; sealed=${4:-false}
  external_digest_valid "$pin" && external_digest_valid "$bundle" || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  root=$(external_cache_mount_root) || exit 1
  suite=$INSTALLER_SUITE
  arch=$(udpkg --print-architecture) || exit 1
  input=$(offline_bootstrap_source "$root" "$suite" "$arch" "$pin") || exit 1
  manifest=$input/.offline-bootstrap.tsv
  [ "$(external_regular_size "$manifest")" -le 33554432 ] || exit 1
  source_verify_sha256 "$manifest" "$pin" 'offline bootstrap manifest' || exit 1
  LC_ALL=C awk -F '|' -v suite="$suite" -v arch="$arch" -v bundle="$bundle" '
    NR==1 {if($0!="bootstrap-media-v1|" suite "|" arch "|" bundle "|unqualified") exit 2; next}
    NF!=3 || length($1)!=64 || $1~/[^a-f0-9]/ ||
      $2!~/^[1-9][0-9]*$/ || length($2)>10 || $2>8589934592 ||
      length($3)>512 || $3!~/^(dists|pool)\/[A-Za-z0-9_+.%~\/:-]+$/ ||
      $3~/(^|\/)\.\.?($|\/)/ || $3~/\/\// || seen[$3]++ {exit 2}
    $3=="dists/" suite "/InRelease" {inrelease=1}
    $3=="dists/" suite "/Release" {release=1}
    $3=="dists/" suite "/Release.gpg" {signature=1}
    index($3,"dists/" suite "/main/binary-" arch "/Packages")==1 {binary_index=1}
    index($3,"dists/" suite "/main/debian-installer/binary-" arch "/Packages")==1 {udeb_index=1}
    $3~/\.deb$/ {deb=1}
    $3~/\.udeb$/ {udeb=1}
    NR>200000 {exit 2}
    END {if(!(inrelease || (release && signature)) || !binary_index || !udeb_index || !deb || !udeb) exit 2}
  ' "$manifest" || exit 1
  files=$(mktemp "$state/.bootstrap-files.XXXXXX") || exit 1
  temp=$(mktemp "$state/.bootstrap-ready.XXXXXX") || { rm -f "$files"; exit 1; }
  trap 'rm -f "$files" "$temp"' 0
  # The bootstrap tree contains ordinary files/directories only. Check
  # the exported copies themselves, not a separately cached CAS object.
  [ -d "$input/dists" ] && [ ! -L "$input/dists" ] &&
    [ -d "$input/pool" ] && [ ! -L "$input/pool" ] || exit 1
  if [ "$sealed" != true ] || [ -z "$proof" ]; then
    sealed=false
    find "$input/dists" "$input/pool" ! -type d ! -type f >"$files" || exit 1
    [ ! -s "$files" ] || exit 1
    find "$input/dists" "$input/pool" -type f >"$files" || exit 1
  fi
  LC_ALL=C awk -F '|' -v root="$input/" -v sealed="$sealed" '
    FILENAME==ARGV[1] {
      if(index($0,root)!=1 || ++count>200000) exit 2
      path=substr($0,length(root)+1)
      if(length(path)>512 || path!~/^(dists|pool)\/[A-Za-z0-9_+.%\/:-]+$/) {
        # Debian filenames can also contain the version-ordering tilde.
        if(length(path)>512 || path!~/^(dists|pool)\/[A-Za-z0-9_+.%~\/:-]+$/) exit 2
      }
      present[path]=1; next
    }
    FNR>1 {
      if(sealed!="true" && !present[$3]) exit 2
      print $1 "|" $2 "|" $3
    }
  ' "$files" "$manifest" >"$temp" || exit 1
  offline_verify_tree_inventory "$root" "$input" "$temp" "$pin" "$proof" bootstrap "$sealed" || exit $?
  receipt=$state/offline-bootstrap-ready
  if [ -e "$receipt" ] || [ -L "$receipt" ]; then
    external_private_file "$receipt" &&
      [ "$(cat "$receipt")" = "$suite|$arch|$pin|$bundle" ] || exit 1
    exit 0
  fi
  printf '%s|%s|%s|%s\n' "$suite" "$arch" "$pin" "$bundle" >"$temp" &&
    mv "$temp" "$receipt"
)

installer_offline_bootstrap_mirror() (
  [ "$(source_installation_mode_effective)" = offline ] || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  receipt=$state/offline-bootstrap-ready
  external_private_file "$receipt" || exit 1
  IFS='|' read -r suite arch pin bundle extra <"$receipt" || exit 1
  [ -z "$extra" ] && [ "$suite" = "$INSTALLER_SUITE" ] &&
    [ "$suite" = "$1" ] && [ "$arch" = "$(udpkg --print-architecture)" ] &&
    external_digest_valid "$bundle" || exit 1
  root=$(external_cache_mount_root) || exit 1
  input=$(offline_bootstrap_source "$root" "$suite" "$arch" "$pin") || exit 1
  source_verify_sha256 "$input/.offline-bootstrap.tsv" "$pin" 'offline bootstrap manifest' || exit 1
  case "$input" in /*) ;; *) exit 1 ;; esac
  case "$input" in *[!A-Za-z0-9/_.-]*) exit 1 ;; esac
  printf 'file://%s\n' "$input"
)
