#!/bin/sh
# Debian 13+ bootstrap-base registers waypoints before run_waypoints. Adapt only
# its APT-update boundary; preserve debootstrap, media handling and kernel logic.
# Unsupported upstream layouts fail BEFORE destructive partitioning starts.
set -eu
umask 077
# Preserve Debian's APT/debconf descriptor protocol for the stock post-base
# upgrade. Do not start a second progress bar or rewrite unfamiliar hooks.
if [ "$1" = --local-repo-upgrade ]; then
  [ "$#" -eq 2 ] || exit 1
  script=$2
  case "$script" in /*) ;; *) exit 1 ;; esac
  case "$script" in *[!A-Za-z0-9_./-]*) exit 1 ;; esac
  [ -f "$script" ] && [ ! -L "$script" ] && [ -x "$script" ] || exit 1
  if grep -Fqx '# INSTALLER_GUARDED_HOOK_V1' "$script"; then exit 0; fi
  old="in-target sh -c \"apt-get -y update && apt-get -q --no-install-recommends -y -o DPkg::options=--force-confnew 'upgrade'\""
  new="in-target sh -c \"apt-get -y update && debconf-apt-progress --no-progress --logstderr -- apt-get -q --no-install-recommends -y -o DPkg::options=--force-confnew 'upgrade'\""
  work=$(mktemp "${script%/*}/.installer-local-upgrade.XXXXXX")
  trap 'rm -f "$work"' 0
  trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM
  if LC_ALL=C awk -v old="$old" -v new="$new" '
    {
      text=$0
      sub(/^[ \t]+/, "", text)
      sub(/[ \t]+$/, "", text)
      if (text==old) {
        ++original
        match($0, /^[ \t]*/)
        print substr($0, 1, RLENGTH) new
      } else {
        if (text==new) ++adapted
        print
      }
    }
    END {
      if (original==0 && adapted==1) exit 10
      if (original!=1 || adapted!=0) exit 3
    }
  ' "$script" >"$work"; then
    /bin/sh -n "$work"
    chmod 0755 "$work"
    mv -f "$work" "$script"
  else
    status=$?
    case "$status" in
      10) exit 0 ;;
      3) printf '%s\n' 'warning: native local-repository upgrade adapter unavailable: unknown command layout' >&2; exit 0 ;;
      *) exit "$status" ;;
    esac
  fi
  exit 0
fi
script=$1
helper=$2
bootstrap_helper=${3:-}
mode=${4:-online}
deployment=${5:-false}
case "$mode" in online|prefer-offline|offline) ;; *) exit 1 ;; esac
case "$deployment" in true|false) ;; *) exit 1 ;; esac
case "$script:$helper:$bootstrap_helper" in *[!A-Za-z0-9_./:-]*) exit 1 ;; esac
[ -f "$script" ] && [ ! -L "$script" ] && [ -f "$helper" ] && [ ! -L "$helper" ]
[ -x "$script" ]
if grep -qx '# INSTALLER_NETWORK_APT_ADAPTER_V1' "$script"; then
  grep -Fqx "  /bin/sh -eu \"$helper\" \"\$DISTRIBUTION\"" "$script" || exit 1
  if [ "$mode" = offline ]; then
    grep -qx '# INSTALLER_DEBOOTSTRAP_LOCAL_MIRROR_V1' "$script" || exit 1
    grep -qx '# INSTALLER_DEBOOTSTRAP_CACHE_ADAPTER_V2' "$script" || exit 1
    # Reject an adapted body using a different pending-mirror protocol.
    grep -Fqx '  installer_local_mirror=installer-offline-mirror-pending://unresolved' "$script" || exit 1
  else
    if grep -qx '# INSTALLER_DEBOOTSTRAP_LOCAL_MIRROR_V1' "$script"; then exit 1; fi
    if grep -qx '# INSTALLER_DEBOOTSTRAP_CACHE_ADAPTER_V2' "$script"; then
      [ "$deployment" = true ] || exit 1
      grep -Fqx "  log-output -t debootstrap /bin/sh -eu \"$bootstrap_helper\" \"\$DISTRIBUTION\" run \\" "$script" || exit 1
    elif [ "$deployment" = true ] && grep -qx '# INSTALLER_DEBOOTSTRAP_CACHE_ADAPTER_V1' "$script"; then
      exit 1
    fi
  fi
  exit 0
fi
if [ "$mode" = offline ]; then
  [ -n "$bootstrap_helper" ] || exit 1
  for pattern in \
    '^[[:space:]]*if search-path cdebootstrap; then[[:space:]]*$' \
    '^[[:space:]]*"\$PROTOCOL://\$MIRROR\$DIRECTORY"[[:space:]]+\\[[:space:]]*$' \
    '^[[:space:]]*log-output[[:space:]]+-t[[:space:]]+debootstrap[[:space:]]+run-debootstrap[[:space:]]+\\[[:space:]]*$'; do
    count=$(grep -Ec "$pattern" "$script" || :)
    [ "$count" = 1 ] || { echo 'fatal: unsupported native offline debootstrap boundary' >&2; exit 1; }
  done
fi
if [ -n "$bootstrap_helper" ]; then
  [ -f "$bootstrap_helper" ] && [ ! -L "$bootstrap_helper" ]
  # The optional hook must not modify an unfamiliar or ambiguous native body.
  count=$(grep -Ec '^[[:space:]]*log-output[[:space:]]+-t[[:space:]]+debootstrap[[:space:]]+run-debootstrap[[:space:]]+\\[[:space:]]*$' "$script" || :)
  if [ "$count" != 1 ]; then
    if [ "$deployment" = true ] && [ "$mode" = prefer-offline ]; then
      echo 'fatal: prefer-offline deployment requires a recognized restore boundary' >&2
      exit 1
    fi
    echo 'optional debootstrap cache adapter unavailable: unknown native acquisition boundary' >&2
    bootstrap_helper=
  fi
fi
count=$(grep -Ec '^[[:space:]]*waypoint[[:space:]]+3[[:space:]]+apt_update[[:space:]]*$' "$script" || :)
[ "$count" = 1 ] || { echo 'fatal: unsupported bootstrap-base APT waypoint; refusing unguarded installation' >&2; exit 1; }
work=$(mktemp "${script%/*}/.installer-adapter.XXXXXX")
trap 'rm -f "$work"' 0
awk -v helper="$helper" -v bootstrap_helper="$bootstrap_helper" -v mode="$mode" -v deployment="$deployment" '
/^[[:space:]]*if search-path cdebootstrap; then[[:space:]]*$/ && mode=="prefer-offline" && deployment=="true" && bootstrap_helper!="" {
  # The cdebootstrap branch bypasses the personal restore owner entirely.
  # Use native debootstrap instead, retaining the original network fallback.
  print "# INSTALLER_DEBOOTSTRAP_PERSONAL_FIRST_V1"
  print "  if false; then"
  next
}
/^[[:space:]]*if search-path cdebootstrap; then[[:space:]]*$/ && mode=="offline" {
  print "# INSTALLER_DEBOOTSTRAP_LOCAL_MIRROR_V1"
  # The private helper must get first refusal before checking any archive.
  # This fixed protocol value is neither a renderer token nor a usable
  # acquisition URI. The helper restores a personal image first, or replaces
  # the value with the validated signed local mirror after an actual miss.
  print "  installer_local_mirror=installer-offline-mirror-pending://unresolved"
  print "  sigcheck=\"--keyring=${KEYRING:-} --force-check-gpg\""
  print "  case \"${include:-}\" in \"\") include=--include=python3 ;; --include=*) case \",${include#--include=},\" in *,python3,*) ;; *) include=\"$include,python3\" ;; esac ;; *) exit 1 ;; esac"
  print "  if false; then"
  next
}
/^[[:space:]]*"\$PROTOCOL:\/\/\$MIRROR\$DIRECTORY"[[:space:]]+\\[[:space:]]*$/ && mode=="offline" {
  print "    \"$installer_local_mirror\" \\"
  next
}
/^[[:space:]]*log-output[[:space:]]+-t[[:space:]]+debootstrap[[:space:]]+run-debootstrap[[:space:]]+\\[[:space:]]*$/ {
  if (bootstrap_helper != "" && (deployment=="true" || mode=="offline")) {
    if (mode!="offline") {
      # Read from the native frontend, not a second debconf client. Retain the
      # caller reply and pass only the configured public mirror to the helper.
      print "  installer_bootstrap_saved_ret=${RET:-}"
      print "  INSTALLER_BOOTSTRAP_NETWORK_MIRROR="
      print "  if command -v db_get >/dev/null 2>&1 && db_get mirror/protocol; then"
      print "    installer_bootstrap_protocol=$RET"
      print "    case \"$installer_bootstrap_protocol\" in http|https)"
      print "      if db_get \"mirror/$installer_bootstrap_protocol/hostname\"; then"
      print "        installer_bootstrap_host=$RET"
      print "        if db_get \"mirror/$installer_bootstrap_protocol/directory\"; then"
      print "          case \"$installer_bootstrap_protocol://$installer_bootstrap_host${RET%/}\" in"
      print "            https://mirrors.glesys.net/debian|https://deb.debian.org/debian|http://deb.debian.org/debian|https://ftp.debian.org/debian|http://ftp.debian.org/debian)"
      print "              INSTALLER_BOOTSTRAP_NETWORK_MIRROR=$installer_bootstrap_protocol://$installer_bootstrap_host${RET%/} ;;"
      print "          esac"
      print "        fi"
      print "      fi ;;"
      print "    esac"
      print "  fi"
      print "  RET=$installer_bootstrap_saved_ret"
      print "  export INSTALLER_BOOTSTRAP_NETWORK_MIRROR"
    }
    print "# INSTALLER_DEBOOTSTRAP_CACHE_ADAPTER_V2"
    print "  log-output -t debootstrap /bin/sh -eu \"" bootstrap_helper "\" \"$DISTRIBUTION\" run \\"
    next
  }
  if (bootstrap_helper != "" && mode!="offline") {
    print "# INSTALLER_DEBOOTSTRAP_CACHE_ADAPTER_V1"
    print "  if /bin/sh -eu \"" bootstrap_helper "\" \"$DISTRIBUTION\"; then :; else"
    print "    installer_bootstrap_cache_status=$?"
    print "    case \"$installer_bootstrap_cache_status\" in 76|124|125|129|130|137|143) exit \"$installer_bootstrap_cache_status\" ;; esac"
    print "  fi"
  }
}
/^[[:space:]]*waypoint[[:space:]]+3[[:space:]]+apt_update[[:space:]]*$/ {
  print "# INSTALLER_NETWORK_APT_ADAPTER_V1"
  print "installer_network_apt_update() {"
  print "  /bin/sh -eu \"" helper "\" \"$DISTRIBUTION\""
  print "}"
  print "waypoint 3 installer_network_apt_update"
  next
}
{print}' "$script" >"$work"
/bin/sh -n "$work"
chmod 0755 "$work"
mv -f "$work" "$script"
