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
[ "$#" -eq 2 ] || exit 1
script=$1
helper=$2
case "$script:$helper" in *[!A-Za-z0-9_./:-]*) exit 1 ;; esac
[ -f "$script" ] && [ ! -L "$script" ] && [ -f "$helper" ] && [ ! -L "$helper" ]
[ -x "$script" ]
if grep -qx '# INSTALLER_NETWORK_APT_ADAPTER_V1' "$script"; then
  grep -Fqx "  /bin/sh -eu \"$helper\" \"\$DISTRIBUTION\"" "$script" || exit 1
  exit 0
fi
count=$(grep -Ec '^[[:space:]]*waypoint[[:space:]]+3[[:space:]]+apt_update[[:space:]]*$' "$script" || :)
[ "$count" = 1 ] || { echo 'fatal: unsupported bootstrap-base APT waypoint; refusing unguarded installation' >&2; exit 1; }
work=$(mktemp "${script%/*}/.installer-adapter.XXXXXX")
trap 'rm -f "$work"' 0
awk -v helper="$helper" '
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
