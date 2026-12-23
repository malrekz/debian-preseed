#!/bin/sh
# Only adapt a recognized native include transaction. Unknown pkgsel
# layouts retain the complete native component without any mutation.
set -eu
umask 077
script=$1
helper=$2
case "$script:$helper" in *[!A-Za-z0-9_./:-]*) exit 1 ;; esac
[ -f "$script" ] && [ ! -L "$script" ] && [ -x "$script" ] || exit 1
[ -f "$helper" ] && [ ! -L "$helper" ] || exit 1
if grep -qx '# INSTALLER_PKGSEL_NOOP_V1' "$script"; then
  grep -Fqx "  if /bin/sh -eu \"$helper\" \"\$RET\"; then RET=; fi" "$script" || exit 1
  exit 0
fi
work=$(mktemp "${script%/*}/.installer-pkgsel.XXXXXX")
trap 'rm -f "$work"' 0
# Match the include guard and its exact, direct apt-get transaction.
# Do not adapt aptitude, apt-install, unknown options or other bodies.
if LC_ALL=C awk -v helper="$helper" '
  {line[NR]=$0}
  function trim(s) {sub(/^[ \t]+/,"",s); sub(/[ \t]+$/,"",s); return s}
  END {
    for(i=1;i<NR-2;i++) {
      if(trim(line[i])!="db_get pkgsel/include" ||
         trim(line[i+1])!="if [ \"$RET\" ]; then" ||
         trim(line[i+2])!="log \"installing additional packages\"") continue
      n++; boundary=i+1
      for(j=i+3;j<=NR;j++) {
        s=trim(line[j])
        if(s=="fi") break
        if(s=="" || s~/^#/ || s~/^db_progress INFO pkgsel\/progress\/include$/ ||
           s~/^RET="\$\(printf .%s. "\$RET" \| sed .s\/,\/ \/g.\)"$/) continue
        if(s~/^in-target sh -c "debconf-apt-progress --from [0-9]+ --to [0-9]+ --logstderr -- apt-get -q -y (--no-remove )?install -- \$RET" \|\| aptfailed$/) {install++; continue}
        bad=1
      }
      if(j>NR) bad=1
    }
    if(n!=1 || install!=1 || bad) exit 3
    for(i=1;i<=NR;i++) {
      if(i==boundary) {
        print "# INSTALLER_PKGSEL_NOOP_V1"
        print "  if /bin/sh -eu \"" helper "\" \"$RET\"; then RET=; fi"
      }
      print line[i]
    }
  }
' "$script" >"$work"; then
  /bin/sh -n "$work" || exit 1
  chmod 0755 "$work" && mv -f "$work" "$script"
else
  status=$?
  [ "$status" -eq 3 ] || exit "$status"
  echo 'optional pkgsel no-op adapter unavailable: unknown native include boundary' >&2
fi
