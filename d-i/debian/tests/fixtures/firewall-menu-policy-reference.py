"""One-shot read-only grammar adapter for native firewall navigation."""

import os
from pathlib import Path
import stat
import sys

from labwc_managed_app.integrity import IntegrityError, system_owner
from labwc_firewall.state import load_state
from labwc_firewall.validation import FirewallError, validate_rule_fields


def main(args):
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        return 1
    if len(args) == 7 and args[0] == "--normalize":
        print("\t".join(map(str, validate_rule_fields(*args[1:]))))
        return 0
    if args != ["--rules"]:
        return 1
    path = Path("__INSTALLER_PATH_DIR_ETC__/nftables/firewall-security.rules")
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or (info.st_uid, info.st_gid) != system_owner()
            or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o644):
        raise FirewallError("unsafe managed firewall state")
    for rule in load_state(path):
        label = (f"{rule.rule_id}  {rule.direction} {rule.verdict} "
                 f"{rule.protocol} port {rule.port} scope={rule.scope}")
        if rule.cidr != "-":
            label += f" cidr={rule.cidr}"
        print(f"{rule.rule_id}\t{label}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except (FirewallError, IntegrityError, OSError, UnicodeError, ValueError):
        print("fatal: firewall policy validation failed", file=sys.stderr)
        raise SystemExit(1)
