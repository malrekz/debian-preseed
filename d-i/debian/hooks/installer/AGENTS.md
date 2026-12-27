# Installer phase hooks

## Ownership and skill
- Use preseed-installer; begin at the named hook and immediate delegate.

## Requirements
- di.env owns installer-only paths/state. Maintain canonical mounted-target/runtime paths, authenticated source membership and shared target renderer.
- Restricted BusyBox/udeb and Dash: no external stat; use installer_metadata_value from scripts/common/lifecycle.sh and explicit type/owner/mode checks. No GNU find assumptions or directory single-link checks.
- Preserve early/base/pkgsel/late/finish ordering and fail-closed admission, protecting APT policy before dependent transactions, USB partition 3 secrets staging (`usb-artifacts.sh`, cleaned up by `94zz-90-usb-artifacts-cleanup`), non-fatal `94zz-40-usb-snapshot` capture, post-partitioning restore with graceful online fallback, and the selected physical disk contract.

## Change closure
- Update actual delegate, authored consumer declarations and affected regression source.
