## Shared, order-preserving Chromium-family Wayland feature construction.
import std/strutils
import native_family_contract, native_app_capabilities

proc uniqueFeatures(values: openArray[string]): seq[string] =
  for value in values:
    if value notin result: result.add(value)

proc waylandArguments*(enabled, disabled: openArray[string]): seq[string] =
  result = @waylandOzone
  var active: seq[string]
  for feature in uniqueFeatures(enabled):
    if feature != waylandCsd: active.add(feature)
  let inactive = uniqueFeatures(@disabled & @[waylandCsd] & @vulkanDisabled)
  if active.len > 0: result.add("--enable-features=" & active.join(","))
  if inactive.len > 0: result.add("--disable-features=" & inactive.join(","))

proc angleArguments*(mode: LaunchMode): seq[string] =
  if mode == modeNvidia: @nvidiaAngle else: @defaultAngle
