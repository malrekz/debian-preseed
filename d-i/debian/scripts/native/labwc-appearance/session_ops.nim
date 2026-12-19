## Fixed session/Polkit adapter for the native coordinator. No GTK calls,
## user-selected executable paths or arbitrary command strings. Instantiate
## only with the installer-owned provider/entrypoint contract.
import std/[algorithm, json, options, strutils, tables]
import bounded_json, bounded_transport, catalog_data, selection, palette_math,
  journal, providers, coordinator, registry

type SessionRoots* = object
  providers*: ProviderRoots
  greeterHelper*: string

proc checked(response: CommandResult; description: string) =
  if response.status != 0:
    # Never relay arbitrary command output, root payload or local paths.
    invalid(description & " failed (status " & $response.status & ")")

proc checkedRoot(response: CommandResult; description: string) =
  if response.status == 4 or response.status >= 128 or response.status < 0:
    raise newException(EffectUncertain, description & " outcome uncertain; reconcile the journal")
  checked(response, description)

proc stableActive(unit: DesktopUnit): bool =
  let response = serviceCommand(unit, probeActive)
  checked(response, "desktop unit status query")
  case response.output.strip()
  of "active": true
  of "inactive", "failed": false
  else: invalid("desktop service is transitioning or unavailable")

proc readSettings(): Settings =
  let color = settingCommand(colorSchemeKey)
  checked(color, "desktop color scheme read")
  let theme = settingCommand(gtkThemeKey)
  checked(theme, "GTK theme read")
  result = Settings(colorScheme: color.output.strip(), gtkTheme: theme.output.strip())
  if not validSettings(result): invalid("unsupported installed desktop settings")

proc writeSettings(value: Settings) =
  if not validSettings(value): invalid("invalid desktop settings update")
  let actual = readSettings()
  if actual.colorScheme != value.colorScheme:
    checked(settingCommand(colorSchemeKey, true, value.colorScheme), "desktop color scheme write")
  if actual.gtkTheme != value.gtkTheme:
    checked(settingCommand(gtkThemeKey, true, value.gtkTheme), "GTK theme write")
  if readSettings() != value: invalid("desktop settings write readback differs")

proc rootPayload(reg: Registry; updates: Table[string, string]): string =
  if not reg.captured or updates.len < 1 or updates.len > MaxFields:
    invalid("invalid greeter field envelope")
  var keys: seq[string]
  for key, value in updates.pairs:
    if not reg.fieldIndex.hasKey(key): invalid("unknown greeter field")
    let field = reg.fields[reg.fieldIndex[key]]
    if field.component != cGreeter or not validValue(field, value):
      invalid("unapproved privileged field value")
    for mapping in field.mappings:
      if not Targets[mapping.target].privileged:
        invalid("greeter request crosses privilege boundary")
    keys.add(key)
  keys.sort(proc(a, b: string): int = cmp(a, b))
  let node = newJObject()
  let values = newJObject()
  for key in keys: values[key] = newJString(updates[key])
  node["updates"] = values
  result = $node
  if result.len > 2 * 1024 * 1024: invalid("greeter request exceeds input budget")

proc refreshScopes(scopes: set[SelectionScope]): seq[string] =
  var units: set[DesktopUnit]
  if scopes * {scopeWaybar, scopeTaskview, scopeIcon} != {}: units.incl(waybarUnit)
  if scopeCalendarPopup in scopes:
    units.incl(calendarPopupUnit)
    units.incl(webappManagerUnit)
  if scopeMako in scopes: units.incl(makoUnit)
  if scopes * {scopeTheme, scopePointer} != {}: units.incl(compositorUnit)
  for unit in [waybarUnit, calendarPopupUnit, webappManagerUnit, makoUnit, compositorUnit]:
    if unit notin units: continue
    try:
      if not stableActive(unit): continue
      let action = case unit
        of waybarUnit, makoUnit: reloadUnit
        of calendarPopupUnit, webappManagerUnit: stopUnit
        of compositorUnit: reloadCompositor
        of dockUnit: stopUnit # never selected by the refresh plan
      checked(serviceCommand(unit, action), "desktop refresh")
    except CatchableError:
      result.add("Appearance committed; " & $unit & " refresh could not be verified.")
  # No greetd restart, terminal restart, or active Tomat break interruption.

proc sessionOps*(catalog: Catalog; reg: Registry; roots: SessionRoots): SessionOps =
  ## The caller has already loaded catalog/registry from a verified
  ## root-owned installation and resolved roots from its generated contract.
  ## The closures carry no file descriptors and are worker-owned.
  result.dockActive = proc(): bool = stableActive(dockUnit)
  result.dockStop = proc() =
    if stableActive(dockUnit):
      checked(serviceCommand(dockUnit, stopUnit), "Crystal-Dock stop")
  result.dockStart = proc() =
    checked(serviceCommand(dockUnit, startUnit), "Crystal-Dock start")
    if not stableActive(dockUnit): invalid("Crystal-Dock did not restore active state")
  result.getSettings = proc(): Settings = readSettings()
  result.putSettings = proc(value: Settings) = writeSettings(value)
  result.preflightTheme = proc(identity: string) = requireTheme(catalog, roots.providers, identity)
  result.preflightAsset = proc(name: string; pointer: bool) =
    discard installedAsset(catalog, roots.providers, name, pointer)
  result.rootTheme = proc(profile: Option[string]; mode: ColorMode; token: string) =
    if profile.isSome and not catalog.profileIndex.hasKey(profile.get()):
      invalid("unknown greeter preset")
    checkedRoot(privilegedCommand(roots.greeterHelper, prepareThemeAction,
      token = token, name = profile.get("reset"), mode = ModeNames[mode]), "greeter theme")
  result.rootFields = proc(updates: Table[string, string]; token: string) =
    checkedRoot(privilegedCommand(roots.greeterHelper, prepareFieldsAction,
      token = token, input = rootPayload(reg, updates)), "greeter colors")
  result.rootFinalize = proc(token: string; commitDecision: bool) =
    checkedRoot(privilegedCommand(roots.greeterHelper,
      (if commitDecision: commitAction else: rollbackAction), token = token),
      "greeter finalization")
  result.rootCache = proc(name, token: string) =
    if not knownAsset(catalog, name, false): invalid("unknown icon cache provider")
    checkedRoot(privilegedCommand(roots.greeterHelper, cacheIconsAction,
      token = token, name = name), "icon cache")
  result.refresh = proc(scopes: set[SelectionScope]): seq[string] = refreshScopes(scopes)
