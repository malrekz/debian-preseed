## Operator-only inert contract source (no home/session/network mutation).
import std/[json, strutils, tables]
import identity, preferences, registry, literal

proc rejects(record: string): bool =
  try: discard parseRecord(record, "mail")
  except ValueError: return true

proc webappSelfTest*(): bool =
  let base = """return {id="mail", name="Mail", url="https://EXAMPLE.com:443/a?secret=x#private",
    profile="persistent", settings={javascript=false, renderer="auto"}}"""
  let r = parseRecord(base, "mail")
  if r.url.origin != "https://example.com" or r.url.canonical != "https://example.com/a?secret=x#private":
    return false
  let roundTrip = parseRecord(serializeRecord(r), "mail")
  if roundTrip.id != r.id or roundTrip.url != r.url or roundTrip.settings[javascript].enabled:
    return false
  let exported = portableRecord(r)
  if exported.url.canonical != "https://example.com/" or
      parseImport(serializeRecord(exported)).id != r.id: return false
  let privateRecord = parseRecord("""return {id='mail', name='Mail',
    url='https://example.com/', profile='persistent', settings={user_agent='private',
    permissions={notifications='allow'}, origin_permissions={['https://example.com']={camera='ask'}}}}""", "mail")
  let privateExport = portableRecord(privateRecord)
  if preferenceJson(userAgent, privateRecord.settings[userAgent]).hasKey("text") or
      "private" in $preferenceJson(userAgent, privateRecord.settings[userAgent]): return false
  for key in [userAgent, permissions, originPermissions]:
    if privateExport.settings.hasKey(key): return false
  try:
    discard parseImport(serializeRecord(privateRecord))
    return false
  except ValueError: discard
  let desktop = projection(r)
  if "secret" in desktop or "example.com" in desktop or
      "Icon=web-browser\n" notin desktop or
      " %k --\n" notin desktop or "--action=TemporaryProfile --\n" notin desktop:
    return false
  let desktopWithIcon = projection(r, true)
  if "Icon=local.webapp.mail\n" notin desktopWithIcon:
    return false
  let spacedRecord = parseRecord("""return {id="project-mail", name="Project Mail",
    url="https://example.com/", profile="persistent"}""", "project-mail")
  let spacedDesktop = projection(spacedRecord)
  if "Name=Project Mail\n" notin spacedDesktop or "Name=Project\\sMail\n" in spacedDesktop:
    return false
  if desktopText("  Lead Trail ") != "\\s Lead Trail\\s" or
      desktopText("A\\B\tC\nD") != "A\\\\B\\tC\\nD":
    return false
  for id in ["", "A", "-a", "foo-", "foo/bar", "foo.bar", "defaults", repeat('a',65)]:
    if validId(id): return false
  for invalidUrl in ["file:///etc/passwd","https://user:pass@example.com/","https://127.1/",
      "https://example.com\\@other.example/", "https://example.com/%00"]:
    try:
      discard webUrl(invalidUrl)
      return false
    except ValueError: discard
  for malformed in [
      "return {id='mail',id='mail'}",
      "return {id='mail',['id']='mail'}",
      "return {id='mail', name=os.execute('x')}",
      "return { [string.char(1)] = true }",
      "return { value=(function() return true end)() }",
      "return {id='mail', name='x', url='https://example.com', profile='persistent', schema=2}",
      "return {id='mail', name='x', url='https://example.com', profile='persistent', settings={renderer='unknown'}}"]:
    if not rejects(malformed): return false
  let defaults = parseDefaults("return {javascript=true, renderer='opengl'}")
  let personal = parseDefaults("return {javascript=false}")
  let policy = parsePolicy("""return {allow_http=false, allow_developer_extras=false,
    allow_external_open=false, allow_arbitrary_origins=false, registry_limit=1024,
    origin_limit=64, download_limit_bytes=1048576, deny_permissions={'camera'}}""")
  let effective = resolveSettings(defaults, personal, r.settings, policy)
  if effective.effective[javascript].enabled or effective.requested[renderer].text != "auto" or
      effective.effective[allowHttp].enabled: return false
  let grants = parseDefaults("return {permissions={notifications='allow',camera='ask'}}")
  let restricted = resolveSettings(defaults, grants, r.settings, policy)
  var cameraSeen = false
  var notificationsSeen = false
  for request in restricted.effective[permissions].grants:
    if request.feature == camera: cameraSeen = request.decision == deny
    if request.feature == notifications: notificationsSeen = request.decision == allow
  if not cameraSeen or not notificationsSeen: return false
  let view = preferenceState(defaults, grants, r.settings, policy, true)
  if view["javascript"]["requested"].getBool() or
      view["javascript"]["source"].getStr() != "application" or
      view["permissions"]["policy_effective"]["camera"].getStr() != "deny" or
      view["allow_http"]["runtime_evaluated"].getBool(): return false
  let unavailable = preferenceState(defaults, grants, r.settings, policy, false)
  if unavailable["javascript"]["policy_effective"].kind != JNull: return false
  # Explicitly exercise the typed compiled defaults without a root config
  # or a Lua evaluation of the immutable defaults.
  let fallbackOnly = resolveSettings(initTable[WebSetting, SettingValue](),
    initTable[WebSetting, SettingValue](), initTable[WebSetting, SettingValue](), policy)
  if not fallbackOnly.effective[javascript].enabled or
      fallbackOnly.effective[allowHttp].enabled or
      fallbackOnly.effective[width].number != 1024 or
      fallbackOnly.effective[gpuFallback].text != "reject": return false
  let unauthorized = parseDefaults("return {network_profile='browser'}")
  try:
    admitLocalRequested(r, RootConfiguration(policy: policy, defaults: defaults), unauthorized)
    return false
  except ValueError: discard
  let authorizedRoot = RootConfiguration(available: true, policy: policy, defaults: defaults,
    networkAvailable: true, defaultNetworkProfile: "browser",
    allowedNetworkProfiles: @["browser", "tcp_only"])
  admitLocalRequested(r, authorizedRoot, unauthorized)
  let forbiddenNet = parseDefaults("return {network_profile='browser_lan'}")
  try:
    admitLocalRequested(r, authorizedRoot, forbiddenNet)
    return false
  except ValueError: discard
  let first = parseRecord("""return {id='mail',name='Mail',url='https://example.com/',
    profile='persistent',settings={origin_permissions={
      ['https://b.example.com']={camera='ask'},['https://a.example.com']={camera='deny'}}}}""", "mail")
  let second = parseRecord("""return {id='mail',name='Mail',url='https://example.com/',
    profile='persistent',settings={origin_permissions={
      ['https://a.example.com']={camera='deny'},['https://b.example.com']={camera='ask'}}}}""", "mail")
  if serializeRecord(first) != serializeRecord(second): return false
  let insecureOrigin = parseRecord("""return {id='mail',name='Mail',url='https://example.com/',
    profile='persistent',settings={origin_permissions={
      ['http://example.com']={camera='deny'}}}}""", "mail")
  try:
    admitRequested(insecureOrigin, defaults, personal, policy)
    return false
  except ValueError: discard
  if revision("fixture", "a", "bc") == revision("fixture", "ab", "c"): return false
  if revision("fixture", "", "").len != 64: return false
  let fakePng = "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" & repeat('\0', 70000)
  if revisionBytes("labwc-webapp-icon", "mail", fakePng).len != 64: return false
  if revisionBytes("labwc-webapp-icon", "mail", "").len != 64: return false
  try:
    discard decodeLiteral("return {['a']='x',['a']='y'}")
    return false
  except ValueError: discard
  true
