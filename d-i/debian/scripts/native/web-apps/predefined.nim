## Curated predefined HTTPS web applications seeded for first-open desktop use.
## Every entry uses strict HTTPS, bounded explicit origins, and passes the same
## local registry and policy admission rules as user-created registrations.
import std/tables
import identity, preferences, registry

type
  PredefinedWebApp* = object
    id*, name*, url*, comment*: string
    categories*, origins*, authOrigins*: seq[string]

proc predefinedWebApps*(): seq[PredefinedWebApp] =
  @[
    PredefinedWebApp(
      id: "gemini-business",
      name: "Gemini Business",
      url: "https://business.gemini.google/",
      comment: "Google Gemini for Business AI workspace",
      categories: @["Network", "Office"],
      origins: @[
        "https://business.gemini.google",
        "https://gemini.google.com",
        "https://gemini.enterprise.google.com",
      ],
      authOrigins: @[
        "https://accounts.google.com",
        "https://accounts.youtube.com",
      ],
    ),
    PredefinedWebApp(
      id: "gemini-personal",
      name: "Gemini Personal",
      url: "https://gemini.google.com/",
      comment: "Google Gemini personal AI assistant",
      categories: @["Network", "Utility"],
      origins: @[
        "https://gemini.google.com",
        "https://g.co",
      ],
      authOrigins: @[
        "https://accounts.google.com",
        "https://accounts.youtube.com",
      ],
    ),
    PredefinedWebApp(
      id: "antigravity",
      name: "Antigravity",
      url: "https://antigravity.google/",
      comment: "Google Antigravity agentic development platform",
      categories: @["Development", "Network"],
      origins: @[
        "https://antigravity.google",
      ],
      authOrigins: @[
        "https://accounts.google.com",
      ],
    ),
    PredefinedWebApp(
      id: "google-cloud",
      name: "Google Cloud",
      url: "https://console.cloud.google.com/",
      comment: "Google Cloud Console",
      categories: @["Development", "Network"],
      origins: @[
        "https://console.cloud.google.com",
        "https://cloud.google.com",
        "https://shell.cloud.google.com",
      ],
      authOrigins: @[
        "https://accounts.google.com",
      ],
    ),
    PredefinedWebApp(
      id: "google-workspace",
      name: "Google Workspace",
      url: "https://workspace.google.com/",
      comment: "Google Workspace Drive, Docs, Sheets, Slides and Meet",
      categories: @["Office", "Network"],
      origins: @[
        "https://workspace.google.com",
        "https://drive.google.com",
        "https://docs.google.com",
        "https://sheets.google.com",
        "https://slides.google.com",
        "https://calendar.google.com",
        "https://meet.google.com",
        "https://admin.google.com",
      ],
      authOrigins: @[
        "https://accounts.google.com",
      ],
    ),
    PredefinedWebApp(
      id: "google-gmail",
      name: "Google Gmail",
      url: "https://mail.google.com/",
      comment: "Google Gmail webmail",
      categories: @["Network", "Office"],
      origins: @[
        "https://mail.google.com",
        "https://contacts.google.com",
      ],
      authOrigins: @[
        "https://accounts.google.com",
      ],
    ),
    PredefinedWebApp(
      id: "chatgpt",
      name: "ChatGPT",
      url: "https://chatgpt.com/",
      comment: "OpenAI ChatGPT web application",
      categories: @["Network", "Utility"],
      origins: @[
        "https://chatgpt.com",
        "https://chat.openai.com",
      ],
      authOrigins: @[
        "https://auth.openai.com",
        "https://auth0.openai.com",
        "https://accounts.google.com",
        "https://login.microsoftonline.com",
      ],
    ),
    PredefinedWebApp(
      id: "claude",
      name: "Claude",
      url: "https://claude.ai/",
      comment: "Anthropic Claude AI assistant",
      categories: @["Network", "Utility"],
      origins: @[
        "https://claude.ai",
      ],
      authOrigins: @[
        "https://accounts.google.com",
      ],
    ),
    PredefinedWebApp(
      id: "gitlab",
      name: "GitLab",
      url: "https://gitlab.com/",
      comment: "GitLab DevSecOps platform",
      categories: @["Development", "Network"],
      origins: @[
        "https://gitlab.com",
      ],
      authOrigins: @[
        "https://accounts.google.com",
        "https://github.com",
      ],
    ),
    PredefinedWebApp(
      id: "github",
      name: "GitHub",
      url: "https://github.com/",
      comment: "GitHub code hosting and collaboration",
      categories: @["Development", "Network"],
      origins: @[
        "https://github.com",
        "https://gist.github.com",
      ],
      authOrigins: @[
        "https://github.com",
      ],
    ),
    PredefinedWebApp(
      id: "linkedin",
      name: "LinkedIn",
      url: "https://www.linkedin.com/",
      comment: "LinkedIn professional network",
      categories: @["Network", "Office"],
      origins: @[
        "https://www.linkedin.com",
        "https://linkedin.com",
      ],
      authOrigins: @[
        "https://www.linkedin.com",
        "https://accounts.google.com",
      ],
    ),
    PredefinedWebApp(
      id: "proton-mail",
      name: "Proton Mail",
      url: "https://mail.proton.me/",
      comment: "Proton encrypted email",
      categories: @["Network", "Office"],
      origins: @[
        "https://mail.proton.me",
        "https://account.proton.me",
      ],
      authOrigins: @[
        "https://account.proton.me",
      ],
    ),
    PredefinedWebApp(
      id: "youtube",
      name: "YouTube",
      url: "https://www.youtube.com/",
      comment: "YouTube video platform",
      categories: @["AudioVideo", "Network"],
      origins: @[
        "https://www.youtube.com",
        "https://m.youtube.com",
      ],
      authOrigins: @[
        "https://accounts.google.com",
        "https://accounts.youtube.com",
      ],
    ),
    PredefinedWebApp(
      id: "reddit",
      name: "Reddit",
      url: "https://www.reddit.com/",
      comment: "Reddit communities",
      categories: @["Network"],
      origins: @[
        "https://www.reddit.com",
        "https://old.reddit.com",
      ],
      authOrigins: @[
        "https://www.reddit.com",
        "https://accounts.google.com",
      ],
    ),
    PredefinedWebApp(
      id: "wikipedia",
      name: "Wikipedia",
      url: "https://www.wikipedia.org/",
      comment: "Wikipedia free encyclopedia",
      categories: @["Education", "Network"],
      origins: @[
        "https://www.wikipedia.org",
        "https://en.wikipedia.org",
      ],
      authOrigins: @[
        "https://auth.wikimedia.org",
      ],
    ),
  ]

proc buildPredefinedRecord*(spec: PredefinedWebApp): WebRecord =
  discard applicationId(spec.id)
  let parsedUrl = webUrl(spec.url)
  if parsedUrl.insecure:
    raise newException(ValueError, "predefined web app must use https")
  result = WebRecord(
    id: spec.id,
    name: displayText(spec.name, true),
    comment: displayText(spec.comment),
    url: parsedUrl,
    profile: persistent,
    categories: @[],
    settings: initTable[WebSetting, SettingValue](),
  )
  for cat in spec.categories:
    let cleanCat = categoryValue(cat)
    if cleanCat notin result.categories:
      result.categories.add(cleanCat)
  result.settings[navigationScope] = SettingValue(kind: choiceValue, text: "origins")
  result.settings[popups] = SettingValue(kind: choiceValue, text: "restricted")
  var allowedOrigins: seq[string] = @[parsedUrl.origin]
  for raw in spec.origins:
    let orig = exactOrigin(raw)
    if orig notin allowedOrigins:
      allowedOrigins.add(orig)
  result.settings[origins] = SettingValue(kind: originsValue, values: allowedOrigins)
  if spec.authOrigins.len > 0:
    var authList: seq[string]
    for raw in spec.authOrigins:
      let orig = exactOrigin(raw)
      if orig notin authList:
        authList.add(orig)
    result.settings[authOrigins] = SettingValue(kind: originsValue, values: authList)

proc seedPredefined*(r: Registry): tuple[added, skipped: int] =
  ## Idempotently register missing predefined web apps without overwriting
  ## existing user registrations or conflicting with retained profile tombstones.
  for spec in predefinedWebApps():
    if r.hasRegistration(spec.id) or r.hasRetainedProfile(spec.id):
      inc result.skipped
      continue
    r.save(buildPredefinedRecord(spec))
    inc result.added
  r.markPredefinedSeeded()

proc predefinedSelfTest*(): bool =
  let specs = predefinedWebApps()
  if specs.len < 10: return false
  let policy = Policy(
    allowHttp: false,
    allowDeveloperExtras: false,
    allowExternalOpen: false,
    allowArbitraryOrigins: false,
    registryLimit: maxRegistrations,
    originLimit: maxOrigins,
    downloadLimit: maxDownloadBytes,
    deniedPermissions: {geolocation, midi, gamepad},
  )
  let empty = initTable[WebSetting, SettingValue]()
  var seen: seq[string]
  for spec in specs:
    if spec.id in seen or not validId(spec.id): return false
    seen.add(spec.id)
    let rec = buildPredefinedRecord(spec)
    if rec.url.insecure or rec.profile != persistent: return false
    let serialized = serializeRecord(rec)
    let parsed = parseRecord(serialized, rec.id)
    if parsed.id != rec.id or parsed.name != rec.name or parsed.url.canonical != rec.url.canonical:
      return false
    let resolved = resolveSettings(empty, empty, parsed.settings, policy)
    if resolved.effective[navigationScope].text != "origins": return false
  true
