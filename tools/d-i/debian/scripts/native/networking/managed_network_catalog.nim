## Shared literal evaluator and fixed native owner paths. Neither the
## schema-2 generation nor the transaction store needs the legacy policy model.
## The evaluator is compiled exactly once in every importing executable.
{.compile: "managed_network_eval.c".}

const
  policyRoot* = "__INSTALLER_PATH_DIR_ETC__/labwc/managed-network"
  policyAnchor* = "__INSTALLER_PATH_DIR_USR__"
  desktopPolicyRoot* = "__INSTALLER_PATH_DIR_ETC__/labwc/managed-apps"
  desktopOverlayRoot* = "__INSTALLER_PATH_DIR_ETC__/labwc/managed-apps/applications.d"
  runtimeRoot* = "__INSTALLER_PATH_DIR_RUN__/labwc/managed-network"
  dnsTrustPaths* = ["__INSTALLER_PATH_DIR_ETC__/ssl/certs/ca-certificates.crt",
                    "__INSTALLER_PATH_DIR_ETC_STUBBY__/ca/upstream-custom.pem"]
  # Registered lease identities are independent of network profile names.
  # Exact installer lease catalog, including role-disabled identities.
  registeredApplications* = [
    "bitwarden", "chatgpt", "chromium", "code", "codex", "filen", "freerdp",
    "ledger-live", "liferea", "microsoft-edge", "mullvad-browser", "obsidian",
    "podman", "postman", "qbittorrent", "qoredb",
    "spotify", "telegram-desktop", "tor-browser", "tutanota", "vivaldi"
  ]

# This inventory is not an enrollment registry. In particular, ordinary
# direct/offline desktop applications have root-owned overlays but are not
# permitted to request a lease merely by selecting an online profile.
const canonicalDesktopApplications* = [
  "agenda","bitwarden","calix","chatgpt","chromium","code","filen","freerdp",
  "help","keepassxc","ledger-live","liferea","microsoft-edge","mpv",
  "mullvad-browser","obsidian","postman","qbittorrent","qoredb","retroarch",
  "sleek","spotify","telegram-desktop","tor-browser","tutanota","vivaldi"]

proc canonicalDesktopOverlay*(identity:string):string =
  if identity notin canonicalDesktopApplications:return ""
  (if identity=="tutanota":"tuta" else:identity) & ".lua"

proc registeredDesktopLease*(identity:string):bool =
  identity in registeredApplications and canonicalDesktopOverlay(identity).len>0

# Explicit broker sandbox enrollment outside the installer lease catalog.
# Agenda and Calix have an existing named TemporaryProfile owner; MPV also
# has a persistent named sandbox. Their traffic grants remain firewall-owned.
const sandboxOnlyOnlineApplications* = ["agenda","calix","mpv"]

proc registeredSandboxOnlineLease*(identity:string):bool =
  registeredDesktopLease(identity) or identity in sandboxOnlyOnlineApplications

# Service policy selectors do not enroll a service in the desktop ABI.
const canonicalServiceApplications* = ["codex","podman"]

proc canonicalServiceOverlay*(identity:string):string =
  if identity notin canonicalServiceApplications:return ""
  identity & ".lua"

proc registeredServiceLease*(identity:string):bool =
  identity in registeredApplications and canonicalServiceOverlay(identity).len>0

when defined(webappEnabled):
  const
    webappNetworkFamily* = "webapp"
    webappNetworkProjectionPath* = runtimeRoot & "/webapp-profiles.json"

  proc isWebAppNetworkFamily*(identity: string): bool =
    identity == webappNetworkFamily

  proc canonicalWebAppOverlay*(identity: string): string =
    if identity == webappNetworkFamily: "webapp.lua" else: ""
