# Authored native menu contract: fixed argv, labels, category order and theme placeholders.
# Target publication renders this source once; no runtime interpreter or generated Python input.
const defaultMenuIcon = "__THEME_FUZZEL_MENU_DEFAULT_ICON_NAME__"
const displayCategories = ["Development", "Internet", "Office & Productivity", "Graphics", "Multimedia", "Games", "Education", "Utilities", "System", "Settings", "Other"]
const topLabels = ["Search Applications", "Development", "Internet", "Office & Productivity", "Graphics", "Multimedia", "Games", "Education", "Utilities", "System", "Settings", "Other", "Terminal", "Files", "Computer Management", "Desktop Settings", "Help", "Lock", "Logout", "Power"]
const settingsLabels = ["Display", "Audio", "Appearance", "Wallpaper", "Labwc Tweaks", "Qt6 Settings", "Refresh Outputs", "Restart Dock"]
proc menuIcon(label: string): string =
  case label
  of "Search Applications": "__THEME_FUZZEL_MENU_ACTION_SEARCH_APPLICATIONS_ICON_NAME__"
  of "Development": "__THEME_FUZZEL_MENU_CATEGORY_DEVELOPMENT_ICON_NAME__"
  of "Internet": "__THEME_FUZZEL_MENU_CATEGORY_INTERNET_ICON_NAME__"
  of "Office & Productivity": "__THEME_FUZZEL_MENU_CATEGORY_OFFICE_PRODUCTIVITY_ICON_NAME__"
  of "Graphics": "__THEME_FUZZEL_MENU_CATEGORY_GRAPHICS_ICON_NAME__"
  of "Multimedia": "__THEME_FUZZEL_MENU_CATEGORY_MULTIMEDIA_ICON_NAME__"
  of "Games": "__THEME_FUZZEL_MENU_CATEGORY_GAMES_ICON_NAME__"
  of "Education": "__THEME_FUZZEL_MENU_CATEGORY_EDUCATION_ICON_NAME__"
  of "Utilities": "__THEME_FUZZEL_MENU_CATEGORY_UTILITIES_ICON_NAME__"
  of "System": "__THEME_FUZZEL_MENU_CATEGORY_SYSTEM_ICON_NAME__"
  of "Settings": "__THEME_FUZZEL_MENU_CATEGORY_SETTINGS_ICON_NAME__"
  of "Other": "__THEME_FUZZEL_MENU_CATEGORY_OTHER_ICON_NAME__"
  of "Terminal": "__THEME_FUZZEL_MENU_ACTION_TERMINAL_ICON_NAME__"
  of "Computer Management": "__THEME_FUZZEL_MENU_ACTION_COMPUTER_MANAGEMENT_ICON_NAME__"
  of "Files": "__THEME_FUZZEL_MENU_ACTION_FILES_ICON_NAME__"
  of "Desktop Settings": "__THEME_FUZZEL_MENU_ACTION_DESKTOP_SETTINGS_ICON_NAME__"
  of "Help": "__THEME_FUZZEL_MENU_ACTION_HELP_ICON_NAME__"
  of "Lock": "__THEME_FUZZEL_MENU_ACTION_LOCK_ICON_NAME__"
  of "Logout": "__THEME_FUZZEL_MENU_ACTION_LOGOUT_ICON_NAME__"
  of "Power": "__THEME_FUZZEL_MENU_ACTION_POWER_ICON_NAME__"
  of "Display": "__THEME_FUZZEL_MENU_ACTION_DISPLAY_ICON_NAME__"
  of "Audio": "__THEME_FUZZEL_MENU_ACTION_AUDIO_ICON_NAME__"
  of "Appearance": "__THEME_FUZZEL_MENU_ACTION_APPEARANCE_ICON_NAME__"
  of "Wallpaper": "__THEME_FUZZEL_MENU_ACTION_WALLPAPER_ICON_NAME__"
  of "Labwc Tweaks": "__THEME_FUZZEL_MENU_ACTION_LABWC_TWEAKS_ICON_NAME__"
  of "Qt6 Settings": "__THEME_FUZZEL_MENU_ACTION_QT6_SETTINGS_ICON_NAME__"
  of "Refresh Outputs": "__THEME_FUZZEL_MENU_ACTION_REFRESH_OUTPUTS_ICON_NAME__"
  of "Restart Dock": "__THEME_FUZZEL_MENU_ACTION_RESTART_DOCK_ICON_NAME__"
  of "Back": "__THEME_FUZZEL_MENU_ACTION_BACK_ICON_NAME__"
  else: defaultMenuIcon
proc debugPrompt(mode: string): string =
  case mode
  of "gtk": "GTK Inspector and GTK/GDK logs"
  of "qt": "Qt/QPA/QtQuick logs"
  of "electron": "Electron/Chromium and Ozone logs"
  of "wayland-graphics": "Wayland/OpenGL/Mesa/Vulkan diagnostics"
  of "full": "Full application diagnostic bundle"
  else: ""
proc compatExecutable(value: string): bool =
  false
proc fixedMenuAction(label: string, settings: bool): seq[string] =
  if settings:
    case label
    of "Display": @["__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-app", "--internal-generic", "wayland", "auto", "--", "__INSTALLER_PATH_DIR_USR__/bin/wdisplays"]
    of "Audio": @["__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-app", "--internal-generic", "wayland", "auto", "--", "__INSTALLER_PATH_DIR_USR__/bin/pavucontrol"]
    of "Appearance": @["__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-app", "--internal-generic", "wayland", "auto", "--", "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-desktop-appearance", "--gtk"]
    of "Wallpaper": @["__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-app", "--internal-generic", "wayland", "auto", "--", "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/waypaper"]
    of "Labwc Tweaks": @["__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-app", "--internal-generic", "wayland", "auto", "--", "__INSTALLER_PATH_DIR_USR__/bin/labwc-tweaks"]
    of "Qt6 Settings": @["__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-app", "--internal-generic", "wayland", "auto", "--", "__INSTALLER_PATH_DIR_USR__/bin/qt6ct"]
    of "Refresh Outputs": @["__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-output-watch", "--refresh"]
    of "Restart Dock": @["__INSTALLER_PATH_DIR_USR__/bin/systemctl", "--user", "--no-block", "restart", "crystal-dock.service"]
    else: @[]
  else:
    case label
    of "Terminal": @["__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-terminal"]
    of "Computer Management": @["__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-computer-management"]
    of "Files": @["__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-app", "--internal-generic", "wayland", "auto", "--", "__INSTALLER_PATH_DIR_USR__/bin/thunar"]
    of "Help": @["__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-help", "--topic", "desktop.fuzzel"]
    of "Lock": @["__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-power-settings", "lock"]
    of "Logout": @["__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-power-settings", "logout"]
    of "Power": @["__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-power-menu"]
    else: @[]
proc catalogCategory(id, categories: string): string =
  case id
  of "qoredb.desktop": return "Development"
  of "QoreDB.desktop": return "Development"
  of "com.qoredb.qoredb.desktop": return "Development"
  of "io.github.Qalculate.qalculate-qt.desktop": return "Office & Productivity"
  of "qalculate-qt.desktop": return "Office & Productivity"
  of "qalculate-gtk.desktop": return "Office & Productivity"
  of "retroarch.desktop": return "Games"
  of "org.libretro.RetroArch.desktop": return "Games"
  of "com.libretro.RetroArch.desktop": return "Games"
  else: discard
  let tokens = categories.split(';')
  for token in ["Settings", "DesktopSettings", "HardwareSettings", "Printing"]:
    if token in tokens: return "Settings"
  for token in ["IDE", "Building", "Debugger", "RevisionControl", "Database", "Profiling", "WebDevelopment"]:
    if token in tokens: return "Development"
  for token in ["WebBrowser", "InstantMessaging", "Chat", "IRCClient", "FileTransfer", "RemoteAccess", "P2P"]:
    if token in tokens: return "Internet"
  for token in ["Calendar", "ContactManagement", "Email", "ProjectManagement", "Finance", "Spreadsheet", "WordProcessor", "Presentation"]:
    if token in tokens: return "Office & Productivity"
  for token in ["2DGraphics", "3DGraphics", "Photography", "Scanning", "VectorGraphics", "RasterGraphics"]:
    if token in tokens: return "Graphics"
  for token in ["Audio", "Video", "Player", "Recorder", "AudioVideoEditing", "Music"]:
    if token in tokens: return "Multimedia"
  for token in ["Math", "Languages", "ArtificialIntelligence"]:
    if token in tokens: return "Education"
  for token in ["TerminalEmulator", "Monitor", "Security", "PackageManager", "Emulator"]:
    if token in tokens: return "System"
  for token in ["TextEditor", "Calculator", "Archiving", "FileTools", "Compression", "FileManager"]:
    if token in tokens: return "Utilities"
  for token in ["Development"]:
    if token in tokens: return "Development"
  for token in ["Network"]:
    if token in tokens: return "Internet"
  for token in ["Office"]:
    if token in tokens: return "Office & Productivity"
  for token in ["Graphics"]:
    if token in tokens: return "Graphics"
  for token in ["AudioVideo"]:
    if token in tokens: return "Multimedia"
  for token in ["Game"]:
    if token in tokens: return "Games"
  for token in ["Education", "Science"]:
    if token in tokens: return "Education"
  for token in ["System"]:
    if token in tokens: return "System"
  for token in ["Utility"]:
    if token in tokens: return "Utilities"
  "Other"
