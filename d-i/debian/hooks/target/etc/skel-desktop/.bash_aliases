# Interactive aliases for the managed desktop account.

if command -v fdfind >__INSTALLER_PATH_DIR_DEV__/null 2>&1 && ! command -v fd >__INSTALLER_PATH_DIR_DEV__/null 2>&1; then
  alias fd='fdfind'
fi

alias ls='ls --color=auto'
alias ll='ls -lah --color=auto'
alias la='ls -A --color=auto'
alias l='ls -CF --color=auto'
alias grep='grep --color=auto'
alias ip='ip --color=auto'
alias btop='btop --utf-force'
# Local capacity stays available while a hard-mounted NFS server is offline.
# Use __INSTALLER_PATH_DIR_USR__/bin/df explicitly when remote filesystem usage is wanted.
alias df='df --local'

# Inspect all downloaded APT indexes without changing persistent pin policy.
# Only inspection commands bypass preferences; install/upgrade/remove retain
# the normal solver policy. Use "command apt-cache" (etc.) for pinned results.
mcr_apt_inspect() {
  local tool=$1
  shift
  case "$tool:${1:-}" in
    apt-cache:*|apt:policy|apt:depends|apt:rdepends|apt:show|apt:search|apt:list|apt:check|apt-get:check)
      command "$tool" \
        -o Dir::Etc::preferences=__INSTALLER_PATH_DIR_DEV__/null \
        -o Dir::Etc::preferencesparts=__INSTALLER_PATH_DIR_DEV__/null "$@"
      ;;
    *)
      command "$tool" "$@"
      ;;
  esac
}
alias apt-cache='mcr_apt_inspect apt-cache'
alias apt='mcr_apt_inspect apt'
alias apt-get='mcr_apt_inspect apt-get'

# Require explicit approval once per interactive invocation, including -rf/-f.
# Read the controlling terminal, never piped input. No terminal means no action.
# Scripts and explicit "command rm" (or an absolute path) remain unaffected.
mcr_confirm_command() {
  local tool=$1 answer
  shift
  if ! {
    printf 'Run'
    printf ' %q' "$tool" "$@"
    printf ' ? [y/N] '
  } >__INSTALLER_PATH_DIR_DEV__/tty; then
    return 1
  fi
  IFS= read -r answer <__INSTALLER_PATH_DIR_DEV__/tty || return 1
  case "$answer" in
    y|Y|yes|YES|Yes) command "$tool" "$@" ;;
    *) printf '%s\n' 'Cancelled.' >&2; return 1 ;;
  esac
}
alias rm='mcr_confirm_command rm'
alias mv='mcr_confirm_command mv'
alias wipefs='mcr_confirm_command wipefs'
alias rmdir='mcr_confirm_command rmdir'
alias shred='mcr_confirm_command shred'
alias truncate='mcr_confirm_command truncate'
alias dd='mcr_confirm_command dd'
