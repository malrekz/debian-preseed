#!/bin/sh
# shellcheck disable=SC2154
# Sourced installer module; edit this file directly.

devops_import_aptly_signing_key() (
  signing_key_name=${DEVOPS_APTLY_SIGNING_KEY_FILE_NAME:-aptly-jcramer.xyz-gpg.asc}
  signing_maximum_bytes=1048576
  signing_copy_block_bytes=4096
  signing_source_key=
  staged_host_key=

  devops_cleanup_aptly_signing_key() {
    cleanup_status=$1
    trap - EXIT HUP INT TERM

    if [ -n "$staged_host_key" ]; then
      if ! rm -f -- "$staged_host_key"; then
        printf 'fatal: unable to remove the transient Aptly signing-key copy\n' >&2
        [ "$cleanup_status" -ne 0 ] || cleanup_status=1
      fi
    fi

    exit "$cleanup_status"
  }

  trap 'devops_cleanup_aptly_signing_key "$?"' EXIT
  trap 'devops_cleanup_aptly_signing_key 129' HUP
  trap 'devops_cleanup_aptly_signing_key 130' INT
  trap 'devops_cleanup_aptly_signing_key 143' TERM

  for required_command in chown cmp dd mktemp readlink tr wc; do
    command -v "$required_command" >__INSTALLER_PATH_DIR_DEV__/null 2>&1 ||
      devops_fatal "required Aptly signing-key import command is unavailable: $required_command"
  done

  signing_source_key=$(installer_secret_asset_path aptly-jcramer.xyz-gpg.asc) ||
    devops_fatal "Aptly signing key is absent from staged USB secrets (${USB_ARTIFACT_SECRETS_PATH:-unset}/${signing_key_name})"
  [ -f "$signing_source_key" ] &&
    [ ! -L "$signing_source_key" ] &&
    [ -r "$signing_source_key" ] ||
    devops_fatal "staged Aptly signing-key source must be a readable regular non-symlink file: $signing_source_key"

  umask 077
  staged_host_key=$(mktemp "${target_root}${APTLY_ROOT_DIR}/.aptly-signing-key.XXXXXX") ||
    devops_fatal "unable to allocate the transient Aptly signing-key copy"
  staged_key_name=${staged_host_key##*/}
  case "$staged_key_name" in
    .aptly-signing-key.*) ;;
    *) devops_fatal "transient Aptly signing-key name is invalid" ;;
  esac
  staged_target_key="${APTLY_ROOT_DIR}/${staged_key_name}"
  signing_copy_block_count=$((
    signing_maximum_bytes / signing_copy_block_bytes + 1
  ))
  if ! dd \
    if="$signing_source_key" \
    of="$staged_host_key" \
    bs="$signing_copy_block_bytes" \
    count="$signing_copy_block_count" \
    2>__INSTALLER_PATH_DIR_DEV__/null
  then
    devops_fatal "unable to copy the bounded Aptly signing key from its selected source"
  fi
  staged_key_bytes_raw=$(wc -c <"$staged_host_key") ||
    devops_fatal "unable to count the transient Aptly signing-key bytes"
  staged_key_bytes=$(printf '%s' "$staged_key_bytes_raw" | tr -d '[:space:]') ||
    devops_fatal "unable to normalize the transient Aptly signing-key size"
  case "$staged_key_bytes" in
    ''|*[!0123456789]*)
      devops_fatal "transient Aptly signing-key size is invalid"
      ;;
  esac
  [ "$staged_key_bytes" -gt 0 ] &&
    [ "$staged_key_bytes" -le "$signing_maximum_bytes" ] ||
    devops_fatal "Aptly signing-key source must be between 1 and ${signing_maximum_bytes} bytes"
  IFS= read -r signing_source_header <"$staged_host_key" ||
    devops_fatal "unable to read the Aptly signing-key armor header"
  [ "$signing_source_header" = '-----BEGIN PGP PRIVATE KEY BLOCK-----' ] ||
    devops_fatal "Aptly signing-key source is not an armored OpenPGP private key"
  chmod 0600 "$staged_host_key"
  chown "$account_ids" "$staged_host_key"
  cmp "$signing_source_key" "$staged_host_key" >__INSTALLER_PATH_DIR_DEV__/null 2>&1 ||
    devops_fatal "transient Aptly signing-key copy does not match its source"

  # BEGIN: managed Aptly signing-key target import
  # shellcheck disable=SC2016
  devops_run_as_account "inspect and import the managed Aptly signing key" __INSTALLER_PATH_DIR_BIN__/sh -eu -c '
staged_key=$1
account_home=$2
aptly_root=$3
expected_fingerprint=$4
maximum_bytes=$5
gnupg_home="${account_home}/.gnupg"

aptly_signing_key_fatal() {
  printf "fatal: %s\n" "$*" >&2
  exit 1
}

aptly_primary_secret_summary() {
  LC_ALL=C __INSTALLER_PATH_DIR_USR_BIN__/awk -F: "
    \$1 == \"pub\" || \$1 == \"sec\" {
      primary_count++
      primary_type = \$1
      expect_fingerprint = 1
      next
    }
    expect_fingerprint && \$1 == \"fpr\" {
      printf \"%d:%s:%s\\n\", primary_count, primary_type, toupper(\$10)
      expect_fingerprint = 0
    }
    END {
      if (expect_fingerprint) {
        printf \"%d:%s:\\n\", primary_count, primary_type
      }
    }
  "
}

aptly_signing_capability_count() {
  LC_ALL=C __INSTALLER_PATH_DIR_USR_BIN__/awk -F: "
    (\$1 == \"sec\" || \$1 == \"ssb\") &&
    index(\$12, \"s\") != 0 {
      signing_capability_count++
    }
    END {
      print signing_capability_count + 0
    }
  "
}

aptly_available_signing_material_count() {
  LC_ALL=C __INSTALLER_PATH_DIR_USR_BIN__/awk -F: "
    (\$1 == \"sec\" || \$1 == \"ssb\") &&
    index(\$12, \"s\") != 0 &&
    \$15 == \"+\" {
      available_signing_material_count++
    }
    END {
      print available_signing_material_count + 0
    }
  "
}

for required_command in \
  __INSTALLER_PATH_DIR_USR_BIN__/awk \
  __INSTALLER_PATH_DIR_USR_BIN__/gpg \
  __INSTALLER_PATH_DIR_USR_BIN__/id \
  __INSTALLER_PATH_DIR_USR_BIN__/install \
  __INSTALLER_PATH_DIR_USR_BIN__/readlink \
  __INSTALLER_PATH_DIR_USR_BIN__/find
do
  [ -x "$required_command" ] ||
    aptly_signing_key_fatal "required target command is unavailable: $required_command"
done

case "$maximum_bytes" in
  ""|*[!0123456789]*)
    aptly_signing_key_fatal "Aptly signing-key maximum size is invalid"
    ;;
esac
[ "$maximum_bytes" -gt 0 ] ||
  aptly_signing_key_fatal "Aptly signing-key maximum size must be positive"
case "${#expected_fingerprint}" in
  40|64) ;;
  *) aptly_signing_key_fatal "Aptly signing-key fingerprint length is invalid" ;;
esac
case "$expected_fingerprint" in
  *[!0123456789ABCDEF]*)
    aptly_signing_key_fatal "Aptly signing-key fingerprint is not uppercase hexadecimal"
    ;;
esac

account_uid=$(__INSTALLER_PATH_DIR_USR_BIN__/id -u)
account_gid=$(__INSTALLER_PATH_DIR_USR_BIN__/id -g)
[ -d "$account_home" ] && [ ! -L "$account_home" ] ||
  aptly_signing_key_fatal "account home is missing or is a symlink"
[ "$(__INSTALLER_PATH_DIR_USR_BIN__/find -P "$account_home" -maxdepth 0 -printf "%U:%G")" = "${account_uid}:${account_gid}" ] ||
  aptly_signing_key_fatal "account home is not owned by the target account"
[ -d "$aptly_root" ] && [ ! -L "$aptly_root" ] ||
  aptly_signing_key_fatal "Aptly state root is missing or is a symlink"
[ "$(__INSTALLER_PATH_DIR_USR_BIN__/find -P "$aptly_root" -maxdepth 0 -printf "%U:%G:%m")" = "${account_uid}:${account_gid}:700" ] ||
  aptly_signing_key_fatal "Aptly state root is not a private account directory"

[ -f "$staged_key" ] && [ ! -L "$staged_key" ] && [ -r "$staged_key" ] ||
  aptly_signing_key_fatal "transient Aptly signing key is not a readable regular file"
aptly_root_real=$(__INSTALLER_PATH_DIR_USR_BIN__/readlink -f -- "$aptly_root") ||
  aptly_signing_key_fatal "unable to resolve the Aptly state root"
staged_key_real=$(__INSTALLER_PATH_DIR_USR_BIN__/readlink -f -- "$staged_key") ||
  aptly_signing_key_fatal "unable to resolve the transient Aptly signing key"
case "$staged_key_real" in
  "${aptly_root_real}"/.aptly-signing-key.*) ;;
  *) aptly_signing_key_fatal "transient Aptly signing key escaped its state root" ;;
esac
[ "$(__INSTALLER_PATH_DIR_USR_BIN__/find -P "$staged_key" -maxdepth 0 -printf "%U:%G:%m")" = "${account_uid}:${account_gid}:600" ] ||
  aptly_signing_key_fatal "transient Aptly signing key is not account-owned mode 0600"
staged_key_bytes=$(__INSTALLER_PATH_DIR_USR_BIN__/find -P "$staged_key" -maxdepth 0 -printf "%s") ||
  aptly_signing_key_fatal "unable to determine the transient Aptly signing-key size"
case "$staged_key_bytes" in
  ""|*[!0123456789]*)
    aptly_signing_key_fatal "transient Aptly signing-key size is invalid"
    ;;
esac
[ "$staged_key_bytes" -gt 0 ] && [ "$staged_key_bytes" -le "$maximum_bytes" ] ||
  aptly_signing_key_fatal "transient Aptly signing-key size is outside the managed bound"

[ ! -L "$gnupg_home" ] ||
  aptly_signing_key_fatal "target GnuPG home must not be a symlink"
if [ ! -e "$gnupg_home" ]; then
  __INSTALLER_PATH_DIR_USR_BIN__/install -d -m 0700 -- "$gnupg_home"
fi
[ -d "$gnupg_home" ] && [ ! -L "$gnupg_home" ] ||
  aptly_signing_key_fatal "target GnuPG home is not a directory"
[ "$(__INSTALLER_PATH_DIR_USR_BIN__/find -P "$gnupg_home" -maxdepth 0 -printf "%U:%G:%m")" = "${account_uid}:${account_gid}:700" ] ||
  aptly_signing_key_fatal "target GnuPG home is not account-owned mode 0700"

key_listing=$(
  __INSTALLER_PATH_DIR_USR_BIN__/gpg \
    --batch \
    --no-options \
    --quiet \
    --homedir "$gnupg_home" \
    --fixed-list-mode \
    --with-colons \
    --import-options show-only \
    --import "$staged_key"
)
key_summary=$(printf "%s\n" "$key_listing" | aptly_primary_secret_summary)
expected_summary="1:sec:${expected_fingerprint}"
[ "$key_summary" = "$expected_summary" ] ||
  aptly_signing_key_fatal "source must contain exactly one matching primary OpenPGP secret key"
key_signing_capability_count=$(
  printf "%s\n" "$key_listing" | aptly_signing_capability_count
)
[ "$key_signing_capability_count" -gt 0 ] ||
  aptly_signing_key_fatal "source does not contain signing-capable secret-key material"

__INSTALLER_PATH_DIR_USR_BIN__/gpg \
  --batch \
  --no-options \
  --quiet \
  --homedir "$gnupg_home" \
  --import "$staged_key" >__INSTALLER_PATH_DIR_DEV__/null

imported_listing=$(
  __INSTALLER_PATH_DIR_USR_BIN__/gpg \
    --batch \
    --no-options \
    --quiet \
    --homedir "$gnupg_home" \
    --fixed-list-mode \
    --with-secret \
    --with-colons \
    --list-secret-keys "$expected_fingerprint"
)
imported_summary=$(printf "%s\n" "$imported_listing" | aptly_primary_secret_summary)
[ "$imported_summary" = "$expected_summary" ] ||
  aptly_signing_key_fatal "matching Aptly secret key is unavailable after import"
imported_signing_material_count=$(
  printf "%s\n" "$imported_listing" | aptly_available_signing_material_count
)
[ "$imported_signing_material_count" -gt 0 ] ||
  aptly_signing_key_fatal "matching Aptly key has no local signing-capable secret material after import"
' sh \
    "$staged_target_key" \
    "$ACCOUNT_HOME" \
    "$APTLY_ROOT_DIR" \
    "$DEVOPS_APTLY_REPOSITORY_KEY_FINGERPRINT" \
    "$signing_maximum_bytes"
  # END: managed Aptly signing-key target import

  if ! rm -f -- "$staged_host_key"; then
    devops_fatal "unable to remove the transient Aptly signing-key copy after import"
  fi
  [ ! -e "$staged_host_key" ] && [ ! -L "$staged_host_key" ] ||
    devops_fatal "transient Aptly signing-key copy remains after import"
  staged_host_key=
)
