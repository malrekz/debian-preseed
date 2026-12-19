## Fixed credential admission endpoint; no caller-supplied command or unit.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native credential target".}
import std/[os, posix]
import native_child_process, native_credential_gate

const paths = CredentialPaths(
  manager: "__INSTALLER_PATH_DIR_USR__/bin/systemd-run",
  control: "__INSTALLER_PATH_DIR_USR__/bin/systemctl",
  proof: "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-primary-gpg",
  ownerAnchor: "__INSTALLER_PATH_DIR_USR__",
  runtimeRoot: "__INSTALLER_PATH_DIR_RUN_USER__",
  path: "__INSTALLER_PATH_DIR_USR__/bin:/bin")

try:
  let args = commandLineParams()
  if args == @["--installer-self-test"]: quit(if credentialSelfTest(): 0 else: 1)
  if args.len != 0 or getuid() == 0 or getuid() != geteuid(): quit(1)
  let cancelFd = cancellationFd()
  if cancelFd < 0: quit(2)
  let status = credentialTransaction(paths, uint32(getuid()), cancelFd)
  closeChildFd(cancelFd)
  quit(status)
except CatchableError:
  # No proof material, raw environment, unit identifiers or status bytes.
  quit(2)
