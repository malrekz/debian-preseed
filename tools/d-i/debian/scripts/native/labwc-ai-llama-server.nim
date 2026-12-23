## Native service entrypoint: read-only settings snapshot and direct exec.
## The existing runtime launcher and native coordinator retain model lifetime.
import std/[os,tables]
import ai_gguf,ai_runtime_config,ai_copilot_state,native_process,native_session_account

const Launcher="__INSTALLER_PATH_DIR_DATA__/llama/lib/llama"

proc main():int =
  let args=commandLineParams()
  if args == @["--installer-self-test"]:return (if settingsSelfTest():0 else:1)
  if args.len!=0:return 64
  let account=discoverDesktopAccount()
  if getEnv("LABWC_SESSION_OWNER")!="desktop" or getEnv("XDG_SESSION_TYPE")!="wayland":
    reject("invalid desktop session")
  account.assertSessionOpen()
  let config=loadConfig(LlamaConfig,LlamaKeys)
  let settings=settingsSnapshot(account)
  let model=selectedModel(settings,"llama",config["LLAMA_MODEL"])
  validateManagedGguf(model)
  let environment= @["HOME=" & account.home,"USER=" & account.name,"LOGNAME=" & account.name,
    "LANG=C.UTF-8","LC_ALL=C.UTF-8","XDG_RUNTIME_DIR=" & account.runtime,
    "LABWC_SESSION_OWNER=desktop","XDG_SESSION_TYPE=wayland","PATH=" & applicationPath]
  execExplicit(@[Launcher,"server"],environment & llamaOverrides(settings,model))

try:quit(main())
except CatchableError:
  stderr.writeLine("labwc-ai-llama-server: configuration or session admission rejected")
  quit(1)
