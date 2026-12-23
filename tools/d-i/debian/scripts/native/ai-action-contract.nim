## Fixed public Copilots action grammar, shared by dispatch and self-test.
const ActionArguments* = [
    ("codex-new-session",0,0),
    ("codex-resume-last",0,0),
    ("codex-resume-picker",0,0),
    ("codex-task",1,1),
    ("codex-set-project",1,1),
    ("codex-set-model",1,1),
    ("codex-set-reasoning",1,1),
    ("codex-clear-recent-projects",0,0),
    ("codex-open-project-terminal",0,0),
    ("codex-open-home-terminal",0,0),
    ("codex-diagnostic",1,1),
    ("llama-ask",1,1),
    ("llama-new-chat",0,0),
    ("llama-resume-last-chat",0,0),
    ("llama-set-active-model",1,1),
    ("llama-set-default-model",1,1),
    ("llama-set-model-alias",2,2),
    ("llama-download-catalog-model",1,1),
    ("llama-download-model",4,4),
    ("llama-open-model-search",1,2),
    ("llama-favorite",1,1),
    ("llama-memory",1,1),
    ("llama-clear-chat-history",0,0),
    ("llama-set-system-prompt",1,1),
    ("llama-set-preset",1,1),
    ("llama-set-runtime",2,2),
    ("llama-performance-preset",1,1),
    ("llama-reset-runtime",0,0),
    ("llama-start-server",0,0),
    ("llama-stop-server",0,0),
    ("llama-prune-partials",0,0),
    ("llama-model-info",2,2),
    ("llama-diagnostic",1,1),
    ("whisper-control",1,1),
    ("whisper-dictation",1,1),
    ("whisper-transcribe-file",1,1),
    ("whisper-transcribe-last",0,0),
    ("whisper-set-active-model",1,1),
    ("whisper-download-catalog-model",1,1),
    ("whisper-download-model",4,4),
    ("whisper-prune-partials",0,0),
    ("whisper-set-language",1,1),
    ("whisper-set-output",1,1),
    ("whisper-set-post-processing",1,1),
    ("whisper-open",1,1),
    ("whisper-audio",1,1),
    ("whisper-diagnostic",1,1)]
const TerminalActions* = ["codex-new-session","codex-resume-last","codex-resume-picker","codex-task","codex-diagnostic","llama-ask","llama-new-chat","llama-resume-last-chat","llama-download-catalog-model","llama-download-model","llama-model-info","llama-diagnostic","whisper-transcribe-file","whisper-transcribe-last","whisper-download-catalog-model","whisper-download-model","whisper-diagnostic"]

proc validAction*(name:string; args:seq[string]):bool =
  for item in ActionArguments:
    if item[0]==name:
      if args.len<item[1] or args.len>item[2]:return false
      for value in args:
        if value.len>16384 or '\0' in value:return false
      return true
