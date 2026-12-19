## Stable public Help interface, independent of GTK and installed paths.
import std/strutils

const
  HelpAppId* = "org.labwc.Help"
  HelpVersion* = "1.0"
  HelpUsage* = "Usage: labwc-help [--topic CATEGORY.TOPIC]"
  MaxTopicBytes* = 100

type
  RequestKind* = enum requestActivate, requestTopic, requestUsage, requestVersion, requestInvalid
  CancelProbe* = proc(): bool {.closure, gcsafe.}
  LaunchRequest* = object
    kind*: RequestKind
    topic*: string

func validComponent*(value: string; maximum = 64): bool =
  if value.len == 0 or value.len > maximum or value[0] notin {'a'..'z'}:
    return false
  for ch in value:
    if ch notin {'a'..'z', '0'..'9', '-'}: return false
  true

func validTopic*(value: string): bool =
  if value.len == 0 or value.len > MaxTopicBytes: return false
  let parts = value.split('.')
  if parts.len notin 2..4: return false
  for part in parts:
    if not validComponent(part, MaxTopicBytes): return false
  true

func parseRequest*(args: openArray[string]): LaunchRequest =
  case args.len
  of 0: result.kind = requestActivate
  of 1:
    case args[0]
    of "--help": result.kind = requestUsage
    of "--version": result.kind = requestVersion
    else: result.kind = requestInvalid
  of 2:
    if args[0] == "--topic" and validTopic(args[1]):
      result = LaunchRequest(kind: requestTopic, topic: args[1])
    else: result.kind = requestInvalid
  else: result.kind = requestInvalid

func validManagedRequest*(mode: string; args: openArray[string]): bool =
  ## Local information switches never reach session submission or payload exec.
  mode in ["auto", "launch", "intel", "nvidia"] and
    parseRequest(args).kind in {requestActivate, requestTopic}
