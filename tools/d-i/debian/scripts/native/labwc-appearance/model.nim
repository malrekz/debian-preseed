## Pure observation/draft reconciliation shared by future GTK and CLI.
## No assumption that the first readable target represents the whole field.
import registry

type
  TargetVariant* = enum baseVariant, internalVariant, externalVariant
  ObservedKind* = enum observedValue, mixedValues, missingRequired,
    absentOptional, invalidValue, unreadable
  TargetObservation* = object
    target*: TargetId
    variant*: TargetVariant
    sourceLineHint*, tokenIndex*: int
    kind*: ObservedKind
    value*: string
  FieldObservation* = object
    kind*: ObservedKind
    value*: string
    targets*: seq[TargetObservation]
  DraftKind* = enum cleanDraft, dirtyDraft, conflictingDraft
  Draft* = object
    baseline*: FieldObservation
    value*: string
    kind*: DraftKind

proc summarize*(targets: seq[TargetObservation]): FieldObservation =
  result.targets = targets
  result.kind = absentOptional
  var found, mixed, missing, invalid, unread: bool
  for target in targets:
    case target.kind
    of observedValue:
      if not found:
        result.value = target.value
        found = true
      elif result.value != target.value:
        mixed = true
    of mixedValues: mixed = true
    of missingRequired: missing = true
    of invalidValue: invalid = true
    of unreadable: unread = true
    of absentOptional: discard
  # Keep per-target evidence even when a higher-priority diagnostic masks
  # another condition. Never label partial success as an ordinary value.
  if missing: result.kind = missingRequired
  elif unread: result.kind = unreadable
  elif invalid: result.kind = invalidValue
  elif mixed: result.kind = mixedValues
  elif found: result.kind = observedValue
  if result.kind != observedValue:
    result.value = ""

proc clean*(observation: FieldObservation): Draft =
  Draft(baseline: observation, value: observation.value, kind: cleanDraft)

proc edit*(draft: var Draft; value: string) =
  draft.value = value
  # A conflicting draft must be resolved explicitly against its new base.
  if draft.kind == conflictingDraft: return
  if draft.baseline.kind == observedValue and value == draft.baseline.value:
    draft.kind = cleanDraft
  else:
    draft.kind = dirtyDraft

proc rebase*(draft: var Draft; observation: FieldObservation) =
  if draft.kind == cleanDraft:
    draft = clean(observation)
  elif observation.kind == observedValue and observation.value == draft.value:
    draft = clean(observation)
  elif observation == draft.baseline:
    discard # Preserve all unrelated/hidden edits and existing conflict state.
  else:
    draft.baseline = observation
    draft.kind = conflictingDraft

proc resolve*(draft: var Draft; keepEdit: bool) =
  if draft.kind != conflictingDraft: return
  if keepEdit:
    draft.kind = dirtyDraft
  else:
    draft = clean(draft.baseline)
