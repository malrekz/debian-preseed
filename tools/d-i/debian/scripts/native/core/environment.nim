## Private byte-exact environment block: NUL-delimited NAME=value records.
## This validates representation only; the upstream planner owns policy.
## Preserve arbitrary non-NUL Unix environment bytes, including newlines.
import std/[sets, strutils]

const
  MaxEnvironmentBytes* = 512 * 1024
  MaxEnvironmentEntries* = 256
  MaxEnvironmentEntryBytes* = 128 * 1024 - 1

proc parseEnvironmentBlock*(data: string): seq[string] =
  if data.len == 0 or data.len > MaxEnvironmentBytes or data[^1] != '\0':
    raise newException(ValueError, "invalid environment block")
  var names = initHashSet[string]()
  var offset = 0
  while offset < data.len:
    let stop = data.find('\0', offset)
    let equal = data.find('=', offset)
    if stop < 0 or equal <= offset or equal >= stop or
        stop-offset > MaxEnvironmentEntryBytes or result.len >= MaxEnvironmentEntries:
      raise newException(ValueError, "invalid environment record")
    let name = data[offset..<equal]
    if name[0] notin {'a'..'z', 'A'..'Z', '_'}:
      raise newException(ValueError, "invalid environment name")
    for ch in name:
      if ch notin {'a'..'z', 'A'..'Z', '0'..'9', '_'}:
        raise newException(ValueError, "invalid environment name")
    if name in names: raise newException(ValueError, "duplicate environment name")
    names.incl(name)
    result.add(data[offset..<stop])
    offset = stop + 1
