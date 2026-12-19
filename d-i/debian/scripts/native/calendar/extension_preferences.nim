## Calendar extension output is a closed presentation preference contract.
## The script receives no records, credentials, timestamps, or action tokens.
import std/[algorithm,strutils,unicode]
import ./presentation

type
  PresentationOrder* = enum serverOrder,titleOrder,lifecycleOrder
  ExtensionPreferences* = object
    order*:PresentationOrder

const ExtensionOutputLimit* = 4096
const ExtensionHeader = "appearance-extension-v1\n"

proc decodeExtensionPreferences*(raw:string):ExtensionPreferences =
  if raw.len>ExtensionOutputLimit or not raw.startsWith(ExtensionHeader):
    raise newException(ValueError,"invalid calendar extension")
  # Exactly one allowlisted preference; reject duplicates, additional keys,
  # trailing records, control characters, and all authority-related values.
  case raw[ExtensionHeader.len..^1]
  of "SORT\tdefault\n":result.order=serverOrder
  of "SORT\ttitle\n":result.order=titleOrder
  of "SORT\tlifecycle\n":result.order=lifecycleOrder
  else:raise newException(ValueError,"invalid calendar extension preference")

proc orderedRows*(rows:openArray[ViewRow]; preferences:ExtensionPreferences):seq[ViewRow] =
  if rows.len>MaxProjectionRows:raise newException(ValueError,"too many presentation rows")
  # Copy each projection once; never reorder or mutate the authoritative model.
  case preferences.order
  of serverOrder:
    result = @rows
  of titleOrder:
    # Precompute folded keys once rather than decoding UTF-8 per comparison.
    var indexed = newSeqOfCap[tuple[key:string,index:int]](rows.len)
    for i,row in rows:indexed.add((key:unicode.toLower(row.title),index:i))
    indexed.sort(proc(a,b:tuple[key:string,index:int]):int =
      result=cmp(a.key,b.key)
      if result==0:result=cmp(a.index,b.index))
    result = newSeqOfCap[ViewRow](rows.len)
    for key in indexed:result.add(rows[key.index])
  of lifecycleOrder:
    # Stable counting sort: one result allocation, fixed-size state offsets,
    # no per-state sequence allocation and no extra projection copies.
    var next:array[RowState,int]
    for row in rows:inc next[row.state]
    var offset=0
    for kind in RowState:
      let count=next[kind]
      next[kind]=offset
      offset+=count
    result=newSeq[ViewRow](rows.len)
    for row in rows:
      result[next[row.state]]=row
      inc next[row.state]
