## Bounded lossless mapping primitives. No paths are opened or writes made.
## Structural document adapters must narrow candidate lines before calling
## resolveUnique. A line-number hint alone is not write authority.
import std/[algorithm, strutils, tables]
import bounded_json, colors, registry

type
  TokenRuleKind* = enum opaqueToken, knownToken, mappedToken
  TokenRule* = object
    kind*: TokenRuleKind
    fieldIndex*: int
    grammars*: set[Grammar]
  LinePattern* = object
    target*: TargetId
    sourceLineHint*: int
    tokens*, literals*: seq[string]
    rules*: seq[TokenRule]
  MatchKind* = enum noMatch, uniqueMatch, ambiguousMatch
  LineMatch* = object
    kind*: MatchKind
    literals*, values*: seq[string]
    ending*: string
  MatchBudget* = object
    scanCost*: int
  LineCandidate* = object
    index*: int
    raw*: string
  ResolvedLine* = object
    index*: int
    raw*: string
    matched*: LineMatch
  SearchState = object
    body: string
    literals: seq[string]
    values, winner: seq[string]
    matches, work: int

const
  MaxMatchWork = 16384
  MaxScanCost* = 16 * 1024 * 1024
  MaxLineBytes = 128 * 1024
  ThemePrefix = "__" & "THEME_"

proc newMatchBudget*(): MatchBudget =
  MatchBudget(scanCost: MaxScanCost)

proc linePatterns*(reg: Registry; target: TargetId): seq[LinePattern] =
  ## Group all exact token owners on each authored line in one pass. This
  ## avoids rescanning and reserializing the same declaration for each field.
  var byLine = initTable[int, int]()
  for reference in reg.byTarget[target]:
    let field = reg.fields[reference.fieldIndex]
    let m = field.mappings[reference.mappingIndex]
    if not byLine.hasKey(m.line):
      var pattern = LinePattern(target: target, sourceLineHint: m.line,
        tokens: m.tokens, literals: m.literals)
      for token in m.tokens:
        var rule = TokenRule(kind: opaqueToken, fieldIndex: -1)
        if token.startsWith(ThemePrefix):
          let key = token[ThemePrefix.len ..< token.len - 2]
          if reg.fieldIndex.hasKey(key):
            rule.fieldIndex = reg.fieldIndex[key]
            rule.grammars = reg.fields[rule.fieldIndex].grammars
            rule.kind = knownToken
        pattern.rules.add(rule)
      byLine[m.line] = result.len
      result.add(pattern)
    let index = byLine[m.line]
    let previous = result[index].rules[m.tokenIndex]
    if previous.kind == mappedToken:
      invalid("duplicate normalized token owner")
    result[index].rules[m.tokenIndex] = TokenRule(kind: mappedToken,
      fieldIndex: reference.fieldIndex, grammars: {m.grammar})
  result.sort(proc(a, b: LinePattern): int =
    cmp(a.sourceLineHint, b.sourceLineHint))

proc startsAt(value, literal: string; pos: int): bool =
  if pos < 0 or pos > value.len or literal.len > value.len - pos:
    return false
  for i in 0 ..< literal.len:
    if value[pos + i] != literal[i]: return false
  return true

proc indentation(value: string): int =
  while result < value.len and value[result] in {' ', '\t'}:
    inc result

proc charge(state: var SearchState; budget: var MatchBudget; cost = 1) =
  dec state.work
  budget.scanCost -= max(1, cost)
  if state.work < 0 or budget.scanCost < 0:
    invalid("native mapping search budget exhausted")

proc validToken(rule: TokenRule; value: string): bool =
  if value.len > MaxValueBytes: return false
  if rule.kind == opaqueToken:
    # Non-owned icon glyphs and shadow expressions are copied unchanged.
    # Do not evaluate them or turn them into writable field authority.
    for ch in value:
      if ord(ch) < 32 or ord(ch) == 127: return false
    return true
  for grammar in rule.grammars:
    if lexicallyValid(grammar, value): return true
  return false

proc search(pattern: LinePattern; state: var SearchState; budget: var MatchBudget;
            index, cursor: int)

proc accept(pattern: LinePattern; state: var SearchState; budget: var MatchBudget;
            index, start, finish: int) =
  state.charge(budget, finish - start)
  if finish - start > MaxValueBytes: return
  let value = state.body[start ..< finish]
  if validToken(pattern.rules[index], value):
    state.values[index] = value
    search(pattern, state, budget, index + 1, finish)

proc search(pattern: LinePattern; state: var SearchState; budget: var MatchBudget;
            index, cursor: int) =
  if state.matches >= 2: return
  let literal = state.literals[index]
  state.charge(budget, literal.len)
  if not startsAt(state.body, literal, cursor): return
  let start = cursor + literal.len
  if index == pattern.rules.len:
    if start == state.body.len:
      inc state.matches
      if state.matches == 1:
        state.winner = newSeq[string](state.values.len)
        for i in 0 ..< state.values.len:
          state.winner[i] = state.values[i]
    return
  let delimiter = state.literals[index + 1]
  if index == pattern.rules.high:
    let finish = state.body.len - delimiter.len
    if finish >= start and startsAt(state.body, delimiter, finish):
      accept(pattern, state, budget, index, start, finish)
    return
  let maximum = min(state.body.len, start + MaxValueBytes)
  if delimiter.len == 0:
    for finish in start .. maximum:
      accept(pattern, state, budget, index, start, finish)
      if state.matches >= 2: break
  else:
    var position = start
    while position <= maximum and state.matches < 2:
      # Charge the remaining scan, not just successful matches. The
      # conservative cost limits repeated substring searches on hostile data.
      state.charge(budget, state.body.len - position)
      let finish = state.body.find(delimiter, position)
      if finish < 0 or finish > maximum: break
      accept(pattern, state, budget, index, start, finish)
      position = finish + 1

proc matchLine*(pattern: LinePattern; raw: string; budget: var MatchBudget): LineMatch =
  if pattern.rules.len < 1 or pattern.rules.len > 32 or
      pattern.tokens.len != pattern.rules.len or
      pattern.literals.len != pattern.rules.len + 1:
    invalid("invalid compiled line pattern")
  var state = SearchState(body: raw, literals: pattern.literals, work: MaxMatchWork)
  state.charge(budget, raw.len)
  if state.body.endsWith("\r\n"):
    result.ending = "\r\n"
    state.body.setLen(state.body.len - 2)
  elif state.body.endsWith("\n"):
    result.ending = "\n"
    state.body.setLen(state.body.len - 1)
  if state.body.find('\n') >= 0 or state.body.find('\r') >= 0:
    invalid("mapping candidate is not one physical line")
  let authoredIndent = indentation(state.literals[0])
  if authoredIndent > 0:
    let actualIndent = indentation(state.body)
    let literal = state.literals[0][authoredIndent .. ^1]
    if startsAt(state.body, literal, actualIndent):
      state.literals[0] = state.body[0 ..< actualIndent] & literal
  if not startsAt(state.body, state.literals[0], 0):
    return
  if state.body.len > MaxLineBytes:
    invalid("native mapping line exceeds limit")
  state.values = newSeq[string](pattern.rules.len)
  search(pattern, state, budget, 0, 0)
  case state.matches
  of 0: result.kind = noMatch
  of 1:
    result.kind = uniqueMatch
    result.literals = state.literals
    result.values = state.winner
  else: result.kind = ambiguousMatch

proc resolveUnique*(pattern: LinePattern; candidates: openArray[LineCandidate];
                    budget: var MatchBudget): ResolvedLine =
  ## The document adapter owns structural identity (section/key, selector,
  ## JSON path, or SVG element/attribute). Never choose the nearest line.
  var found = false
  for candidate in candidates:
    let matched = matchLine(pattern, candidate.raw, budget)
    if matched.kind == ambiguousMatch:
      invalid("ambiguous token boundaries in native declaration")
    if matched.kind == uniqueMatch:
      if found:
        invalid("ambiguous native declaration location")
      found = true
      result = ResolvedLine(index: candidate.index, raw: candidate.raw, matched: matched)
  if not found:
    invalid("native declaration is unavailable")

proc renderLine*(reg: Registry; pattern: LinePattern; resolved: ResolvedLine;
                 current: string; updates: Table[string, string]): string =
  ## Expected bytes are bound to the previously observed physical line.
  ## The future transaction layer must also bind the entire file revision.
  if current != resolved.raw:
    invalid("native declaration changed after observation")
  # Recompute the boundaries instead of accepting arbitrary serialized
  # offsets or token arrays from a UI/extension process.
  var budget = newMatchBudget()
  let match = matchLine(pattern, current, budget)
  if match.kind != uniqueMatch:
    invalid("native declaration has no unique token boundaries")
  result = newStringOfCap(current.len)
  for i in 0 ..< pattern.rules.len:
    result.add(match.literals[i])
    let rule = pattern.rules[i]
    if rule.kind == mappedToken:
      if rule.fieldIndex < 0 or rule.fieldIndex >= reg.fields.len:
        invalid("invalid native field owner")
      let field = reg.fields[rule.fieldIndex]
      if updates.hasKey(field.key):
        let value = updates[field.key]
        if not validValue(field, value) or not validToken(rule, value):
          invalid("requested value violates native field grammar")
        result.add(value)
        continue
    result.add(match.values[i])
  result.add(match.literals[^1])
  result.add(match.ending)
