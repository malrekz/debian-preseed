## Installed verifier for the single managed-network policy generation.
import std/[json, os, posix, strutils]
import managed_network_catalog, managed_network_transport, managed_network_firewall, managed_network_proxy, managed_network_veth_tuning, managed_network_dns, managed_network_generation
import native_app_preferences

proc evaluateV2Raw(source: cstring; size: csize_t; output: pointer;
                   capacity: csize_t): cint
  {.importc: "managed_network_evaluate_v2_json", cdecl.}

proc schema2LiteralSelfTest(): bool =
  # No filesystem, installed configuration, network, or service access.
  proc evaluate(source: string): string =
    result = newString(65537)
    let count = evaluateV2Raw(source.cstring, csize_t(source.len), addr result[0], csize_t(result.len))
    if count <= 0: return ""
    result.setLen(int(count))
  let good = evaluate("return {schema=2,profiles={['new-profile']={enabled=true}},path='a\\\\b\\'c'}")
  if good.len == 0: return false
  let value = parseJson(good)
  if value["schema"].getInt() != 2 or not value["profiles"]["new-profile"]["enabled"].getBool() or
      value["path"].getStr() != "a\\b'c": return false
  for source in ["return {schema=1}", "return {enabled=true}",
      "return {schema=2,a=1,['a']=2}", "return {schema=2,['\\97']=1,a=2}",
      "return {schema=2,a='\\097'}", "return {schema=2,a=9007199254740992}",
      "return {schema=2,a=function() end}", "return {schema=2,a={1,b=2}}",
      "return {schema=2,a=1} --\xC0\x80",
      "return {schema=2,a='\xED\xA0\x80'}",
      "return {schema=2,a='\xF4\x90\x80\x80'}",
      "return {schema=2,a={ [1]=true, [3]=false }}",
      "return {schema=2,a=0/0}", "return {schema=2,a=1+2}",
      "return {schema=2,a=1 --[=[ hidden ]=]\n}",
      "return {schema=2,a={a=1,a=2}}", "while true do end",
      "return {schema=2}; os.execute('false')"]:
    if evaluate(source).len != 0: return false
  let proj = projectNetworkSelectorFromSource("return {schema=2}",
    "return {schema=2,display={window_id=''},network={enabled=true,profile='new-profile',proxy='profile'}}",
    "chromium", prefScopeNamed, true)
  if proj.profile != "new-profile" or proj.disabled or proj.forbidProxy or proj.policyRevision.len != 64:
    return false
  var dupRejected = false
  try:
    discard projectNetworkSelectorFromSource("return {schema=2}",
      "return {schema=2,network={profile='a',profile='b'}}", "chromium", prefScopeNamed, true)
  except ValueError: dupRejected = true
  if not dupRejected: return false
  true


proc validateInstalled*(): JsonNode =
  var revision: CandidateRevision
  defer: closeCandidate(revision)
  let generation = loadPinnedDeploymentCandidate(revision)
  # Repeated verification also checks retained directory cursors.
  if not candidateCurrent(revision) or not candidateCurrent(revision):
    raise newException(ValueError, "policy snapshot changed during verification")
  result = candidateSummary(generation)
  result["root"] = %policyRoot
  result["valid"] = %true

proc selfTest*(): int =
  var failures: seq[string]
  template runCheck(name: string; expression: untyped) =
    block:
      var passed = false
      try: passed = expression
      except CatchableError: discard
      if not passed: failures.add(name)
  runCheck("schema2LiteralSelfTest", schema2LiteralSelfTest())
  runCheck("transportSelfTest", transportSelfTest())
  runCheck("firewallSelfTest", firewallSelfTest())
  runCheck("proxySelfTest", proxySelfTest())
  runCheck("vethTuningSelfTest", vethTuningSelfTest())
  runCheck("stackSelfTest", stackSelfTest())
  runCheck("dnsCatalogSelfTest", dnsCatalogSelfTest())
  runCheck("candidateLiteralSelfTest", candidateLiteralSelfTest())
  runCheck("resourceLedgerSelfTest", resourceLedgerSelfTest())
  runCheck("steeringSelfTest", steeringSelfTest())
  if failures.len > 0:
    stderr.writeLine("managed-network-validate self-test: " & failures.join(","))
    return 1
  result = 0

proc printGeneration(): int =
  echo $validateInstalled()
  0

try:
  let args = commandLineParams()
  if args == @["--installer-self-test"] or args == @["--self-test"]:
    quit(selfTest())
  # Explicit development candidate validation. Never auto-detect a schema
  # or activate a different runtime after failed validation.
  if args.len == 2 and args[0] == "--verify-schema2-candidate":
    if geteuid() != 0: quit(1)
    var revision: CandidateRevision
    try:
      let candidate = loadPinnedCandidate(revision,args[1])
      if not candidateCurrent(revision): quit(1)
      echo $candidateSummary(candidate)
    finally:
      closeCandidate(revision)
    quit(0)
  if args == @["--check"] or args == @["verify"]:
    echo $validateInstalled()
    quit(0)
  if args == @["--print-generation"] or args == @["print-digest"]:
    quit(printGeneration())
  quit(1)
except CatchableError as exc:
  stderr.writeLine("managed-network-validate: " & exc.msg)
  quit(1)

