## One bounded request per ordinary-account editor process. The future GTK
## owner uses asynchronous pipes and generation-matched replies; no UI
## thread or untrusted Lua interpreter runs this transaction code.
import std/[json, options, tables, os]
import posix
import bounded_json, bounded_transport, safe_fs, installed_data, registry,
  model, colors, snapshot, effects, journal, preview, coordinator, session_ops,
  providers, catalog_data, selection, editor_protocol, extension_protocol, runtime_contract

const roots = ProviderRoots(registry: AppearanceData, usr: UsrRoot,
  share: UsrShare, localShare: LocalShare)

proc main(): int =
  if paramCount() != 0: invalid("editor worker accepts stdin only")
  if getuid() == 0 or getuid() != geteuid(): invalid("ordinary desktop account required")
  let uid = uint32(getuid())
  let homePath = accountHome(uid)
  let raw = readRequest(0, EditorRequestBytes)
  var installed = openTree(AppearanceData, 0)
  let reg = installedRegistry(installed)
  let request = decodeEditorRequest(raw, reg)
  if request.action == previewExtension:
    # Explicit, fixed account-local source. No catalog, defaults, anchor
    # parsing, transaction lock, service, privileged helper or cached code
    # is needed to evaluate a draft extension.
    installed.close()
    var home = openTree(homePath, uid)
    let source = home.read(ExtensionPath, ExtensionSourceBytes, nonExecutable = true)
    home.close()
    if source.isNone: invalid("no account appearance extension")
    let response = extensionCommand(LocalLibexec & "/labwc-appearance-extension-worker", source.get())
    if response.status != 0 or response.diagnostics.len != 0:
      invalid("appearance extension was rejected")
    let proposed = extensionValues(reg, response.output)
    let answer = reply(request.generation, "extension")
    let values = newJObject()
    for key, value in proposed.pairs: values[key] = %value
    answer["updates"] = values
    stdout.write(encodeEditorReply(answer))
    return 0
  let catalog = installedCatalog(installed)
  let defaults = installedDefaults(installed, catalog)
  var anchors: AnchorBundle
  if request.action in {readSnapshot, previewPreset, applyDraft}:
    anchors = compileAnchors(reg, installedSources(installed))
  installed.close()
  var answer: JsonNode
  case request.action
  of previewExtension: invalid("extension dispatch was not completed")
  of previewPreset:
    answer = reply(request.generation, "preview")
    let rows = newJArray()
    for key, value in previewFields(catalog, reg, anchors, defaults, request.component,
                                    request.profile, homePath, UsrShare).pairs:
      rows.add(observedRow(key, value, false))
    answer["fields"] = rows
  of readSnapshot:
    var home = openTree(homePath, uid)
    var greeter = openTree(EtcRoot & "/greetd", 0)
    # Serialize with participating account writers. An existing journal
    # disables Apply until the relevant owner reconciles it.
    home.mkdir(".local/state/labwc-appearance")
    var lease = home.lock(UserLockPath)
    let pending = accountPending(home)
    let captured = capturedVariants(defaults)
    let snap = buildSnapshot(reg, anchors, readSnapshotInputs(home, greeter, captured))
    let stateRaw = home.read(UserStatePath, MaxImageBytes)
    let selected = if stateRaw.isSome: parseSelection(catalog, stateRaw.get())
                   else: initialSelection(defaults)
    lease.close()
    answer = reply(request.generation, "snapshot")
    answer["recovery"] = %(if pending.isNone: "none"
      elif pending.get().journal.scope == accountFields: "fields" else: "theme")
    let rows = newJArray()
    for field in reg.fields:
      let row = observedRow(field.key, observation(reg, snap, field.key), true)
      row["component"] = %ComponentNames[field.component]
      row["label"] = %field.label
      row["category"] = %field.category
      row["kind"] = %FieldKindNames[field.kind]
      let grammars = newJArray()
      for grammar in Grammar:
        if grammar in field.grammars: grammars.add(%GrammarNames[grammar])
      row["grammars"] = grammars
      row["default"] = %field.defaultValue
      rows.add(row)
    answer["fields"] = rows
    let components = newJArray()
    for component in reg.components:
      components.add(%* {"id": ComponentNames[component.id], "label": component.label})
    answer["components"] = components
    let profiles = newJArray()
    for profile in catalog.profiles:
      profiles.add(%* {"id": profile.identity.id, "label": profile.identity.label})
    answer["profiles"] = profiles
    answer["selectionProof"] = %selectionIdentity(stateRaw)
    let choices = newJObject()
    let themes = newJArray()
    for family in catalog.families:
      for theme in family.variants:
        themes.add(%* {"id": theme.identity.id,
          "label": family.identity.label & " - " & theme.identity.label})
    choices["theme"] = themes
    for target in ["icon", "pointer"]:
      let pointer = target == "pointer"
      let entries = newJArray()
      var seenNames = initTable[string, bool]()
      for family in (if pointer: catalog.pointers else: catalog.icons):
        for name in family.variants:
          if seenNames.hasKey(name): continue
          try:
            discard installedAsset(catalog, roots, name, pointer)
            entries.add(%* {"id": name, "label": family.identity.label & " - " & name})
            seenNames[name] = true
          except CatchableError: discard
      choices[target] = entries
    answer["desktopChoices"] = choices
    answer["desktopCurrent"] = %* {
      "theme": (if selected.theme.isSome: selected.theme.get() else: ""),
      "icon": (if selected.iconTheme == defaults.iconTheme: "" else: selected.iconTheme),
      "pointer": (if selected.pointerTheme == defaults.pointerTheme: "" else: selected.pointerTheme)}
  of applyDraft, recoverDraft, applyDesktop, recoverDesktop:
    var home = openTree(homePath, uid)
    let ops = sessionOps(catalog, reg, SessionRoots(providers: roots,
      greeterHelper: LocalLibexec & "/labwc-appearance-greeter"))
    if request.action in {recoverDraft, recoverDesktop}:
      home.mkdir(".local/state/labwc-appearance")
      var lease = home.lock(UserLockPath)
      let recovered = recoverAccount(home, lease, ops,
        (if request.action == recoverDraft: accountFields else: accountTheme))
      lease.close()
      answer = reply(request.generation,
        (if request.action == recoverDraft: "recover" else: "recover-desktop"))
      answer["recovered"] = %recovered
    elif request.action == applyDesktop:
      var greeter: Tree
      let args = if request.profile.isNone: @["reset", request.desktopTarget]
                 elif request.desktopTarget == "theme": @["theme", request.profile.get()]
                 else: @["apply", request.desktopTarget, request.profile.get()]
      let applied = applyTheme(home, greeter, catalog, defaults, args, homePath,
        UsrShare, randomToken(), ops, expectedSelection = some(request.selectionProof),
        explicitRecovery = true)
      answer = reply(request.generation, "desktop")
      answer["changed"] = %applied.changed
      answer["warnings"] = %applied.warnings
    else:
      var greeter = openTree(EtcRoot & "/greetd", 0)
      proc verify(fresh: Snapshot): Table[string, FieldObservation] =
        verifiedExpected(reg, fresh, request.proofs)
      let applied = applyFieldsVerified(home, greeter, reg, anchors, defaults,
        request.updates, verify, randomToken(), ops, explicitRecovery = true)
      answer = reply(request.generation, "apply")
      answer["changed"] = %applied.changed
      answer["warnings"] = %applied.warnings
  # Return the committed result before attempting any subsequent refresh of
  # the displayed snapshot. A lost reply is not proof of rollback.
  stdout.write(encodeEditorReply(answer))
  0

when isMainModule:
  discard umask(Mode(0o077))
  try:
    quit(main())
  except EffectUncertain:
    stderr.writeLine("Appearance outcome uncertain; reconcile before retrying.")
    quit(4)
  except TransportFailure:
    stderr.writeLine("Appearance transport failed; reconcile any pending operation.")
    quit(4)
  except FsFailure as error:
    stderr.writeLine("Appearance filesystem operation failed.")
    quit(if error.kind == fsOutcomeUnknown: 4 else: 1)
  except DataError as error:
    stderr.writeLine("Appearance: " & error.msg)
    quit(1)
  except CatchableError:
    stderr.writeLine("Appearance worker failed; refresh before retrying.")
    quit(4)
