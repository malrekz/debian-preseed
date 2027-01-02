## Staged GTK4 editor. Only the GLib main context touches GTK and the
## presentation model. C/GTask owns bounded worker I/O; no Nim GC objects
## cross threads, and no UI callback performs an installed-file mutation.
import std/[json, tables, strutils, math, os]
import posix
import bounded_json, editor_protocol, editor_view_model, colors, model,
  runtime_contract

{.compile: "editor_async.c".}
{.compile: "bounded_transport.c".}

type
  ConstCString {.importc: "const char*".} = cstring
  GtkText = distinct ConstCString
  GdkRGBA {.importc: "GdkRGBA", header: "<gtk/gtk.h>", bycopy.} = object
    red, green, blue, alpha: cfloat
  ConstRGBA {.importc: "const GdkRGBA*".} = ptr GdkRGBA
  GtkRgba = distinct ConstRGBA
  GCallback = proc() {.cdecl, raises: [].}
  WorkerCallback = proc(transport, status: cint; output: cstring; outputLen: csize_t;
    diagnostics: cstring; diagnosticLen: csize_t; data: pointer) {.cdecl, raises: [].}

proc cbool(value: bool): cint {.inline.} =
  if value: 1.cint else: 0.cint

proc editorStart(worker, input: cstring; length: csize_t; mutation: cint;
  callback: WorkerCallback; data: pointer): cint
  {.importc: "ap_editor_start", cdecl, header: "\"editor_async.h\"".}

{.push cdecl, header: "<gtk/gtk.h>".}
proc applicationNew(id: cstring; flags: cint): pointer {.importc: "gtk_application_new".}
proc applicationRun(app: pointer; argc: cint; argv: ptr cstring): cint {.importc: "g_application_run".}
proc applicationHold(app: pointer) {.importc: "g_application_hold".}
proc applicationRelease(app: pointer) {.importc: "g_application_release".}
proc windowNew(app: pointer): pointer {.importc: "gtk_application_window_new".}
proc windowTitle(window: pointer; title: cstring) {.importc: "gtk_window_set_title".}
proc windowSize(window: pointer; width, height: cint) {.importc: "gtk_window_set_default_size".}
proc windowIcon(window: pointer; name: cstring) {.importc: "gtk_window_set_icon_name".}
proc panedNew(orientation: cint): pointer {.importc: "gtk_paned_new".}
proc panedStart(paned, child: pointer) {.importc: "gtk_paned_set_start_child".}
proc panedEnd(paned, child: pointer) {.importc: "gtk_paned_set_end_child".}
proc panedPosition(paned: pointer; position: cint) {.importc: "gtk_paned_set_position".}
proc panedResizeStart(paned: pointer; enabled: cint) {.importc: "gtk_paned_set_resize_start_child".}
proc panedShrinkStart(paned: pointer; enabled: cint) {.importc: "gtk_paned_set_shrink_start_child".}
proc panedShrinkEnd(paned: pointer; enabled: cint) {.importc: "gtk_paned_set_shrink_end_child".}
proc scrollNew(): pointer {.importc: "gtk_scrolled_window_new".}
proc scrollPolicy(scroll: pointer; horizontal, vertical: cint) {.importc: "gtk_scrolled_window_set_policy".}
proc separatorNew(orientation: cint): pointer {.importc: "gtk_separator_new".}
proc scrollChild(scroll, child: pointer) {.importc: "gtk_scrolled_window_set_child".}
proc expandVertical(widget: pointer; enabled: cint) {.importc: "gtk_widget_set_vexpand".}
proc widgetSizeRequest(widget: pointer; width, height: cint) {.importc: "gtk_widget_set_size_request".}
proc widgetTooltip(widget: pointer; text: cstring) {.importc: "gtk_widget_set_tooltip_text".}
proc widgetTooltipText(widget: pointer; text: GtkText) {.importc: "gtk_widget_set_tooltip_text".}
proc widgetValign(widget: pointer; align: cint) {.importc: "gtk_widget_set_valign".}
proc windowChild(window, child: pointer) {.importc: "gtk_window_set_child".}
proc windowPresent(window: pointer) {.importc: "gtk_window_present".}
proc windowClose(window: pointer) {.importc: "gtk_window_close".}
proc boxNew(orientation, spacing: cint): pointer {.importc: "gtk_box_new".}
proc append(box, child: pointer) {.importc: "gtk_box_append".}
proc marginTop(widget: pointer; value: cint) {.importc: "gtk_widget_set_margin_top".}
proc marginBottom(widget: pointer; value: cint) {.importc: "gtk_widget_set_margin_bottom".}
proc marginStart(widget: pointer; value: cint) {.importc: "gtk_widget_set_margin_start".}
proc marginEnd(widget: pointer; value: cint) {.importc: "gtk_widget_set_margin_end".}
proc labelNew(text: cstring): pointer {.importc: "gtk_label_new".}
proc mnemonicLabel(text: cstring): pointer {.importc: "gtk_label_new_with_mnemonic".}
proc mnemonicWidget(label, widget: pointer) {.importc: "gtk_label_set_mnemonic_widget".}
proc labelText(label: pointer; text: cstring) {.importc: "gtk_label_set_text".}
proc labelTextRaw(label: pointer; text: GtkText) {.importc: "gtk_label_set_text".}
proc labelAlign(label: pointer; value: cfloat) {.importc: "gtk_label_set_xalign".}
proc labelWrap(label: pointer; value: cint) {.importc: "gtk_label_set_wrap".}
proc labelWrapMode(label: pointer; mode: cint) {.importc: "gtk_label_set_wrap_mode".}
proc labelEllipsize(label: pointer; mode: cint) {.importc: "gtk_label_set_ellipsize".}
proc labelWidthChars(label: pointer; chars: cint) {.importc: "gtk_label_set_width_chars".}
proc labelMaxWidthChars(label: pointer; chars: cint) {.importc: "gtk_label_set_max_width_chars".}
proc buttonNew(text: cstring): pointer {.importc: "gtk_button_new_with_label".}
proc cssClass(widget: pointer; value: cstring) {.importc: "gtk_widget_add_css_class".}
proc setSensitive(widget: pointer; enabled: cint) {.importc: "gtk_widget_set_sensitive".}
proc setVisible(widget: pointer; enabled: cint) {.importc: "gtk_widget_set_visible".}
proc setExpand(widget: pointer; enabled: cint) {.importc: "gtk_widget_set_hexpand".}
proc entryNew(): pointer {.importc: "gtk_entry_new".}
proc entryPlaceholder(entry: pointer; text: cstring) {.importc: "gtk_entry_set_placeholder_text".}
proc entryMax(entry: pointer; count: cint) {.importc: "gtk_entry_set_max_length".}
proc editableWidthChars(entry: pointer; chars: cint) {.importc: "gtk_editable_set_width_chars".}
proc editableText(entry: pointer): GtkText {.importc: "gtk_editable_get_text".}
proc editableSet(entry: pointer; value: cstring) {.importc: "gtk_editable_set_text".}
proc stringListNew(values: ptr GtkText): pointer {.importc: "gtk_string_list_new".}
proc stringObjectType(): csize_t {.importc: "gtk_string_object_get_type".}
proc stringObjectGet(obj: pointer): GtkText {.importc: "gtk_string_object_get_string".}
proc propertyExpressionNew(thisType: csize_t; expression: pointer; propertyName: cstring): pointer
  {.importc: "gtk_property_expression_new".}
proc signalFactoryNew(): pointer {.importc: "gtk_signal_list_item_factory_new".}
proc listItemSetChild(item, child: pointer) {.importc: "gtk_list_item_set_child".}
proc listItemGetChild(item: pointer): pointer {.importc: "gtk_list_item_get_child".}
proc listItemGetItem(item: pointer): pointer {.importc: "gtk_list_item_get_item".}
proc dropdownNew(model, expression: pointer): pointer {.importc: "gtk_drop_down_new".}
proc dropdownFactory(dropdown, factory: pointer) {.importc: "gtk_drop_down_set_factory".}
proc dropdownListFactory(dropdown, factory: pointer) {.importc: "gtk_drop_down_set_list_factory".}
proc dropdownModel(dropdown, model: pointer) {.importc: "gtk_drop_down_set_model".}
proc currentModel(dropdown: pointer): pointer {.importc: "gtk_drop_down_get_model".}
proc listSize(model: pointer): cuint {.importc: "g_list_model_get_n_items".}
proc listText(model: pointer; index: cuint): GtkText {.importc: "gtk_string_list_get_string".}
proc dropdownSelected(dropdown: pointer): cuint {.importc: "gtk_drop_down_get_selected".}
proc dropdownSelect(dropdown: pointer; index: cuint) {.importc: "gtk_drop_down_set_selected".}
proc dropdownSearch(dropdown: pointer; enabled: cint) {.importc: "gtk_drop_down_set_enable_search".}
proc switchNew(): pointer {.importc: "gtk_switch_new".}
proc switchSetActive(sw: pointer; active: cint) {.importc: "gtk_switch_set_active".}
proc switchGetActive(sw: pointer): cint {.importc: "gtk_switch_get_active".}
proc dialogNew(): pointer {.importc: "gtk_color_dialog_new".}
proc dialogAlpha(dialog: pointer; enabled: cint) {.importc: "gtk_color_dialog_set_with_alpha".}
proc colorButtonNew(dialog: pointer): pointer {.importc: "gtk_color_dialog_button_new".}
proc colorButtonDialog(button: pointer): pointer {.importc: "gtk_color_dialog_button_get_dialog".}
proc colorButtonRgba(button: pointer): GtkRgba {.importc: "gtk_color_dialog_button_get_rgba".}
proc colorButtonSet(button: pointer; color: ptr GdkRGBA) {.importc: "gtk_color_dialog_button_set_rgba".}
proc parseRgba(color: ptr GdkRGBA; text: cstring): cint {.importc: "gdk_rgba_parse".}
proc signalConnect(instance: pointer; name: cstring; callback: GCallback;
                   data, destroyData: pointer; flags: cint): culong {.importc: "g_signal_connect_data".}
proc unref(obj: pointer) {.importc: "g_object_unref".}
{.pop.}

var
  PangoEllipsizeEnd {.importc: "PANGO_ELLIPSIZE_END", header: "<gtk/gtk.h>".}: cint
  PangoWrapWordChar {.importc: "PANGO_WRAP_WORD_CHAR", header: "<gtk/gtk.h>".}: cint
  GtkAlignCenter {.importc: "GTK_ALIGN_CENTER", header: "<gtk/gtk.h>".}: cint

const
  NoSelection = high(cuint)
  WorkerPath = LocalLibexec & "/labwc-appearance-editor-worker"
  DesktopTargets = ["theme", "icon", "pointer"]

var
  app, window, controls, componentDrop, fieldNavigation, fieldPanel, desktopPanel, search,
    categoryDrop, fieldDrop, presetDrop, valueEntry, picker, animRow, animSwitch,
    animStateLabel, animModeRow, animModeDrop, fieldStatus, resetField, discardField,
    keepConflict, previewButton, desktopTarget, desktopChoice, desktopApply, desktopReset,
    desktopDirtyHint, statusLabel, refreshButton, saveButton, recoverButton, discardAllButton,
    extensionButton, closeButton: pointer
  state: EditorState
  visibleKeys, categoryIds, componentIds, presetIds: seq[string]
  rememberedCategories, rememberedPresets: Table[string, string]
  rememberedFields: Table[tuple[component, category: string], string]
  desktopIds: seq[string]
  generation, pendingGeneration: int
  pendingAction, previewComponent, committedNotice: string
  busy, syncing, mustRefresh: bool

proc connect(obj: pointer; name: cstring; cb: GCallback) =
  discard signalConnect(obj, name, cb, nil, nil, 0)

proc status(message: string) =
  if window != nil and statusLabel != nil: labelText(statusLabel, message.cstring)

proc selection(drop: pointer): int =
  let value = dropdownSelected(drop)
  if value == NoSelection: -1 else: int(value)

proc component(): string =
  let index = selection(componentDrop)
  if index >= 0 and index < componentIds.len: componentIds[index] else: ""

proc fieldKey(): string =
  let index = selection(fieldDrop)
  if index >= 0 and index < visibleKeys.len: visibleKeys[index] else: ""

proc textLength(value: GtkText; capacity: csize_t): csize_t
  {.importc: "strnlen", cdecl, header: "<string.h>".}
proc copyText(destination: pointer; source: GtkText; length: csize_t): pointer
  {.importc: "memcpy", cdecl, header: "<string.h>".}
proc copyRgba(destination: ptr GdkRGBA; source: GtkRgba; length: csize_t): pointer
  {.importc: "memcpy", cdecl, header: "<string.h>".}

proc entryText(entry: pointer; maximum: int): string =
  let value=editableText(entry)
  if cast[pointer](value)==nil: invalid("missing GTK entry text")
  let length=textLength(value,csize_t(maximum)+1)
  if length>csize_t(maximum): invalid("GTK entry text exceeds limit")
  result=newString(int(length))
  if length>0: discard copyText(addr result[0],value,length)

proc sameBytes(left,right: GtkText; length:csize_t): cint
  {.importc: "memcmp", cdecl, header: "<string.h>".}

proc sameOptions(list:pointer; labels:openArray[string]):bool =
  # Every non-nil model installed by this editor is a GtkStringList.
  if list==nil or listSize(list)!=cuint(labels.len):return false
  for i,label in labels:
    let item=listText(list,cuint(i))
    if cast[pointer](item)==nil or
        textLength(item,csize_t(label.len)+1)!=csize_t(label.len):return false
    if label.len>0 and sameBytes(item,GtkText(label.cstring),csize_t(label.len))!=0:
      return false
  true

proc setOptions(drop: pointer; labels: openArray[string]; selected = 0) =
  let target=if selected>=0 and selected<labels.len:cuint(selected) else:NoSelection
  if sameOptions(currentModel(drop),labels):
    if dropdownSelected(drop)!=target:dropdownSelect(drop,target)
    return
  # GTK copies every label synchronously; keep the caller's strings alive
  # for the constructor and allocate only the null-terminated pointer vector.
  var vector=newSeq[GtkText](labels.len+1)
  for i in 0..<labels.len:
    vector[i]=GtkText(labels[i].cstring)
  vector[^1]=GtkText(nil)
  let list=stringListNew(addr vector[0])
  if list==nil: invalid("GTK string list unavailable")
  defer: unref(list)
  dropdownModel(drop,list)
  if dropdownSelected(drop)!=target:dropdownSelect(drop,target)

proc fieldEditable(field: EditorField): bool =
  not busy and not mustRefresh and state.recovery == "none" and available(field)

proc updateControls(counts: tuple[dirty, blocked: int]) =
  if window == nil: return
  let loaded = state.fields.len > 0
  let ready = loaded and not busy and not mustRefresh and state.recovery == "none"
  setSensitive(controls, cbool(loaded and not busy))
  setSensitive(refreshButton, cbool(not busy))
  setSensitive(saveButton, cbool(ready and counts.dirty > 0 and counts.blocked == 0))
  setVisible(recoverButton, cbool(loaded and state.recovery != "none"))
  setSensitive(recoverButton, cbool(recoveryReady(state, busy, mustRefresh)))
  setSensitive(discardAllButton, cbool(not busy and counts.dirty > 0))
  setSensitive(closeButton, cbool(not busy))
  setSensitive(previewButton, cbool(ready and component() notin ["", "DESKTOP"] and
    selection(presetDrop) >= 0))
  setSensitive(extensionButton, cbool(ready))
  let desktopIndex = selection(desktopChoice)
  setVisible(desktopDirtyHint, cbool(counts.dirty > 0))
  setSensitive(desktopApply, cbool(ready and counts.dirty == 0 and
    desktopIndex >= 0 and desktopIndex < desktopIds.len))
  setSensitive(desktopReset, cbool(ready and counts.dirty == 0))
  let key = fieldKey()
  if key != "" and state.fields.hasKey(key):
    let field = state.fields.getOrDefault(key)
    let editable = fieldEditable(field)
    let animActive = field.kind == fkAnimation and field.draft != "" and
      field.draft != "none" and validDraft(field, field.draft)
    setSensitive(valueEntry, cbool(editable))
    setSensitive(picker, cbool(editable and field.kind notin {fkAlpha, fkDecimal, fkAnimation}))
    setSensitive(animSwitch, cbool(editable and field.kind == fkAnimation))
    setSensitive(animModeDrop, cbool(editable and animActive and
      animationHasCustomMode(field.grammars)))
    setSensitive(resetField, cbool(editable))
    setSensitive(discardField, cbool(not busy and field.dirty))
    setSensitive(keepConflict, cbool(editable and field.conflict))
  else:
    for widget in [valueEntry, picker, animSwitch, animModeDrop, resetField, discardField, keepConflict]:
      setSensitive(widget, 0)

proc updateControls() =
  if window != nil:
    updateControls(draftCounts(state))

proc syncAnimControl(field: EditorField; resetModeWhenOff = false) =
  let hasCustom = field.kind == fkAnimation and animationHasCustomMode(field.grammars)
  let enabled = field.kind == fkAnimation and field.draft != "" and
    field.draft != "none" and validDraft(field, field.draft)
  let customValue = animationCustomValue(field.grammars)
  let isCustom = enabled and hasCustom and field.draft == customValue
  switchSetActive(animSwitch, cbool(enabled))
  let statusText: cstring =
    if not enabled: cstring("Disabled")
    elif isCustom: cstring("Enabled (Custom)")
    else: cstring("Enabled")
  labelText(animStateLabel, statusText)
  setVisible(animModeRow, cbool(hasCustom))
  if hasCustom:
    if enabled:
      dropdownSelect(animModeDrop, if isCustom: 1.cuint else: 0.cuint)
    elif resetModeWhenOff:
      dropdownSelect(animModeDrop, 0.cuint)

proc previewColor(field: EditorField): bool =
  if field.kind in {fkAlpha, fkDecimal, fkAnimation}: return false
  var text = field.draft
  if field.kind in {fkHex6, fkHex8, fkSwaylockRgb, fkSwaylockRgba}: text = "#" & text
  elif field.kind == fkHash8 and gQt in field.grammars and text.len == 9:
    text = "#" & text[3 .. ^1] & text[1 .. 2]
  elif field.kind == fkMakoProgress and text.startsWith("over "): text = text[5 .. ^1]
  var alpha = -1.0
  if gKitty in field.grammars:
    let at = text.find('@')
    if at > 0:
      try: alpha = parseFloat(text[at+1 .. ^1])
      except ValueError: return false
      text = text[0 ..< at]
  var rgba: GdkRGBA
  if parseRgba(addr rgba, text.cstring) == 0: return false
  if alpha >= 0.0: rgba.alpha = cfloat(clamp(alpha, 0.0, 1.0))
  colorButtonSet(picker, addr rgba)
  true

proc hexChannel(value: cfloat): string =
  toHex(int(round(clamp(float(value), 0.0, 1.0) * 255.0)), 2).toLowerAscii()

proc pickerValue(field: EditorField; rgba: GdkRGBA): string =
  let rgb = hexChannel(rgba.red) & hexChannel(rgba.green) & hexChannel(rgba.blue)
  let alpha = hexChannel(rgba.alpha)
  let fraction = formatFloat(clamp(float(rgba.alpha), 0.0, 1.0), ffDecimal, 3).strip(leading = false, chars = {'0'}).strip(leading = false, chars = {'.'})
  let css = "rgba(" & $int(round(float(rgba.red) * 255)) & ", " &
    $int(round(float(rgba.green) * 255)) & ", " & $int(round(float(rgba.blue) * 255)) &
    ", " & fraction & ")"
  case field.kind
  of fkHash6: "#" & rgb
  of fkHex6, fkSwaylockRgb: rgb
  of fkHash8:
    if gQt in field.grammars: "#" & alpha & rgb else: "#" & rgb & alpha
  of fkHex8, fkSwaylockRgba: rgb & alpha
  of fkRgba: css
  of fkMakoProgress: "over #" & rgb & alpha
  of fkTextColor:
    if gKitty in field.grammars and alpha != "ff": "#" & rgb & "@" & fraction
    elif alpha != "ff" and (gGtk3 in field.grammars or gGtk4 in field.grammars): css
    else: "#" & rgb
  of fkAlpha, fkDecimal, fkAnimation: ""

proc describeField(field: EditorField; previewable: bool) =
  var formats: seq[string]
  for grammar in Grammar:
    if grammar in field.grammars: formats.add(GrammarNames[grammar])
  var description = field.category & " - " & field.label & "\nFormat: " & formats.join(", ")
  if field.conflict: description &= "\nExternal change detected. Keep or discard this draft explicitly."
  elif not available(field): description &= "\nTarget unavailable: " & $field.status
  elif field.status == mixedValues: description &= "\nTargets have mixed values. Enter a replacement explicitly."
  let valid = not field.dirty or validDraft(field, field.draft)
  if field.dirty and not validDraft(field, field.draft): description &= "\nInvalid native value."
  elif field.dirty and not field.conflict:
    let savedText = if field.status == observedValue and field.baseline.len > 0: field.baseline else: "mixed"
    description &= "\nUnsaved draft (saved: " & savedText & ")."
  if field.kind == fkAnimation and valid:
    if animationHasCustomMode(field.grammars):
      if field.draft == "none":
        description &= "\nActive animation disabled (static active outline)."
      elif field.draft == animationCustomValue(field.grammars):
        description &= "\nActive animation enabled (custom active colors; edit under Active Outline Animation)."
      elif validDraft(field, field.draft):
        description &= "\nActive animation enabled (same 4-color cycling outline as hover)."
    elif field.draft == "none":
      description &= "\nHover animation disabled (static normal hover)."
    elif validDraft(field, field.draft):
      description &= "\nHover animation enabled (4-color cycling outline)."
  elif valid and field.kind notin {fkAlpha, fkDecimal} and not previewable:
    description &= "\nNative text is retained; no direct color preview."
  labelText(fieldStatus, description.cstring)

template withSync(body:untyped) =
  block:
    let previousSync=syncing
    syncing=true
    try:body
    finally:syncing=previousSync

proc showField() =
  if window == nil: return
  let key = fieldKey()
  withSync:
    if key != "" and state.fields.hasKey(key):
      let field = state.fields.getOrDefault(key)
      editableSet(valueEntry, field.draft.cstring)
      setVisible(picker, cbool(field.kind notin {fkAlpha, fkDecimal, fkAnimation}))
      setVisible(animRow, cbool(field.kind == fkAnimation))
      dialogAlpha(colorButtonDialog(picker), cbool(field.kind notin {fkHash6, fkHex6, fkSwaylockRgb}))
      var previewable = false
      if field.kind == fkAnimation:
        syncAnimControl(field, resetModeWhenOff = true)
      else:
        setVisible(animModeRow, 0)
        previewable = validDraft(field, field.draft) and previewColor(field)
        if not previewable:
          var fallback: GdkRGBA
          if parseRgba(addr fallback, "#9b72e8") != 0: colorButtonSet(picker, addr fallback)
      describeField(field, previewable)
    else:
      editableSet(valueEntry, "")
      labelText(fieldStatus, "No matching setting. Choose another category or clear the filter.")
      setVisible(picker, 0)
      setVisible(animRow, 0)
      setVisible(animModeRow, 0)
  updateControls()

proc currentCategory(): string =
  let index = selection(categoryDrop)
  if index >= 0 and index < categoryIds.len: categoryIds[index] else: ""

proc rebuildFields() =
  let selectedComponent = component()
  let category = currentCategory()
  let previous = rememberedFields.getOrDefault((selectedComponent, category))
  visibleKeys = visibleFields(state, selectedComponent, entryText(search,128*4), category)
  var labels: seq[string]
  for key in visibleKeys:
    labels.add(fieldDisplayLabel(state.fields[key], category))
  withSync:
    setOptions(fieldDrop, labels, identityIndex(visibleKeys, previous, 0))
    setSensitive(fieldDrop, cbool(visibleKeys.len > 0))
  showField()

proc rebuildCategories() =
  let selectedComponent = component()
  let previous = rememberedCategories.getOrDefault(selectedComponent)
  categoryIds = @[""] & categories(state, selectedComponent)
  var labels = @["All categories"]
  var selected = 0
  for i in 1 ..< categoryIds.len:
    labels.add(categoryIds[i])
    if categoryIds[i] == previous: selected = i
  withSync:
    setOptions(categoryDrop, labels, selected)
  rebuildFields()

proc rebuildDesktop() =
  let index = selection(desktopTarget)
  if index < 0 or index >= DesktopTargets.len: return
  let target = DesktopTargets[index]
  desktopIds = @[""]
  var labels = @["Default"]
  var current = 0
  let value = state.desktopCurrent.getOrDefault(target)
  for choice in state.desktopChoices.getOrDefault(target):
    desktopIds.add(choice.id)
    labels.add(choice.label)
    if choice.id == value: current = labels.high
  if value != "" and current == 0:
    # Do not silently misrepresent an unavailable saved provider as default.
    current = -1
  withSync:
    setOptions(desktopChoice, labels, current)
  updateControls()

proc rebuildPresets() =
  let selectedComponent = component()
  let previous = rememberedPresets.getOrDefault(selectedComponent)
  presetIds = @[""]
  var labels = @["Default"]
  for choice in state.profiles:
    presetIds.add(choice.id)
    labels.add(choice.label)
  withSync:
    setOptions(presetDrop, labels, identityIndex(presetIds, previous, 0))

proc switchComponent() =
  let desktop = component() == "DESKTOP"
  setVisible(desktopPanel, cbool(desktop))
  setVisible(fieldPanel, cbool(not desktop))
  setVisible(fieldNavigation, cbool(not desktop))
  if desktop: rebuildDesktop()
  else:
    rebuildPresets()
    rebuildCategories()

proc rebuildSelectors() =
  let previous = component()
  componentIds = @["DESKTOP"]
  var labels = @["Desktop Themes"]
  for choice in state.components:
    componentIds.add(choice.id)
    labels.add(choice.label)
  withSync:
    setOptions(componentDrop, labels, identityIndex(componentIds, previous, 0))
  switchComponent()

proc nextGeneration(): int =
  if generation >= high(int32): invalid("editor generation exhausted; reopen the window")
  inc generation
  generation

proc startRequest(request: JsonNode)
proc workerDone(transport, exitStatus: cint; output: cstring; outputLen: csize_t;
    diagnostics: cstring; diagnosticLen: csize_t; data: pointer) {.cdecl, raises: [].}

proc startRequest(request: JsonNode) =
  if busy: return
  let raw = $request
  if raw.len > EditorRequestBytes: invalid("editor request exceeds input budget")
  pendingAction = request["action"].getStr()
  pendingGeneration = request["generation"].getInt()
  let mutation = pendingAction in ["apply", "desktop", "recover", "recover-desktop"]
  busy = true
  applicationHold(app)
  if editorStart(WorkerPath.cstring, raw.cstring, csize_t(raw.len), cbool(mutation),
                 workerDone, nil) == 0:
    busy = false
    applicationRelease(app)
    status("Could not start the fixed editor worker.")
  else:
    status(if mutation: "Applying or recovering appearance; authentication may be required."
           else: "Reading appearance asynchronously...")
  updateControls()

proc refresh() =
  startRequest(reply(nextGeneration(), "snapshot"))

proc responseBytes(data: cstring; count: csize_t): string =
  if count > csize_t(EditorReplyBytes + 1) or (data == nil and count != 0):
    invalid("invalid editor response length")
  result = newString(int(count))
  if count > 0: copyMem(addr result[0], cast[pointer](data), int(count))

proc sanitizeDiagnostic(data: cstring; count: csize_t): string =
  ## Extract one bounded, printable ASCII line from worker stderr so actionable
  ## errors reach the status bar without admitting control sequences or noise.
  if data == nil or count == 0: return ""
  let limit = min(int(count), 512)
  var raw = newStringOfCap(min(limit, 180))
  let bytes = cast[ptr UncheckedArray[char]](data)
  for i in 0 ..< limit:
    let ch = bytes[i]
    if ch == '\n' or ch == '\r': break
    if ord(ch) in 32..126: raw.add(ch)
    if raw.len >= 180: break
  result = raw.strip()
  if result.startsWith("Appearance: "): result = result[12 .. ^1].strip()

proc draftSummary(counts: tuple[dirty, blocked: int]): string =
  if counts.dirty == 0: return "No unsaved drafts."
  let noun = if counts.dirty == 1: " unsaved draft" else: " unsaved drafts"
  if counts.blocked > 0:
    $counts.dirty & noun & " (" & $counts.blocked & " need attention)."
  else:
    $counts.dirty & noun & "."

proc workerDone(transport, exitStatus: cint; output: cstring; outputLen: csize_t;
    diagnostics: cstring; diagnosticLen: csize_t; data: pointer) {.cdecl, raises: [].} =
  let heldApp=app
  defer:applicationRelease(heldApp)
  let action = pendingAction
  let wanted = pendingGeneration
  let mutation = action in ["apply", "desktop", "recover", "recover-desktop"]
  busy = false
  try:
    if transport != 0 or exitStatus != 0:
      if mutation or action == "snapshot": mustRefresh = true
      let detail = sanitizeDiagnostic(diagnostics, diagnosticLen)
      if mutation:
        status(if detail.len > 0: detail & " Refresh before retrying."
               else: "Operation not confirmed. Refresh and reconcile any recovery evidence before retrying.")
      elif action == "extension":
        status(if detail.len > 0: "Extension: " & detail & " (existing drafts retained)."
               else: "Extension unavailable or rejected; existing drafts retained.")
      elif committedNotice != "":
        status(committedNotice & " Snapshot refresh failed.")
      else:
        status(if detail.len > 0: "Worker error: " & detail
               else: "Appearance worker could not read or preview the configuration.")
    else:
      let node = strictJson(responseBytes(output, outputLen), EditorLimits)
      checkEnvelope(node, wanted, action)
      case action
      of "snapshot":
        loadSnapshot(state, node, wanted)
        mustRefresh = false
        rebuildSelectors()
        let counts = draftCounts(state)
        var message = committedNotice
        committedNotice = ""
        if state.recovery != "none":
          message &= " Pending recovery (" & state.recovery & "). Use Recover before editing."
        elif counts.blocked > 0:
          message &= " " & $counts.blocked & " draft(s) require attention."
        elif message == "": message = "Appearance loaded."
        status(message.strip())
      of "preview":
        let skipped = applyPreview(state, node, wanted, previewComponent)
        showField()
        status("Preset staged in drafts; " & $skipped & " unavailable or ambiguous values skipped.")
      of "extension":
        let count = stageExtension(state, node, wanted)
        showField()
        status($count & " extension field(s) staged for review. Save explicitly to apply.")
      of "apply", "desktop":
        exactKeys(node, ["schema", "generation", "action", "changed", "warnings"])
        let changed = requireBool(node["changed"])
        requireArray(node["warnings"], 0, 32)
        committedNotice = if changed: "Appearance committed." else: "No changes required."
        for item in node["warnings"].items:
          committedNotice &= " " & requireText(item, 1, 512)
        mustRefresh = true
        refresh()
      of "recover", "recover-desktop":
        exactKeys(node, ["schema", "generation", "action", "recovered"])
        committedNotice = if requireBool(node["recovered"]): "Recovery completed." else: "No pending recovery."
        mustRefresh = true
        refresh()
      else: invalid("unexpected editor response")
  except CatchableError:
    if mutation or action == "snapshot": mustRefresh = true
    status("Editor response could not be verified. Retained drafts; refresh before retrying.")
  try:updateControls()
  except CatchableError:
    mustRefresh=true
    if window!=nil:
      setSensitive(controls,0)
      setSensitive(saveButton,0)
      setSensitive(refreshButton,cbool(not busy))
      status("Interface update failed; refresh before retrying.")

proc onComponent(widget, spec, data: pointer) {.cdecl, raises: [].} =
  if not syncing and not busy:
    try:
      # Search is scoped to the current component, not a hidden global
      # filter that can make an unrelated component appear empty.
      withSync:
        editableSet(search, "")
      switchComponent()
    except CatchableError:
      status("Component selection could not be loaded.")

proc onCategory(widget, spec, data: pointer) {.cdecl, raises: [].} =
  if not syncing and not busy:
    try:
      rememberedCategories[component()] = currentCategory()
      rebuildFields()
    except CatchableError: status("Category selection could not be loaded.")

proc onField(widget, spec, data: pointer) {.cdecl, raises: [].} =
  if not syncing and not busy:
    try:
      let key = fieldKey()
      if key != "": rememberedFields[(component(), currentCategory())] = key
      showField()
    except CatchableError: status("Field selection could not be loaded.")

proc onSearch(widget, data: pointer) {.cdecl, raises: [].} =
  if not syncing and not busy:
    try: rebuildFields()
    except CatchableError: status("Field search could not be updated.")

proc onValue(widget, data: pointer) {.cdecl, raises: [].} =
  if syncing or busy: return
  try:
    let key = fieldKey()
    if key == "" or not state.fields.hasKey(key) or not fieldEditable(state.fields[key]): return
    rememberedFields[(component(), currentCategory())] = key
    editField(state, key, entryText(valueEntry,MaxValueBytes*4))
    let field = state.fields[key]
    var previewable=false
    withSync:
      if field.kind == fkAnimation: syncAnimControl(field)
      else: previewable = validDraft(field, field.draft) and previewColor(field)
    describeField(field, previewable)
    let counts = draftCounts(state)
    status(draftSummary(counts))
    updateControls(counts)
  except CatchableError:
    status("Value is not admitted; the existing draft has been retained.")
    try:showField()
    except CatchableError:
      mustRefresh=true
      setSensitive(controls,0)
      setSensitive(saveButton,0)

proc onColor(widget, spec, data: pointer) {.cdecl, raises: [].} =
  if syncing or busy: return
  try:
    let key = fieldKey()
    if key == "" or not state.fields.hasKey(key) or not fieldEditable(state.fields[key]): return
    let borrowed=colorButtonRgba(picker)
    if cast[pointer](borrowed)==nil: return
    var rgba:GdkRGBA
    discard copyRgba(addr rgba,borrowed,csize_t(sizeof(GdkRGBA)))
    let field = state.fields[key]
    let value = pickerValue(field,rgba)
    if not validDraft(field, value): invalid("picker value is not admitted")
    editableSet(valueEntry, value.cstring) # normal edit path
  except CatchableError: status("Picker value is not supported by this native field.")

proc onAnimToggle(widget, spec, data: pointer) {.cdecl, raises: [].} =
  if syncing or busy: return
  try:
    let key = fieldKey()
    if key == "" or not state.fields.hasKey(key) or not fieldEditable(state.fields[key]): return
    let field = state.fields[key]
    if field.kind != fkAnimation: return
    let active = switchGetActive(animSwitch) != 0
    let target = if not active: "none"
                 elif animationHasCustomMode(field.grammars) and selection(animModeDrop) == 1:
                   animationCustomValue(field.grammars)
                 else: animationEnabledValue(field.grammars)
    if target == "" or not validDraft(field, target):
      invalid("animation toggle value is not admitted")
    editableSet(valueEntry, target.cstring) # normal edit path
  except CatchableError: status("Animation toggle value is not supported by this native field.")

proc onAnimMode(widget, spec, data: pointer) {.cdecl, raises: [].} =
  if syncing or busy: return
  try:
    let key = fieldKey()
    if key == "" or not state.fields.hasKey(key) or not fieldEditable(state.fields[key]): return
    let field = state.fields[key]
    if field.kind != fkAnimation or not animationHasCustomMode(field.grammars): return
    if switchGetActive(animSwitch) == 0: return
    let target = if selection(animModeDrop) == 1: animationCustomValue(field.grammars)
                 else: animationEnabledValue(field.grammars)
    if target == "" or not validDraft(field, target):
      invalid("animation mode value is not admitted")
    editableSet(valueEntry, target.cstring) # normal edit path
  except CatchableError: status("Animation color mode is not supported by this native field.")

proc onResetField(widget, data: pointer) {.cdecl, raises: [].} =
  try:
    let key = fieldKey()
    if key != "" and state.fields.hasKey(key) and fieldEditable(state.fields[key]):
      editableSet(valueEntry, state.fields[key].defaultValue.cstring)
  except CatchableError: status("Field reset was not staged.")

proc onDiscardField(widget, data: pointer) {.cdecl, raises: [].} =
  try:
    let key = fieldKey()
    if key != "" and not busy: resolveField(state, key, false)
    showField()
  except CatchableError: status("Draft could not be discarded.")

proc onKeepField(widget, data: pointer) {.cdecl, raises: [].} =
  try:
    let key = fieldKey()
    if key != "" and not busy: resolveField(state, key, true)
    showField()
  except CatchableError: status("Field conflict could not be resolved.")

proc onPreset(widget, spec, data: pointer) {.cdecl, raises: [].} =
  if not syncing and not busy:
    let index = selection(presetDrop)
    if index >= 0 and index < presetIds.len:
      rememberedPresets[component()] = presetIds[index]
    updateControls()

proc onPreview(widget, data: pointer) {.cdecl, raises: [].} =
  try:
    if busy or mustRefresh or state.recovery != "none": return
    previewComponent = component()
    let index = selection(presetDrop)
    if previewComponent in ["", "DESKTOP"] or index < 0 or index >= presetIds.len: return
    let request = reply(nextGeneration(), "preview")
    request["component"] = %previewComponent
    request["profile"] = if presetIds[index] == "": newJNull() else: %presetIds[index]
    startRequest(request)
  except CatchableError: status("Preset could not be staged.")

proc onExtension(widget, data: pointer) {.cdecl, raises: [].} =
  try:
    if not busy and not mustRefresh and state.recovery == "none":
      startRequest(reply(nextGeneration(), "extension"))
  except CatchableError: status("Extension preview could not be started.")

proc onDesktopTarget(widget, spec, data: pointer) {.cdecl, raises: [].} =
  if not syncing and not busy:
    try: rebuildDesktop()
    except CatchableError: status("Desktop choice could not be loaded.")

proc onDesktopChoice(widget, spec, data: pointer) {.cdecl, raises: [].} =
  if not syncing and not busy: updateControls()

proc applyDesktopChoice(resetAll: bool) =
  if busy or mustRefresh or state.recovery != "none" or draftCounts(state).dirty != 0: return
  let index = selection(desktopTarget)
  let choice = selection(desktopChoice)
  if not resetAll and (index < 0 or index >= DesktopTargets.len or
      choice < 0 or choice >= desktopIds.len): return
  let request = reply(nextGeneration(), "desktop")
  request["target"] = %(if resetAll: "desktop" else: DesktopTargets[index])
  request["identity"] = if resetAll or choice == 0: newJNull() else: %desktopIds[choice]
  request["proof"] = %state.selectionProof
  startRequest(request)

proc onDesktopApply(widget, data: pointer) {.cdecl, raises: [].} =
  try: applyDesktopChoice(false)
  except CatchableError: status("Desktop choice could not be applied.")

proc onDesktopReset(widget, data: pointer) {.cdecl, raises: [].} =
  try: applyDesktopChoice(true)
  except CatchableError: status("Desktop reset could not be applied.")

proc onRefresh(widget, data: pointer) {.cdecl, raises: [].} =
  if not busy:
    try: refresh()
    except CatchableError: status("Refresh could not be started.")

proc onSave(widget, data: pointer) {.cdecl, raises: [].} =
  try:
    if not busy and not mustRefresh: startRequest(applyRequest(state, nextGeneration()))
  except CatchableError: status("Resolve incomplete or conflicting drafts before saving.")

proc onRecover(widget, data: pointer) {.cdecl, raises: [].} =
  try:
    if recoveryReady(state, busy, mustRefresh):
      startRequest(reply(nextGeneration(), if state.recovery == "fields": "recover" else: "recover-desktop"))
  except CatchableError: status("Recovery could not be started.")

proc onDiscardAll(widget, data: pointer) {.cdecl, raises: [].} =
  if not busy:
    for key, field in state.fields.mpairs:
      field.draft = field.baseline
      field.dirty = false
      field.conflict = false
    showField()
    status("All unsaved drafts discarded.")

proc onClose(widget, data: pointer) {.cdecl, raises: [].} =
  if window != nil: windowClose(window)

proc closeRequest(widget, data: pointer): cint {.cdecl, raises: [].} =
  if busy:
    status("Wait for the current operation to finish; it will not be cancelled by closing.")
    return 1
  if draftCounts(state).dirty > 0:
    status("Save or discard all unsaved drafts before closing.")
    return 1
  0

proc removed(application, gone, data: pointer) {.cdecl, raises: [].} =
  if gone == window:
    window = nil
    statusLabel = nil

proc setupDropButton(factory, item, data: pointer) {.cdecl, raises: [].} =
  let label = labelNew("")
  labelAlign(label, 0.0)
  labelEllipsize(label, PangoEllipsizeEnd)
  labelWidthChars(label, 1)
  labelMaxWidthChars(label, 28)
  setExpand(label, 1)
  listItemSetChild(item, label)

proc setupDropList(factory, item, data: pointer) {.cdecl, raises: [].} =
  let label = labelNew("")
  labelAlign(label, 0.0)
  labelWrap(label, 1)
  labelWrapMode(label, PangoWrapWordChar)
  labelWidthChars(label, 1)
  labelMaxWidthChars(label, 48)
  listItemSetChild(item, label)

proc bindDropItem(factory, item, data: pointer) {.cdecl, raises: [].} =
  let label = listItemGetChild(item)
  let obj = listItemGetItem(item)
  if label != nil and obj != nil:
    let text = stringObjectGet(obj)
    if cast[pointer](text) != nil:
      labelTextRaw(label, text)
      widgetTooltipText(label, text)

proc unbindDropItem(factory, item, data: pointer) {.cdecl, raises: [].} =
  let label = listItemGetChild(item)
  if label != nil:
    labelText(label, "")
    widgetTooltip(label, nil)

proc makeDrop(): pointer =
  # Ellipsize selected labels on the dropdown button so long setting or
  # category names never stretch the window past monitor bounds, while
  # wrapping popup rows so the full text remains readable in the menu.
  let expr = propertyExpressionNew(stringObjectType(), nil, "string")
  result = dropdownNew(nil, expr)
  let buttonFactory = signalFactoryNew()
  if buttonFactory == nil: invalid("GTK dropdown button factory unavailable")
  defer: unref(buttonFactory)
  connect(buttonFactory, "setup", cast[GCallback](setupDropButton))
  connect(buttonFactory, "bind", cast[GCallback](bindDropItem))
  connect(buttonFactory, "unbind", cast[GCallback](unbindDropItem))
  dropdownFactory(result, buttonFactory)
  let listFactory = signalFactoryNew()
  if listFactory == nil: invalid("GTK dropdown list factory unavailable")
  defer: unref(listFactory)
  connect(listFactory, "setup", cast[GCallback](setupDropList))
  connect(listFactory, "bind", cast[GCallback](bindDropItem))
  connect(listFactory, "unbind", cast[GCallback](unbindDropItem))
  dropdownListFactory(result, listFactory)
  dropdownSearch(result, 1)
  setExpand(result, 1)

proc makeLabel(text: cstring): pointer =
  result = labelNew(text)
  labelAlign(result, 0.0)
  labelWrap(result, 1)
  labelWrapMode(result, PangoWrapWordChar)
  labelWidthChars(result, 1)
  labelMaxWidthChars(result, 56)

proc appendSelector(parent, widget: pointer; title: cstring) =
  let caption = mnemonicLabel(title)
  labelAlign(caption, 0.0)
  mnemonicWidget(caption, widget)
  append(parent, caption)
  append(parent, widget)

proc makeButton(parent: pointer; title: cstring; cb: GCallback): pointer =
  result = buttonNew(title)
  append(parent, result)
  connect(result, "clicked", cb)

proc activate(application, data: pointer) {.cdecl, raises: [].} =
  if window != nil:
    windowPresent(window)
    return
  try:
    window = windowNew(application)
    windowTitle(window, "Desktop Appearance")
    windowIcon(window, "org.labwc.DesktopAppearance")
    windowSize(window, 1024, 720)
    let root = boxNew(1, 12)
    marginTop(root, 18)
    marginBottom(root, 18)
    marginStart(root, 18)
    marginEnd(root, 18)
    windowChild(window, root)
    let heading = makeLabel("Desktop Appearance")
    cssClass(heading, "title-1")
    append(root, heading)
    let description = makeLabel("Select Component, Category and Setting using the drop-down arrows. Edit the value, then save your drafts.")
    cssClass(description, "dim-label")
    append(root, description)
    append(root, separatorNew(0))
    # Keep navigation and the editor independently scrollable. Narrow
    # windows can resize the split without moving the fixed action footer.
    controls = panedNew(0)
    expandVertical(controls, 1)
    panedShrinkStart(controls, 1)
    panedShrinkEnd(controls, 1)
    append(root, controls)
    let navigationScroll = scrollNew()
    scrollPolicy(navigationScroll, 2, 1) # GTK_POLICY_NEVER / AUTOMATIC
    widgetSizeRequest(navigationScroll, 260, -1)
    let navigation = boxNew(1, 12)
    marginEnd(navigation, 12)
    scrollChild(navigationScroll, navigation)
    panedStart(controls, navigationScroll)
    panedResizeStart(controls, 0)
    panedPosition(controls, 300)
    let navigationHeading = makeLabel("Choose a setting")
    cssClass(navigationHeading, "title-2")
    append(navigation, navigationHeading)
    componentDrop = makeDrop()
    appendSelector(navigation, componentDrop, "_Component")
    fieldNavigation = boxNew(1, 10)
    append(navigation, fieldNavigation)
    categoryDrop = makeDrop()
    appendSelector(fieldNavigation, categoryDrop, "C_ategory")
    fieldDrop = makeDrop()
    appendSelector(fieldNavigation, fieldDrop, "S_etting")
    search = entryNew()
    entryPlaceholder(search, "Filter settings (optional)")
    entryMax(search, 128)
    editableWidthChars(search, 12)
    appendSelector(fieldNavigation, search, "_Filter")
    let scroll = scrollNew()
    scrollPolicy(scroll, 2, 1)
    widgetSizeRequest(scroll, 360, -1)
    let editor = boxNew(1, 14)
    marginStart(editor, 12)
    scrollChild(scroll, editor)
    panedEnd(controls, scroll)
    fieldPanel = boxNew(1, 12)
    append(editor, fieldPanel)
    let settingHeading = makeLabel("Selected setting")
    cssClass(settingHeading, "title-2")
    append(fieldPanel, settingHeading)
    fieldStatus = makeLabel("No field selected.")
    append(fieldPanel, fieldStatus)
    let valueRow = boxNew(0, 8)
    append(fieldPanel, valueRow)
    valueEntry = entryNew()
    entryMax(valueEntry, MaxValueBytes)
    editableWidthChars(valueEntry, 16)
    setExpand(valueEntry, 1)
    append(valueRow, valueEntry)
    let dialog = dialogNew()
    picker = colorButtonNew(dialog)
    append(valueRow, picker)
    animRow = boxNew(0, 8)
    animSwitch = switchNew()
    widgetValign(animSwitch, GtkAlignCenter)
    animStateLabel = labelNew("Disabled")
    append(animRow, animSwitch)
    append(animRow, animStateLabel)
    append(valueRow, animRow)
    setVisible(animRow, 0)
    animModeRow = boxNew(0, 8)
    let animModeCaption = labelNew("Active colors:")
    labelAlign(animModeCaption, 0.0)
    widgetValign(animModeCaption, GtkAlignCenter)
    cssClass(animModeCaption, "dim-label")
    animModeDrop = makeDrop()
    dropdownSearch(animModeDrop, 0)
    setOptions(animModeDrop, ["Same as hover", "Custom active colors"], 0)
    append(animModeRow, animModeCaption)
    append(animModeRow, animModeDrop)
    append(fieldPanel, animModeRow)
    setVisible(animModeRow, 0)
    let fieldActions = boxNew(0, 8)
    append(fieldPanel, fieldActions)
    resetField = makeButton(fieldActions, "Default", cast[GCallback](onResetField))
    discardField = makeButton(fieldActions, "Discard draft", cast[GCallback](onDiscardField))
    keepConflict = makeButton(fieldActions, "Keep conflicting draft", cast[GCallback](onKeepField))
    append(fieldPanel, separatorNew(0))
    let presetHeading = makeLabel("Component preset")
    cssClass(presetHeading, "title-2")
    append(fieldPanel, presetHeading)
    let presetRow = boxNew(0, 8)
    append(fieldPanel, presetRow)
    presetDrop = makeDrop()
    append(presetRow, presetDrop)
    previewButton = makeButton(presetRow, "Stage preset", cast[GCallback](onPreview))
    desktopPanel = boxNew(1, 12)
    append(editor, desktopPanel)
    let themesHeading = makeLabel("Desktop themes")
    cssClass(themesHeading, "title-2")
    append(desktopPanel, themesHeading)
    append(desktopPanel, makeLabel("Choose a theme type, then select an installed provider."))
    desktopTarget = makeDrop()
    appendSelector(desktopPanel, desktopTarget, "C_ategory")
    setOptions(desktopTarget, ["Desktop theme", "Icon theme", "Pointer theme"])
    desktopChoice = makeDrop()
    appendSelector(desktopPanel, desktopChoice, "S_etting")
    desktopDirtyHint = makeLabel("Save or discard pending field drafts before applying a desktop theme.")
    cssClass(desktopDirtyHint, "dim-label")
    setVisible(desktopDirtyHint, 0)
    append(desktopPanel, desktopDirtyHint)
    let desktopActions = boxNew(0, 8)
    append(desktopPanel, desktopActions)
    desktopApply = makeButton(desktopActions, "Apply selected desktop choice", cast[GCallback](onDesktopApply))
    cssClass(desktopApply, "suggested-action")
    desktopReset = makeButton(desktopActions, "Reset desktop themes", cast[GCallback](onDesktopReset))
    append(root, separatorNew(0))
    statusLabel = makeLabel("Loading appearance...")
    cssClass(statusLabel, "dim-label")
    append(root, statusLabel)
    let footer = boxNew(0, 8)
    append(root, footer)
    refreshButton = makeButton(footer, "Refresh", cast[GCallback](onRefresh))
    recoverButton = makeButton(footer, "Recover transaction", cast[GCallback](onRecover))
    setVisible(recoverButton, 0)
    extensionButton = makeButton(footer, "Stage Lua extension", cast[GCallback](onExtension))
    let footerSpacer = boxNew(0, 0)
    setExpand(footerSpacer, 1)
    append(footer, footerSpacer)
    discardAllButton = makeButton(footer, "Discard all drafts", cast[GCallback](onDiscardAll))
    saveButton = makeButton(footer, "Save and refresh", cast[GCallback](onSave))
    cssClass(saveButton, "suggested-action")
    closeButton = makeButton(footer, "Close", cast[GCallback](onClose))
    connect(componentDrop, "notify::selected", cast[GCallback](onComponent))
    connect(categoryDrop, "notify::selected", cast[GCallback](onCategory))
    connect(presetDrop, "notify::selected", cast[GCallback](onPreset))
    connect(fieldDrop, "notify::selected", cast[GCallback](onField))
    connect(search, "changed", cast[GCallback](onSearch))
    connect(valueEntry, "changed", cast[GCallback](onValue))
    connect(picker, "notify::rgba", cast[GCallback](onColor))
    connect(animSwitch, "notify::active", cast[GCallback](onAnimToggle))
    connect(animModeDrop, "notify::selected", cast[GCallback](onAnimMode))
    connect(desktopTarget, "notify::selected", cast[GCallback](onDesktopTarget))
    connect(desktopChoice, "notify::selected", cast[GCallback](onDesktopChoice))
    connect(window, "close-request", cast[GCallback](closeRequest))
    setVisible(fieldNavigation, 0)
    setVisible(fieldPanel, 0)
    setVisible(desktopPanel, 0)
    updateControls()
    windowPresent(window)
    refresh()
  except CatchableError:
    if window != nil: status("Native editor initialization failed.")

proc main(): int =
  if paramCount() != 0 or getuid() == 0 or getuid() != geteuid(): return 64
  putEnv("GTK_CSD", "0")
  putEnv("GSK_RENDERER", "cairo")
  putEnv("GDK_DISABLE", "gl,vulkan,dmabuf")
  app = applicationNew("org.labwc.DesktopAppearance", 0)
  if app == nil: return 1
  connect(app, "activate", cast[GCallback](activate))
  connect(app, "window-removed", cast[GCallback](removed))
  var argv = [cstring("labwc-appearance-native-editor"), cstring(nil)]
  result = int(applicationRun(app, 1, addr argv[0]))
  unref(app)

when isMainModule:
  quit(main())
