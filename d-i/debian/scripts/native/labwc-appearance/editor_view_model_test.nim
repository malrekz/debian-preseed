## Pure presentation-state fixture for hidden drafts, conflicts and previews.
import std/[tables, json]
import editor_view_model, editor_protocol, model, colors, bounded_json

var state: EditorState
let first = EditorField(key: "COLOR_ONE", component: "TERMINAL", label: "Foreground",
  category: "Text", baseline: "112233", draft: "112233", status: observedValue,
  kind: fkHex6, grammars: {gFoot}, proof: "proof-one")
let second = EditorField(key: "COLOR_TWO", component: "WAYBAR", label: "Background",
  category: "Panel", baseline: "#112233", draft: "#112233", status: observedValue,
  kind: fkHash6, grammars: {gGtk3}, proof: "proof-two")
state.fields[first.key] = first
state.fields[second.key] = second
state.recovery = "none"
# The GTK model must not reinterpret a retained row offset after reordering.
doAssert identityIndex(["DESKTOP", "WAYBAR", "TERMINAL"], "WAYBAR") == 1
doAssert identityIndex(["DESKTOP", "TERMINAL", "WAYBAR"], "WAYBAR") == 2
doAssert identityIndex(["", "preset-a"], "missing", 0) == 0
doAssert identityIndex(["", "preset-a"], "", 0) == 0
doAssert identityIndex([], "missing", 0) == -1
doAssert not recoveryReady(state, false, false)
state.recovery = "fields"
doAssert recoveryReady(state, false, false)
doAssert not recoveryReady(state, true, false)
doAssert not recoveryReady(state, false, true)
state.recovery = "theme"
doAssert recoveryReady(state, false, false)
state.recovery = "none"
editField(state, first.key, "aabbcc")
editField(state, second.key, "#abcdef")
doAssert visibleFields(state, "TERMINAL", "text") == @[first.key]
doAssert categories(state, "TERMINAL") == @["Text"]
doAssert categories(state, "WAYBAR") == @["Panel"]
doAssert visibleFields(state, "TERMINAL", "  FOREGROUND  ", "Text") == @[first.key]
doAssert visibleFields(state, "TERMINAL", "", "Panel").len == 0
doAssert visibleFields(state, "WAYBAR", "", "Panel") == @[second.key]
doAssert visibleFields(state, "TERMINAL", "not present").len == 0
# Selection is recovered by the field key, not the old index in another
# category or a different result set.
doAssert identityIndex(visibleFields(state, "TERMINAL", "", "Text"), first.key, 0) == 0
doAssert identityIndex(visibleFields(state, "TERMINAL", "", "Panel"), first.key, 0) == -1
doAssert identityIndex(visibleFields(state, "WAYBAR", "", "Panel"), first.key, 0) == 0
# Changing a component, category or search never discards hidden drafts.
doAssert state.fields[first.key].draft == "aabbcc"
doAssert state.fields[second.key].draft == "#abcdef"
doAssert draftCounts(state) == (dirty: 2, blocked: 0)
let request = applyRequest(state, 1)
doAssert request["updates"].len == 2
state.fields[first.key].conflict = true
doAssert draftCounts(state).blocked == 1
resolveField(state, first.key, false)
doAssert draftCounts(state) == (dirty: 1, blocked: 0)
editField(state, second.key, "not a color")
doAssert draftCounts(state).blocked == 1
resolveField(state, second.key, false)
doAssert draftCounts(state).dirty == 0

let extension = %* {"schema": 1, "generation": 2, "action": "extension",
  "updates": {"COLOR_ONE": "abcdef", "COLOR_TWO": "#445566"}}
editField(state, second.key, "#ffffff")
var rejected = false
try:
  discard stageExtension(state, extension, 2)
except DataError:
  rejected = true
doAssert rejected and not state.fields[first.key].dirty
doAssert state.fields[second.key].draft == "#ffffff"
resolveField(state, second.key, false)
doAssert stageExtension(state, extension, 2) == 2
doAssert draftCounts(state) == (dirty: 2, blocked: 0)

# Animation toggle grammar validation and compact display label deduplication.
let animField = EditorField(key: "WAYBAR_BUTTON_MENU_HOVER_ANIMATION", component: "WAYBAR",
  label: "Menu Hover Animation", category: "Menu Button", baseline: "none", draft: "none",
  status: observedValue, kind: fkAnimation, grammars: {gGtk3ButtonAnim}, proof: "proof-anim")
doAssert validDraft(animField, "none")
doAssert validDraft(animField, "waybar-button-outline-cycle")
doAssert not validDraft(animField, "waybar-clock-outline-cycle")
doAssert not validDraft(animField, "waybar-status-outline-cycle")
doAssert animationEnabledValue(animField.grammars) == "waybar-button-outline-cycle"
doAssert not animationHasCustomMode(animField.grammars)
let activeAnimField = EditorField(key: "WAYBAR_BUTTON_MENU_ACTIVE_ANIMATION", component: "WAYBAR",
  label: "Menu Active Animation", category: "Menu Button", baseline: "none", draft: "none",
  status: observedValue, kind: fkAnimation, grammars: {gGtk3ActiveAnim}, proof: "proof-active")
doAssert animationHasCustomMode(activeAnimField.grammars)
doAssert animationEnabledValue(activeAnimField.grammars) == "waybar-button-outline-cycle"
doAssert animationCustomValue(activeAnimField.grammars) == "waybar-active-outline-cycle"
doAssert validDraft(activeAnimField, "none")
doAssert validDraft(activeAnimField, "waybar-button-outline-cycle")
doAssert validDraft(activeAnimField, "waybar-active-outline-cycle")
doAssert not validDraft(activeAnimField, "waybar-status-outline-cycle")
let dupPrefix = EditorField(category: "Computer Management Menu",
  label: "Computer Management Menu Selected Match Text Color")
doAssert fieldDisplayLabel(dupPrefix, "") == "Computer Management Menu - Selected Match Text Color"
doAssert fieldDisplayLabel(dupPrefix, "Computer Management Menu") == dupPrefix.label
doAssert fieldDisplayLabel(animField, "") == "Menu Button - Menu Hover Animation"
let indexed = EditorField(key: "INDEXED_FIELD", component: "TERMINAL", label: "Cursor",
  category: "Caret", searchIndex: "cursor caret indexed_field", baseline: "112233",
  draft: "112233", status: observedValue, kind: fkHex6, grammars: {gFoot}, proof: "proof-idx")
state.fields[indexed.key] = indexed
doAssert visibleFields(state, "TERMINAL", "caret") == @[indexed.key]
