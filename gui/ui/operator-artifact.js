/* Shared optional saved-file controls. Backend contracts remain authoritative. */
(function (root) {
  "use strict";
  function create(prefix, {get, clean, pick, changed}) {
    const title = prefix[0].toUpperCase() + prefix.slice(1);
    const enabled = get(prefix + "Enabled"), leaf = get(prefix + "Leaf");
    const panel = get(prefix + "Panel"), inputField = get(prefix + "Input"), referenceField = get(prefix + "Reference");
    const inputButton = get("choose" + title + "Input"), referenceButton = get("choose" + title + "Reference"), clearButton = get("clear" + title + "Input");
    let active = false, input = null, reference = null;
    function ready() {
      return !active || !enabled.checked || !!reference && !!leaf.value.trim();
    }
    function selection() {
      return active && enabled.checked && ready() ? {input, expectedReference:reference, outputLeaf:leaf.value.trim()} : null;
    }
    function select(button, isInput) {
      if (button.disabled) return;
      return pick(button, selected => {
        if (!selected || !active || !enabled.checked) return;
        if (isInput) { input = selected; inputField.value = clean(selected); }
        else { reference = selected; referenceField.value = clean(selected); leaf.value = selected.split(/[\\/]/).pop() || ""; }
        changed();
      });
    }
    inputButton.addEventListener("click", () => select(inputButton, true));
    referenceButton.addEventListener("click", () => select(referenceButton, false));
    clearButton.addEventListener("click", () => {
      if (clearButton.disabled) return;
      input = null; inputField.value = ""; changed();
    });
    for (const field of [enabled, leaf]) field.addEventListener("input", changed);
    return {
      ready, selection,
      reset() {
        enabled.checked = false; input = reference = null;
        leaf.value = inputField.value = referenceField.value = "";
      },
      update(available, locked) {
        active = !!available;
        const visible = active && enabled.checked;
        panel.classList.toggle("hidden", !visible);
        enabled.disabled = !!locked || !active;
        inputButton.disabled = referenceButton.disabled = leaf.disabled = !!locked || !visible;
        clearButton.disabled = !!locked || !visible || !input;
      }
    };
  }
  if (typeof module !== "undefined" && module.exports) module.exports = create;
  else root.AiwOperatorArtifactForm = create;
})(typeof window !== "undefined" ? window : globalThis);
