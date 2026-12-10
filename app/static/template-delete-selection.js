const selection = document.querySelector("[data-template-delete-selection]");
if (selection) {
  const controls = selection.querySelector("[data-select-all-controls]");
  const button = controls.querySelector("[data-select-all]");
  const checkboxes = selection.querySelectorAll('input[name="template_ids"]');

  button.addEventListener("click", () => {
    for (const checkbox of checkboxes) {
      checkbox.checked = true;
    }
  });
  controls.hidden = false;
}
