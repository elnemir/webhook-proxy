for (const picker of document.querySelectorAll("[data-file-picker]")) {
  const input = picker.querySelector('input[type="file"]');
  const display = picker.querySelector("[data-file-name]");
  const emptyLabel = display.textContent;

  function showFileName() {
    display.textContent = input.files[0]?.name || emptyLabel;
  }

  input.addEventListener("change", showFileName);
  showFileName();
  display.hidden = false;
  picker.classList.add("file-picker--enhanced");
}
