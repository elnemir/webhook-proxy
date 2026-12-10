function selectPublicUrl(input) {
  input.hidden = false;
  input.focus();
  input.select();
}

for (const widget of document.querySelectorAll("[data-copy-url]")) {
  const button = widget.querySelector("[data-copy]");
  const input = widget.querySelector("[data-url]");
  const feedback = widget.querySelector("[data-copy-feedback]");
  const compact = widget.hasAttribute("data-compact");

  button.hidden = false;
  input.hidden = compact;

  button.addEventListener("click", async () => {
    const url = input.value;
    if (!url) return;
    feedback.textContent = "";
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(url);
      } else {
        selectPublicUrl(input);
        if (!document.execCommand("copy")) throw new Error("Clipboard is unavailable");
      }
      if (document.activeElement === input) button.focus();
      input.hidden = compact;
      feedback.textContent = "URL скопирован";
    } catch {
      selectPublicUrl(input);
      feedback.textContent = "Адрес выделен. Скопируйте его вручную.";
    }
  });
}

const preview = document.querySelector("[data-public-url-preview]");
if (preview) {
  const path = document.querySelector("#path");
  const url = preview.querySelector("[data-url]");
  const feedback = preview.querySelector("[data-copy-feedback]");
  const pattern = new RegExp(`^(?:${preview.dataset.pathPattern})$`);
  const reserved = preview.dataset.reservedPaths.split(" ");
  const { origin, prefix } = preview.dataset;

  path.addEventListener("input", () => {
    const value = path.value.trim();
    const segments = value.slice(1).split("/");
    const valid = value.length <= path.maxLength && pattern.test(value) &&
      !reserved.includes(segments[0]) && !segments.some(segment => segment === "." || segment === "..");
    url.value = valid ? origin + prefix + (prefix && value === "/" ? "" : value) : "";
    preview.hidden = !valid;
    feedback.textContent = "";
  });
}
