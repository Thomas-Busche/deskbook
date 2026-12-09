// Deskbook – small progressive enhancements. Everything also works without JavaScript.
"use strict";

document.addEventListener("submit", (event) => {
  const form = event.target;
  const message = form.getAttribute("data-confirm");
  if (message && !window.confirm(message)) {
    event.preventDefault();
  }
});

document.addEventListener("click", async (event) => {
  const button = event.target.closest("[data-copy]");
  if (!button) {
    return;
  }
  const text = button.getAttribute("data-copy");
  const original = button.textContent;
  try {
    await navigator.clipboard.writeText(text);
    button.textContent = "Kopiert ✓";
  } catch (_err) {
    window.prompt("Zum Kopieren markieren:", text);
  }
  setTimeout(() => {
    button.textContent = original;
  }, 1500);
});

// Close an open "⋯" menu when clicking elsewhere.
document.addEventListener("click", (event) => {
  document.querySelectorAll("details.menu[open]").forEach((menu) => {
    if (!menu.contains(event.target)) {
      menu.removeAttribute("open");
    }
  });
});
