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
  const use = button.querySelector("use");
  const label = button.querySelector("span");
  const original = { href: use && use.getAttribute("href"), label: label && label.textContent, text: button.textContent, title: button.title };
  try {
    await navigator.clipboard.writeText(text);
    button.classList.add("is-copied");
    button.title = "Kopiert";
    if (use) {
      use.setAttribute("href", "#i-check");
    }
    if (label) {
      label.textContent = "Kopiert";
    } else if (!use) {
      button.textContent = "Kopiert ✓";
    }
  } catch (_err) {
    window.prompt("Zum Kopieren markieren:", text);
    return;
  }
  setTimeout(() => {
    button.classList.remove("is-copied");
    button.title = original.title;
    if (use) {
      use.setAttribute("href", original.href);
    }
    if (label) {
      label.textContent = original.label;
    } else if (!use) {
      button.textContent = original.text;
    }
  }, 1500);
});

// Show the chosen file name in a drop zone and highlight it while dragging.
document.querySelectorAll(".dropzone").forEach((zone) => {
  const input = zone.querySelector("input[type=file]");
  const name = zone.querySelector(".dropzone-name");
  if (!input) {
    return;
  }
  input.addEventListener("change", () => {
    if (name) {
      name.textContent = input.files.length ? input.files[0].name : "";
    }
  });
  ["dragenter", "dragover"].forEach((type) => input.addEventListener(type, () => zone.classList.add("is-dragover")));
  ["dragleave", "drop"].forEach((type) => input.addEventListener(type, () => zone.classList.remove("is-dragover")));
});

// Close the mobile navigation with Escape.
document.addEventListener("keydown", (event) => {
  const toggle = document.getElementById("nav-toggle");
  if (event.key === "Escape" && toggle && toggle.checked) {
    toggle.checked = false;
  }
});

// Close an open "⋯" menu when clicking elsewhere.
document.addEventListener("click", (event) => {
  document.querySelectorAll("details.menu[open]").forEach((menu) => {
    if (!menu.contains(event.target)) {
      menu.removeAttribute("open");
    }
  });
});
