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

// Online status of the devices in a book, refreshed every 30 seconds while the tab is visible.
(() => {
  const table = document.querySelector("table[data-status-url]");
  if (!table) {
    return;
  }
  const url = table.getAttribute("data-status-url");
  const rows = Array.from(table.querySelectorAll("tr[data-device]"));
  const filter = document.getElementById("online-only");
  const counter = document.querySelector("[data-online-count]");
  let timer = null;

  const applyFilter = () => {
    const only = filter && filter.checked;
    rows.forEach((row) => {
      row.hidden = Boolean(only) && !row.classList.contains("is-online");
    });
  };

  const render = (data) => {
    let online = 0;
    rows.forEach((row) => {
      const dot = row.querySelector(".status-dot");
      const state = data.available ? data.online[row.getAttribute("data-device")] : undefined;
      row.classList.toggle("is-online", state === true);
      row.classList.toggle("is-offline", state === false);
      if (state === true) {
        online += 1;
      }
      if (dot) {
        dot.className = "status-dot " + (state === true ? "online" : state === false ? "offline" : "unknown");
        dot.title = state === true ? "Online" : state === false ? "Offline" : "Status nicht verfügbar";
      }
    });
    if (filter) {
      filter.closest("label").hidden = !data.available;
    }
    if (counter) {
      counter.textContent = data.available ? ` · ${online} online` : " · Online-Status nicht verfügbar";
    }
    applyFilter();
  };

  const refresh = async () => {
    try {
      const response = await fetch(url, { headers: { Accept: "application/json" }, credentials: "same-origin" });
      if (!response.ok) {
        throw new Error(String(response.status));
      }
      render(await response.json());
    } catch (_err) {
      render({ available: false });
    }
  };

  const start = () => {
    if (!timer) {
      refresh();
      timer = setInterval(refresh, 30000);
    }
  };
  const stop = () => {
    clearInterval(timer);
    timer = null;
  };

  if (filter) {
    filter.addEventListener("change", applyFilter);
  }
  document.addEventListener("visibilitychange", () => (document.hidden ? stop() : start()));
  start();
})();

// Installable as an app: register the service worker (offline notice only, no data cache).
if ("serviceWorker" in navigator) {
  window.addEventListener("load", () => {
    navigator.serviceWorker.register("/sw.js").catch(() => {});
  });
}

// Offer to install Deskbook as an app. Chrome, Edge and Samsung Internet fire
// beforeinstallprompt; iPhone/iPad have no prompt, so they get a short how-to instead.
(() => {
  const bar = document.getElementById("installbar");
  if (!bar) {
    return;
  }
  const KEY = "deskbook-install-dismissed";
  const standalone = window.matchMedia("(display-mode: standalone)").matches || window.navigator.standalone === true;
  let dismissed = false;
  try {
    dismissed = window.localStorage.getItem(KEY) === "1";
  } catch (_e) {
    // storage blocked: show the bar, it can still be closed for this page
  }
  if (standalone || dismissed) {
    return;
  }
  const button = bar.querySelector("[data-install]");
  const text = bar.querySelector("[data-install-text]");
  let deferred = null;

  window.addEventListener("beforeinstallprompt", (event) => {
    event.preventDefault();
    deferred = event;
    button.hidden = false;
    bar.hidden = false;
  });
  button.addEventListener("click", async () => {
    if (!deferred) {
      return;
    }
    deferred.prompt();
    await deferred.userChoice;
    deferred = null;
    bar.hidden = true;
  });
  bar.querySelector("[data-install-close]").addEventListener("click", () => {
    bar.hidden = true;
    try {
      window.localStorage.setItem(KEY, "1");
    } catch (_e) {
      // ignore
    }
  });
  window.addEventListener("appinstalled", () => {
    bar.hidden = true;
  });

  const ios = /iphone|ipad|ipod/i.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
  if (ios) {
    text.textContent = "Als App installieren: unten auf das Teilen-Symbol tippen und „Zum Home-Bildschirm“ wählen.";
    bar.hidden = false;
  }
})();
