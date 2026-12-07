/* ==========================================================================
   index.js — single application entry point
   ========================================================================== */

import { renderAuthPage } from "./authication.js";

function boot() {
  const app = document.getElementById("app");
  if (!app) {
    console.error('Future Ai Hub: missing required element with id="app".');
    return;
  }

  document.documentElement.classList.add("auth-booting");
  renderAuthPage({ mode: "signup" });

  // Fade in after the page has been mounted and the browser has painted.
  requestAnimationFrame(() => {
    requestAnimationFrame(() => {
      document.documentElement.classList.remove("auth-booting");
    });
  });
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", boot, { once: true });
} else {
  boot();
}
