/* ==========================================================================
   authication.js — Auth page renderer + logic for Future Ai Hub
   --------------------------------------------------------------------------
   All markup for the Log In / Sign Up card is built and injected here.
   All styling lives in authication.css.
   The wave background lives in wave-background.js.
   ========================================================================== */

const app = document.getElementById("app");

/* --------------------------------------------------------------------------
   Tiny DOM helper
   -------------------------------------------------------------------------- */
function el(tag, props = {}, children = []) {
  const node = document.createElement(tag);

  for (const [key, value] of Object.entries(props)) {
    if (value === null || value === undefined || value === false) continue;

    // Event handlers must be assigned as properties, not attributes.
    if (/^on[a-z]+$/i.test(key) && typeof value === "function") {
      node[key.toLowerCase()] = value;
      continue;
    }

    switch (key) {
      case "class":
        node.className = value;
        break;
      case "text":
        node.textContent = value;
        break;
      case "html":
        node.innerHTML = value; // only used for static, trusted strings
        break;
      case "dataset":
        Object.assign(node.dataset, value);
        break;
      default:
        node.setAttribute(key, value === true ? "" : value);
    }
  }

  for (const child of [].concat(children)) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child.nodeType ? child : document.createTextNode(String(child)));
  }

  return node;
}

/* --------------------------------------------------------------------------
   State + utilities
   -------------------------------------------------------------------------- */
const DEVICE_KEY = "fah_device"; // simulated session token, keyed by phone number

/** Phones are the account id — normalise to digits (keeps an optional leading +). */
function normalizePhone(raw) {
  return String(raw || "")
    .trim()
    .replace(/[\s\-().]/g, "");
}

function isValidPhone(phone) {
  return /^\+?\d{7,15}$/.test(phone);
}

/** djb2 — stable hash so accounts survive reloads without storing the password. */
function hash(str) {
  let h = 5381;
  for (let i = 0; i < str.length; i++) h = ((h << 5) + h + str.charCodeAt(i)) >>> 0;
  return h.toString(36);
}

function randChars(length) {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // no 0/O/1/I
  return Array.from({ length }, () =>
    chars.charAt(Math.floor(Math.random() * chars.length))
  ).join("");
}

/* --------------------------------------------------------------------------
   Simulated API layer
   Replace the bodies of these functions with real fetch calls to your backend.
   -------------------------------------------------------------------------- */
const api = {
  async signup(phone, password) {
    const registry = JSON.parse(localStorage.getItem(DEVICE_KEY) || "{}");
    if (registry[phone]) {
      const err = new Error("An account with this phone number already exists.");
      err.code = "exists";
      throw err;
    }
    registry[phone] = hash(password);
    localStorage.setItem(DEVICE_KEY, JSON.stringify(registry));
    return { ok: true, token: randChars(24), phone };
  },

  async login(phone, password) {
    const registry = JSON.parse(localStorage.getItem(DEVICE_KEY) || "{}");
    if (!registry[phone]) {
      const err = new Error("No account found for this phone number.");
      err.code = "nouser";
      throw err;
    }
    if (registry[phone] !== hash(password)) {
      const err = new Error("Incorrect password. Please try again.");
      err.code = "badpass";
      throw err;
    }
    return { ok: true, token: randChars(24), phone };
  },

  async resetPassword(phone, password) {
    const registry = JSON.parse(localStorage.getItem(DEVICE_KEY) || "{}");
    if (!registry[phone]) {
      const err = new Error("No account found for this phone number.");
      err.code = "nouser";
      throw err;
    }
    registry[phone] = hash(password);
    localStorage.setItem(DEVICE_KEY, JSON.stringify(registry));
    return { ok: true };
  },
};

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/* --------------------------------------------------------------------------
   Reusable form pieces
   -------------------------------------------------------------------------- */
function makeCaptcha(idPrefix) {
  const codeEl = el("span", { class: "auth-code", id: `${idPrefix}Code` });
  const input = el("input", {
    type: "text",
    id: `${idPrefix}Captcha`,
    placeholder: "Type the code",
    inputmode: "latin",
    autocomplete: "off",
    autocapitalize: "characters",
    spellcheck: "false",
    "aria-label": "Captcha code",
    required: true,
  });
  const refresh = el(
    "button",
    {
      class: "auth-refresh",
      type: "button",
      title: "New code",
      "aria-label": "Generate a new code",
      onclick: () => newCode(),
    },
    "↻"
  );

  function newCode() {
    codeEl.textContent = randChars(4);
    input.value = "";
  }
  newCode();

  const wrapper = el("div", { class: "auth-captcha" }, [codeEl, input, refresh]);
  return { wrapper, input, newCode, codeEl };
}

function field(label, control) {
  return el("div", { class: "auth-field" }, [label, control]);
}

function labelFor(forId, text) {
  return el("label", { for: forId }, text);
}

/* --------------------------------------------------------------------------
   Markup builders (return DOM nodes, wired with events)
   -------------------------------------------------------------------------- */
function buildSignupView(view) {
  const phone = el("input", {
    type: "tel",
    id: "authSName",
    placeholder: "Your phone number is required",
    autocomplete: "tel",
    inputmode: "tel",
    "aria-label": "Phone number",
    required: true,
  });
  const pass = el("input", {
    type: "password",
    id: "authSpass",
    placeholder: "Type in your password",
    autocomplete: "new-password",
    minlength: 6,
    required: true,
  });
  const pass2 = el("input", {
    type: "password",
    id: "authSPass",
    placeholder: "Confirm your password",
    autocomplete: "new-password",
    minlength: 6,
    required: true,
  });
  const captcha = makeCaptcha("authS");
  const msg = el("div", { class: "auth-msg", id: "authSMsg", role: "status", "aria-live": "polite" });
  const submit = el("button", { class: "auth-btn", type: "submit" }, "Sign Up");

  const form = el("form", { id: "authSignupForm", class: "auth-form", novalidate: true }, [
    field(labelFor("authSName", "Phone Number"), phone),
    field(labelFor("authSpass", "Password"), pass),
    field(labelFor("authSPass", "Retype Password"), pass2),
    field(
      el("span", { class: "auth-field-label" }, "Verify you are not a robot"),
      captcha.wrapper
    ),
    submit,
    msg,
  ]);

  /* ---- Sign-up submit handler ---- */
  let busy = false;
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busy) return;

    const show = (message, kind) => {
      msg.textContent = message;
      msg.className = `auth-msg ${kind ? `auth-${kind}` : ""}`.trim();
    };

    captcha.wrapper.classList.remove("auth-bad");
    const p = normalizePhone(phone.value);
    show("", "");
    [phone, pass, pass2, captcha.input].forEach((i) => i.classList.remove("auth-bad"));

    if (!isValidPhone(p)) {
      phone.classList.add("auth-bad");
      return show("Please enter a valid phone number (7–15 digits).", "err");
    }
    if (pass.value.length < 6) {
      pass.classList.add("auth-bad");
      return show("Password must be at least 6 characters.", "err");
    }
    if (pass.value !== pass2.value) {
      pass2.classList.add("auth-bad");
      return show("Passwords do not match.", "err");
    }
    if (captcha.input.value.trim().toUpperCase() !== captcha.codeEl.textContent) {
      captcha.wrapper.classList.add("auth-bad");
      captcha.newCode();
      return show("Verification code is incorrect. Try the new code.", "err");
    }

    busy = true;
    submit.disabled = true;
    submit.textContent = "Creating account…";

    try {
      await wait(500); // simulate network latency
      const result = await api.signup(p, pass.value);
      show("Account created. Welcome to Future Ai Hub!", "ok");
      submit.textContent = "Signed up ✓";
      view.onAuthenticated(result);
    } catch (error) {
      show(error.message, "err");
      submit.disabled = false;
      submit.textContent = "Sign Up";
    } finally {
      busy = false;
    }
  });

  return form;
}

function buildLoginView(view) {
  const phone = el("input", {
    type: "tel",
    id: "authLEmail",
    placeholder: "Your phone number",
    autocomplete: "tel",
    inputmode: "tel",
    "aria-label": "Phone number",
    required: true,
  });
  const pass = el("input", {
    type: "password",
    id: "authLPass",
    placeholder: "Your password",
    autocomplete: "current-password",
    required: true,
  });
  const captcha = makeCaptcha("authL");
  const msg = el("div", { class: "auth-msg", id: "authLMsg", role: "status", "aria-live": "polite" });
  const submit = el("button", { class: "auth-btn", type: "submit" }, "Log In");

  const forgot = el(
    "a",
    {
      class: "auth-forgot",
      href: "#",
      onclick: (event) => {
        event.preventDefault();
        view.onForgot(normalizePhone(phone.value));
      },
    },
    "Forgot password?"
  );

  const form = el("form", { id: "authLoginForm", class: "auth-form", novalidate: true }, [
    field(labelFor("authLEmail", "Phone Number"), phone),
    field(labelFor("authLPass", "Password"), pass),
    field(
      el("span", { class: "auth-field-label" }, "Verify you are not a robot"),
      captcha.wrapper
    ),
    submit,
    forgot,
    msg,
  ]);

  /* ---- Login submit handler ---- */
  let busy = false;
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busy) return;

    const show = (message, kind) => {
      msg.textContent = message;
      msg.className = `auth-msg ${kind ? `auth-${kind}` : ""}`.trim();
    };

    const p = normalizePhone(phone.value);
    show("", "");
    [phone, pass, captcha.input].forEach((i) => i.classList.remove("auth-bad"));
    captcha.wrapper.classList.remove("auth-bad");

    if (!isValidPhone(p)) {
      phone.classList.add("auth-bad");
      return show("Please enter a valid phone number.", "err");
    }
    if (!pass.value) {
      pass.classList.add("auth-bad");
      return show("Please enter your password.", "err");
    }
    if (captcha.input.value.trim().toUpperCase() !== captcha.codeEl.textContent) {
      captcha.wrapper.classList.add("auth-bad");
      captcha.newCode();
      return show("Verification code is incorrect. Try the new code.", "err");
    }

    busy = true;
    submit.disabled = true;
    submit.textContent = "Signing in…";

    try {
      await wait(500);
      const result = await api.login(p, pass.value);
      show("Welcome back!", "ok");
      view.onAuthenticated(result);
    } catch (error) {
      show(error.message, "err");
      captcha.newCode(); // always rotate the code after a failed attempt
      submit.disabled = false;
      submit.textContent = "Log In";
    } finally {
      busy = false;
    }
  });

  return form;
}

function buildResetView(view) {
  const phone = el("input", {
    type: "tel",
    id: "authRPhone",
    placeholder: "Your registered phone number",
    autocomplete: "tel",
    inputmode: "tel",
    "aria-label": "Phone number",
    required: true,
  });
  const pass = el("input", {
    type: "password",
    id: "authRPass",
    placeholder: "New password",
    autocomplete: "new-password",
    minlength: 6,
    required: true,
  });
  const captcha = makeCaptcha("authR");
  const msg = el("div", { class: "auth-msg", id: "authRMsg", role: "status", "aria-live": "polite" });

  const form = el("form", { id: "authResetForm", class: "auth-form", novalidate: true }, [
    el("p", { class: "auth-forgot-note" }, "Enter your phone number and choose a new password."),
    field(labelFor("authRPhone", "Phone Number"), phone),
    field(labelFor("authRPass", "New Password"), pass),
    field(
      el("span", { class: "auth-field-label" }, "Verify you are not a robot"),
      captcha.wrapper
    ),
    el("div", { class: "auth-btn-row" }, [
      el("button", { class: "auth-btn auth-btn--ghost", type: "button", onclick: () => view.onBack() }, "Back"),
      el("button", { class: "auth-btn", type: "submit" }, "Reset Password"),
    ]),
    msg,
  ]);

  /* ---- Reset submit handler ---- */
  let busy = false;
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busy) return;

    const show = (message, kind) => {
      msg.textContent = message;
      msg.className = `auth-msg ${kind ? `auth-${kind}` : ""}`.trim();
    };

    const p = normalizePhone(phone.value);
    show("", "");
    [phone, pass].forEach((i) => i.classList.remove("auth-bad"));
    captcha.wrapper.classList.remove("auth-bad");

    if (!isValidPhone(p)) {
      phone.classList.add("auth-bad");
      return show("Please enter a valid phone number.", "err");
    }
    if (pass.value.length < 6) {
      pass.classList.add("auth-bad");
      return show("New password must be at least 6 characters.", "err");
    }
    if (captcha.input.value.trim().toUpperCase() !== captcha.codeEl.textContent) {
      captcha.wrapper.classList.add("auth-bad");
      captcha.newCode();
      return show("Verification code is incorrect. Try the new code.", "err");
    }

    busy = true;
    try {
      await wait(400);
      await api.resetPassword(p, pass.value);
      show("Password updated. You can log in now.", "ok");
      setTimeout(() => view.onBack(p), 900);
    } catch (error) {
      show(error.message, "err");
      captcha.newCode();
    } finally {
      busy = false;
    }
  });

  return form;
}

/* --------------------------------------------------------------------------
   Main auth view — card + tabs, swaps the mounted form
   -------------------------------------------------------------------------- */
function renderAuthPage({ mode = "signup" } = {}) {
  let current = mode;
  let mountedForm = null;

  const title = el("h1", { class: "auth-title" }, "Welcome");
  const sub = el("p", { class: "auth-sub" }, "Create an account or sign in.");

  const tabSignup = el("button", { id: "authTabSignup", type: "button" }, "Sign Up");
  const tabLogin = el("button", { id: "authTabLogin", type: "button" }, "Log In");
  const tabs = el("div", { class: "auth-tabs", role: "tablist" }, [tabSignup, tabLogin]);

  const switchLink = el("a", { id: "authToLogin" }, "Log in");
  const switchText = el(
    "div",
    { class: "auth-switch", id: "authSwitchText" },
    [
      el("span", { class: "auth-switch-label" }, "Already have an account? "),
      switchLink,
    ]
  );

  const card = el("div", { class: "auth-card", role: "form" }, [
    title,
    sub,
    tabs,
    switchText,
  ]);

  const view = {
    onAuthenticated(result) {
      // Stand-in for post-login routing. Store the token and show the hub.
      try {
        sessionStorage.setItem("fah_token", result.token);
        sessionStorage.setItem("fah_phone", result.phone);
      } catch {
        /* storage can be blocked in some embeds — ignore */
      }
      // location.hash = "#/home";   ← hook your router in here
    },

    onForgot(prefillPhone) {
      mountReset(prefillPhone);
    },

    onBack(prefillPhone) {
      setMode("login");
      const input = mountedForm?.querySelector("#authLEmail");
      if (input && prefillPhone) input.value = prefillPhone;
    },
  };

  function setMode(next, { focus = true } = {}) {
    current = next;

    const isSignup = next === "signup";
    tabSignup.classList.toggle("auth-active", isSignup);
    tabLogin.classList.toggle("auth-active", !isSignup);
    tabSignup.setAttribute("aria-selected", String(isSignup));
    tabLogin.setAttribute("aria-selected", String(!isSignup));

    title.textContent = isSignup ? "Welcome" : "Welcome back";
    sub.textContent = isSignup
      ? "Create an account or sign in."
      : "Sign in to continue to your hub.";

    switchText.firstChild.textContent = isSignup
      ? "Already have an account? "
      : "New to Future Ai Hub? ";
    switchLink.textContent = isSignup ? "Log in" : "Create account";

    tabs.classList.remove("auth-hidden");
    mountedForm?.remove();
    mountedForm = isSignup ? buildSignupView(view) : buildLoginView(view);
    card.insertBefore(mountedForm, switchText); // form sits above the switch link

    if (focus) {
      requestAnimationFrame(() => {
        mountedForm.querySelector("input:not([type=password])")?.focus();
      });
    }
  }

  function mountReset(prefillPhone) {
    // Hide tabs/switch while recovering, keep header consistent.
    tabs.classList.add("auth-hidden");
    switchText.classList.add("auth-hidden");
    title.textContent = "Reset password";
    sub.textContent = "Recover access to your account.";

    mountedForm?.remove();
    mountedForm = buildResetView(view);
    card.insertBefore(mountedForm, switchText);

    const input = mountedForm.querySelector("#authRPhone");
    if (input && prefillPhone) input.value = prefillPhone;
    requestAnimationFrame(() => mountedForm.querySelector("#authRPhone")?.focus());
  }

  tabSignup.addEventListener("click", () => current !== "signup" && setMode("signup"));
  tabLogin.addEventListener("click", () => current !== "login" && setMode("login"));
  switchLink.addEventListener("click", (event) => {
    event.preventDefault();
    setMode(current === "signup" ? "login" : "signup");
  });

  // Clear the mount, then paint.
  const section = el("section", { class: "auth-page", id: "authPage" }, [card]);
  if (!app) {
    throw new Error('Authentication mount point "#app" was not found.');
  }
  app.replaceChildren(section);
  setMode(current, { focus: false });
}

/* --------------------------------------------------------------------------
   Module export
   --------------------------------------------------------------------------
   Do not render automatically here. index.js is the single application entry
   point and is responsible for mounting this page exactly once.
   -------------------------------------------------------------------------- */
export { renderAuthPage };
