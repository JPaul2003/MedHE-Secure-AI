const loginForm = document.querySelector("#login-form");
const changePasswordForm = document.querySelector("#change-password-form");
const statusMessage = document.querySelector("#auth-status");
const warning = document.querySelector("#auth-warning");
let csrfToken = "";
let signedInUser = null;
const allowedReturnPaths = new Set([
  "/web/dashboard.html",
  "/web/users.html",
  "/web/patients.html",
  "/web/security.html",
  "/web/reports.html",
  "/web/results.html",
  "/web/inference.html",
]);

function postLoginDestination() {
  const requestedPath = new URLSearchParams(window.location.search).get("next");
  return allowedReturnPaths.has(requestedPath)
    ? requestedPath
    : "/web/dashboard.html";
}

function showStatus(message, kind = "") {
  statusMessage.textContent = message;
  statusMessage.className = `auth-disabled-message${kind ? ` auth-status-${kind}` : ""}`;
  warning.hidden = !message || kind !== "error";
  warning.textContent = kind === "error" ? message : "";
}

async function requestJson(url, options = {}) {
  const response = await fetch(url, {
    credentials: "same-origin",
    cache: "no-store",
    ...options,
  });
  let payload = {};
  if (response.status !== 204) {
    const contentType = response.headers.get("content-type") || "";
    if (!contentType.toLowerCase().includes("application/json")) {
      throw new Error(
        "Le serveur répond avec une page HTML, pas avec l’API MedHE. Arrêtez l’ancien serveur statique (Ctrl+C), puis lancez `python3 backend/app.py serve --port 8765`.",
      );
    }
    try {
      payload = await response.json();
    } catch (error) {
      if (error instanceof SyntaxError) {
        throw new Error("Le backend MedHE a renvoyé une réponse JSON invalide.");
      }
      throw error;
    }
  }
  if (!response.ok) {
    const error = new Error(payload.message || "La requête a échoué.");
    error.code = payload.error;
    error.status = response.status;
    throw error;
  }
  return payload;
}

function showPasswordChange(user) {
  signedInUser = user;
  loginForm.hidden = true;
  changePasswordForm.hidden = false;
  document.querySelector("#current-password").focus();
  showStatus("Un changement de mot de passe est requis avant de continuer.");
}

async function checkExistingSession() {
  try {
    const payload = await requestJson("/api/auth/me");
    csrfToken = payload.csrf_token;
    signedInUser = payload.user;
    if (payload.user.must_change_password) {
      showPasswordChange(payload.user);
      return;
    }
    window.location.assign(postLoginDestination());
  } catch (error) {
    showStatus(
      error.message === "Connexion requise."
        ? "Entrez les identifiants fournis par votre administrateur."
        : error.message,
      error.message === "Connexion requise." ? "" : "error",
    );
  }
}

loginForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  showStatus("");
  const submitButton = loginForm.querySelector('button[type="submit"]');
  submitButton.disabled = true;
  try {
    const payload = await requestJson("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: loginForm.elements.email.value,
        password: loginForm.elements.password.value,
        ...(loginForm.elements.totp_code.value
          ? { totp_code: loginForm.elements.totp_code.value }
          : {}),
      }),
    });
    csrfToken = payload.csrf_token;
    signedInUser = payload.user;
    loginForm.reset();
    if (payload.user.must_change_password) {
      document.querySelector("#current-password").value = "";
      showPasswordChange(payload.user);
      return;
    }
    window.location.assign(postLoginDestination());
  } catch (error) {
    if (error.code === "two_factor_required") {
      const twoFactorEntry = document.querySelector("#two-factor-entry");
      twoFactorEntry.hidden = false;
      loginForm.elements.totp_code.required = true;
      loginForm.elements.totp_code.focus();
    }
    showStatus(error.message, "error");
  } finally {
    submitButton.disabled = false;
  }
});

changePasswordForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const newPassword = changePasswordForm.elements.new_password.value;
  if (newPassword !== changePasswordForm.elements.confirm_password.value) {
    showStatus("La confirmation ne correspond pas au nouveau mot de passe.", "error");
    return;
  }
  const submitButton = changePasswordForm.querySelector('button[type="submit"]');
  submitButton.disabled = true;
  showStatus("");
  try {
    await requestJson("/api/auth/change-password", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrfToken,
      },
      body: JSON.stringify({
        current_password: changePasswordForm.elements.current_password.value,
        new_password: newPassword,
      }),
    });
    changePasswordForm.reset();
    showStatus("Mot de passe modifié.");
    window.setTimeout(
      () => window.location.assign(postLoginDestination()),
      500,
    );
  } catch (error) {
    showStatus(error.message, "error");
  } finally {
    submitButton.disabled = false;
  }
});

checkExistingSession();
