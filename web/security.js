const feedback = document.querySelector("#security-feedback");
const statusBadge = document.querySelector("#two-factor-status");
const setupForm = document.querySelector("#two-factor-setup-form");
const enrollment = document.querySelector("#two-factor-enrollment");
const enableForm = document.querySelector("#two-factor-enable-form");
const disableForm = document.querySelector("#two-factor-disable-form");
let csrfToken = "";

async function apiRequest(url, options = {}) {
  const response = await fetch(url, {
    credentials: "same-origin",
    cache: "no-store",
    ...options,
  });
  const contentType = response.headers.get("content-type") || "";
  if (!contentType.toLowerCase().includes("application/json")) {
    throw new Error(
      "Le serveur ne fournit pas l’API MedHE. Arrêtez l’ancien serveur statique et lancez `python3 backend/app.py serve --port 8765`.",
    );
  }
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.message || "La requête a échoué.");
  return payload;
}

function showMessage(message, isError = false) {
  feedback.textContent = message;
  feedback.className = isError ? "auth-status-error" : "";
}

function renderStatus(enabled) {
  statusBadge.textContent = enabled ? "Activée" : "Non activée";
  statusBadge.className = `status-badge ${enabled ? "is-prototype" : "is-progress"}`;
  setupForm.hidden = enabled;
  disableForm.hidden = !enabled;
  enrollment.hidden = true;
}

async function refreshStatus() {
  const payload = await apiRequest("/api/auth/2fa/status");
  renderStatus(payload.enabled);
}

setupForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = setupForm.querySelector('button[type="submit"]');
  button.disabled = true;
  showMessage("");
  try {
    const payload = await apiRequest("/api/auth/2fa/setup", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrfToken,
      },
      body: JSON.stringify({ password: setupForm.elements.password.value }),
    });
    document.querySelector("#totp-secret").textContent = payload.secret;
    document.querySelector("#totp-uri").textContent = payload.otpauth_uri;
    setupForm.hidden = true;
    enrollment.hidden = false;
    enableForm.elements.code.focus();
    showMessage("Secret généré. Validez un code depuis l’application pour terminer l’activation.");
  } catch (error) {
    showMessage(error.message, true);
  } finally {
    button.disabled = false;
  }
});

enableForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = enableForm.querySelector('button[type="submit"]');
  button.disabled = true;
  try {
    await apiRequest("/api/auth/2fa/enable", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrfToken,
      },
      body: JSON.stringify({ code: enableForm.elements.code.value }),
    });
    enableForm.reset();
    renderStatus(true);
    showMessage("La 2FA est activée. Le code sera demandé à la prochaine connexion.");
  } catch (error) {
    showMessage(error.message, true);
  } finally {
    button.disabled = false;
  }
});

disableForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = disableForm.querySelector('button[type="submit"]');
  button.disabled = true;
  try {
    await apiRequest("/api/auth/2fa/disable", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrfToken,
      },
      body: JSON.stringify({
        password: disableForm.elements.password.value,
        code: disableForm.elements.code.value,
      }),
    });
    disableForm.reset();
    renderStatus(false);
    showMessage("La 2FA a été désactivée.");
  } catch (error) {
    showMessage(error.message, true);
  } finally {
    button.disabled = false;
  }
});

async function initialize() {
  try {
    const session = await apiRequest("/api/auth/me");
    csrfToken = session.csrf_token;
    if (session.user.must_change_password) {
      window.location.assign("/web/auth.html");
      return;
    }
    await refreshStatus();
    showMessage("Session authentifiée.");
  } catch (error) {
    showMessage(error.message, true);
    statusBadge.textContent = "Connexion requise";
    statusBadge.className = "status-badge is-progress";
    setupForm.hidden = true;
    if (error.message === "Connexion requise.") {
      const link = document.createElement("a");
      link.href = "auth.html";
      link.textContent = " Se connecter";
      feedback.append(link);
    }
  }
}

initialize();
