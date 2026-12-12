"use strict";

const form = document.querySelector("#inference-form");
const submitButton = document.querySelector("#inference-submit");
const loginForm = document.querySelector("#local-login-form");
const loginButton = document.querySelector("#local-login-submit");
const bridgeStatus = document.querySelector("#bridge-status");
const loginFeedback = document.querySelector("#login-feedback");
const feedback = document.querySelector("#inference-feedback");
const resultPanel = document.querySelector("#inference-result");
const workspace = document.querySelector("#inference-workspace");
const roleNames = {
  admin: "Administrateur",
  doctor: "Médecin",
  researcher: "Chercheur",
  client: "Client",
};

async function requestJson(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: {
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...options.headers,
    },
    cache: "no-store",
  });
  let payload;
  try {
    payload = await response.json();
  } catch {
    throw new Error("Le compagnon local a renvoyé une réponse invalide.");
  }
  if (!response.ok) {
    const error = new Error(payload.message || "La requête a échoué.");
    error.code = payload.error;
    throw error;
  }
  return payload;
}

async function checkBridge() {
  try {
    const health = await requestJson("/api/health");
    if (!health.ok) {
      throw new Error(health.message || "Le backend ou le client C++ n’est pas prêt.");
    }
    if (!health.inference_ready) {
      loginForm.hidden = true;
      bridgeStatus.textContent = health.message
        || "Aucun modèle n’est configuré ; l’inférence est désactivée.";
      bridgeStatus.classList.add("auth-status-error");
      return;
    }
    if (!Array.isArray(health.features) || health.features.length !== 2) {
      loginForm.hidden = true;
      bridgeStatus.textContent = "Le schéma des deux variables du modèle est invalide.";
      bridgeStatus.classList.add("auth-status-error");
      return;
    }
    document.querySelectorAll("[data-model-feature-name]").forEach((label, index) => {
      label.textContent = health.features[index];
    });
    bridgeStatus.textContent = "Client local prêt — backend MedHE connecté.";
    bridgeStatus.classList.add("auth-status-success");
    loginButton.disabled = false;
    const session = await requestJson("/api/session");
    if (session.authenticated) {
      showWorkspace(session.user);
    }
  } catch (error) {
    bridgeStatus.textContent = `${error.message} Démarrez le backend et le compagnon local.`;
    bridgeStatus.classList.add("auth-status-error");
  }
}

function showWorkspace(user) {
  loginForm.hidden = true;
  loginFeedback.hidden = true;
  workspace.hidden = false;
  document.querySelector("#local-user-summary").textContent =
    `Connecté comme ${user.display_name} — rôle ${roleNames[user.role] || user.role}.`;
  submitButton.disabled = false;
}

loginForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  loginButton.disabled = true;
  loginFeedback.textContent = "Vérification du compte…";
  loginFeedback.className = "inference-feedback";
  const values = new FormData(loginForm);
  try {
    const session = await requestJson("/api/login", {
      method: "POST",
      body: JSON.stringify({
        email: values.get("email"),
        password: values.get("password"),
        totp_code: values.get("totp_code"),
      }),
    });
    loginForm.reset();
    loginForm.elements.totp_code.required = false;
    showWorkspace(session.user);
  } catch (error) {
    loginFeedback.textContent = error.message;
    loginFeedback.classList.add("auth-status-error");
    loginFeedback.hidden = false;
    if (error.code === "two_factor_required") {
      loginForm.elements.totp_code.required = true;
      loginForm.elements.totp_code.focus();
    }
    loginButton.disabled = false;
  }
});

document.querySelector("#local-logout").addEventListener("click", async (event) => {
  const button = event.currentTarget;
  button.disabled = true;
  try {
    await requestJson("/api/logout", {
      method: "POST",
      body: "{}",
    });
    workspace.hidden = true;
    loginForm.hidden = false;
    loginFeedback.textContent = "Session locale fermée.";
    loginFeedback.className = "inference-feedback";
    loginFeedback.hidden = false;
  } catch (error) {
    feedback.textContent = error.message;
    feedback.classList.add("auth-status-error");
  } finally {
    button.disabled = false;
  }
});

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  feedback.textContent = "Chiffrement et inférence en cours…";
  feedback.className = "inference-feedback";
  resultPanel.hidden = true;
  submitButton.disabled = true;

  const values = new FormData(form);
  const payload = {
    features: [values.get("feature_1"), values.get("feature_2")],
    patient_pseudonym: values.get("patient_pseudonym"),
  };
  try {
    const result = await requestJson("/api/infer", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    document.querySelector("#inference-probability").textContent =
      Number(result.probability).toFixed(6);
    const analysis = document.querySelector("#inference-analysis");
    analysis.textContent = result.analysis_id
      ? `Analyse chiffrée historisée : ${result.analysis_id}.`
      : "Cette analyse n’a pas été ajoutée à un dossier.";
    resultPanel.hidden = false;
    feedback.textContent = "Le résultat a été déchiffré sur cet appareil.";
    feedback.classList.add("auth-status-success");
    form.elements.feature_1.value = "";
    form.elements.feature_2.value = "";
  } catch (error) {
    feedback.textContent = error.message;
    feedback.classList.add("auth-status-error");
    if (error.code === "authentication_required") {
      workspace.hidden = true;
      loginForm.hidden = false;
      loginFeedback.textContent = "Votre session a expiré. Reconnectez-vous.";
      loginFeedback.hidden = false;
    }
  } finally {
    submitButton.disabled = workspace.hidden;
  }
});

checkBridge();
