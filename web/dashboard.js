"use strict";

const roleNames = {
  admin: "Administrateur",
  doctor: "Médecin",
  researcher: "Chercheur",
  client: "Client",
  auditor: "Auditeur",
};
const roleDescriptions = {
  admin: "Administration globale, dossiers pseudonymisés, sécurité et rapports.",
  doctor: "Dossiers pseudonymisés autorisés ; inférence désactivée sans modèle.",
  researcher: "Outils de recherche ; aucun modèle ni résultat n’est configuré.",
  client: "Dossiers pseudonymisés autorisés ; aucun traitement clinique actif.",
  auditor: "Consultation en lecture seule des journaux et rapports autorisés.",
};
const feedback = document.querySelector("#dashboard-feedback");
const logoutButton = document.querySelector("#dashboard-logout");

async function initializeDashboard() {
  try {
    const response = await fetch("/api/auth/me", {
      credentials: "same-origin",
      cache: "no-store",
    });
    if (!response.ok) {
      window.location.replace("/web/auth.html?next=%2Fweb%2Fdashboard.html");
      return;
    }
    const session = await response.json();
    const { user } = session;
    if (user.must_change_password) {
      window.location.replace("/web/auth.html");
      return;
    }
    document.querySelector("#dashboard-user-name").textContent = user.display_name;
    document.querySelector("#dashboard-role-description").textContent =
      `${roleNames[user.role] || "Utilisateur"} — ${roleDescriptions[user.role] || "Accès limité."}`;
    if (new URLSearchParams(window.location.search).has("denied")) {
      document.querySelector("#dashboard-denied").hidden = false;
    }
    logoutButton.addEventListener("click", async () => {
      logoutButton.disabled = true;
      try {
        const logout = await fetch("/api/auth/logout", {
          method: "POST",
          credentials: "same-origin",
          cache: "no-store",
          headers: { "X-CSRF-Token": session.csrf_token },
        });
        if (!logout.ok) {
          const payload = await logout.json();
          throw new Error(payload.message || "La déconnexion a échoué.");
        }
        window.location.assign("/web/auth.html");
      } catch (error) {
        feedback.textContent = error.message;
        feedback.classList.add("auth-status-error");
        logoutButton.disabled = false;
      }
    });
  } catch {
    window.location.replace("/web/auth.html?next=%2Fweb%2Fdashboard.html");
  }
}

initializeDashboard();
