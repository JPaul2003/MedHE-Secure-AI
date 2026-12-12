const createForm = document.querySelector("#patient-create-form");
const feedback = document.querySelector("#patient-feedback");
const tableBody = document.querySelector("#patient-table-body");
const historySection = document.querySelector("#patient-history-section");
const historyBody = document.querySelector("#patient-history-body");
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

function setFeedback(message, isError = false) {
  feedback.textContent = message;
  feedback.className = `user-disabled-help${isError ? " auth-status-error" : ""}`;
}

function cell(value) {
  const element = document.createElement("td");
  element.textContent = value;
  return element;
}

async function loadPatients() {
  const payload = await apiRequest("/api/patients");
  tableBody.replaceChildren();
  if (!payload.patients.length) {
    const row = document.createElement("tr");
    const empty = cell("Aucun dossier pseudonymisé.");
    empty.colSpan = 4;
    empty.className = "user-empty";
    row.append(empty);
    tableBody.append(row);
    return;
  }
  for (const patient of payload.patients) {
    const row = document.createElement("tr");
    row.append(
      cell(patient.pseudonym),
      cell(patient.created_at || "—"),
      cell(String(patient.analysis_count)),
    );
    const actions = document.createElement("td");
    const button = document.createElement("button");
    button.className = "user-row-action";
    button.type = "button";
    button.textContent = "Voir l’historique";
    button.addEventListener("click", () => loadHistory(patient.pseudonym));
    actions.append(button);
    row.append(actions);
    tableBody.append(row);
  }
}

async function loadHistory(pseudonym) {
  try {
    const payload = await apiRequest(
      `/api/patients/${encodeURIComponent(pseudonym)}/analyses`,
    );
    document.querySelector("#patient-history-title").textContent =
      `Historique chiffré — ${pseudonym}`;
    historyBody.replaceChildren();
    if (!payload.analyses.length) {
      const row = document.createElement("tr");
      const empty = cell("Aucune analyse historisée.");
      empty.colSpan = 3;
      empty.className = "user-empty";
      row.append(empty);
      historyBody.append(row);
    } else {
      for (const analysis of payload.analyses) {
        const row = document.createElement("tr");
        row.append(
          cell(String(analysis.id)),
          cell(analysis.created_at || "—"),
          cell("Non — clé client éphémère"),
        );
        historyBody.append(row);
      }
    }
    historySection.hidden = false;
    historySection.scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (error) {
    setFeedback(error.message, true);
  }
}

createForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = createForm.querySelector('button[type="submit"]');
  button.disabled = true;
  try {
    const payload = await apiRequest("/api/patients", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrfToken,
      },
      body: "{}",
    });
    setFeedback(`Dossier créé : ${payload.patient.pseudonym}`);
    await loadPatients();
  } catch (error) {
    setFeedback(error.message, true);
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
    await loadPatients();
    createForm.hidden = session.user.role === "auditor";
    setFeedback(
      session.user.role === "auditor"
        ? "Le rôle auditeur n’a pas accès aux dossiers."
        : "Dossiers pseudonymisés chargés.",
    );
  } catch (error) {
    setFeedback(error.message, true);
    if (error.message === "Connexion requise.") {
      const link = document.createElement("a");
      link.href = "auth.html";
      link.textContent = " Se connecter";
      feedback.append(link);
    }
  }
}

initialize();
