const adminMessage = document.querySelector("#user-admin-message");
const loginLink = document.querySelector("#users-login-link");
const logoutButton = document.querySelector("#logout-button");
const createUserButton = document.querySelector("#create-user-button");
const createUserForm = document.querySelector("#create-user-form");
const searchInput = document.querySelector("#user-search");
const roleFilter = document.querySelector("#user-role-filter");
const feedback = document.querySelector("#user-feedback");
const backendStatus = document.querySelector("#backend-status");
const tableBody = document.querySelector("#user-table-body");
const auditSection = document.querySelector("#audit-section");
const auditTableBody = document.querySelector("#audit-table-body");
const credentialPanel = document.querySelector("#temporary-credential");
const roleLabels = {
  admin: "Administrateur",
  doctor: "Médecin",
  researcher: "Chercheur",
  client: "Client",
  auditor: "Auditeur",
};
let csrfToken = "";
let currentUser = null;
let users = [];
let searchTimer;

async function apiRequest(url, options = {}) {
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
    error.status = response.status;
    throw error;
  }
  return payload;
}

function setFeedback(message, isError = false) {
  feedback.textContent = message;
  feedback.classList.toggle("auth-status-error", isError);
  feedback.classList.toggle("auth-status-success", !isError && Boolean(message));
}

function makeCell(value) {
  const cell = document.createElement("td");
  cell.textContent = value || "—";
  return cell;
}

function makeButton(label, callback) {
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = label;
  button.addEventListener("click", callback);
  return button;
}

function formatDate(value) {
  if (!value) return "Jamais";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
}

function renderUsers() {
  const selectedRole = roleFilter.value;
  const search = searchInput.value.trim().toLocaleLowerCase();
  const filtered = users.filter((user) => {
    const roleMatches = !selectedRole || user.role === selectedRole;
    const queryMatches =
      !search ||
      user.display_name.toLocaleLowerCase().includes(search) ||
      user.email.toLocaleLowerCase().includes(search);
    return roleMatches && queryMatches;
  });
  tableBody.replaceChildren();
  if (!filtered.length) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 6;
    cell.className = "user-empty";
    cell.textContent = "Aucun compte ne correspond à la recherche.";
    row.append(cell);
    tableBody.append(row);
    return;
  }

  for (const user of filtered) {
    const row = document.createElement("tr");
    row.append(
      makeCell(user.display_name),
      makeCell(user.email),
      makeCell(roleLabels[user.role] || user.role),
      makeCell(user.is_active ? "Actif" : "Désactivé"),
      makeCell(formatDate(user.last_login_at)),
    );
    const actions = document.createElement("td");
    const actionGroup = document.createElement("div");
    actionGroup.className = "user-row-actions";
    const roleSelect = document.createElement("select");
    roleSelect.className = "user-role-select";
    roleSelect.setAttribute("aria-label", `Rôle de ${user.email}`);
    for (const [role, label] of Object.entries(roleLabels)) {
      const option = document.createElement("option");
      option.value = role;
      option.textContent = label;
      option.selected = role === user.role;
      roleSelect.append(option);
    }
    actionGroup.append(roleSelect);
    actionGroup.append(
      makeButton("Enregistrer", async () => {
        await updateUser(user, { role: roleSelect.value }, "Rôle mis à jour.");
      }),
    );
    actionGroup.append(
      makeButton(user.is_active ? "Désactiver" : "Réactiver", async () => {
        await updateUser(
          user,
          { is_active: !user.is_active },
          user.is_active ? "Compte désactivé." : "Compte réactivé.",
        );
      }),
    );
    if (user.id !== currentUser.id) {
      actionGroup.append(
        makeButton("Réinitialiser le mot de passe", async () => {
          await resetPassword(user);
        }),
      );
      actionGroup.append(
        makeButton("Réinitialiser la 2FA", async () => {
          await resetTwoFactor(user);
        }),
      );
    }
    actions.append(actionGroup);
    row.append(actions);
    tableBody.append(row);
  }
}

async function updateUser(user, changes, successMessage) {
  setFeedback("");
  try {
    await apiRequest(`/api/admin/users/${user.id}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrfToken,
      },
      body: JSON.stringify(changes),
    });
    setFeedback(successMessage);
    await loadUsers();
  } catch (error) {
    setFeedback(error.message, true);
  }
}

async function loadUsers() {
  const query = new URLSearchParams();
  if (searchInput.value.trim()) query.set("search", searchInput.value.trim());
  if (roleFilter.value) query.set("role", roleFilter.value);
  const payload = await apiRequest(`/api/admin/users?${query.toString()}`);
  users = payload.users;
  renderUsers();
}

async function loadStats() {
  const stats = await apiRequest("/api/admin/stats");
  document.querySelector("#users-count").textContent = stats.users;
  document.querySelector("#sessions-count").textContent = stats.active_sessions;
  document.querySelector("#failed-logins-count").textContent = stats.failed_logins_24h;
}

async function loadAudit() {
  const payload = await apiRequest("/api/admin/audit?limit=100");
  auditTableBody.replaceChildren();
  if (!payload.events.length) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 5;
    cell.className = "user-empty";
    cell.textContent = "Aucun événement enregistré.";
    row.append(cell);
    auditTableBody.append(row);
    return;
  }
  for (const event of payload.events) {
    const row = document.createElement("tr");
    row.append(
      makeCell(formatDate(event.created_at)),
      makeCell(event.actor_email),
      makeCell(event.action),
      makeCell(event.target_email),
      makeCell(event.success ? "Réussi" : "Échec"),
    );
    auditTableBody.append(row);
  }
}

function showTemporaryPassword(password) {
  document.querySelector("#temporary-password").textContent = password;
  credentialPanel.hidden = false;
  credentialPanel.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

async function resetPassword(user) {
  if (!window.confirm(`Générer un mot de passe provisoire pour ${user.email} ?`)) return;
  setFeedback("");
  try {
    const payload = await apiRequest(
      `/api/admin/users/${user.id}/reset-password`,
      {
        method: "POST",
        headers: { "X-CSRF-Token": csrfToken },
      },
    );
    showTemporaryPassword(payload.temporary_password);
    setFeedback("Mot de passe réinitialisé ; l’utilisateur devra le changer.");
    await loadAudit();
  } catch (error) {
    setFeedback(error.message, true);
  }
}

async function resetTwoFactor(user) {
  if (!window.confirm(`Réinitialiser la 2FA de ${user.email} ? Ses sessions seront fermées.`)) return;
  setFeedback("");
  try {
    await apiRequest(`/api/admin/users/${user.id}/reset-2fa`, {
      method: "POST",
      headers: { "X-CSRF-Token": csrfToken },
    });
    setFeedback("2FA réinitialisée ; l’utilisateur pourra la configurer à nouveau.");
    await loadAudit();
  } catch (error) {
    setFeedback(error.message, true);
  }
}

async function initializeAdminPage() {
  try {
    const session = await apiRequest("/api/auth/me");
    currentUser = session.user;
    csrfToken = session.csrf_token;
    if (currentUser.must_change_password) {
      window.location.assign("/web/auth.html?v=6");
      return;
    }
    logoutButton.hidden = false;

    if (currentUser.role === "auditor") {
      adminMessage.textContent = "Accès auditeur — consultation du journal uniquement.";
      document.querySelector('[aria-labelledby="user-overview-title"]').hidden = true;
      document.querySelector('[aria-labelledby="user-directory-title"]').hidden = true;
      auditSection.hidden = false;
      await loadAudit();
      setFeedback("Journal d’audit chargé en lecture seule.");
      return;
    }
    if (currentUser.role !== "admin") {
      adminMessage.textContent = "Votre rôle ne permet pas de consulter cette page.";
      return;
    }

    adminMessage.textContent = `Connecté comme ${currentUser.display_name} — les opérations sont journalisées.`;
    createUserButton.disabled = false;
    searchInput.disabled = false;
    roleFilter.disabled = false;
    backendStatus.textContent = "Service local actif";
    backendStatus.classList.remove("is-progress");
    backendStatus.classList.add("is-prototype");
    await Promise.all([loadUsers(), loadStats(), loadAudit()]);
    auditSection.hidden = false;
    setFeedback("Comptes et journal chargés depuis la base locale.");
  } catch (error) {
    if (error.status === 401) {
      adminMessage.textContent = "Connectez-vous pour accéder aux données protégées.";
      loginLink.hidden = false;
      return;
    }
    adminMessage.textContent = "Le backend est inaccessible. Vérifiez que le serveur MedHE est démarré.";
    setFeedback(error.message, true);
  }
}

createUserButton.addEventListener("click", () => {
  createUserForm.hidden = !createUserForm.hidden;
  if (!createUserForm.hidden) createUserForm.elements.display_name.focus();
});

createUserForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  setFeedback("");
  credentialPanel.hidden = true;
  const submitButton = createUserForm.querySelector('button[type="submit"]');
  submitButton.disabled = true;
  try {
    const payload = await apiRequest("/api/admin/users", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrfToken,
      },
      body: JSON.stringify({
        display_name: createUserForm.elements.display_name.value,
        email: createUserForm.elements.email.value,
        role: createUserForm.elements.role.value,
      }),
    });
    createUserForm.reset();
    createUserForm.hidden = true;
    showTemporaryPassword(payload.temporary_password);
    setFeedback("Compte créé. Le mot de passe provisoire ne sera plus affiché après fermeture de cette page.");
    await Promise.all([loadUsers(), loadStats(), loadAudit()]);
  } catch (error) {
    setFeedback(error.message, true);
  } finally {
    submitButton.disabled = false;
  }
});

searchInput.addEventListener("input", () => {
  window.clearTimeout(searchTimer);
  searchTimer = window.setTimeout(() => {
    loadUsers().catch((error) => setFeedback(error.message, true));
  }, 200);
});
roleFilter.addEventListener("change", () => {
  loadUsers().catch((error) => setFeedback(error.message, true));
});

logoutButton.addEventListener("click", async () => {
  logoutButton.disabled = true;
  try {
    await apiRequest("/api/auth/logout", {
      method: "POST",
      headers: { "X-CSRF-Token": csrfToken },
    });
    window.location.assign("/");
  } catch (error) {
    setFeedback(error.message, true);
    logoutButton.disabled = false;
  }
});

initializeAdminPage();
