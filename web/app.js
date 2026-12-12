const menuToggle = document.querySelector(".menu-toggle");
const navigation = document.querySelector(".primary-navigation");
const loginButton = document.querySelector(".login-button");

const pageRoles = {
  "dashboard.html": ["admin", "doctor", "researcher", "client", "auditor"],
  "users.html": ["admin", "auditor"],
  "patients.html": ["admin", "doctor", "researcher", "client"],
  "security.html": ["admin", "doctor", "researcher", "client", "auditor"],
  "reports.html": ["admin", "auditor"],
  "results.html": ["admin", "researcher"],
  "inference.html": ["admin", "doctor", "researcher", "client"],
};

function requiredRoles(element) {
  const declaredRoles = element.dataset.roleAccess;
  if (declaredRoles) return declaredRoles.split(/\s+/);

  const href = element.getAttribute("href");
  if (!href) return null;
  let url;
  try {
    url = new URL(href, window.location.href);
  } catch {
    return null;
  }
  if (url.origin !== window.location.origin) return null;
  return pageRoles[url.pathname.split("/").pop()] || null;
}

document.querySelectorAll("a[href], [data-role-access]").forEach((element) => {
  if (requiredRoles(element)) element.hidden = true;
});

menuToggle?.addEventListener("click", () => {
  const isOpen = menuToggle.getAttribute("aria-expanded") === "true";
  menuToggle.setAttribute("aria-expanded", String(!isOpen));
  navigation.classList.toggle("is-open", !isOpen);
});

navigation?.addEventListener("click", (event) => {
  if (event.target.closest(".nav-link")) {
    menuToggle.setAttribute("aria-expanded", "false");
    navigation.classList.remove("is-open");
  }
});

const currentPage = document.body.dataset.page;
document.querySelectorAll("[data-page-link]").forEach((link) => {
  const isCurrentPage = link.dataset.pageLink === currentPage;
  link.classList.toggle("is-active", isCurrentPage);
  if (isCurrentPage) link.setAttribute("aria-current", "page");
  else link.removeAttribute("aria-current");
});

function isAllowed(element, role) {
  const roles = requiredRoles(element);
  return !roles || (role && roles.includes(role));
}

function applyRole(user) {
  const role = user?.role || "";
  document.querySelectorAll("a[href], [data-role-access]").forEach((element) => {
    element.hidden = !isAllowed(element, role);
  });
  if (loginButton) {
    if (user) {
      loginButton.href = "/web/dashboard.html";
      loginButton.textContent = "Mon espace";
    } else {
      loginButton.href = "/web/auth.html";
      loginButton.textContent = "Se connecter";
    }
  }
}

async function loadCurrentRole() {
  try {
    const response = await fetch("/api/auth/me", {
      credentials: "same-origin",
      cache: "no-store",
    });
    if (!response.ok) {
      applyRole(null);
      return;
    }
    const session = await response.json();
    if (session.user.must_change_password) {
      window.location.assign("/web/auth.html");
      return;
    }
    applyRole(session.user);
  } catch {
    applyRole(null);
  }
}

loadCurrentRole();
