const feedback = document.querySelector("#reports-feedback");
const downloadButtons = document.querySelectorAll("[data-format]");

async function loadReport(format) {
  const response = await fetch(`/api/reports?format=${encodeURIComponent(format)}`, {
    credentials: "same-origin",
    cache: "no-store",
  });
  const contentType = response.headers.get("content-type") || "";
  if (!response.ok) {
    const payload = contentType.includes("application/json")
      ? await response.json()
      : {};
    throw new Error(payload.message || "Le rapport n’a pas pu être chargé.");
  }
  if (format === "json" && !contentType.toLowerCase().includes("application/json")) {
    throw new Error(
      "Le serveur ne fournit pas l’API MedHE. Arrêtez l’ancien serveur statique et lancez `python3 backend/app.py serve --port 8765`.",
    );
  }
  if (format === "csv" && !contentType.toLowerCase().includes("text/csv")) {
    throw new Error("Le serveur n’a pas généré le fichier CSV attendu.");
  }
  if (format === "pdf" && !contentType.toLowerCase().includes("application/pdf")) {
    throw new Error("Le serveur n’a pas généré le fichier PDF attendu.");
  }
  return response;
}

function showError(message) {
  feedback.textContent = message;
  feedback.className = "results-status auth-status-error";
}

downloadButtons.forEach((button) => {
  button.addEventListener("click", async () => {
    downloadButtons.forEach((item) => {
      item.disabled = true;
    });
    try {
      const response = await loadReport(button.dataset.format);
      const blob = await response.blob();
      const disposition = response.headers.get("content-disposition") || "";
      const filename = disposition.match(/filename="([^"]+)"/)?.[1]
        || `medhe-report.${button.dataset.format}`;
      const link = document.createElement("a");
      const objectUrl = URL.createObjectURL(blob);
      link.href = objectUrl;
      link.download = filename;
      document.body.append(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
      feedback.textContent = "Rapport téléchargé.";
      feedback.className = "results-status";
    } catch (error) {
      showError(error.message);
    } finally {
      downloadButtons.forEach((item) => {
        item.disabled = false;
      });
    }
  });
});

async function initialize() {
  try {
    const response = await loadReport("json");
    const report = await response.json();
    const metrics = report.metrics;
    document.querySelector("#metric-users").textContent = metrics.users;
    document.querySelector("#metric-patients").textContent = metrics.pseudonymous_records;
    document.querySelector("#metric-analyses").textContent = metrics.encrypted_analyses;
    document.querySelector("#metric-inferences").textContent = metrics.encrypted_inferences_24h;
    document.querySelector("#metric-failures").textContent = metrics.failed_logins_24h;
    feedback.textContent = `Rapport généré le ${report.generated_at}.`;
    feedback.className = "results-status";
  } catch (error) {
    showError(error.message);
  }
}

initialize();
