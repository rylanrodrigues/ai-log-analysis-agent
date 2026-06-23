/* This shared file connects each frontend page to the FastAPI backend and only runs features present on that page. */
const elements = {
  uploadForm: document.querySelector("#upload-form"),
  manualForm: document.querySelector("#manual-form"),
  datasetFile: document.querySelector("#dataset-file"),
  fileName: document.querySelector("#file-name"),
  maximumRecords: document.querySelector("#maximum-records"),
  rawLog: document.querySelector("#raw-log"),
  resultsBody: document.querySelector("#results-body"),
  typeFilter: document.querySelector("#type-filter"),
  validationFilter: document.querySelector("#validation-filter"),
  notice: document.querySelector("#notice"),
  refreshButton: document.querySelector("#refresh-button"),
  trainButton: document.querySelector("#train-button"),
  clearButton: document.querySelector("#clear-button"),
  totalLogs: document.querySelector("#total-logs"),
  incidentCount: document.querySelector("#incident-count"),
  reviewedCount: document.querySelector("#reviewed-count"),
  accuracy: document.querySelector("#accuracy"),
  modelAccuracy: document.querySelector("#model-accuracy"),
  modelPrecision: document.querySelector("#model-precision"),
  modelRecall: document.querySelector("#model-recall"),
  modelF1: document.querySelector("#model-f1"),
  trainingSamples: document.querySelector("#training-samples"),
  reviewedSamples: document.querySelector("#reviewed-samples"),
  modelNote: document.querySelector("#model-note"),
  trainedAt: document.querySelector("#trained-at"),
  singleResult: document.querySelector("#single-result"),
  singleResultTitle: document.querySelector("#single-result-title"),
  singleLogType: document.querySelector("#single-log-type"),
  singlePrediction: document.querySelector("#single-prediction"),
  singleConfidence: document.querySelector("#single-confidence"),
  singleSeverity: document.querySelector("#single-severity"),
  singleExplanation: document.querySelector("#single-explanation"),
};

if (elements.datasetFile) {
  elements.datasetFile.addEventListener("change", () => {
    elements.fileName.textContent =
      elements.datasetFile.files[0]?.name ?? "No file selected";
  });
}

if (elements.uploadForm) {
  elements.uploadForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const file = elements.datasetFile.files[0];
    if (!file) return;

    const data = new FormData();
    data.append("file", file);
    data.append("maximum_records", elements.maximumRecords.value);

    await runAction(
      () => request("/api/logs/upload", { method: "POST", body: data }),
      (result) =>
        `${result.processed.toLocaleString()} records analyzed from ${result.filename}. Open the Results page to review them.`,
    );
  });
}

if (elements.manualForm) {
  elements.manualForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    await runAction(
      () =>
        request("/api/logs/analyze", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ raw_log: elements.rawLog.value }),
        }),
      (result) =>
        `Log classified as ${result.log_type}; incident confidence ${formatPercent(result.incident_confidence)}.`,
      renderSingleResult,
    );
  });
}

if (elements.refreshButton) {
  elements.refreshButton.addEventListener("click", loadPageData);
}

if (elements.trainButton) {
  elements.trainButton.addEventListener("click", async () => {
    await runAction(
      () => request("/api/model/train", { method: "POST" }),
      (result) =>
        `Model trained with ${result.training_samples.toLocaleString()} samples. Test accuracy: ${formatPercent(result.accuracy)}.`,
    );
  });
}

if (elements.typeFilter) {
  elements.typeFilter.addEventListener("change", loadLogs);
}

if (elements.validationFilter) {
  elements.validationFilter.addEventListener("change", loadLogs);
}

if (elements.clearButton) {
  elements.clearButton.addEventListener("click", async () => {
    if (!window.confirm("Delete every stored log and analysis result?")) return;
    await runAction(
      () => request("/api/logs", { method: "DELETE" }),
      (result) => `${result.deleted.toLocaleString()} records deleted.`,
    );
  });
}

async function reviewLog(recordId, groundTruth) {
  await runAction(
    () =>
      request(`/api/logs/${recordId}/review`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ground_truth: groundTruth }),
      }),
    (result) =>
      `Record ${recordId} marked ${result.validation_status.replaceAll("_", " ").toLowerCase()}.`,
  );
}

async function runAction(action, successMessage, onSuccess = null) {
  setBusy(true);
  try {
    const result = await action();
    if (onSuccess) onSuccess(result);
    showNotice(successMessage(result), false);
    await loadPageData();
  } catch (error) {
    showNotice(error.message, true);
  } finally {
    setBusy(false);
  }
}

async function loadPageData() {
  const tasks = [];
  if (elements.totalLogs) tasks.push(loadMetrics());
  if (elements.modelAccuracy) tasks.push(loadModelMetrics());
  if (elements.resultsBody) tasks.push(loadLogs());
  await Promise.all(tasks);
}

async function loadMetrics() {
  const metrics = await request("/api/metrics");
  elements.totalLogs.textContent = metrics.total_logs.toLocaleString();
  elements.incidentCount.textContent = metrics.predicted_incidents.toLocaleString();
  elements.reviewedCount.textContent = metrics.reviewed_logs.toLocaleString();
  elements.accuracy.textContent =
    metrics.accuracy === null ? "—" : formatPercent(metrics.accuracy);
}

async function loadModelMetrics() {
  const model = await request("/api/model");
  elements.modelAccuracy.textContent = formatPercent(model.accuracy);
  elements.modelPrecision.textContent = formatPercent(model.precision);
  elements.modelRecall.textContent = formatPercent(model.recall);
  elements.modelF1.textContent = formatPercent(model.f1_score);
  elements.trainingSamples.textContent = model.training_samples.toLocaleString();
  elements.reviewedSamples.textContent = model.reviewed_samples.toLocaleString();
  elements.modelNote.textContent =
    `${model.note} Evaluation uses ${model.held_out_samples.toLocaleString()} held-out examples that are not used for training.`;
  elements.trainedAt.textContent =
    `Last trained: ${new Date(model.trained_at).toLocaleString()}`;
}

async function loadLogs() {
  const parameters = new URLSearchParams({ limit: "100" });
  if (elements.typeFilter?.value) {
    parameters.set("log_type", elements.typeFilter.value);
  }
  if (elements.validationFilter?.value) {
    parameters.set("validation_status", elements.validationFilter.value);
  }

  const logs = await request(`/api/logs?${parameters.toString()}`);
  renderLogs(logs);
}

function renderSingleResult(result) {
  elements.singleResult.classList.remove("hidden");
  elements.singleResultTitle.textContent =
    result.incident_prediction ? "Possible incident detected" : "Log appears normal";
  elements.singleLogType.textContent = capitalize(result.log_type);
  elements.singlePrediction.textContent =
    result.incident_prediction ? "Incident" : "Normal";
  elements.singleConfidence.textContent = formatPercent(result.incident_confidence);
  elements.singleSeverity.textContent = capitalize(result.severity);
  elements.singleExplanation.textContent = result.explanation;
}

function renderLogs(logs) {
  if (!logs.length) {
    elements.resultsBody.innerHTML =
      '<tr><td colspan="7" class="empty-row">No logs found. Upload a dataset or analyze a log.</td></tr>';
    return;
  }

  elements.resultsBody.innerHTML = logs
    .map(
      (log) => `
        <tr>
          <td>${log.id}</td>
          <td class="log-cell">
            <div class="raw-log" title="${escapeHtml(log.raw_log)}">${escapeHtml(log.raw_log)}</div>
            <div class="reason">${escapeHtml(log.explanation)}</div>
          </td>
          <td>
            <span class="badge ${escapeHtml(log.log_type)}">${escapeHtml(log.log_type)}</span>
            <div class="reason">${formatPercent(log.type_confidence)} confidence</div>
          </td>
          <td>
            <strong>${log.incident_prediction ? "Incident" : "Normal"}</strong>
            <div class="reason">${formatPercent(log.incident_confidence)} confidence</div>
          </td>
          <td><span class="badge ${escapeHtml(log.severity)}">${escapeHtml(log.severity)}</span></td>
          <td><span class="badge ${escapeHtml(log.validation_status)}">${escapeHtml(log.validation_status.replaceAll("_", " "))}</span></td>
          <td>
            <div class="review-actions">
              <button class="review-button" data-id="${log.id}" data-truth="true">Incident</button>
              <button class="review-button" data-id="${log.id}" data-truth="false">Benign</button>
            </div>
          </td>
        </tr>
      `,
    )
    .join("");

  document.querySelectorAll(".review-button").forEach((button) => {
    button.addEventListener("click", () => {
      reviewLog(Number(button.dataset.id), button.dataset.truth === "true");
    });
  });
}

async function request(url, options = {}) {
  const response = await fetch(url, options);
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(payload.detail ?? `Request failed with status ${response.status}.`);
  }
  return payload;
}

function showNotice(message, isError) {
  if (!elements.notice) return;
  elements.notice.textContent = message;
  elements.notice.classList.remove("hidden", "error");
  if (isError) elements.notice.classList.add("error");
}

function setBusy(isBusy) {
  document.querySelectorAll("button").forEach((button) => {
    button.disabled = isBusy;
  });
}

function formatPercent(value) {
  return `${(value * 100).toFixed(1)}%`;
}

function capitalize(value) {
  return value.charAt(0).toUpperCase() + value.slice(1);
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

loadPageData().catch((error) => showNotice(error.message, true));
