let state = {
  csrfToken: "",
  user: null,
  reports: [],
  dashboard: { stats: { total: 0, clear: 0, review: 0 }, recent: [], capabilities: {} },
  settings: { emailUpdates: true, crossCompare: true, retainFiles: false }
};
let activeFilter = "";
let reportQuery = "";
let renderVersion = 0;

const appRoot = document.getElementById("app");
const toastRegion = document.getElementById("toast-region");

function escapeHTML(value = "") {
  return String(value).replace(/[&<>"']/g, (character) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[character]);
}

function icon(name) {
  return `<i data-lucide="${name}"></i>`;
}

function refreshIcons() {
  if (window.lucide) window.lucide.createIcons({ attrs: { "stroke-width": 1.8 } });
}

async function api(url, options = {}) {
  const headers = new Headers(options.headers || {});
  const method = (options.method || "GET").toUpperCase();
  if (method !== "GET" && method !== "HEAD") headers.set("X-CSRF-Token", state.csrfToken);
  if (options.body && !(options.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const response = await fetch(url, { ...options, method, headers, credentials: "same-origin" });
  const type = response.headers.get("content-type") || "";
  const payload = type.includes("application/json") ? await response.json() : {};
  if (!response.ok) {
    const error = new Error(payload.error || `Request failed (${response.status}).`);
    error.status = response.status;
    throw error;
  }
  if (payload.csrf_token) state.csrfToken = payload.csrf_token;
  return payload;
}

function currentRoute() {
  const [route, id] = location.hash.replace(/^#\/?/, "").split("/");
  return { route: route || "dashboard", id };
}

function initials(name = "") {
  return name.split(/\s+/).slice(0, 2).map((part) => part[0] || "").join("").toUpperCase();
}

function formatDate(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

function formatBytes(bytes = 0) {
  return bytes < 1024 * 1024 ? `${Math.max(1, Math.round(bytes / 1024))} KB` : `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function statusClass(status = "") {
  if (status === "No automated flags") return "neutral";
  if (/unavailable|review/i.test(status)) return "review";
  return "neutral";
}

function reportRow(report) {
  const isPdf = report.name.toLowerCase().endsWith(".pdf");
  return `<tr><td><div class="doc-cell"><span class="file-icon">${icon(isPdf ? "file-text" : "image")}</span><div><strong>${escapeHTML(report.name)}</strong><span>${escapeHTML(report.id)} · ${escapeHTML(report.type)}</span></div></div></td><td>${escapeHTML(formatDate(report.date))}</td><td><span class="status ${statusClass(report.status)}">${escapeHTML(report.status)}</span></td><td><button class="row-action" type="button" title="Open report" aria-label="Open ${escapeHTML(report.name)}" data-report="${escapeHTML(report.id)}">${icon("arrow-up-right")}</button></td></tr>`;
}

function reportTable(reports, emptyText) {
  if (!reports.length) return `<div class="empty-state">${icon("files")}<div>${escapeHTML(emptyText)}</div></div>`;
  return `<div class="table-wrap"><table><thead><tr><th>DOCUMENT</th><th>DATE ADDED</th><th>RESULT</th><th></th></tr></thead><tbody>${reports.map(reportRow).join("")}</tbody></table></div>`;
}

function shell(content, active) {
  const nav = [
    ["dashboard", "layout-dashboard", "Overview"],
    ["reports", "files", "Documents", String(state.dashboard.stats.total)],
    ["upload", "file-up", "New analysis"],
    ["settings", "settings-2", "Settings"]
  ];
  const title = active === "report" ? "Report" : active.charAt(0).toUpperCase() + active.slice(1);
  return `<div class="layout"><aside class="sidebar" aria-label="Main navigation">
    <a class="brand" href="#dashboard"><span class="brand-mark">${icon("shield-check")}</span><span class="brand-name">DocuShield</span></a>
    <div class="nav-label">Workspace</div><nav class="nav-list">${nav.map(([route, symbol, label, count]) => `<a class="nav-link ${active === route ? "active" : ""}" href="#${route}" ${active === route ? 'aria-current="page"' : ""}>${icon(symbol)}<span>${label}</span>${count ? `<small class="nav-count">${escapeHTML(count)}</small>` : ""}</a>`).join("")}</nav>
    <div class="sidebar-bottom"><div class="privacy-note"><strong>${icon("lock-keyhole")} Private workspace</strong><p>Uploaded files are private to your account and are not served from the public frontend.</p></div>
      <div class="profile"><span class="avatar">${escapeHTML(initials(state.user.name))}</span><div class="profile-copy"><strong>${escapeHTML(state.user.name)}</strong><span>${escapeHTML(state.user.email)}</span></div><button class="icon-button" type="button" title="Sign out" aria-label="Sign out" data-action="logout">${icon("log-out")}</button></div>
    </div></aside><section class="workspace"><header class="topbar"><div class="crumb">Workspace ${icon("chevron-right")} <strong>${escapeHTML(title)}</strong></div><div class="topbar-actions"><label class="search-wrap">${icon("search")}<input class="search-input" id="global-search" type="search" placeholder="Search documents" aria-label="Search documents"></label><button class="icon-button" type="button" title="System status" aria-label="System status" data-action="health">${icon("activity")}</button></div></header><main class="page" id="main-content">${content}</main></section></div>`;
}

function dashboardView() {
  const { stats, recent, capabilities } = state.dashboard;
  const ocrMessage = capabilities.ocr_available ? `Tesseract ${escapeHTML(capabilities.ocr_version || "ready")}` : escapeHTML(capabilities.ocr_reason || "Not configured");
  return `<div class="page-heading"><div><p class="eyebrow">Document review workspace</p><h1>Good morning, ${escapeHTML(state.user.name.split(" ")[0])}</h1><p class="page-subtitle">Track uploaded files and review automated extraction results.</p></div><a class="button" href="#upload">${icon("plus")} Analyze documents</a></div>
    <section class="metric-grid" aria-label="Workspace metrics"><article class="metric"><div class="metric-top">Documents screened <span class="metric-icon">${icon("files")}</span></div><div class="metric-value">${stats.total}</div><div class="metric-foot">Saved to your workspace</div></article><article class="metric"><div class="metric-top">No automated flags <span class="metric-icon">${icon("badge-check")}</span></div><div class="metric-value">${stats.clear}</div><div class="metric-foot">Not a confirmation of authenticity</div></article><article class="metric"><div class="metric-top">Needs review <span class="metric-icon alert">${icon("scan-eye")}</span></div><div class="metric-value">${stats.review}</div><div class="metric-foot">Human review advised</div></article><article class="metric"><div class="metric-top">OCR readiness <span class="metric-icon">${icon("scan-text")}</span></div><div class="metric-value" style="font-size:15px">${capabilities.ocr_available ? "Available" : "Setup needed"}</div><div class="metric-foot">${ocrMessage}</div></article></section>
    <section class="dashboard-grid"><article class="panel"><div class="panel-head"><div><h2>Recent documents</h2><p>Latest files in your workspace</p></div><a class="text-link" href="#reports">All documents ${icon("arrow-right")}</a></div>${reportTable(recent, "No documents yet. Upload a file to start a review.")}</article>
    <article class="panel health-panel"><div class="panel-head"><div><h2>Analysis services</h2><p>Current server configuration</p></div></div><div class="health-list service-list"><div class="health-row"><span>${icon("scan-text")} OCR engine</span><strong>${capabilities.ocr_available ? "Ready" : "Unavailable"}</strong></div><div class="health-row"><span>${icon("brain-circuit")} Tampering model</span><strong>${capabilities.tampering_model?.available ? "Experimental" : "Not configured"}</strong></div><div class="health-row"><span>${icon("git-compare-arrows")} Field comparison</span><strong>Available</strong></div></div><div class="service-note">${escapeHTML(capabilities.tampering_model?.scope || "No tampering model trained.")} This model is a review aid, not proof of authenticity.</div></article></section>`;
}

function reportsView() {
  const filters = [["", "All reports"], ["No automated flags", "No automated flags"], ["Review recommended", "Review recommended"], ["OCR unavailable", "OCR unavailable"]];
  return `<div class="page-heading"><div><p class="eyebrow">Verification history</p><h1>Documents</h1><p class="page-subtitle">Your uploaded documents and their screening reports.</p></div><a class="button" href="#upload">${icon("plus")} New analysis</a></div><div class="filter-bar" role="group" aria-label="Filter documents">${filters.map(([key, label]) => `<button class="filter-chip ${activeFilter === key ? "selected" : ""}" type="button" data-filter="${escapeHTML(key)}">${escapeHTML(label)}</button>`).join("")}</div><section class="panel">${reportTable(state.reports, "No reports match this view.")}</section>`;
}

function uploadView() {
  return `<div class="page-heading"><div><p class="eyebrow">Document screening</p><h1>New analysis</h1><p class="page-subtitle">Upload up to five documents for OCR and cross-document review.</p></div></div>
    <div class="upload-layout"><section class="panel upload-main"><form id="upload-form">
      <div class="field"><label for="document-type">Document category</label><select id="document-type" name="category"><option>Academic certificate</option><option>Identity proof</option><option>Financial statement</option><option>Employment record</option><option>Other document</option></select></div>
      <div class="field"><label for="document-files">Document files</label><label class="dropzone" id="dropzone" for="document-files"><span><span class="dropzone-icon">${icon("cloud-upload")}</span><strong>Drop files here or browse</strong><p>PDF, JPG or PNG · Up to 10 MB per file · Five files maximum</p></span><input id="document-files" type="file" accept=".pdf,.jpg,.jpeg,.png,application/pdf,image/jpeg,image/png" multiple></label><div class="file-list" id="file-list"></div></div>
      <div class="check-options"><label class="check-option"><input id="compare-check" name="compare" type="checkbox" ${state.settings.crossCompare ? "checked" : ""}><span><strong>Compare fields across these files</strong><span>Surface differences in OCR-extracted names, emails, phone numbers and identifiers.</span></span></label><label class="check-option"><input id="integrity-check" name="visual_checks" type="checkbox" checked><span><strong>Include experimental visual screening</strong><span>Runs the synthetic-data model and image recompression metric. Results are review aids only.</span></span></label></div>
      <div class="demo-notice">${icon("info")}<span>Files are stored privately for your account. Scanned PDFs and images require Tesseract on the server. The experimental model was trained on synthetic edits only.</span></div>
      <div class="result-actions"><button class="button" id="analyze-button" type="submit">${icon("scan-search")} Upload and analyze</button><button class="button secondary" type="button" data-action="clear-files">Clear files</button></div>
      <div class="progress-wrap" id="progress-wrap"><div class="progress-copy"><span id="progress-label">Uploading and analyzing...</span><span id="progress-number">0%</span></div><div class="progress-track"><div class="progress-fill" id="progress-fill"></div></div></div>
    </form></section><aside><section class="panel side-panel"><h3>Review workflow</h3><div class="step-list"><div class="step"><span class="step-number">1</span><div class="step-copy"><strong>Upload a supported file</strong><p>Files are checked by signature and size before processing.</p></div></div><div class="step"><span class="step-number">2</span><div class="step-copy"><strong>Extract and compare</strong><p>OCR output and basic field differences are saved to your report.</p></div></div><div class="step"><span class="step-number">3</span><div class="step-copy"><strong>Review the original</strong><p>Automated screening cannot determine document authenticity.</p></div></div></div><div class="side-divider"></div><h3>Accepted formats</h3><div class="format-list"><span class="format-tag">PDF</span><span class="format-tag">JPG</span><span class="format-tag">JPEG</span><span class="format-tag">PNG</span></div></section></aside></div>`;
}

function settingsView() {
  const rows = [
    ["emailUpdates", "Email notifications", "Email delivery is not configured in this local build."],
    ["crossCompare", "Cross-document comparison", "Enable field comparison by default for new analyses."],
    ["retainFiles", "Remember filenames in history", "Filenames are always needed to identify saved reports."]
  ];
  return `<div class="page-heading"><div><p class="eyebrow">Workspace preferences</p><h1>Settings</h1><p class="page-subtitle">Update your account and analysis defaults.</p></div></div><div class="settings-layout"><section class="panel settings-section"><h2>Profile</h2><p>Your account information.</p><div class="field"><label for="profile-name">Name</label><input id="profile-name" type="text" value="${escapeHTML(state.user.name)}"></div><div class="field"><label for="profile-email">Email</label><input id="profile-email" type="email" value="${escapeHTML(state.user.email)}"></div><button class="button small" type="button" data-action="save-profile">Save profile</button></section><section class="panel settings-section"><h2>Analysis preferences</h2><p>Defaults are stored in your account.</p>${rows.map(([key, title, description]) => `<div class="setting-row"><div><strong>${title}</strong><span>${description}</span></div><button class="switch" type="button" role="switch" aria-checked="${state.settings[key]}" aria-label="${title}" data-setting="${key}"></button></div>`).join("")}</section><section class="panel settings-section"><h2>Service status</h2><p>Tesseract must be installed on the server for OCR. No tampering model is bundled.</p><a class="text-link" href="#dashboard">View workspace status ${icon("arrow-right")}</a></section></div>`;
}

function reportView(report) {
  const fields = Object.entries(report.fields || {}).filter(([, values]) => values && values.length);
  const findings = report.findings || [];
  const signal = report.tampering_signal;
  const scoreText = signal?.available ? `${Math.round(signal.risk_score * 100)}% experimental patch score` : "Not configured";
  const modelNote = signal?.available ? signal.note : "The model has not screened this report.";
  return `<div class="page-heading"><div><p class="eyebrow">Report ${escapeHTML(report.id)}</p><h1>${escapeHTML(report.name)}</h1><p class="page-subtitle">${escapeHTML(report.type)} · ${escapeHTML(formatDate(report.date))} · ${report.pages} page${report.pages === 1 ? "" : "s"} · ${formatBytes(report.file_size)}</p></div><a class="button secondary" href="#reports">${icon("arrow-left")} All documents</a></div><div class="report-banner">${icon("triangle-alert")}<div><strong>Experimental model; not validated on real documents</strong><p>Confirm extracted details against the original. This model was trained on synthetic edits and cannot determine authenticity or prove tampering.</p></div></div><div class="result-grid"><section class="panel"><div class="result-summary"><span class="result-status-icon">${icon(report.extraction_available ? "scan-text" : "scan-eye")}</span><div><h2>${escapeHTML(report.status)}</h2><p>Text extraction ${report.extraction_available ? "completed" : "unavailable"}. Review all findings manually.</p></div></div><div class="field-list"><div class="field-row"><span>Document</span><strong>${escapeHTML(report.name)}</strong></div><div class="field-row"><span>Category</span><strong>${escapeHTML(report.type)}</strong></div><div class="field-row"><span>Report ID</span><strong>${escapeHTML(report.id)}</strong></div><div class="field-row"><span>Extraction method</span><strong>${escapeHTML(report.extraction_method)}</strong></div><div class="field-row"><span>Experimental model</span><strong>${escapeHTML(scoreText)}</strong></div>${signal?.available ? `<div class="field-row"><span>Model signal</span><strong>${signal.review_recommended ? "Review recommended" : "No signal raised"}</strong></div>` : ""}${report.ocr_available ? `<div class="field-row"><span>OCR engine</span><strong>Tesseract</strong></div>` : ""}${fields.map(([name, values]) => `<div class="field-row"><span>${escapeHTML(name.replaceAll("_", " "))}</span><strong>${escapeHTML(values.join(", "))}</strong></div>`).join("")}${report.visual_signal ? `<div class="field-row"><span>${escapeHTML(report.visual_signal.metric)}</span><strong>${escapeHTML(report.visual_signal.value)}</strong></div>` : ""}</div>${signal?.available ? `<div class="service-note">${escapeHTML(modelNote)}</div>` : ""}${report.ocr_text ? `<details class="ocr-details"><summary>Show extracted text</summary><pre>${escapeHTML(report.ocr_text)}</pre></details>` : ""}</section><section class="panel"><div class="panel-head"><div><h2>Review notes</h2><p>Automated screening observations</p></div></div><div class="finding-list">${findings.map((finding) => `<div class="finding">${icon("circle-alert")}<span>${escapeHTML(finding)}</span></div>`).join("") || `<div class="finding">${icon("info")}<span>No findings are available for this report.</span></div>`}</div></section></div><div class="result-actions"><button class="button" type="button" data-action="download-report" data-report-id="${escapeHTML(report.id)}">${icon("download")} Download report</button><button class="button secondary" type="button" data-action="download-file" data-report-id="${escapeHTML(report.id)}">${icon("file-down")} Download original</button><button class="button secondary" type="button" data-action="delete-report" data-report-id="${escapeHTML(report.id)}">${icon("trash-2")} Delete</button></div>`;
}

function authView(mode) {
  const register = mode === "register";
  return `<main class="auth-screen"><section class="auth-art"><a class="brand" href="#login"><span class="brand-mark">${icon("shield-check")}</span><span>DocuShield</span></a><div class="auth-art-content"><p class="eyebrow auth-eyebrow">DOCUMENT REVIEW WORKSPACE</p><h1>Make every document <span>count.</span></h1><p>Organize files, extract text and compare key details in one private workspace.</p><div class="auth-visual"><div class="auth-visual-head"><span>DOCUMENT SCAN</span><span>HUMAN REVIEW</span></div><div class="auth-doc"><span class="auth-doc-mark">${icon("file-check-2")}</span><span class="auth-lines"><i></i><i></i><i></i></span></div><div class="auth-check">${icon("circle-check")} OCR and field comparison tools</div></div></div><div class="auth-footer">DocuShield · Automated results require human review</div></section><section class="auth-form-wrap"><form class="auth-form" id="auth-form"><h2>${register ? "Create your account" : "Welcome back"}</h2><p>${register ? "Register to create a private document workspace." : "Sign in to continue to your document workspace."}</p>${register ? `<div class="field"><label for="auth-name">Full name</label><input id="auth-name" name="name" type="text" placeholder="Your name" autocomplete="name" minlength="2" maxlength="100" required></div>` : ""}<div class="field"><label for="auth-email">Work email</label><input id="auth-email" name="email" type="email" placeholder="you@company.com" autocomplete="email" required></div><div class="field"><label for="auth-password">Password</label><input id="auth-password" name="password" type="password" placeholder="At least 8 characters" minlength="8" autocomplete="${register ? "new-password" : "current-password"}" required></div><button class="button" type="submit">${register ? "Create account" : "Sign in"} ${icon("arrow-right")}</button><div class="auth-switch">${register ? "Already have an account?" : "New to DocuShield?"} <button type="button" data-auth-mode="${register ? "login" : "register"}">${register ? "Sign in" : "Create an account"}</button></div></form></section></main>`;
}

async function render() {
  const version = ++renderVersion;
  const { route, id } = currentRoute();
  if (!state.user && !["login", "register"].includes(route)) {
    location.hash = "login";
    return;
  }
  if (state.user && ["login", "register"].includes(route)) {
    location.hash = "dashboard";
    return;
  }
  if (!state.user) {
    appRoot.innerHTML = authView(route);
    refreshIcons();
    return;
  }
  try {
    let content;
    let active = route;
    if (route === "dashboard") {
      state.dashboard = await api("/api/dashboard");
      content = dashboardView();
    } else if (route === "reports") {
      const params = new URLSearchParams();
      if (reportQuery) params.set("q", reportQuery);
      if (activeFilter) params.set("status", activeFilter);
      const result = await api(`/api/reports?${params}`);
      state.reports = result.reports;
      content = reportsView();
    } else if (route === "upload") {
      const result = await api("/api/settings");
      state.settings = result.settings;
      content = uploadView();
    } else if (route === "settings") {
      const result = await api("/api/settings");
      state.settings = result.settings;
      content = settingsView();
    } else if (route === "report" && id) {
      const result = await api(`/api/reports/${encodeURIComponent(id)}`);
      content = reportView(result.report);
      active = "report";
    } else {
      content = `<div class="empty-state">${icon("file-question")}<div>Page not found.</div></div>`;
    }
    if (version !== renderVersion) return;
    appRoot.innerHTML = shell(content, active);
    refreshIcons();
    bindSearch();
    if (route === "upload") bindUpload();
  } catch (error) {
    if (error.status === 401) {
      state.user = null;
      location.hash = "login";
      return;
    }
    if (version === renderVersion) appRoot.innerHTML = `<main class="page"><div class="report-banner">${icon("triangle-alert")}<div><strong>Could not load this page</strong><p>${escapeHTML(error.message)}</p></div></div><button class="button" type="button" data-action="retry">${icon("refresh-cw")} Retry</button></main>`;
    refreshIcons();
  }
}

function showToast(message) {
  const toast = document.createElement("div");
  toast.className = "toast";
  toast.innerHTML = `${icon("circle-check")}<span>${escapeHTML(message)}</span>`;
  toastRegion.append(toast);
  refreshIcons();
  setTimeout(() => toast.remove(), 3500);
}

function bindSearch() {
  const input = document.getElementById("global-search");
  if (!input) return;
  input.value = reportQuery;
  input.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      reportQuery = input.value.trim();
      activeFilter = "";
      location.hash = "reports";
      if (currentRoute().route === "reports") render();
    }
  });
}

function bindUpload() {
  const input = document.getElementById("document-files");
  const zone = document.getElementById("dropzone");
  input.addEventListener("change", () => renderSelectedFiles(input.files));
  zone.addEventListener("dragover", (event) => { event.preventDefault(); zone.classList.add("drag-over"); });
  zone.addEventListener("dragleave", () => zone.classList.remove("drag-over"));
  zone.addEventListener("drop", (event) => {
    event.preventDefault();
    zone.classList.remove("drag-over");
    if (event.dataTransfer.files.length) {
      const transfer = new DataTransfer();
      for (const file of event.dataTransfer.files) transfer.items.add(file);
      input.files = transfer.files;
      renderSelectedFiles(input.files);
    }
  });
}

function renderSelectedFiles(files) {
  const list = document.getElementById("file-list");
  if (!list) return;
  list.innerHTML = Array.from(files).map((file) => `<span class="file-row"><span class="file-icon">${icon(file.name.toLowerCase().endsWith(".pdf") ? "file-text" : "image")}</span><span class="file-row-copy"><strong>${escapeHTML(file.name)}</strong><span>${formatBytes(file.size)}</span></span></span>`).join("");
  refreshIcons();
}

async function submitUpload(form) {
  const input = document.getElementById("document-files");
  if (!input.files.length) return showToast("Add at least one document to continue.");
  const button = document.getElementById("analyze-button");
  const progress = document.getElementById("progress-wrap");
  const fill = document.getElementById("progress-fill");
  const label = document.getElementById("progress-label");
  const percent = document.getElementById("progress-number");
  const payload = new FormData();
  for (const file of input.files) payload.append("documents", file);
  payload.set("category", form.elements.category.value);
  payload.set("compare", String(form.elements.compare.checked));
  payload.set("visual_checks", String(form.elements.visual_checks.checked));
  button.disabled = true;
  progress.classList.add("visible");
  fill.style.width = "30%";
  percent.textContent = "...";
  label.textContent = "Uploading and analyzing documents...";
  try {
    const result = await api("/api/upload", { method: "POST", body: payload });
    state.dashboard = await api("/api/dashboard");
    fill.style.width = "100%";
    percent.textContent = "100%";
    label.textContent = "Report ready";
    showToast(result.capabilities.ocr_available ? "Analysis report created." : "Report created; OCR needs server setup.");
    location.hash = `report/${result.reports[0].id}`;
  } catch (error) {
    button.disabled = false;
    progress.classList.remove("visible");
    showToast(error.message);
  }
}

async function downloadResponse(url, filename) {
  const response = await fetch(url, { credentials: "same-origin" });
  if (!response.ok) {
    const payload = await response.json().catch(() => ({}));
    throw new Error(payload.error || "Download failed.");
  }
  const blob = await response.blob();
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = objectUrl;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(objectUrl);
}

document.addEventListener("click", async (event) => {
  const target = event.target.closest("[data-action], [data-filter], [data-report], [data-setting], [data-auth-mode]");
  if (!target) return;
  try {
    if (target.dataset.authMode) {
      location.hash = target.dataset.authMode;
    } else if (target.dataset.filter !== undefined) {
      activeFilter = target.dataset.filter;
      reportQuery = "";
      await render();
    } else if (target.dataset.report) {
      location.hash = `report/${encodeURIComponent(target.dataset.report)}`;
    } else if (target.dataset.setting) {
      const key = target.dataset.setting;
      const value = !state.settings[key];
      const result = await api("/api/settings", { method: "PATCH", body: JSON.stringify({ [key]: value }) });
      state.settings = result.settings;
      target.setAttribute("aria-checked", String(value));
    } else if (target.dataset.action === "logout") {
      const result = await api("/api/logout", { method: "POST", body: "{}" });
      state.csrfToken = result.csrf_token;
      state.user = null;
      location.hash = "login";
    } else if (target.dataset.action === "health") {
      const result = await api("/api/health");
      const capability = result.capabilities;
      showToast(capability.ocr_available ? `OCR ready: Tesseract ${capability.ocr_version}` : capability.ocr_reason);
    } else if (target.dataset.action === "retry") {
      await render();
    } else if (target.dataset.action === "clear-files") {
      document.getElementById("document-files").value = "";
      renderSelectedFiles([]);
      showToast("Selected files cleared.");
    } else if (target.dataset.action === "save-profile") {
      const result = await api("/api/profile", {
        method: "PATCH",
        body: JSON.stringify({ name: document.getElementById("profile-name").value.trim(), email: document.getElementById("profile-email").value.trim() })
      });
      state.user = result.user;
      await render();
      showToast("Profile updated.");
    } else if (target.dataset.action === "download-report") {
      await downloadResponse(`/api/reports/${encodeURIComponent(target.dataset.reportId)}/download`, `${target.dataset.reportId}-report.json`);
    } else if (target.dataset.action === "download-file") {
      await downloadResponse(`/api/reports/${encodeURIComponent(target.dataset.reportId)}/file`, "document-download");
    } else if (target.dataset.action === "delete-report") {
      if (window.confirm("Delete this document and its report permanently?")) {
        await api(`/api/reports/${encodeURIComponent(target.dataset.reportId)}`, { method: "DELETE" });
        showToast("Document and report deleted.");
        location.hash = "reports";
      }
    }
  } catch (error) {
    showToast(error.message);
  }
});

document.addEventListener("submit", async (event) => {
  if (event.target.id === "auth-form") {
    event.preventDefault();
    const form = event.target;
    const data = Object.fromEntries(new FormData(form));
    const endpoint = currentRoute().route === "register" ? "/api/register" : "/api/login";
    const button = form.querySelector("button[type=submit]");
    button.disabled = true;
    try {
      const result = await api(endpoint, { method: "POST", body: JSON.stringify(data) });
      state.user = result.user;
      state.dashboard = { stats: { total: 0, clear: 0, review: 0 }, recent: [], capabilities: {} };
      location.hash = "dashboard";
    } catch (error) {
      showToast(error.message);
      button.disabled = false;
    }
  } else if (event.target.id === "upload-form") {
    event.preventDefault();
    await submitUpload(event.target);
  }
});

window.addEventListener("hashchange", render);

async function boot() {
  try {
    const sessionInfo = await api("/api/session");
    state.csrfToken = sessionInfo.csrf_token;
    state.user = sessionInfo.user;
    if (!state.user && !["login", "register"].includes(currentRoute().route)) location.hash = "login";
    else render();
  } catch (error) {
    appRoot.innerHTML = `<main class="page"><h1>DocuShield server unavailable</h1><p class="page-subtitle">Open this app through the Flask server at <code>http://127.0.0.1:5000</code>.</p><p>${escapeHTML(error.message)}</p></main>`;
  }
}

boot();