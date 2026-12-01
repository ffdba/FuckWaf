const state = {
  token: "",
  inputType: "url",
  action: "auto",
  jobId: null,
  eventSource: null,
  lastSeq: 0,
  running: false,
  latestResponse: null,
  report: null,
  proxies: [],
  proxyStatus: new Map(),
  stats: {
    requests: 0,
    blocked: 0,
    candidates: 0,
    verified: 0,
    proxies: 0,
  },
};

const elements = {
  pageTitle: document.getElementById("pageTitle"),
  pageSubtitle: document.getElementById("pageSubtitle"),
  connectionBadge: document.getElementById("connectionBadge"),
  jobBadge: document.getElementById("jobBadge"),
  jobStateText: document.getElementById("jobStateText"),
  jobPulse: document.getElementById("jobPulse"),
  serverDot: document.getElementById("serverDot"),
  versionLabel: document.getElementById("versionLabel"),
  startButton: document.getElementById("startButton"),
  inspectButton: document.getElementById("inspectButton"),
  inputHint: document.getElementById("inputHint"),
  parameterInput: document.getElementById("parameterInput"),
  authorizedInput: document.getElementById("authorizedInput"),
  eventStream: document.getElementById("eventStream"),
  eventsEmpty: document.getElementById("eventsEmpty"),
  responseEmpty: document.getElementById("responseEmpty"),
  responseView: document.getElementById("responseView"),
  responseStatus: document.getElementById("responseStatus"),
  responseReason: document.getElementById("responseReason"),
  responseMeta: document.getElementById("responseMeta"),
  responseBody: document.getElementById("responseBody"),
  responseHeaders: document.getElementById("responseHeaders"),
  reportEmpty: document.getElementById("reportEmpty"),
  reportView: document.getElementById("reportView"),
  reportJson: document.getElementById("reportJson"),
  proxyTextarea: document.getElementById("proxyTextarea"),
  proxyList: document.getElementById("proxyList"),
  proxySummary: document.getElementById("proxySummary"),
  proxySelectionLabel: document.getElementById("proxySelectionLabel"),
  railProxyCount: document.getElementById("railProxyCount"),
  useProxyInput: document.getElementById("useProxyInput"),
  toastRegion: document.getElementById("toastRegion"),
};

initialize().catch((error) => {
  showToast(error.message || String(error), "error");
});

async function initialize() {
  const query = new URLSearchParams(window.location.search);
  state.token =
    query.get("token") || sessionStorage.getItem("fuckwaf.dashboard.token") || "";
  if (!state.token) {
    throw new Error("缺少工作台访问令牌，请从终端输出的 READY 地址打开");
  }
  sessionStorage.setItem("fuckwaf.dashboard.token", state.token);
  if (query.has("token")) {
    history.replaceState({}, "", `${window.location.pathname}`);
  }
  restoreProxies();
  bindNavigation();
  bindInputTabs();
  bindActionTabs();
  bindResultTabs();
  bindResponseTabs();
  bindActions();
  bindProxyActions();
  bindInspection();
  updateProxyUi();
  await checkHealth();
}

async function api(path, options = {}) {
  const headers = new Headers(options.headers || {});
  headers.set("X-FuckWaf-Token", state.token);
  if (options.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const response = await fetch(path, { ...options, headers });
  let payload = null;
  const contentType = response.headers.get("content-type") || "";
  if (contentType.includes("application/json")) {
    payload = await response.json();
  } else {
    payload = await response.text();
  }
  if (!response.ok) {
    const message =
      payload && typeof payload === "object" && payload.error
        ? payload.error
        : `HTTP ${response.status}`;
    throw new Error(message);
  }
  return payload;
}

async function checkHealth() {
  try {
    const health = await api("/api/health");
    elements.serverDot.classList.add("is-online");
    elements.connectionBadge.textContent = `本地服务 · ${health.version}`;
    elements.versionLabel.textContent = `v${health.version}`;
  } catch (error) {
    elements.serverDot.classList.remove("is-online");
    elements.connectionBadge.textContent = "服务异常";
    throw error;
  }
}

function bindNavigation() {
  document.querySelectorAll(".rail-item[data-view]").forEach((button) => {
    button.addEventListener("click", () => {
      const view = button.dataset.view;
      document.querySelectorAll(".rail-item[data-view]").forEach((item) => {
        item.classList.toggle("is-active", item === button);
      });
      document.querySelectorAll(".view").forEach((pane) => {
        pane.classList.toggle("is-active", pane.id === `${view}View`);
      });
      if (view === "proxies") {
        elements.pageTitle.textContent = "代理池";
        elements.pageSubtitle.textContent = "HTTP / HTTPS / SOCKS5";
      } else {
        elements.pageTitle.textContent = "测试工作台";
        elements.pageSubtitle.textContent = "HTTP / HTTP2 / Parser Differential";
      }
    });
  });
}

function bindInputTabs() {
  document.querySelectorAll("#inputTabs [data-input]").forEach((button) => {
    button.addEventListener("click", () => {
      state.inputType = button.dataset.input;
      document.querySelectorAll("#inputTabs [data-input]").forEach((item) => {
        item.classList.toggle("is-active", item === button);
      });
      document.querySelectorAll("[data-input-pane]").forEach((pane) => {
        pane.classList.toggle(
          "is-active",
          pane.dataset.inputPane === state.inputType,
        );
      });
      elements.inputHint.textContent = "等待解析";
    });
  });
}

function bindActionTabs() {
  document.querySelectorAll("#actionTabs [data-action]").forEach((button) => {
    button.addEventListener("click", () => {
      state.action = button.dataset.action;
      document.querySelectorAll("#actionTabs [data-action]").forEach((item) => {
        item.classList.toggle("is-active", item === button);
      });
    });
  });
}

function bindResultTabs() {
  document.querySelectorAll("#resultTabs [data-result]").forEach((button) => {
    button.addEventListener("click", () => switchResultTab(button.dataset.result));
  });
}

function bindResponseTabs() {
  document.querySelectorAll("[data-response-tab]").forEach((button) => {
    button.addEventListener("click", () => {
      document.querySelectorAll("[data-response-tab]").forEach((item) => {
        item.classList.toggle("is-active", item === button);
      });
      document.querySelectorAll("[data-response-pane]").forEach((pane) => {
        const active = pane.dataset.responsePane === button.dataset.responseTab;
        pane.hidden = !active;
        pane.classList.toggle("is-active", active);
      });
    });
  });
}

function bindActions() {
  elements.startButton.addEventListener("click", startJob);
  document.getElementById("resetRequestButton").addEventListener("click", resetRequest);
  document.getElementById("copyReportButton").addEventListener("click", async () => {
    if (!state.report) {
      return;
    }
    try {
      await navigator.clipboard.writeText(
        JSON.stringify(state.report, null, 2),
      );
      showToast("结果 JSON 已复制", "success");
    } catch {
      showToast("浏览器拒绝了剪贴板访问", "error");
    }
  });
}

function bindInspection() {
  elements.inspectButton.addEventListener("click", inspectRequest);
  ["urlInput", "headersInput", "bodyInput", "rawInput", "curlInput"].forEach(
    (id) => {
      const input = document.getElementById(id);
      let timer = null;
      input.addEventListener("input", () => {
        window.clearTimeout(timer);
        timer = window.setTimeout(() => {
          if (id === "urlInput" && !input.value.trim()) {
            return;
          }
          inspectRequest({ quiet: true });
        }, 550);
      });
    },
  );
}

function bindProxyActions() {
  document.getElementById("importProxyButton").addEventListener("click", () => {
    document.getElementById("proxyFileInput").click();
  });
  document.getElementById("proxyFileInput").addEventListener("change", async (event) => {
    const file = event.target.files?.[0];
    if (!file) {
      return;
    }
    const text = await file.text();
    appendProxyText(text);
    event.target.value = "";
    showToast(`已导入 ${file.name}`, "success");
  });
  document.getElementById("checkProxiesButton").addEventListener("click", checkProxies);
  document.getElementById("applyProxiesButton").addEventListener("click", applyProxies);
  document.getElementById("clearProxiesButton").addEventListener("click", clearProxies);
  elements.proxyTextarea.addEventListener("input", () => {
    state.proxies = parseProxyLines(elements.proxyTextarea.value);
    state.proxyStatus.clear();
    persistProxies();
    updateProxyUi();
  });
  elements.useProxyInput.addEventListener("change", () => {
    if (elements.useProxyInput.checked && state.proxies.length === 0) {
      elements.useProxyInput.checked = false;
      showToast("代理池为空", "error");
    }
  });
}

async function inspectRequest({ quiet = false } = {}) {
  try {
    const input = collectInput();
    const result = await api("/api/inspect", {
      method: "POST",
      body: JSON.stringify(input),
    });
    elements.inputHint.textContent = `${result.method} · ${result.host} · ${result.fields.length} 参数`;
    elements.inputHint.title = result.fields
      .slice(0, 12)
      .map((field) => `${field.location}.${field.name}`)
      .join("\n");
    if (!elements.parameterInput.value && result.fields.length > 0) {
      const candidate =
        result.fields.find((field) => field.priority >= 50) || result.fields[0];
      elements.parameterInput.value = candidate.name;
    }
    if (!quiet) {
      showToast(`已解析 ${result.fields.length} 个参数字段`, "success");
    }
  } catch (error) {
    elements.inputHint.textContent = "解析失败";
    if (!quiet) {
      showToast(error.message, "error");
    }
  }
}

function collectInput() {
  if (state.inputType === "url") {
    return {
      type: "url",
      scheme: "https",
      method: document.getElementById("methodInput").value,
      url: document.getElementById("urlInput").value.trim(),
      headers: document.getElementById("headersInput").value,
      body: document.getElementById("bodyInput").value,
    };
  }
  if (state.inputType === "raw") {
    return {
      type: "raw",
      scheme: document.getElementById("rawSchemeInput").value,
      raw: document.getElementById("rawInput").value,
    };
  }
  return {
    type: "curl",
    curl: document.getElementById("curlInput").value,
  };
}

function collectJobPayload() {
  const proxyValues = elements.useProxyInput.checked
    ? state.proxies.map((item) => item.raw)
    : [];
  return {
    input: collectInput(),
    action: state.action,
    authorized: elements.authorizedInput.checked,
    options: {
      parameter: elements.parameterInput.value.trim(),
      payload_type: document.getElementById("payloadTypeInput").value,
      payload: document.getElementById("payloadInput").value.trim(),
      marker: document.getElementById("markerInput").value.trim(),
      strategy: "auto",
      waf: document.getElementById("wafInput").value,
      profile: document.getElementById("profileInput").value,
      http_version: document.getElementById("httpVersionInput").value,
      max_requests: numericValue("maxRequestsInput", 40),
      delay: numericValue("delayInput", 0.2),
      timeout: numericValue("timeoutInput", 12),
      adaptive_rounds: 2,
      adaptive_max_variants: 12,
      stop_on_confidence: 90,
      stop_after_blocks: 5,
      insecure: document.getElementById("insecureInput").checked,
      proxy_pool: proxyValues,
      proxy_mode: document.getElementById("proxyModeInput").value,
    },
  };
}

async function startJob() {
  if (state.running) {
    return;
  }
  if (!elements.authorizedInput.checked) {
    showToast("请先确认目标已获授权", "error");
    elements.authorizedInput.focus();
    return;
  }
  let payload;
  try {
    payload = collectJobPayload();
    if (!hasRequestInput(payload.input)) {
      throw new Error("请输入 URL 或请求包");
    }
  } catch (error) {
    showToast(error.message, "error");
    return;
  }
  resetResultView();
  setRunning(true);
  try {
    const created = await api("/api/jobs", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    state.jobId = created.job_id;
    state.stats.proxies = payload.options.proxy_pool.length;
    updateStats();
    connectJobEvents(created.job_id);
  } catch (error) {
    setRunning(false);
    setJobStatus("failed", error.message);
    showToast(error.message, "error");
  }
}

function connectJobEvents(jobId) {
  if (state.eventSource) {
    state.eventSource.close();
  }
  const source = new EventSource(
    `/api/jobs/${encodeURIComponent(jobId)}/events?token=${encodeURIComponent(
      state.token,
    )}&after=${state.lastSeq}`,
  );
  state.eventSource = source;
  source.onopen = () => {
    setJobStatus("running", "正在连接实时事件");
  };
  source.onmessage = (event) => {
    let item;
    try {
      item = JSON.parse(event.data);
    } catch {
      return;
    }
    processJobEvent(item);
  };
  source.onerror = () => {
    if (!state.running) {
      source.close();
      return;
    }
    setJobStatus("running", "正在重连实时事件");
  };
}

function processJobEvent(event) {
  state.lastSeq = Math.max(state.lastSeq, Number(event.seq || 0));
  appendEvent(event);
  updateStatsFromEvent(event);
  if (event.data?.response) {
    state.latestResponse = normalizeResponse(event.data.response);
    renderResponse(state.latestResponse);
  }
  if (event.type === "fingerprint") {
    if (event.data?.probe) {
      state.latestResponse = normalizeResponse(event.data.probe);
      renderResponse(state.latestResponse);
    }
  }
  if (event.type === "status") {
    setJobStatus(event.data?.status || "running", event.message);
    if (event.data?.status === "completed") {
      finishJob();
    }
  }
  if (event.type === "complete") {
    setJobStatus("running", "正在生成结果");
  }
  if (event.type === "error") {
    finishJob(event.data?.error || event.message, true);
  }
}

async function finishJob(errorMessage = null, failed = false) {
  if (state.eventSource) {
    state.eventSource.close();
    state.eventSource = null;
  }
  state.running = false;
  elements.startButton.disabled = false;
  if (failed) {
    setJobStatus("failed", errorMessage || "任务失败");
    showToast(errorMessage || "任务失败", "error");
    return;
  }
  setJobStatus("completed", "任务完成");
  if (!state.jobId) {
    return;
  }
  try {
    const job = await api(`/api/jobs/${encodeURIComponent(state.jobId)}`);
    state.report = job.result || job;
    elements.reportEmpty.hidden = true;
    elements.reportView.hidden = false;
    elements.reportJson.textContent = JSON.stringify(state.report, null, 2);
    showToast("测试完成，结果已生成", "success");
  } catch (error) {
    setJobStatus("failed", error.message);
    showToast(error.message, "error");
  }
}

function appendEvent(event) {
  elements.eventsEmpty.hidden = true;
  elements.eventStream.classList.add("has-events");
  const level = eventLevel(event);
  const row = document.createElement("button");
  row.type = "button";
  row.className = "event-row";
  row.dataset.level = level;
  if (event.data?.response) {
    row.classList.add("is-clickable");
    row.addEventListener("click", () => {
      state.latestResponse = normalizeResponse(event.data.response);
      renderResponse(state.latestResponse);
      switchResultTab("response");
    });
  }

  const time = document.createElement("span");
  time.className = "event-time";
  time.textContent = formatTime(event.created_at);
  const dot = document.createElement("span");
  dot.className = "event-icon";
  const copy = document.createElement("span");
  copy.className = "event-copy";
  const message = document.createElement("span");
  message.className = "event-message";
  message.textContent = event.message;
  const detail = document.createElement("span");
  detail.className = "event-detail";
  detail.textContent = eventDetail(event);
  copy.append(message, detail);
  const status = document.createElement("span");
  status.className = "event-status";
  status.textContent = eventStatus(event);
  row.append(time, dot, copy, status);
  elements.eventStream.append(row);
  elements.eventStream.scrollTop = elements.eventStream.scrollHeight;
}

function eventLevel(event) {
  if (event.type === "error") {
    return "danger";
  }
  if (event.type === "complete" || event.type === "fingerprint") {
    return "accent";
  }
  if (event.type === "attempt") {
    if (event.data?.verified) {
      return "success";
    }
    if (event.data?.analysis?.blocked || event.data?.analysis?.rate_limited) {
      return "danger";
    }
    if (event.data?.waf_bypassed) {
      return "success";
    }
    return "warning";
  }
  if (event.type === "response") {
    return event.data?.response?.error ? "danger" : "accent";
  }
  return "default";
}

function eventDetail(event) {
  const data = event.data || {};
  const parts = [];
  if (data.phase) {
    parts.push(data.phase);
  }
  if (data.strategy) {
    parts.push(data.strategy);
  }
  if (data.response?.status != null) {
    parts.push(`HTTP ${data.response.status}`);
  }
  if (data.response?.elapsed_ms != null) {
    parts.push(`${Math.round(data.response.elapsed_ms)} ms`);
  }
  if (data.response?.via_proxy) {
    parts.push(data.response.via_proxy);
  }
  if (data.analysis?.confidence != null) {
    parts.push(`置信度 ${data.analysis.confidence}`);
  }
  if (data.profile_name) {
    parts.push(data.profile_name);
  }
  return parts.join(" · ");
}

function eventStatus(event) {
  if (event.type === "attempt") {
    return event.data?.analysis?.verdict || "";
  }
  if (event.type === "response") {
    return event.data?.response?.status == null
      ? "ERR"
      : String(event.data.response.status);
  }
  return "";
}

function updateStatsFromEvent(event) {
  if (event.type === "response" || event.type === "attempt") {
    state.stats.requests += 1;
  }
  const analysis = event.data?.analysis;
  if (analysis?.blocked || analysis?.rate_limited || analysis?.challenge) {
    state.stats.blocked += 1;
  }
  if (
    ["BYPASS_CANDIDATE", "WAF_BYPASS_ONLY"].includes(analysis?.verdict) ||
    event.data?.waf_bypassed
  ) {
    state.stats.candidates += 1;
  }
  if (event.data?.verified) {
    state.stats.verified += 1;
  }
  if (event.type === "fingerprint" && event.data?.proxy_count != null) {
    state.stats.proxies = event.data.proxy_count;
  }
  updateStats();
}

function updateStats() {
  document.getElementById("statRequests").textContent = state.stats.requests;
  document.getElementById("statBlocked").textContent = state.stats.blocked;
  document.getElementById("statCandidates").textContent = state.stats.candidates;
  document.getElementById("statVerified").textContent = state.stats.verified;
  document.getElementById("statProxies").textContent = state.stats.proxies;
}

function renderResponse(response) {
  elements.responseEmpty.hidden = true;
  elements.responseView.hidden = false;
  const status = response.status == null ? "ERR" : String(response.status);
  elements.responseStatus.textContent = status;
  elements.responseStatus.classList.toggle(
    "is-blocked",
    response.error || response.status == null || response.status >= 400,
  );
  elements.responseReason.textContent = response.reason || response.error || "-";
  const meta = [];
  if (response.http_version) {
    meta.push(response.http_version);
  }
  if (response.elapsed_ms != null) {
    meta.push(`${Math.round(response.elapsed_ms)} ms`);
  }
  if (response.body_length != null) {
    meta.push(`${formatBytes(response.body_length)}`);
  }
  if (response.via_proxy) {
    meta.push(response.via_proxy);
  }
  elements.responseMeta.textContent = meta.join(" · ");
  elements.responseBody.textContent =
    response.error || response.body_preview || "(空响应)";
  elements.responseHeaders.replaceChildren();
  normalizeHeaders(response.headers).forEach(({ name, value }) => {
    const row = document.createElement("div");
    row.className = "header-row";
    const nameNode = document.createElement("span");
    nameNode.className = "header-name";
    nameNode.textContent = name;
    const valueNode = document.createElement("span");
    valueNode.className = "header-value";
    valueNode.textContent = value;
    row.append(nameNode, valueNode);
    elements.responseHeaders.append(row);
  });
}

function normalizeResponse(response) {
  return {
    status: response.status ?? null,
    reason: response.reason || "",
    headers: response.headers || [],
    body_preview:
      response.body_preview || response.body || response.error || "",
    body_length: response.body_length ?? 0,
    elapsed_ms: response.elapsed_ms ?? 0,
    error: response.error || null,
    http_version: response.http_version || "",
    via_proxy: response.via_proxy || null,
  };
}

function normalizeHeaders(headers) {
  if (!Array.isArray(headers)) {
    return [];
  }
  return headers.map((item) => {
    if (Array.isArray(item)) {
      return { name: String(item[0] || ""), value: String(item[1] || "") };
    }
    return {
      name: String(item.name || ""),
      value: String(item.value || ""),
    };
  });
}

function switchResultTab(tab) {
  document.querySelectorAll("#resultTabs [data-result]").forEach((button) => {
    button.classList.toggle("is-active", button.dataset.result === tab);
  });
  document.querySelectorAll("[data-result-pane]").forEach((pane) => {
    pane.classList.toggle("is-active", pane.dataset.resultPane === tab);
  });
}

function setRunning(running) {
  state.running = running;
  elements.startButton.disabled = running;
  elements.jobPulse.classList.toggle("is-running", running);
  if (running) {
    elements.jobBadge.textContent = "运行中";
    elements.jobBadge.className = "badge is-running";
    elements.jobStateText.textContent = "正在提交任务";
    switchResultTab("events");
  }
}

function setJobStatus(status, message) {
  elements.jobStateText.textContent = message || status;
  if (status === "running") {
    elements.jobBadge.textContent = "运行中";
    elements.jobBadge.className = "badge is-running";
    elements.jobPulse.classList.add("is-running");
  } else if (status === "failed") {
    elements.jobBadge.textContent = "失败";
    elements.jobBadge.className = "badge is-failed";
    elements.jobPulse.classList.remove("is-running");
  } else if (status === "completed") {
    elements.jobBadge.textContent = "完成";
    elements.jobBadge.className = "badge is-running";
    elements.jobPulse.classList.remove("is-running");
  } else {
    elements.jobBadge.textContent = "空闲";
    elements.jobBadge.className = "badge";
  }
}

function resetResultView() {
  state.lastSeq = 0;
  state.report = null;
  state.latestResponse = null;
  state.stats = {
    requests: 0,
    blocked: 0,
    candidates: 0,
    verified: 0,
    proxies: state.stats.proxies,
  };
  updateStats();
  elements.eventStream.replaceChildren();
  elements.eventStream.classList.remove("has-events");
  elements.eventsEmpty.hidden = false;
  elements.responseEmpty.hidden = false;
  elements.responseView.hidden = true;
  elements.reportEmpty.hidden = false;
  elements.reportView.hidden = true;
  elements.reportJson.textContent = "";
}

function resetRequest() {
  document.getElementById("urlInput").value = "";
  document.getElementById("headersInput").value = "";
  document.getElementById("bodyInput").value = "";
  document.getElementById("rawInput").value = "";
  document.getElementById("curlInput").value = "";
  document.getElementById("payloadInput").value = "";
  document.getElementById("markerInput").value = "";
  elements.parameterInput.value = "";
  elements.inputHint.textContent = "等待解析";
  elements.authorizedInput.checked = false;
}

function hasRequestInput(input) {
  if (input.type === "url") {
    return Boolean(input.url);
  }
  if (input.type === "raw") {
    return Boolean(input.raw?.trim());
  }
  return Boolean(input.curl?.trim());
}

function numericValue(id, fallback) {
  const value = Number(document.getElementById(id).value);
  return Number.isFinite(value) ? value : fallback;
}

async function checkProxies() {
  const proxies = parseProxyLines(elements.proxyTextarea.value);
  if (proxies.length === 0) {
    showToast("代理池为空", "error");
    return;
  }
  state.proxies = proxies;
  const button = document.getElementById("checkProxiesButton");
  button.disabled = true;
  try {
    const result = await api("/api/proxies/check", {
      method: "POST",
      body: JSON.stringify({
        proxies: proxies.map((item) => item.raw),
        timeout: 3,
      }),
    });
    state.proxyStatus.clear();
    (result.proxies || []).forEach((item) => {
      state.proxyStatus.set(item.label, item);
    });
    renderProxyList();
    const online = (result.proxies || []).filter((item) => item.ok).length;
    showToast(`${online}/${result.proxies.length} 个代理可连接`, "success");
  } catch (error) {
    showToast(error.message, "error");
  } finally {
    button.disabled = false;
  }
}

function applyProxies() {
  state.proxies = parseProxyLines(elements.proxyTextarea.value);
  if (state.proxies.length === 0) {
    showToast("代理池为空", "error");
    return;
  }
  persistProxies();
  updateProxyUi();
  elements.useProxyInput.checked = true;
  showToast(`已启用 ${state.proxies.length} 个代理`, "success");
  document.querySelector('.rail-item[data-view="workspace"]').click();
}

function clearProxies() {
  state.proxies = [];
  state.proxyStatus.clear();
  elements.proxyTextarea.value = "";
  elements.useProxyInput.checked = false;
  persistProxies();
  updateProxyUi();
}

function appendProxyText(text) {
  const existing = elements.proxyTextarea.value.trim();
  const addition = text.trim();
  elements.proxyTextarea.value = [existing, addition].filter(Boolean).join("\n");
  state.proxies = parseProxyLines(elements.proxyTextarea.value);
  state.proxyStatus.clear();
  persistProxies();
  updateProxyUi();
}

function parseProxyLines(text) {
  const seen = new Set();
  return String(text || "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("#"))
    .map((raw) => {
      const label = safeProxyLabel(raw);
      return { raw, label };
    })
    .filter((item) => {
      if (seen.has(item.raw)) {
        return false;
      }
      seen.add(item.raw);
      return true;
    });
}

function safeProxyLabel(raw) {
  try {
    const value = raw.includes("://") ? raw : `http://${raw}`;
    const parsed = new URL(value);
    const port = parsed.port || (parsed.protocol === "socks5:" ? "1080" : "8080");
    return `${parsed.protocol}//${parsed.hostname}:${port}`;
  } catch {
    return raw.replace(/\/\/[^/@]+@/, "//");
  }
}

function renderProxyList() {
  elements.proxyList.replaceChildren();
  if (state.proxies.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = "代理池为空";
    elements.proxyList.append(empty);
    return;
  }
  state.proxies.forEach((proxy) => {
    const status = state.proxyStatus.get(proxy.label);
    const row = document.createElement("div");
    row.className = "proxy-row";
    const dot = document.createElement("span");
    dot.className = "proxy-state";
    if (status?.ok) {
      dot.classList.add("is-ok");
    } else if (status && !status.ok) {
      dot.classList.add("is-fail");
    }
    const main = document.createElement("div");
    main.className = "proxy-main";
    const label = document.createElement("div");
    label.className = "proxy-label";
    label.textContent = proxy.label;
    const detail = document.createElement("div");
    detail.className = "proxy-detail";
    detail.textContent =
      status?.error || (status?.authenticated ? "认证代理" : "就绪");
    main.append(label, detail);
    const latency = document.createElement("span");
    latency.className = "proxy-latency";
    latency.textContent =
      status?.elapsed_ms != null ? `${status.elapsed_ms} ms` : "未检查";
    row.append(dot, main, latency);
    elements.proxyList.append(row);
  });
}

function updateProxyUi() {
  elements.railProxyCount.textContent = String(state.proxies.length);
  elements.proxySummary.textContent = `${state.proxies.length} 个代理`;
  elements.proxySelectionLabel.textContent =
    state.proxies.length > 0 ? `${state.proxies.length} 个可用` : "未导入";
  renderProxyList();
  persistProxies();
}

function persistProxies() {
  try {
    sessionStorage.setItem(
      "fuckwaf.dashboard.proxies",
      JSON.stringify(state.proxies.map((item) => item.raw)),
    );
  } catch {
    return;
  }
}

function restoreProxies() {
  try {
    const raw = JSON.parse(
      sessionStorage.getItem("fuckwaf.dashboard.proxies") || "[]",
    );
    if (Array.isArray(raw)) {
      elements.proxyTextarea.value = raw.join("\n");
      state.proxies = parseProxyLines(elements.proxyTextarea.value);
    }
  } catch {
    state.proxies = [];
  }
}

function showToast(message, type = "") {
  const toast = document.createElement("div");
  toast.className = "toast";
  if (type === "error") {
    toast.classList.add("is-error");
  } else if (type === "success") {
    toast.classList.add("is-success");
  }
  toast.textContent = message;
  elements.toastRegion.append(toast);
  window.setTimeout(() => toast.remove(), 3600);
}

function formatTime(value) {
  if (!value) {
    return "--:--:--";
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return String(value).slice(11, 19);
  }
  return date.toLocaleTimeString("zh-CN", { hour12: false });
}

function formatBytes(value) {
  const number = Number(value || 0);
  if (number < 1024) {
    return `${number} B`;
  }
  if (number < 1024 * 1024) {
    return `${(number / 1024).toFixed(1)} KB`;
  }
  return `${(number / 1024 / 1024).toFixed(1)} MB`;
}
