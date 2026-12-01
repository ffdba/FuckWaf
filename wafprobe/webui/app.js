const state = {
  token: "",
  inputType: "url",
  action: "auto",
  jobId: null,
  eventSource: null,
  lastSeq: 0,
  running: false,
  exchanges: [],
  exchangeFilter: "all",
  selectedExchange: null,
  openExchanges: new Set(),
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
  eventTable: document.getElementById("eventTable"),
  eventsEmpty: document.getElementById("eventsEmpty"),
  responseEmpty: document.getElementById("responseEmpty"),
  responseView: document.getElementById("responseView"),
  exchangeCount: document.getElementById("exchangeCount"),
  exchangeList: document.getElementById("exchangeList"),
  reportEmpty: document.getElementById("reportEmpty"),
  reportView: document.getElementById("reportView"),
  resultInterpretation: document.getElementById("resultInterpretation"),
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
  bindExchangeFilters();
  bindActions();
  bindProxyActions();
  bindInspection();
  updateProxyUi();
  setFlowStep("request");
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
      setFlowStep("request");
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
      setFlowStep("configure");
    });
  });
}

function bindResultTabs() {
  document.querySelectorAll("#resultTabs [data-result]").forEach((button) => {
    button.addEventListener("click", () => switchResultTab(button.dataset.result));
  });
}

function bindExchangeFilters() {
  document.querySelectorAll("[data-exchange-filter]").forEach((button) => {
    button.addEventListener("click", () => {
      state.exchangeFilter = button.dataset.exchangeFilter;
      document.querySelectorAll("[data-exchange-filter]").forEach((item) => {
        item.classList.toggle("is-active", item === button);
      });
      renderExchangeList();
    });
  });
  elements.exchangeList.addEventListener("click", async (event) => {
    const button = event.target.closest("[data-copy-exchange]");
    if (!button) {
      return;
    }
    event.preventDefault();
    event.stopPropagation();
    const text = state.exchanges.find(
      (item) => String(item.seq) === button.dataset.seq,
    )?.[button.dataset.copyExchange];
    if (!text) {
      return;
    }
    try {
      await navigator.clipboard.writeText(text);
      showToast(
        `${button.dataset.copyExchange === "responsePacket" ? "响应包" : "请求包"}已复制`,
        "success",
      );
    } catch {
      showToast("浏览器拒绝了剪贴板访问", "error");
    }
  });
  elements.exchangeList.addEventListener(
    "toggle",
    (event) => {
      const details = event.target.closest(".exchange-item");
      if (!details) {
        return;
      }
      const seq = details.id.replace("exchange-", "");
      if (details.open) {
        state.openExchanges.add(seq);
      } else {
        state.openExchanges.delete(seq);
      }
    },
    true,
  );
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
        setFlowStep("request");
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
    setFlowStep("inspect");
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
      auto_max_fields: numericValue("autoMaxFieldsInput", 2),
      auto_max_families: numericValue("autoMaxFamiliesInput", 2),
      auto_max_requests: numericValue("autoMaxRequestsInput", 16),
      auto_max_payloads: 6,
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
  setFlowStep("run");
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
  if (event.data?.request && event.data?.response) {
    addExchange(event);
  }
  appendEvent(event);
  updateStatsFromEvent(event);
  if (event.type === "response" || event.type === "attempt") {
    setFlowStep("review");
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
  setFlowStep("review");
  if (!state.jobId) {
    return;
  }
  try {
    const job = await api(`/api/jobs/${encodeURIComponent(state.jobId)}`);
    state.report = job.result || job;
    elements.reportEmpty.hidden = true;
    elements.reportView.hidden = false;
    renderInterpretation(state.report);
    elements.reportJson.textContent = JSON.stringify(state.report, null, 2);
    switchResultTab("report");
    showToast("测试完成，结果已生成", "success");
  } catch (error) {
    setJobStatus("failed", error.message);
    showToast(error.message, "error");
  }
}

function appendEvent(event) {
  elements.eventsEmpty.hidden = true;
  elements.eventTable.hidden = false;
  const level = eventLevel(event);
  const row = document.createElement("button");
  row.type = "button";
  row.className = "event-row";
  row.dataset.level = level;
  if (event.data?.request && event.data?.response) {
    row.classList.add("is-clickable");
    row.addEventListener("click", () => {
      openExchange(event.seq);
    });
  }

  const time = document.createElement("span");
  time.className = "event-time-cell";
  time.textContent = formatTime(event.created_at);
  const phase = phaseChip(event);

  const requestCell = document.createElement("span");
  requestCell.className = "event-request-cell";
  const requestLine = document.createElement("strong");
  requestLine.textContent = eventRequestLine(event);
  const message = document.createElement("small");
  message.textContent = event.message;
  requestCell.append(requestLine, message);

  const statusCell = document.createElement("span");
  statusCell.className = "event-status-cell";
  const responseStatus = event.data?.response?.status;
  if (responseStatus != null) {
    statusCell.append(statusChip(responseStatus));
  }
  const verdict = event.data?.analysis?.verdict || event.data?.verdict;
  if (verdict) {
    const verdictNode = document.createElement("span");
    verdictNode.className = `verdict-chip ${verdictClass(verdict)}`;
    verdictNode.textContent = verdict;
    statusCell.append(verdictNode);
  }

  const timing = document.createElement("span");
  timing.className = "event-timing-cell";
  const timingParts = [];
  if (event.data?.response?.elapsed_ms != null) {
    timingParts.push(`${Math.round(event.data.response.elapsed_ms)} ms`);
  }
  if (event.data?.response?.via_proxy) {
    timingParts.push(shortProxy(event.data.response.via_proxy));
  }
  timing.textContent = timingParts.join("\n") || "-";
  row.append(time, phase, requestCell, statusCell, timing);
  elements.eventStream.append(row);
  elements.eventStream.scrollTop = elements.eventStream.scrollHeight;
}

function eventLevel(event) {
  if (event.type === "error") {
    return "danger";
  }
  if (
    event.type === "complete" ||
    event.type === "fingerprint" ||
    event.type === "plan"
  ) {
    return "accent";
  }
  if (event.type === "finding") {
    return event.data?.verified ? "success" : "warning";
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

function phaseChip(event) {
  const chip = document.createElement("span");
  const phase = eventPhase(event);
  chip.className = `phase-chip phase-${phase.key}`;
  chip.textContent = phase.label;
  return chip;
}

function eventRequestLine(event) {
  const request = event.data?.request;
  if (request) {
    return `${request.method || "GET"} ${shortRequestTarget(request)}`;
  }
  if (event.type === "request") {
    return `${event.data?.method || "GET"} ${event.data?.url || ""}`;
  }
  if (event.data?.strategy) {
    return event.data.strategy;
  }
  if (event.data?.profile_name) {
    return event.data.profile_name;
  }
  if (event.type === "plan") {
    return `${event.data?.hypotheses?.length || 0} 个攻击假设`;
  }
  if (event.type === "finding") {
    return event.data?.vuln_name || "漏洞结论";
  }
  const labels = {
    status: "任务状态",
    phase: "执行阶段",
    inspect: "请求语义",
    fingerprint: "WAF 指纹",
    plan: "攻击规划",
    finding: "验证结论",
    complete: "任务汇总",
    error: "执行错误",
  };
  return labels[event.type] || eventPhase(event).label;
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

function addExchange(event) {
  if (state.exchanges.some((item) => item.seq === event.seq)) {
    return;
  }
  const request = normalizeRequest(event.data.request);
  const response = normalizeResponse(event.data.response);
  const exchange = {
    seq: event.seq,
    phase: exchangePhase(event),
    request,
    response,
    requestPacket: formatRequestPacket(request),
    responsePacket: formatResponsePacket(response),
    analysis: event.data.analysis || null,
    verdict: event.data.analysis?.verdict || event.data.verdict || null,
    blocked: isBlockedExchange(response, event.data.analysis),
    createdAt: event.created_at,
  };
  state.exchanges.push(exchange);
  elements.responseEmpty.hidden = true;
  elements.responseView.hidden = false;
  renderExchangeList();
}

function renderExchangeList() {
  const filtered = state.exchanges.filter((item) => {
    if (state.exchangeFilter === "blocked") {
      return item.blocked;
    }
    if (state.exchangeFilter === "passed") {
      return !item.blocked;
    }
    return true;
  });
  elements.exchangeCount.textContent = `${filtered.length} / ${state.exchanges.length} 条`;
  elements.exchangeList.replaceChildren();
  if (filtered.length === 0) {
    const empty = document.createElement("div");
    empty.className = "exchange-empty";
    empty.textContent = state.exchanges.length
      ? "当前筛选条件没有结果"
      : "暂无请求与响应交换";
    elements.exchangeList.append(empty);
    return;
  }
  filtered.forEach((exchange) => {
    elements.exchangeList.append(buildExchangeItem(exchange));
  });
}

function buildExchangeItem(exchange) {
  const details = document.createElement("details");
  details.className = `exchange-item ${exchange.blocked ? "is-blocked" : "is-passed"}`;
  details.id = `exchange-${exchange.seq}`;
  if (state.openExchanges.has(String(exchange.seq))) {
    details.open = true;
  }

  const summary = document.createElement("summary");
  summary.className = "exchange-summary";
  const index = document.createElement("span");
  index.className = "exchange-index";
  index.textContent = `#${String(exchange.seq).padStart(2, "0")}`;
  const requestLine = document.createElement("span");
  requestLine.className = "exchange-request-line";
  requestLine.textContent = `${exchange.request.method} ${shortRequestTarget(exchange.request)}`;
  const phase = document.createElement("span");
  phase.className = `phase-chip phase-${exchange.phase.key}`;
  phase.textContent = exchange.phase.label;
  const status = statusChip(exchange.response.status);
  const verdict = document.createElement("span");
  verdict.className = `verdict-chip ${verdictClass(exchange.verdict || "")}`;
  verdict.textContent = exchange.verdict || (exchange.blocked ? "BLOCKED" : "PASSED");
  const timing = document.createElement("span");
  timing.className = "exchange-timing";
  const bits = [];
  if (exchange.response.elapsed_ms != null) {
    bits.push(`${Math.round(exchange.response.elapsed_ms)} ms`);
  }
  if (exchange.response.via_proxy) {
    bits.push(shortProxy(exchange.response.via_proxy));
  }
  timing.textContent = bits.join(" · ");
  summary.append(index, requestLine, phase, status, verdict, timing);

  const body = document.createElement("div");
  body.className = "exchange-body";
  body.append(
    buildPacketPanel(
      "请求包",
      exchange.requestPacket,
      exchange.seq,
      "requestPacket",
    ),
    buildPacketPanel(
      "响应包",
      exchange.responsePacket,
      exchange.seq,
      "responsePacket",
    ),
  );
  details.append(summary, body);
  return details;
}

function buildPacketPanel(title, text, seq, copyField) {
  const panel = document.createElement("section");
  panel.className = "packet-panel";
  const head = document.createElement("div");
  head.className = "packet-head";
  const label = document.createElement("strong");
  label.textContent = title;
  const copy = document.createElement("button");
  copy.type = "button";
  copy.className = "mini-button";
  copy.dataset.copyExchange = copyField;
  copy.dataset.seq = seq;
  copy.textContent = "复制";
  head.append(label, copy);
  const code = document.createElement("pre");
  code.className = "packet-code";
  code.textContent = text || "(空)";
  panel.append(head, code);
  return panel;
}

function openExchange(seq) {
  state.selectedExchange = String(seq);
  state.openExchanges.add(String(seq));
  state.exchangeFilter = "all";
  document.querySelectorAll("[data-exchange-filter]").forEach((button) => {
    button.classList.toggle("is-active", button.dataset.exchangeFilter === "all");
  });
  renderExchangeList();
  switchResultTab("response");
  requestAnimationFrame(() => {
    const item = document.getElementById(`exchange-${seq}`);
    if (item) {
      item.open = true;
      item.scrollIntoView({ block: "nearest", behavior: "smooth" });
    }
  });
}

function normalizeRequest(request) {
  return {
    method: request.method || "GET",
    url: request.url || "",
    target: request.target || request.url || "/",
    http_version: request.http_version || "HTTP/1.1",
    headers: request.headers || [],
    body_preview: request.body_preview || "",
    body_length: request.body_length ?? 0,
    wire_preview: request.wire_preview || "",
    transport: request.transport || {},
  };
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

function formatRequestPacket(request) {
  if (request.wire_preview) {
    return request.wire_preview;
  }
  const lines = [
    `${request.method} ${request.target} ${request.http_version}`,
    ...normalizeHeaders(request.headers).map(
      ({ name, value }) => `${name}: ${value}`,
    ),
  ];
  if (Object.values(request.transport || {}).some(Boolean)) {
    const transport = Object.entries(request.transport)
      .filter(([, value]) => value)
      .map(([key, value]) => `${key}=${JSON.stringify(value)}`);
    lines.push(`X-FuckWaf-Transport: ${transport.join("; ")}`);
  }
  return `${lines.join("\r\n")}\r\n\r\n${request.body_preview || ""}`;
}

function formatResponsePacket(response) {
  const statusLine = `${response.http_version || "HTTP/1.1"} ${
    response.status ?? ""
  } ${response.reason || response.error || ""}`.trim();
  const headers = normalizeHeaders(response.headers).map(
    ({ name, value }) => `${name}: ${value}`,
  );
  return `${[statusLine, ...headers].join("\r\n")}\r\n\r\n${
    response.body_preview || ""
  }`;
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

function exchangePhase(event) {
  const phase = event.data?.phase;
  if (phase === "baseline") {
    return { key: "baseline", label: "基线" };
  }
  if (phase === "control") {
    return { key: "control", label: "对照" };
  }
  if (phase === "probe") {
    return { key: "probe", label: "探测" };
  }
  if (phase === "send") {
    return { key: "variant", label: "发送" };
  }
  if (phase === "variant") {
    return { key: "variant", label: "变体" };
  }
  return { key: "other", label: "事件" };
}

function eventPhase(event) {
  if (event.data?.request && event.data?.response) {
    return exchangePhase(event);
  }
  const labels = {
    request: "导入",
    inspect: "解析",
    phase: "准备",
    profile: "画像",
    fingerprint: "指纹",
    complete: "完成",
    status: "状态",
    error: "错误",
  };
  return {
    key: "other",
    label: labels[event.type] || "事件",
  };
}

function isBlockedExchange(response, analysis) {
  if (analysis?.blocked || analysis?.rate_limited || analysis?.challenge) {
    return true;
  }
  return [403, 406, 429, 451, 503].includes(response.status);
}

function statusChip(status) {
  const chip = document.createElement("span");
  if (status == null) {
    chip.className = "status-chip status-error";
    chip.textContent = "ERR";
    return chip;
  }
  const group = Math.floor(Number(status) / 100);
  chip.className =
    group === 2 || group === 3
      ? "status-chip status-ok"
      : group === 4
        ? "status-chip status-blocked"
        : "status-chip status-error";
  chip.textContent = String(status);
  return chip;
}

function verdictClass(verdict) {
  if (verdict === "VERIFIED" || verdict === "BYPASS_CANDIDATE") {
    return "is-success";
  }
  if (verdict === "WAF_BYPASS_ONLY" || verdict === "PASSED_UNCONFIRMED") {
    return "is-warning";
  }
  if (verdict === "BLOCKED" || verdict === "RATE_LIMITED" || verdict === "CHALLENGE") {
    return "is-danger";
  }
  return "is-muted";
}

function shortRequestTarget(request) {
  try {
    const parsed = new URL(request.url);
    return `${parsed.pathname || "/"}${parsed.search || ""}`;
  } catch {
    return request.target || "/";
  }
}

function shortProxy(value) {
  try {
    const parsed = new URL(value);
    return parsed.host;
  } catch {
    return String(value).slice(0, 28);
  }
}

function setFlowStep(step) {
  const order = ["request", "inspect", "configure", "run", "review"];
  const current = order.indexOf(step);
  document.querySelectorAll("[data-flow-step]").forEach((item) => {
    const index = order.indexOf(item.dataset.flowStep);
    item.classList.toggle("is-active", index === current);
    item.classList.toggle("is-done", index < current);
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

function renderInterpretation(result) {
  elements.resultInterpretation.replaceChildren();
  const interpreted = interpretResult(result);
  const hero = document.createElement("div");
  hero.className = `interpretation-hero ${interpreted.tone}`;
  const label = document.createElement("span");
  label.className = "interpretation-label";
  label.textContent = "结论";
  const title = document.createElement("h3");
  title.textContent = interpreted.title;
  const summary = document.createElement("p");
  summary.textContent = interpreted.summary;
  hero.append(label, title, summary);

  const grid = document.createElement("div");
  grid.className = "interpretation-grid";
  grid.append(
    interpretationSection("关键证据", interpreted.evidence),
    interpretationSection("如何解读", interpreted.explanation),
    interpretationSection("建议下一步", interpreted.nextSteps, true),
  );
  elements.resultInterpretation.append(hero, grid);

  if (Object.keys(interpreted.reports || {}).length) {
    const reportBox = document.createElement("div");
    reportBox.className = "evidence-paths";
    const heading = document.createElement("strong");
    heading.textContent = "证据文件";
    reportBox.append(heading);
    Object.entries(interpreted.reports).forEach(([name, path]) => {
      const row = document.createElement("span");
      const key = document.createElement("b");
      key.textContent = name;
      const value = document.createElement("code");
      value.textContent = path;
      row.append(key, value);
      reportBox.append(row);
    });
    elements.resultInterpretation.append(reportBox);
  }
}

function interpretationSection(title, items, ordered = false) {
  const section = document.createElement("section");
  section.className = "interpretation-section";
  const heading = document.createElement("h4");
  heading.textContent = title;
  section.append(heading);
  const list = document.createElement(ordered ? "ol" : "ul");
  (items || []).forEach((item) => {
    const li = document.createElement("li");
    li.textContent = item;
    list.append(li);
  });
  section.append(list);
  return section;
}

function interpretResult(result) {
  if (!result) {
    return {
      tone: "is-muted",
      title: "暂无可解读结果",
      summary: "任务尚未返回结构化结果。",
      evidence: [],
      explanation: [],
      nextSteps: [],
      reports: {},
    };
  }
  if (result.mode === "auto" && result.scan) {
    return interpretScan(result.scan, result.fingerprint);
  }
  if (result.mode === "auto_attack" && result.auto_attack) {
    return interpretAutoAttack(result.auto_attack, result.fingerprint);
  }
  if (result.scan) {
    return interpretScan(result.scan, result.fingerprint);
  }
  if (
    result.waf_bypassed !== undefined ||
    result.verified !== undefined ||
    result.attack_status !== undefined
  ) {
    return interpretSend(result);
  }
  if (result.candidates || result.attempts || result.control) {
    return interpretScan(result, null);
  }
  return interpretFingerprint(result);
}

function interpretAutoAttack(result, fingerprint) {
  const findings = result.findings || [];
  const verified = findings.filter((item) => item.verified);
  const testedNames = findings.map((item) => item.vuln_name).filter(Boolean);
  const evidence = findings.map((item) => {
    const status = item.verified ? "VERIFIED" : "未确认";
    const oracle = item.oracle ? ` / Oracle ${item.oracle}` : "";
    return `${item.vuln_name} / ${item.field}：${status}${oracle}`;
  });
  const reports = {};
  findings.forEach((item) => {
    Object.assign(reports, item.reports || {});
  });
  if (verified.length) {
    return {
      tone: "is-success",
      title: `自动验证确认 ${verified.length} 个漏洞`,
      summary: `已确认：${verified.map((item) => item.vuln_name).join("、")}。结论来自漏洞 Oracle，而不是仅凭 WAF 放行或 HTTP 200。`,
      evidence: [
        `自动规划：${result.plan?.length || 0} 个攻击假设`,
        `实际测试：${findings.length} 个`,
        `WAF：${verified[0]?.waf_profile_name || fingerprint?.waf_profile_name || "自动识别"}`,
        ...evidence,
      ],
      explanation: [
        "工具按参数语义自动选择漏洞族，并先生成控制请求。",
        "控制请求被拦截时进入 WAF 绕过搜索；未被拦截时直接执行漏洞 Oracle。",
        "验证成功代表目标响应满足插件专用 Oracle，仍需结合业务影响进行人工复核。",
      ],
      nextSteps: [
        "重复执行至少 3 次确认稳定性。",
        "展开响应页，保存成功请求、响应和报告。",
        "对高价值目标继续做人工影响验证和权限边界确认。",
      ],
      reports,
    };
  }
  return {
    tone: "is-warning",
    title: "自动规划完成，但未确认漏洞",
    summary: testedNames.length
      ? `本轮测试了 ${testedNames.join("、")}，没有响应满足对应漏洞 Oracle。`
      : "本轮没有可执行的攻击假设。",
    evidence: [
      `实际测试：${findings.length} 个攻击族`,
      `确认漏洞：0`,
      `WAF：${findings[0]?.waf_profile_name || fingerprint?.waf_profile_name || "自动识别"}`,
      ...evidence,
    ],
    explanation: [
      "未确认不等于不存在漏洞，可能由参数识别、请求预算、WAF 拦截或 Oracle 不匹配导致。",
      "路径穿越和命令注入使用安全 Marker；XSS 只有在浏览器实际执行时才会确认。",
    ],
    nextSteps: [
      "提高每参数攻击族数量和请求预算。",
      "手工选择正确 Payload 类型和参数位置后重测。",
      "查看响应页中的控制请求、绕过请求和响应差异。",
    ],
    reports,
  };
}

function interpretSend(result) {
  const bypassed = Boolean(result.waf_bypassed);
  const observed = Boolean(result.backend_observed);
  const verified = Boolean(result.verified);
  let tone = "is-muted";
  let title = "未发现有效绕过证据";
  let summary = "本轮请求未证明 WAF 被绕过，也没有得到可确认的后端执行结果。";
  if (verified) {
    tone = "is-success";
    title = "已通过后端验证";
    summary = "响应满足 Marker 或漏洞验证条件，当前结果已经越过“仅放行”的判断。";
  } else if (bypassed && observed) {
    tone = "is-warning";
    title = "发现 WAF 绕过迹象";
    summary = "变体没有被 WAF 拦截，且后端已经观察到输入，但尚未证明漏洞可被稳定利用。";
  } else if (bypassed) {
    tone = "is-warning";
    title = "WAF 未拦截，但后端证据不足";
    summary = "请求可能穿过 WAF，但响应中没有足够证据证明输入到达了有效业务逻辑。";
  }
  const nextSteps = verified
    ? [
        "重复执行至少 3 次，确认结果稳定。",
        "保存报告和原始请求/响应，进入人工复核。",
      ]
    : [
        "使用 SQL true/false 差分或对应漏洞插件继续验证。",
        "检查 Marker 位置，区分反射、错误页和真实执行。",
        "必要时提高扫描档位，或通过代理池更换出口。",
      ];
  return {
    tone,
    title,
    summary,
    evidence: [
      `WAF：${result.waf_profile_name || result.waf_profile || "未知"}`,
      `WAF 绕过：${bypassed ? "YES" : "NO"}`,
      `后端观察到输入：${observed ? "YES" : "NO"}`,
      `严格验证：${verified ? "VERIFIED" : "NOT VERIFIED"}`,
      `Marker 位置：${(result.marker_locations || []).join(", ") || "-"}`,
      `选中策略：${result.strategy || "-"}`,
    ],
    explanation: [
      "WAF 绕过只说明请求表达方式没有被当前规则或模型识别。",
      "后端观察说明输入进入了应用处理链路，但不等于数据可读或命令可执行。",
      "verified=false 时应继续使用 true/false、回显、时间或带外 Oracle 验证。",
    ],
    nextSteps,
    reports: result.reports || {},
  };
}

function interpretScan(result, fingerprint) {
  const candidates = result.candidates || [];
  const attempts = result.attempts || [];
  const blocked = attempts.filter((item) =>
    ["BLOCKED", "RATE_LIMITED", "CHALLENGE"].includes(item.analysis?.verdict),
  ).length;
  const tone = candidates.length ? "is-warning" : "is-muted";
  return {
    tone,
    title: candidates.length
      ? `发现 ${candidates.length} 个绕过候选`
      : "本轮未发现绕过候选",
    summary: candidates.length
      ? "候选表示 WAF 判断与后端响应存在差异，仍需进一步验证是否能够真正执行。"
      : "当前请求预算和策略组合内，没有找到足以区分 WAF 与后端行为的候选。",
    evidence: [
      `WAF：${result.waf_profile_name || fingerprint?.waf_profile_name || "未知"}`,
      `请求与响应：${attempts.length}`,
      `拦截响应：${blocked}`,
      `绕过候选：${candidates.length}`,
      `阳性对照拦截：${result.control?.blocked ? "YES" : "NO"}`,
      `停止原因：${result.stop_reason || "完成"}`,
    ],
    explanation: [
      "BYPASS_CANDIDATE 代表 WAF 放行且后端响应与基线存在关联，不代表漏洞已利用。",
      "WAF_BYPASS_ONLY 代表请求穿过 WAF，但后端状态或响应不符合正常业务基线。",
      "需要点击响应页中的具体交换记录，检查状态码、响应正文和使用的请求变体。",
    ],
    nextSteps: candidates.length
      ? [
          "打开“响应”，展开候选交换记录进行检查。",
          "对最高置信度候选执行直接发送或漏洞专用验证。",
          "使用 true/false 差分或重复执行排除随机响应。",
        ]
      : [
          "提高扫描档位或请求上限后重试。",
          "检查参数位置和 Marker 是否正确。",
          "尝试更换代理出口，排除 IP 信誉或限速影响。",
        ],
    reports: result.reports || {},
  };
}

function interpretFingerprint(result) {
  const baselineResponse = result?.baseline?.response || result?.baseline;
  const fingerprints = result?.fingerprints || [];
  const blocked = Boolean(result?.blocked);
  return {
    tone: blocked ? "is-warning" : "is-muted",
    title: fingerprints.length ? "已完成 WAF 画像" : "未识别明确 WAF 指纹",
    summary: blocked
      ? "基线或探测请求出现拦截特征，目标链路中存在安全设备。"
      : "请求链路可访问，当前未观察到明显拦截，但这不等于没有 WAF。",
    evidence: [
      `WAF：${result?.waf_profile_name || "未识别"}`,
      `指纹数量：${fingerprints.length}`,
      `基线状态：${baselineResponse?.status ?? "-"}`,
      `明显拦截：${blocked ? "YES" : "NO"}`,
      `探测 Marker：${result?.marker || "-"}`,
    ],
    explanation: [
      "指纹识别只说明当前响应具有哪些安全设备特征。",
      "部分 WAF 会隐藏厂商信息，未识别不代表直接连接或没有防护。",
    ],
    nextSteps: [
      "选择智能检测或变异扫描继续测试参数解析差异。",
      "如已知厂商，可在 WAF 策略中手工指定。",
    ],
    reports: result?.reports || {},
  };
}

function resetResultView() {
  state.lastSeq = 0;
  state.report = null;
  state.exchanges = [];
  state.exchangeFilter = "all";
  state.selectedExchange = null;
  state.openExchanges = new Set();
  state.stats = {
    requests: 0,
    blocked: 0,
    candidates: 0,
    verified: 0,
    proxies: state.stats.proxies,
  };
  updateStats();
  elements.eventStream.replaceChildren();
  elements.eventTable.hidden = true;
  elements.eventsEmpty.hidden = false;
  elements.responseEmpty.hidden = false;
  elements.responseView.hidden = true;
  elements.exchangeList.replaceChildren();
  elements.exchangeCount.textContent = "0 条";
  document.querySelectorAll("[data-exchange-filter]").forEach((button) => {
    button.classList.toggle(
      "is-active",
      button.dataset.exchangeFilter === "all",
    );
  });
  elements.reportEmpty.hidden = false;
  elements.reportView.hidden = true;
  elements.resultInterpretation.replaceChildren();
  elements.reportJson.textContent = "";
  setFlowStep("configure");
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
  setFlowStep("request");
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
