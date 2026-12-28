// AirPass — Minimalist Apple Sequoia Full Wi-Fi & Network Assistant Controller

(() => {
  const tauri = window.__TAURI__;
  const invoke = tauri?.core?.invoke;
  const appWindow = tauri?.window?.getCurrentWindow?.();

  const PAGE_TITLES = { overview: "网络", settings: "设置", updates: "软件更新" };

  const AUTH_LABELS = {
    WPA3SAE: "WPA3 个人",
    WPA2PSK: "WPA2 个人",
    WPAPSK: "WPA 个人",
    enterprise: "企业 802.1X",
    OWE: "增强开放",
    open: "开放网络",
  };

  const state = {
    dashboard: null,
    networks: [],
    scanError: "",
    busy: false,
    connectingSsid: "",
    scanBusy: false,
    currentPage: "overview",
    editingSsid: null,
    profileRequest: 0,
    profileDirty: false,
    dashboardRequest: 0,
    settingsInitialized: false,
    saveBusy: false,
    targetBusy: false,
    joinContext: null,
    joinBusy: false,
    showNetDetail: false,
    authFallback: null,
    diagBusy: false,
    activities: [],
    lastActivityKey: "",
    lastSeededTs: 0,
    hasScannedOnce: false,
    skelTimer: null,
    skelShownAt: 0,
    skelVisible: false,
    menuSsid: "",
    menuAnchor: null,
    popconfirmOk: null,
    popconfirmAnchor: null,
  };

  const $ = (id) => document.getElementById(id);
  const wideQuery = window.matchMedia?.("(min-width: 1000px)");

  // ---------- Playbook II.4: 300ms Delay / 500ms Min Hold Busy Helper ----------
  function withDelayedBusy(task, { onShow, onHide, delayMs = 300, minMs = 500 }) {
    let shown = false;
    let shownAt = 0;
    let hideTimer = null;
    const delayTimer = setTimeout(() => {
      shown = true;
      shownAt = Date.now();
      onShow?.();
    }, delayMs);

    const finish = () => {
      clearTimeout(delayTimer);
      if (!shown) return;
      const elapsed = Date.now() - shownAt;
      const wait = Math.max(0, minMs - elapsed);
      if (wait > 0) {
        clearTimeout(hideTimer);
        hideTimer = setTimeout(() => onHide?.(), wait);
      } else {
        onHide?.();
      }
    };

    return Promise.resolve().then(task).finally(finish);
  }

  function setBtnSpinner(btn, busy) {
    if (!btn) return;
    btn.classList.toggle("is-busy", busy);
    btn.setAttribute("aria-busy", String(busy));
    btn.disabled = busy;
  }

  function setDirtyIndicator(dirty) {
    const el = $("save-status");
    if (!el) return;
    el.textContent = dirty ? "有未保存的更改" : "";
    el.classList.toggle("is-dirty", Boolean(dirty));
  }

  function setEyeButtonState(btn, showing) {
    if (!btn) return;
    btn.classList.toggle("is-showing", showing);
    btn.setAttribute("aria-pressed", String(showing));
    const label = showing ? "隐藏密码" : "显示密码";
    btn.setAttribute("aria-label", label);
    btn.dataset.tip = label;
  }

  // ---------- Shared Floating Overlay Positioning (16px viewport margin) ----------
  const VIEWPORT_MARGIN = 16;

  function positionOverlay(panel, anchor, { preferred = "bottom", align = "end", gap = 6 } = {}) {
    if (!panel || !anchor) return;
    const a = anchor.getBoundingClientRect();
    const p = panel.getBoundingClientRect();
    const vw = window.innerWidth;
    const vh = window.innerHeight;

    let left = align === "end"
      ? a.right - p.width
      : align === "center"
        ? a.left + (a.width - p.width) / 2
        : a.left;
    left = Math.max(VIEWPORT_MARGIN, Math.min(vw - p.width - VIEWPORT_MARGIN, left));

    const headerBottom = document.querySelector(".pane-header")?.getBoundingClientRect().bottom || 54;
    const safeTop = Math.max(VIEWPORT_MARGIN, preferred === "tooltip" ? VIEWPORT_MARGIN : headerBottom + 6);
    const spaceBelow = vh - VIEWPORT_MARGIN - (a.bottom + gap);
    const spaceAbove = a.top - gap - safeTop;

    let placeTop = preferred === "top";
    if (preferred === "bottom" && spaceBelow < p.height && spaceAbove > spaceBelow) {
      placeTop = true;
    } else if (preferred === "top" && spaceAbove < p.height && spaceBelow > spaceAbove) {
      placeTop = false;
    }

    let top = placeTop ? a.top - p.height - gap : a.bottom + gap;
    top = Math.max(VIEWPORT_MARGIN, Math.min(vh - p.height - VIEWPORT_MARGIN, top));

    panel.dataset.origin = placeTop ? "bottom" : "top";
    panel.style.left = `${Math.round(left)}px`;
    panel.style.top = `${Math.round(top)}px`;
  }

  // ---------- Pure-Text Custom Tooltip (350ms group delay / 0ms warm switch / 400ms reset) ----------
  const tooltipEl = $("app-tooltip");
  let tipShowTimer = null;
  let tipResetTimer = null;
  let tipWarm = false;
  let tipAnchor = null;

  function resolveTooltipText(el) {
    if (!el) return "";
    if (el.dataset.tip) return el.dataset.tip;
    if (el.matches?.(".wifi-name, .hero-title, .kv-val, .diag-path")) {
      return el.scrollWidth > el.clientWidth + 1 ? (el.textContent || "").trim() : "";
    }
    return "";
  }

  function findTooltipTarget(node) {
    if (!node || !(node instanceof Element)) return null;
    const target = node.closest("[data-tip], .wifi-name, .hero-title, .kv-val, .diag-path");
    if (!target) return null;
    return resolveTooltipText(target) ? target : null;
  }

  function hideTooltip() {
    clearTimeout(tipShowTimer);
    tipShowTimer = null;
    tipAnchor = null;
    if (tooltipEl) {
      tooltipEl.dataset.open = "false";
      tooltipEl.setAttribute("aria-hidden", "true");
    }
    clearTimeout(tipResetTimer);
    tipResetTimer = setTimeout(() => { tipWarm = false; }, 400);
  }

  function showTooltipFor(target, immediate = false) {
    const text = resolveTooltipText(target);
    if (!text || !tooltipEl) return;
    if (target === tipAnchor && tooltipEl.dataset.open === "true") return;
    clearTimeout(tipResetTimer);
    clearTimeout(tipShowTimer);
    tipAnchor = target;

    const openNow = () => {
      if (tipAnchor !== target) return;
      if (rowMenuEl?.dataset.open === "true" || popconfirmEl?.dataset.open === "true") return;
      tooltipEl.textContent = text;
      tooltipEl.dataset.open = "true";
      tooltipEl.setAttribute("aria-hidden", "false");
      positionOverlay(tooltipEl, target, { preferred: "top", align: "center", gap: 7 });
      tipWarm = true;
    };

    if (immediate || tipWarm) openNow();
    else tipShowTimer = setTimeout(openNow, 350);
  }

  document.addEventListener("pointerover", (e) => {
    if (e.pointerType === "touch") return;
    const target = findTooltipTarget(e.target);
    if (!target) {
      if (tipAnchor) hideTooltip();
      return;
    }
    if (target !== tipAnchor) showTooltipFor(target, false);
  });
  document.addEventListener("pointerout", (e) => {
    if (!tipAnchor) return;
    const next = findTooltipTarget(e.relatedTarget);
    if (next !== tipAnchor) hideTooltip();
  });
  document.addEventListener("focusin", (e) => {
    const target = findTooltipTarget(e.target);
    if (target && e.target.matches?.(":focus-visible")) showTooltipFor(target, true);
  });
  document.addEventListener("focusout", () => {
    if (tipAnchor) hideTooltip();
  });
  document.addEventListener("pointerdown", () => hideTooltip(), true);
  document.addEventListener("scroll", () => hideTooltip(), true);

  // ---------- macOS ••• Row Dropdown Menu & Anchored Popconfirm ----------
  const rowMenuEl = $("wifi-row-menu");
  const popconfirmEl = $("app-popconfirm");

  function closeRowMenu() {
    if (!rowMenuEl) return;
    rowMenuEl.dataset.open = "false";
    rowMenuEl.setAttribute("inert", "");
    if (state.menuAnchor) {
      const row = state.menuAnchor.closest(".wifi-item");
      if (row) row.dataset.menuOpen = "false";
      state.menuAnchor.setAttribute("aria-expanded", "false");
    }
    state.menuAnchor = null;
    state.menuSsid = "";
  }

  function closePopconfirm(restoreFocus = false) {
    if (!popconfirmEl) return;
    const anchor = state.popconfirmAnchor;
    popconfirmEl.dataset.open = "false";
    popconfirmEl.setAttribute("inert", "");
    state.popconfirmOk = null;
    state.popconfirmAnchor = null;
    if (restoreFocus && anchor?.isConnected) anchor.focus();
  }

  function createMenuItem(label, { check = false, tone = "", disabled = false, onClick } = {}) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `menu-item${tone ? ` is-${tone}` : ""}`;
    btn.setAttribute("role", "menuitem");
    btn.disabled = Boolean(disabled);
    const txt = document.createElement("span");
    txt.textContent = label;
    btn.appendChild(txt);
    if (check) {
      const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
      svg.setAttribute("viewBox", "0 0 16 16");
      svg.setAttribute("fill", "none");
      svg.setAttribute("class", "menu-check");
      svg.setAttribute("aria-hidden", "true");
      const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
      p.setAttribute("d", "M3.2 8.4l3.1 3.1 6.5-6.8");
      p.setAttribute("stroke", "currentColor");
      p.setAttribute("stroke-width", "2");
      p.setAttribute("stroke-linecap", "round");
      p.setAttribute("stroke-linejoin", "round");
      svg.appendChild(p);
      btn.appendChild(svg);
    }
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      onClick?.(btn);
    });
    return btn;
  }

  function openForgetPopconfirm(net, anchor) {
    if (!popconfirmEl) return;
    hideTooltip();
    closeRowMenu();
    $("popconfirm-title").textContent = `忽略“${net.ssid}”？`;
    $("popconfirm-desc").textContent = "将删除已保存的 Wi-Fi 密码，下次连接需重新输入。";
    state.popconfirmOk = () => doForgetWifi(net);
    state.popconfirmAnchor = anchor;
    popconfirmEl.removeAttribute("inert");
    popconfirmEl.dataset.open = "true";
    positionOverlay(popconfirmEl, anchor, { preferred: "bottom", align: "end", gap: 6 });
    requestAnimationFrame(() => $("popconfirm-cancel")?.focus());
  }

  function openWifiMenu(net, anchor) {
    if (!rowMenuEl || !anchor) return;
    hideTooltip();
    closePopconfirm(false);
    if (state.menuAnchor === anchor && rowMenuEl.dataset.open === "true") {
      closeRowMenu();
      return;
    }
    closeRowMenu();

    const items = [];
    const busy = Boolean(state.connectingSsid);

    if (!net.connected) {
      items.push(createMenuItem("连接", {
        disabled: busy,
        onClick: () => {
          closeRowMenu();
          onClickConnectWifi(net);
        },
      }));
    }

    if (net.has_profile) {
      items.push(createMenuItem("自动连接", {
        check: Boolean(net.auto_connect),
        disabled: busy,
        onClick: () => {
          closeRowMenu();
          doToggleAutoConnect(net);
        },
      }));
    }

    if (net.connected && state.dashboard?.wifi?.ip_address) {
      const ip = state.dashboard.wifi.ip_address;
      items.push(createMenuItem("复制 IPv4", {
        onClick: () => {
          closeRowMenu();
          copyText(ip);
        },
      }));
    }

    if (net.connected || net.has_profile) {
      const divider = document.createElement("div");
      divider.className = "menu-divider";
      divider.setAttribute("role", "separator");
      items.push(divider);
    }

    if (net.connected) {
      items.push(createMenuItem("断开网络", {
        tone: "warn",
        disabled: busy,
        onClick: () => {
          closeRowMenu();
          doDisconnectWifi();
        },
      }));
    } else if (net.has_profile) {
      items.push(createMenuItem("忽略此网络…", {
        tone: "danger",
        disabled: busy,
        onClick: () => {
          openForgetPopconfirm(net, anchor);
        },
      }));
    }

    if (!items.length) return;
    rowMenuEl.replaceChildren(...items);
    state.menuAnchor = anchor;
    state.menuSsid = net.ssid;
    anchor.setAttribute("aria-expanded", "true");
    const row = anchor.closest(".wifi-item");
    if (row) row.dataset.menuOpen = "true";

    rowMenuEl.removeAttribute("inert");
    rowMenuEl.dataset.open = "true";
    positionOverlay(rowMenuEl, anchor, { preferred: "bottom", align: "end", gap: 6 });
    requestAnimationFrame(() => rowMenuEl.querySelector(".menu-item:not(:disabled)")?.focus());
  }

  $("popconfirm-cancel")?.addEventListener("click", () => closePopconfirm(true));
  $("popconfirm-ok")?.addEventListener("click", async () => {
    const fn = state.popconfirmOk;
    const btn = $("popconfirm-ok");
    if (!fn) return;
    setBtnSpinner(btn, true);
    try {
      await fn();
    } finally {
      setBtnSpinner(btn, false);
      closePopconfirm(false);
    }
  });

  document.addEventListener("click", (e) => {
    if (rowMenuEl?.dataset.open === "true" && !e.target.closest?.("#wifi-row-menu") && !e.target.closest?.(".wifi-more-btn")) {
      closeRowMenu();
    }
    if (popconfirmEl?.dataset.open === "true" && !e.target.closest?.("#app-popconfirm")) {
      closePopconfirm(false);
    }
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      if (popconfirmEl?.dataset.open === "true") {
        closePopconfirm(true);
        return;
      }
      if (rowMenuEl?.dataset.open === "true") {
        const prev = state.menuAnchor;
        closeRowMenu();
        prev?.focus();
        return;
      }
      hideTooltip();
    }
  });
  window.addEventListener("resize", () => {
    closeRowMenu();
    closePopconfirm(false);
    hideTooltip();
  });

  function formatTimeHHMM(tsMs = Date.now()) {
    const d = new Date(tsMs);
    if (Number.isNaN(d.getTime())) return "";
    const hh = String(d.getHours()).padStart(2, "0");
    const mm = String(d.getMinutes()).padStart(2, "0");
    return `${hh}:${mm}`;
  }

  function recordActivity(name, status, severity = "muted", tsMs = Date.now()) {
    const cleanName = (name || "").trim();
    const cleanStatus = (status || "").trim();
    if (!cleanName && !cleanStatus) return;
    const key = `${cleanName}|${cleanStatus}|${severity}`;
    if (key === state.lastActivityKey) return;
    state.lastActivityKey = key;
    state.activities.unshift({
      time: formatTimeHHMM(tsMs),
      name: cleanName || "网络",
      status: cleanStatus,
      severity: severity || "muted",
    });
    if (state.activities.length > 3) state.activities.length = 3;
    renderActivityCard();
  }

  function renderActivityCard() {
    const card = $("ov-activity-card");
    const list = $("ov-activity-list");
    if (!card || !list) return;
    if (!state.activities.length) {
      card.hidden = true;
      list.innerHTML = "";
      return;
    }
    card.hidden = false;
    list.replaceChildren(...state.activities.map((item) => {
      const row = document.createElement("div");
      row.className = "kv-row";

      const left = document.createElement("div");
      left.className = "activity-left";
      const dot = document.createElement("span");
      dot.className = "activity-dot";
      dot.dataset.severity = item.severity;
      const name = document.createElement("span");
      name.className = "kv-val";
      name.textContent = item.name;
      left.append(dot, name);

      const meta = document.createElement("span");
      meta.className = "activity-meta";
      meta.textContent = item.time ? `${item.time} · ${item.status}` : item.status;

      row.append(left, meta);
      return row;
    }));
  }

  function copyText(text, label = text) {
    if (!text || !navigator.clipboard?.writeText) return;
    navigator.clipboard.writeText(text)
      .then(() => showToast(`已复制 ${label}`, "good"))
      .catch(() => {});
  }

  function renderOverviewSideCards() {
    const data = state.dashboard;
    if (!data) return;
    const { wifi, daemon, config } = data;

    // Minimalist network detail card (wide layout only; hidden if all values empty)
    const detailCard = $("ov-detail-card");
    if (detailCard) {
      const ip = wifi.connected ? wifi.ip_address : "";
      const gw = wifi.connected ? wifi.gateway : "";
      const currentNet = wifi.connected ? state.networks.find((n) => n.connected) : null;
      const sec = currentNet ? (AUTH_LABELS[currentNet.auth_type] || "") : "";
      const iface = wifi.connected ? (wifi.interface_name || "") : "";

      const setRow = (rowId, valId, val) => {
        const row = $(rowId);
        const el = $(valId);
        if (row && el) {
          el.textContent = val || "";
          row.hidden = !val;
        }
      };
      setRow("ov-detail-ip-row", "ov-detail-ip", ip);
      setRow("ov-detail-gw-row", "ov-detail-gw", gw);
      setRow("ov-detail-sec-row", "ov-detail-sec", sec);
      setRow("ov-detail-iface-row", "ov-detail-iface", iface);
      detailCard.hidden = !(ip || gw || sec || iface);
    }

    // Minimalist daemon card (no prose; hidden when unconfigured and disabled)
    const daemonCard = $("ov-daemon-card");
    if (daemonCard) {
      const hasTarget = Boolean(config.wifi_ssid);
      const showCard = Boolean(config.auto_enabled || hasTarget);
      daemonCard.hidden = !showCard;

      const targetRow = $("ov-daemon-target-row");
      const targetEl = $("ov-daemon-target");
      if (targetRow && targetEl) {
        targetEl.textContent = config.wifi_ssid || "";
        targetRow.hidden = !hasTarget;
      }

      const pill = $("ov-daemon-pill");
      if (pill) {
        let text = "关闭";
        let cls = "pill pill-muted";
        if (config.auto_enabled && daemon?.running) {
          if (!daemon.healthy) {
            text = "异常";
            cls = "pill pill-warn";
          } else if (daemon.state === "online") {
            text = "运行中";
            cls = "pill pill-good";
          } else if (daemon.state === "standby") {
            text = "待机";
            cls = "pill pill-accent";
          } else if (daemon.state === "checking") {
            text = "检测中";
          } else if (daemon.state === "starting") {
            text = "启动中";
          } else {
            text = "运行中";
            cls = "pill pill-good";
          }
        }
        pill.textContent = text;
        pill.className = cls;
      }
    }
  }

  // ---------- Toast (with smooth exit, hover-pause & click-to-dismiss) ----------
  let toastTimer = null;
  let toastRemaining = 0;
  let toastStartedAt = 0;
  const toastEl = $("toast");

  function hideToast() {
    clearTimeout(toastTimer);
    toastTimer = null;
    if (!toastEl) return;
    toastEl.dataset.open = "false";
    toastEl.setAttribute("aria-hidden", "true");
  }

  function showToast(msg, severity = "good") {
    if (!toastEl) return;
    const dot = $("toast-dot");
    $("toast-msg").textContent = msg;
    dot.dataset.severity = severity || "muted";
    toastEl.dataset.open = "true";
    toastEl.setAttribute("aria-hidden", "false");
    clearTimeout(toastTimer);
    toastRemaining = 3600;
    toastStartedAt = Date.now();
    toastTimer = setTimeout(hideToast, toastRemaining);
  }

  toastEl?.addEventListener("pointerenter", () => {
    if (!toastTimer) return;
    clearTimeout(toastTimer);
    toastTimer = null;
    toastRemaining = Math.max(500, toastRemaining - (Date.now() - toastStartedAt));
  });
  toastEl?.addEventListener("pointerleave", () => {
    if (toastEl.dataset.open !== "true" || toastTimer) return;
    toastStartedAt = Date.now();
    toastTimer = setTimeout(hideToast, toastRemaining);
  });
  toastEl?.addEventListener("click", hideToast);

  // ---------- Appearance, Material & Window Controls ----------
  const metaScheme = document.querySelector('meta[name="color-scheme"]');
  const sysDarkQuery = window.matchMedia?.("(prefers-color-scheme: dark)");
  const THEME_LABELS = { system: "自动", light: "浅色", dark: "深色" };
  const MAT_LABELS = { solid: "纯色", mica: "磨砂", glass: "玻璃" };

  let currentThemeMode = (() => {
    try { return localStorage.getItem("color-scheme") || "system"; } catch (_) { return "system"; }
  })();
  let currentMaterial = (() => {
    try {
      const m = localStorage.getItem("airpass-material");
      return m === "mica" || m === "glass" ? m : "solid";
    } catch (_) { return "solid"; }
  })();
  let currentWinControls = (() => {
    try { return localStorage.getItem("airpass-win-controls") === "win" ? "win" : "mac"; } catch (_) { return "mac"; }
  })();

  function isDarkResolved() {
    if (currentThemeMode === "dark") return true;
    if (currentThemeMode === "light") return false;
    return Boolean(sysDarkQuery?.matches);
  }

  function syncNativeMaterial() {
    if (!invoke) return;
    invoke("set_window_material", {
      material: currentMaterial,
      dark: isDarkResolved(),
    }).catch(() => {});
  }

  function updateAppearanceSummary() {
    const icon = $("appearance-icon");
    const summary = $("appearance-summary");
    if (icon) icon.textContent = isDarkResolved() ? "☾" : "☀";
    if (summary) summary.textContent = `${THEME_LABELS[currentThemeMode] || "自动"} · ${MAT_LABELS[currentMaterial] || "纯色"}`;
  }

  function applyTheme(mode) {
    currentThemeMode = mode === "light" || mode === "dark" ? mode : "system";
    if (currentThemeMode === "light" || currentThemeMode === "dark") {
      metaScheme.content = currentThemeMode;
      try { localStorage.setItem("color-scheme", currentThemeMode); } catch (_) {}
    } else {
      metaScheme.content = "light dark";
      try { localStorage.removeItem("color-scheme"); } catch (_) {}
    }
    const r = document.querySelector(`input[name="theme_mode"][value="${currentThemeMode}"]`);
    if (r) r.checked = true;
    updateAppearanceSummary();
    syncNativeMaterial();
  }

  function applyMaterial(mat) {
    currentMaterial = mat === "mica" || mat === "glass" ? mat : "solid";
    document.documentElement.dataset.material = currentMaterial;
    try { localStorage.setItem("airpass-material", currentMaterial); } catch (_) {}
    const r = document.querySelector(`input[name="material_mode"][value="${currentMaterial}"]`);
    if (r) r.checked = true;
    updateAppearanceSummary();
    syncNativeMaterial();
  }

  function applyWinControls(style) {
    currentWinControls = style === "win" ? "win" : "mac";
    document.documentElement.dataset.winControls = currentWinControls;
    try { localStorage.setItem("airpass-win-controls", currentWinControls); } catch (_) {}
    const r = document.querySelector(`input[name="win_controls"][value="${currentWinControls}"]`);
    if (r) r.checked = true;
  }

  applyTheme(currentThemeMode);
  applyMaterial(currentMaterial);
  applyWinControls(currentWinControls);

  sysDarkQuery?.addEventListener?.("change", () => {
    if (currentThemeMode === "system") {
      updateAppearanceSummary();
      syncNativeMaterial();
    }
  });

  document.querySelectorAll('input[name="theme_mode"]').forEach((r) => {
    r.addEventListener("change", () => applyTheme(r.value));
  });
  document.querySelectorAll('input[name="material_mode"]').forEach((r) => {
    r.addEventListener("change", () => applyMaterial(r.value));
  });
  document.querySelectorAll('input[name="win_controls"]').forEach((r) => {
    r.addEventListener("change", () => applyWinControls(r.value));
  });

  // Appearance Popover toggle & light dismiss (smooth trigger-origin open/exit)
  const popTrigger = $("appearance-trigger");
  const popEl = $("appearance-popover");
  function isPopoverOpen() {
    return popEl?.dataset.open === "true";
  }
  function setPopoverOpen(open) {
    if (!popEl || !popTrigger) return;
    if (open) {
      closeRowMenu();
      closePopconfirm(false);
      popEl.removeAttribute("inert");
      popEl.dataset.open = "true";
    } else {
      popEl.dataset.open = "false";
      popEl.setAttribute("inert", "");
    }
    popTrigger.setAttribute("aria-expanded", String(open));
  }
  popTrigger?.addEventListener("click", (e) => {
    e.stopPropagation();
    setPopoverOpen(!isPopoverOpen());
  });
  popEl?.addEventListener("click", (e) => e.stopPropagation());
  document.addEventListener("click", () => {
    if (isPopoverOpen()) setPopoverOpen(false);
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && isPopoverOpen()) setPopoverOpen(false);
  });

  // Auto-open Advanced card in wide mode (keep collapsed on compact window unless user opened it)
  const advDetails = $("settings-advanced");
  let userToggledAdvCompact = false;
  function syncAdvancedOpenState() {
    if (!advDetails) return;
    if (wideQuery?.matches) {
      advDetails.open = true;
    } else if (!userToggledAdvCompact) {
      advDetails.open = false;
    }
  }
  advDetails?.addEventListener("toggle", () => {
    if (!wideQuery?.matches) userToggledAdvCompact = advDetails.open;
  });
  wideQuery?.addEventListener?.("change", syncAdvancedOpenState);
  syncAdvancedOpenState();

  // ---------- Window Controls ----------
  function doWindowAction(action) {
    if (invoke) {
      invoke("window_action", { action }).catch(() => {
        if (action === "close") appWindow?.close?.();
        else if (action === "minimize") appWindow?.minimize?.();
        else if (action === "toggle-maximize") appWindow?.toggleMaximize?.();
      });
    } else if (appWindow) {
      if (action === "close") appWindow.close?.();
      else if (action === "minimize") appWindow.minimize?.();
      else if (action === "toggle-maximize") appWindow.toggleMaximize?.();
    }
  }
  $("win-close")?.addEventListener("click", () => doWindowAction("close"));
  $("win-min")?.addEventListener("click", () => doWindowAction("minimize"));
  $("win-max")?.addEventListener("click", () => doWindowAction("toggle-maximize"));
  $("win-close-alt")?.addEventListener("click", () => doWindowAction("close"));
  $("win-min-alt")?.addEventListener("click", () => doWindowAction("minimize"));
  $("win-max-alt")?.addEventListener("click", () => doWindowAction("toggle-maximize"));
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "q") {
      e.preventDefault();
      doWindowAction("close");
    }
  });

  // ---------- Navigation ----------
  function navigate(page) {
    state.currentPage = page;
    document.querySelectorAll(".nav-item").forEach((b) => {
      b.classList.toggle("active", b.dataset.page === page);
    });
    document.querySelectorAll(".page").forEach((s) => {
      s.classList.toggle("active", s.id === `page-${page}`);
    });
    $("page-title").textContent = PAGE_TITLES[page] || page;
    $("btn-header-refresh").hidden = page === "updates";
  }
  document.querySelectorAll(".nav-item").forEach((b) => {
    b.addEventListener("click", () => navigate(b.dataset.page));
  });

  // ---------- Software updates ----------
  const releases = "https://github.com/royxzyz8393-prog/AirPass/releases";
  const updateDialog = $("update-dialog");
  const updateMessage = $("update-message");
  const checkButton = $("check-update");
  const installButton = $("apply-update");
  const autoUpdate = $("auto-update");
  let build;
  let offered;
  let lastCheck = 0;

  async function initUpdates() {
    build = await invoke("update_status");
    $("app-version").textContent = `版本 ${build.version} · ${build.installed ? "安装版" : "便携版"}`;
    autoUpdate.checked = localStorage.getItem("auto-update") !== "off";
    lastCheck = Number(localStorage.getItem("update-check-time"));
    $("rollback-message").textContent = !build.installed
      ? "便携版可从版本记录下载旧版，解压到单独的文件夹使用。"
      : build.damaged ? "回退包丢失或校验失败，请从版本记录重新下载安装包。"
      : build.previous ? `已保存 ${build.previous}，可离线恢复。网络设置会保留。`
      : "首次在应用内更新后，可从这里恢复上一版本。";
    $("revert-update").disabled = !build.previous;
    installButton.textContent = build.installed ? "立即更新" : "前往下载";
    checkButton.disabled = false;
    showVersion(localStorage.getItem("update-version") === build.version
      ? localStorage.getItem("update-offer") : null);
    checkWhenOnline();
  }

  function showVersion(version) {
    offered = version;
    $("update-dot").hidden = !offered;
    installButton.hidden = !offered;
    updateMessage.textContent = offered ? `发现新版本 ${offered}`
      : lastCheck ? `上次检查于 ${new Date(lastCheck).toLocaleString()}` : "尚未检查更新";
  }

  async function checkVersion() {
    checkButton.disabled = true;
    installButton.disabled = true;
    updateMessage.textContent = "正在检查更新…";
    lastCheck = Date.now();
    try {
      const version = await withDelayedBusy(
        () => invoke("check_update"),
        {
          onShow: () => setBtnSpinner(checkButton, true),
          onHide: () => setBtnSpinner(checkButton, false),
        },
      );
      localStorage.setItem("update-check-time", String(lastCheck));
      localStorage.setItem("update-version", build.version);
      localStorage.setItem("update-offer", version || "");
      showVersion(version);
      if (!version) updateMessage.textContent = "已是最新版本";
    } catch (err) {
      updateMessage.textContent = String(err);
    } finally {
      checkButton.disabled = false;
      installButton.disabled = false;
    }
  }

  function checkWhenOnline() {
    if (build && autoUpdate.checked && state.dashboard?.check.online
      && Date.now() - lastCheck >= 86400000 && !checkButton.disabled) checkVersion();
  }
  autoUpdate.addEventListener("change", () => {
    localStorage.setItem("auto-update", autoUpdate.checked ? "on" : "off");
    checkWhenOnline();
  });
  checkButton.addEventListener("click", checkVersion);
  $("release-history").addEventListener("click", () => invoke("open_external", { target: releases }));
  installButton.addEventListener("click", () => build.installed
    ? confirmInstall(false) : invoke("open_external", { target: releases + "/latest" }));
  $("revert-update").addEventListener("click", () => confirmInstall(true));
  $("cancel-update").addEventListener("click", () => updateDialog.close());
  updateDialog.addEventListener("cancel", (e) => {
    if ($("confirm-update").disabled) e.preventDefault();
  });

  function confirmInstall(revert) {
    if (state.busy || state.saveBusy || state.targetBusy || state.connectingSsid) {
      showToast("请等当前操作完成后再试", "warn");
      return;
    }
    const version = revert ? build.previous : offered;
    const action = revert ? "回退" : "更新";
    const confirm = $("confirm-update");
    $("update-title").textContent = `${action}到 AirPass ${version}？`;
    $("update-detail").textContent = (revert ? "将验证本地回退包。" : "将下载新版本，并备份当前版本的安装包。")
      + "安装时会退出并重启 AirPass，已保存的网络设置会保留。"
      + (state.profileDirty ? "未保存的修改将丢失。" : "");
    confirm.textContent = action + "并重启";
    confirm.onclick = async () => {
      confirm.disabled = $("cancel-update").disabled = true;
      $("update-detail").textContent = "正在核对版本…";
      try {
        await invoke("install_update", { version, revert });
      } catch (err) {
        updateDialog.close();
        updateMessage.textContent = String(err);
      } finally {
        confirm.disabled = $("cancel-update").disabled = false;
      }
    };
    updateDialog.showModal();
  }

  // ---------- Native <dialog> Wi-Fi Password Sheet ----------
  const joinDialog = $("wifi-join-dialog");

  // Light-dismiss fallback when closedby is unsupported
  if (joinDialog && !("closedBy" in HTMLDialogElement.prototype)) {
    const outside = (e) => {
      const r = joinDialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    let pressedOutside = false;
    joinDialog.addEventListener("pointerdown", (e) => { pressedOutside = outside(e); });
    joinDialog.addEventListener("pointerup", (e) => {
      if (pressedOutside && outside(e) && !state.joinBusy) joinDialog.close();
    });
  }

  function setJoinError(msg) {
    const el = $("join-error");
    el.textContent = msg || "";
    el.classList.toggle("visible", Boolean(msg));
  }

  function shakeJoinDialog() {
    joinDialog.classList.remove("shake");
    void joinDialog.offsetWidth;
    joinDialog.classList.add("shake");
  }

  function setJoinBusy(busy) {
    state.joinBusy = busy;
    $("join-ssid").disabled = busy;
    $("join-password").disabled = busy;
    $("btn-join-cancel").disabled = busy;
    setBtnSpinner($("btn-join-submit"), busy);
  }

  function openJoinDialog(net) {
    const isOther = !net;
    state.joinContext = net || { ssid: "", secured: true, auth_type: "WPA2PSK", cipher_type: "AES", isOther: true };
    setJoinError("");
    setJoinBusy(false);

    $("join-ssid").value = isOther ? "" : net.ssid;
    $("join-ssid-row").hidden = !isOther;
    $("join-password").value = "";
    $("join-password").type = "password";
    setEyeButtonState($("btn-join-eye"), false);

    if (isOther) {
      $("join-title").textContent = "加入其他网络";
      $("join-sub").textContent = "开放网络密码留空";
      $("join-password").placeholder = "可选（开放网络留空）";
    } else {
      $("join-title").textContent = `加入“${net.ssid}”`;
      $("join-sub").textContent = AUTH_LABELS[net.auth_type] || "加密网络";
      $("join-password").placeholder = "输入 Wi-Fi 密码";
    }

    if (!joinDialog.open) joinDialog.showModal();
    requestAnimationFrame(() => {
      (isOther ? $("join-ssid") : $("join-password")).focus();
    });
  }

  joinDialog?.addEventListener("close", () => {
    joinDialog.returnValue = "";
    state.joinContext = null;
    setJoinError("");
  });

  $("btn-join-cancel")?.addEventListener("click", () => {
    if (!state.joinBusy) joinDialog.close();
  });

  $("btn-join-eye")?.addEventListener("click", () => {
    const inp = $("join-password");
    const isPwd = inp.type === "password";
    inp.type = isPwd ? "text" : "password";
    setEyeButtonState($("btn-join-eye"), isPwd);
    inp.focus();
  });

  $("btn-join-other")?.addEventListener("click", () => openJoinDialog(null));

  $("join-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!invoke || state.joinBusy || !state.joinContext) return;

    const ctx = state.joinContext;
    const ssid = ctx.isOther ? $("join-ssid").value.trim() : ctx.ssid;
    const passphrase = $("join-password").value;

    if (!ssid) {
      setJoinError("请输入网络名称");
      shakeJoinDialog();
      $("join-ssid").focus();
      return;
    }
    if (!ctx.isOther && passphrase.length < 8) {
      setJoinError("Wi-Fi 密码至少需要 8 位");
      shakeJoinDialog();
      $("join-password").focus();
      return;
    }
    if (ctx.isOther && passphrase.length > 0 && passphrase.length < 8) {
      setJoinError("Wi-Fi 密码至少需要 8 位（开放网络请留空）");
      shakeJoinDialog();
      $("join-password").focus();
      return;
    }

    setJoinError("");
    setJoinBusy(true);
    const startProfileRequest = state.profileRequest;
    try {
      const secured = ctx.isOther ? passphrase.length > 0 : true;
      const res = await invoke("connect_wifi_network", {
        request: {
          ssid,
          ssidBytes: ctx.ssid_bytes,
          secured,
          hasProfile: false,
          profileName: null,
          authType: secured ? (ctx.auth_type || "WPA2PSK") : "open",
          cipherType: secured ? (ctx.cipher_type || "AES") : "none",
          passphrase: passphrase || null,
        },
      });

      if (res.status === "wifi-bad-key") {
        setJoinBusy(false);
        setJoinError(res.reason || "密码不正确，请重新输入");
        shakeJoinDialog();
        $("join-password").focus();
        $("join-password").select();
        return;
      }

      setJoinBusy(false);
      joinDialog.close();
      const tag = res.protocol ? `（${res.protocol}）` : "";
      showToast(res.ok ? `${res.label}${tag}` : (res.reason || res.label), res.severity);
      await handleAuthResult(res, ssid, { profileRequest: startProfileRequest });
      await refreshDashboard();
      await rescanWifi(false);
    } catch (err) {
      const msg = String(err);
      if (msg.includes("已连接") && msg.includes("未保存")) {
        setJoinBusy(false);
        joinDialog.close();
        showToast(msg, "warn");
        await refreshDashboard();
        await rescanWifi(false);
        return;
      }
      setJoinBusy(false);
      setJoinError(msg);
      shakeJoinDialog();
    }
  });

  // ---------- Profile Binding ----------
  function syncSaveAndTargetControls() {
    const saveBtn = $("btn-save");
    if (saveBtn) {
      const ssid = $("in-ssid").value.trim();
      saveBtn.disabled = state.saveBusy || state.targetBusy || !state.editingSsid || ssid !== state.editingSsid;
    }
    const target = $("target-ssid");
    if (target) {
      const hasSaved = Boolean(state.dashboard?.config?.saved_ssids?.length);
      target.disabled = !hasSaved || state.saveBusy || state.targetBusy;
    }
    setDirtyIndicator(state.profileDirty && Boolean(state.editingSsid));
  }

  function syncAutoConnectControl(config) {
    const toggleAuto = $("toggle-auto");
    if (toggleAuto) {
      toggleAuto.checked = Boolean(config.auto_enabled);
      toggleAuto.disabled = !config.auto_enabled && !config.configured;
    }
    const autoHint = $("auto-connect-hint");
    if (autoHint) {
      const waiting = Boolean(config.auto_enabled && !config.configured);
      autoHint.textContent = waiting ? "已启用，等待配置" : "";
      autoHint.hidden = !waiting;
    }
  }

  function fillProfileFields(p) {
    $("in-portal").value = p.portal_url || "";
    $("in-account").value = p.username || "";
    $("in-service").value = p.service_option || "";
    $("in-custom-url").value = p.custom_url || "";
    $("in-custom-user").value = p.custom_user || "";
    $("in-custom-pass").value = p.custom_password || "";
    const modeRadio = document.querySelector(`input[name="wifi_mode"][value="${p.connect_mode || "open"}"]`);
    if (modeRadio) modeRadio.checked = true;
    $("in-portal-auth").checked = p.portal_auth_enabled !== false;
    $("in-password").value = "";
    $("in-password").placeholder = p.has_password
      ? (p.password_valid ? "已保存（留空不改）" : "需重新输入密码")
      : "输入认证密码";
    state.profileDirty = false;
    setDirtyIndicator(false);
  }

  async function loadProfileForSsid(ssid, portalUrl) {
    if (!invoke) return;
    const request = ++state.profileRequest;
    state.editingSsid = null;
    syncSaveAndTargetControls();
    fillProfileFields({});
    if (!ssid) return;
    try {
      const prof = await invoke("get_profile", { ssid });
      if (request !== state.profileRequest || ssid !== $("in-ssid").value.trim()) return;
      fillProfileFields(prof);
      if (portalUrl) $("in-portal").value = portalUrl;
      state.editingSsid = ssid;
      syncSaveAndTargetControls();
    } catch (err) {
      if (request === state.profileRequest) showToast(String(err), "bad");
    }
  }

  async function handleAuthResult(res, ssid, options = {}) {
    updateAuthFallback(res, ssid);
    if (ssid && res) {
      const shortLabel = res.ok
        ? (res.protocol ? "认证成功" : "已连接")
        : (res.status === "need-credentials" ? "待配置" : (res.label?.length <= 6 ? res.label : "认证失败"));
      recordActivity(ssid, shortLabel, res.severity || (res.ok ? "good" : "warn"));
    }
    if (res.status === "need-credentials" && ssid) {
      const currentInputSsid = $("in-ssid").value.trim();
      const requestChanged = options.profileRequest != null && options.profileRequest !== state.profileRequest;
      const editingOther = state.currentPage === "settings"
        && ((state.editingSsid && state.editingSsid !== ssid) || (currentInputSsid && currentInputSsid !== ssid));
      const dirtyConflict = state.profileDirty
        && (currentInputSsid !== ssid || options.profileRequest != null);
      if (requestChanged || editingOther || dirtyConflict) return;
      $("in-ssid").value = ssid;
      await loadProfileForSsid(ssid, res.portal_url);
      if (state.editingSsid === ssid) navigate("settings");
    }
  }

  function updateSsidDatalist() {
    const dl = $("ssid-list");
    if (!dl) return;
    const seen = new Set();
    const saved = state.dashboard?.config?.saved_ssids || [];
    const current = state.dashboard?.wifi?.ssid;
    const items = [];
    if (current) { seen.add(current); items.push(current); }
    for (const s of saved) { if (s && !seen.has(s)) { seen.add(s); items.push(s); } }
    for (const n of state.networks) { if (n.ssid && !seen.has(n.ssid)) { seen.add(n.ssid); items.push(n.ssid); } }
    dl.innerHTML = "";
    for (const s of items) {
      const opt = document.createElement("option");
      opt.value = s;
      dl.appendChild(opt);
    }
  }

  // ---------- Portal Fallback Banner ----------
  const FALLBACK_IGNORED_STATUSES = new Set([
    "wifi-bad-key",
    "need-wifi-password",
    "enterprise-unsupported",
    "wifi-connect-failed",
  ]);

  function updateAuthFallback(res, ssid) {
    if (!ssid || res.ok) {
      state.authFallback = null;
      renderFallbackCard();
      return;
    }
    if (FALLBACK_IGNORED_STATUSES.has(res.status)) {
      return;
    }
    state.authFallback = {
      ssid,
      status: res.status || "",
      label: res.label || "静默认证未通过",
      reason: res.reason || "当前网络可能需要验证码、滑块或人工操作，可一键打开认证页完成登录。",
      protocol: res.protocol || "",
      portalUrl: res.portal_url,
    };
    renderFallbackCard();
  }

  function renderFallbackCard() {
    const card = $("portal-fallback-card");
    if (!card) return;
    const fb = state.authFallback;
    if (!fb || fb.ssid !== state.dashboard?.wifi?.ssid) {
      card.hidden = true;
      return;
    }
    $("fallback-title").textContent = fb.label;
    const protoEl = $("fallback-proto");
    if (fb.protocol) {
      protoEl.textContent = fb.protocol;
      protoEl.hidden = false;
    } else {
      protoEl.hidden = true;
    }
    $("fallback-reason").textContent = fb.reason;
    card.hidden = false;
  }

  // ---------- Render ----------
  function renderDashboard(data) {
    state.dashboard = data;
    checkWhenOnline();
    const { wifi, check, autostart, config, last_protocol } = data;
    if (check.online || !wifi.connected || state.authFallback?.ssid !== wifi.ssid) {
      state.authFallback = null;
    }

    const hero = $("hero-card");
    hero.dataset.state = check.severity;

    if (wifi.connected && wifi.ssid) {
      $("ov-headline").textContent = wifi.ssid;
    } else if (!wifi.available) {
      $("ov-headline").textContent = "无无线网卡";
    } else {
      $("ov-headline").textContent = "未连接";
    }

    const needsAuth = !check.online && (check.kind === "redirect" || check.kind === "hijack");
    const badge = $("ov-badge");
    badge.textContent = check.online ? "在线" : (needsAuth ? "需要认证" : "离线");
    badge.className = `pill pill-${check.severity}`;

    const metaParts = [];
    if (wifi.connected) metaParts.push(`信号 ${wifi.signal}%`);
    if (check.online && check.latency_ms > 0) metaParts.push(`${check.latency_ms} ms`);
    if (last_protocol) metaParts.push(last_protocol);
    $("ov-meta").textContent = metaParts.join(" · ");

    const detailEl = $("ov-net-detail");
    if (detailEl) {
      const detailParts = [];
      if (wifi.ip_address) detailParts.push(`IP ${wifi.ip_address}`);
      if (wifi.gateway) detailParts.push(`网关 ${wifi.gateway}`);
      detailEl.textContent = detailParts.join(" · ");
      detailEl.hidden = !state.showNetDetail || !detailParts.length;
    }

    const heroBtn = $("btn-connect-now");
    if (!state.busy) {
      if (check.online) {
        heroBtn.textContent = "重新检测";
        heroBtn.className = "btn btn-secondary";
      } else if (needsAuth) {
        heroBtn.textContent = "认证上网";
        heroBtn.className = "btn btn-primary";
      } else {
        heroBtn.textContent = "连接网络";
        heroBtn.className = "btn btn-primary";
      }
    }

    if (!state.settingsInitialized) {
      state.settingsInitialized = true;
      const initialSsid = config.wifi_ssid || (wifi.connected ? wifi.ssid : "");
      $("in-ssid").value = initialSsid;
      if (!config.wifi_ssid && config.saved_ssids?.includes(initialSsid)) {
        loadProfileForSsid(initialSsid);
      } else {
        state.editingSsid = initialSsid;
        fillProfileFields({ ...config, connect_mode: config.wifi_connect_mode });
        syncSaveAndTargetControls();
      }
    }

    const target = $("target-ssid");
    const choices = (config.saved_ssids || []).map(s => new Option(s, s));
    if (!config.wifi_ssid) choices.unshift(new Option(choices.length ? "选择目标网络" : "请先保存网络", ""));
    target.replaceChildren(...choices);
    target.value = config.wifi_ssid;
    syncSaveAndTargetControls();
    syncAutoConnectControl(config);
    $("toggle-autostart").checked = Boolean(autostart.enabled);

    updateSsidDatalist();
    renderFallbackCard();
    renderWifiList();
    renderOverviewSideCards();

    if (data.last_result_ts > 0 && data.last_result_ts !== state.lastSeededTs && data.last_result_summary && !state.activities.length) {
      state.lastSeededTs = data.last_result_ts;
      const tsMs = data.last_result_ts < 1e12 ? data.last_result_ts * 1000 : data.last_result_ts;
      const targetName = config.wifi_ssid || wifi.ssid || "认证";
      const isOk = /成功|正常|在线/.test(data.last_result_summary);
      const shortStatus = data.last_result_summary.length > 8
        ? (isOk ? "认证成功" : "认证异常")
        : data.last_result_summary;
      recordActivity(targetName, shortStatus, isOk ? "good" : "warn", tsMs);
    }

    if (wifi.connected && wifi.ssid) {
      const stText = check.online ? "在线" : (needsAuth ? "需认证" : "离线");
      recordActivity(wifi.ssid, stText, check.severity || "muted");
    } else if (wifi.available && state.activities.length) {
      recordActivity("Wi-Fi", "未连接", "muted");
    }
  }

  function createWifiSvg(signal = 100, isConnected = false) {
    return `<svg viewBox="0 0 20 20" fill="none" aria-hidden="true">
      <path d="M3.5 8.5C7.1 5.2 12.9 5.2 16.5 8.5" stroke="currentColor" stroke-width="${isConnected ? "1.95" : "1.8"}" stroke-linecap="round" opacity="${isConnected || signal >= 65 ? 1 : 0.3}"/>
      <path d="M6.3 11.6C8.4 9.7 11.6 9.7 13.7 11.6" stroke="currentColor" stroke-width="${isConnected ? "1.95" : "1.8"}" stroke-linecap="round" opacity="${isConnected || signal >= 35 ? 1 : 0.3}"/>
      <circle cx="10" cy="14.7" r="1.4" fill="currentColor"/>
    </svg>`;
  }

  function createMoreIcon() {
    return `<svg viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><circle cx="3.5" cy="8" r="1.3"/><circle cx="8" cy="8" r="1.3"/><circle cx="12.5" cy="8" r="1.3"/></svg>`;
  }

  function renderWifiSkeleton() {
    const container = $("wifi-list");
    if (!container) return;
    container.setAttribute("aria-busy", "true");
    const widths = ["w-sm", "", "w-lg", ""];
    container.replaceChildren(...widths.map((cls) => {
      const row = document.createElement("div");
      row.className = "wifi-skeleton-row";
      row.setAttribute("aria-hidden", "true");
      row.innerHTML = `<div class="skel skel-circle"></div><div class="skel skel-line ${cls}"></div><div class="skel skel-pct"></div>`;
      return row;
    }));
  }

  function createWifiRow(net, savedPortalSet) {
    const row = document.createElement("div");
    const isConnecting = state.connectingSsid === net.ssid;
    row.className = `wifi-item${net.connected ? " is-connected" : ""}${isConnecting ? " is-connecting" : ""}`;

    const icon = document.createElement("div");
    icon.className = "wifi-icon";
    icon.innerHTML = createWifiSvg(net.signal, net.connected);

    const main = document.createElement("div");
    main.className = "wifi-main";
    const nameRow = document.createElement("div");
    nameRow.className = "wifi-name-row";
    const name = document.createElement("span");
    name.className = "wifi-name";
    name.textContent = net.ssid;
    nameRow.appendChild(name);
    if (savedPortalSet.has(net.ssid)) {
      const badge = document.createElement("span");
      badge.className = "pill pill-accent";
      badge.textContent = "已配置";
      nameRow.appendChild(badge);
    }
    main.appendChild(nameRow);

    if (net.connected) {
      const sub = document.createElement("div");
      sub.className = "wifi-substatus";
      const dot = document.createElement("span");
      dot.className = "wifi-subdot";
      const label = document.createElement("span");
      label.textContent = "已连接";
      sub.append(dot, label);
      main.appendChild(sub);
    }

    const right = document.createElement("div");
    right.className = "wifi-right";

    const actions = document.createElement("div");
    actions.className = "wifi-row-actions";

    if (net.connected) {
      const disc = document.createElement("button");
      disc.className = "btn btn-secondary btn-sm wifi-row-connect";
      disc.type = "button";
      disc.textContent = "断开";
      disc.disabled = Boolean(state.connectingSsid);
      disc.addEventListener("click", (e) => {
        e.stopPropagation();
        doDisconnectWifi();
      });
      actions.appendChild(disc);

      const more = document.createElement("button");
      more.className = "wifi-more-btn";
      more.type = "button";
      more.dataset.tip = "更多操作";
      more.setAttribute("aria-label", `${net.ssid} 更多操作`);
      more.setAttribute("aria-haspopup", "menu");
      more.setAttribute("aria-expanded", "false");
      more.innerHTML = createMoreIcon();
      more.addEventListener("click", (e) => {
        e.stopPropagation();
        openWifiMenu(net, more);
      });
      right.append(actions, more);
    } else {
      const connBtn = document.createElement("button");
      connBtn.className = "btn btn-tinted btn-sm wifi-row-connect";
      connBtn.type = "button";
      connBtn.textContent = "连接";
      if (isConnecting) setBtnSpinner(connBtn, true);
      else connBtn.disabled = Boolean(state.connectingSsid);
      connBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        onClickConnectWifi(net);
      });
      actions.appendChild(connBtn);

      if (net.has_profile) {
        const more = document.createElement("button");
        more.className = "wifi-more-btn";
        more.type = "button";
        more.dataset.tip = "更多操作";
        more.setAttribute("aria-label", `${net.ssid} 更多操作`);
        more.setAttribute("aria-haspopup", "menu");
        more.setAttribute("aria-expanded", "false");
        more.innerHTML = createMoreIcon();
        more.addEventListener("click", (e) => {
          e.stopPropagation();
          openWifiMenu(net, more);
        });
        actions.appendChild(more);
      }
      right.appendChild(actions);
    }

    const lockSlot = document.createElement("span");
    lockSlot.className = "wifi-lock-slot";
    if (net.secured) {
      const lock = document.createElement("span");
      lock.className = "wifi-lock";
      lock.dataset.tip = AUTH_LABELS[net.auth_type] || "加密网络";
      lock.innerHTML = `<svg viewBox="0 0 14 14" fill="none" aria-hidden="true"><rect x="3" y="6.2" width="8" height="5.8" rx="1.5" stroke="currentColor" stroke-width="1.3"/><path d="M4.8 6.2V4.5a2.2 2.2 0 1 1 4.4 0v1.7" stroke="currentColor" stroke-width="1.3"/></svg>`;
      lockSlot.appendChild(lock);
    }
    right.appendChild(lockSlot);

    const pct = document.createElement("span");
    pct.className = "wifi-pct";
    pct.textContent = `${net.signal}%`;
    right.appendChild(pct);

    row.append(icon, main, right);
    return row;
  }

  function renderWifiList() {
    const container = $("wifi-list");
    if (!container) return;
    if (state.skelVisible && !state.networks.length) return;
    container.setAttribute("aria-busy", "false");
    closeRowMenu();
    const savedPortalSet = new Set(state.dashboard?.config?.saved_ssids || []);
    $("wifi-count").textContent = state.networks.length ? `${state.networks.length}` : "";

    if (!state.networks.length) {
      if (!state.hasScannedOnce && state.scanBusy) return;
      const isErr = Boolean(state.scanError);
      const wrap = document.createElement("div");
      wrap.className = "wifi-empty";
      const iconWrap = document.createElement("div");
      iconWrap.className = `empty-icon-wrap${isErr ? " is-error" : ""}`;
      iconWrap.innerHTML = isErr
        ? `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 9v4m0 4h.01M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/></svg>`
        : `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" aria-hidden="true"><path d="M5 10.5a11 11 0 0 1 14 0M8.5 14a6 6 0 0 1 7 0"/><circle cx="12" cy="18" r="1.2" fill="currentColor"/><path d="M3 21L21 3"/></svg>`;
      const title = document.createElement("div");
      title.className = "empty-title";
      title.textContent = isErr ? "无法扫描附近网络" : "未发现附近网络";
      const desc = document.createElement("div");
      desc.className = "empty-desc";
      desc.textContent = isErr ? state.scanError : "请确认无线网卡已开启，或重新扫描";
      const retry = document.createElement("button");
      retry.className = "btn btn-primary btn-sm";
      retry.type = "button";
      retry.textContent = "重新扫描";
      retry.addEventListener("click", () => rescanWifi(true));
      wrap.append(iconWrap, title, desc, retry);
      container.replaceChildren(wrap);
      return;
    }

    const connected = state.networks.filter((n) => n.connected);
    const known = state.networks.filter((n) => !n.connected && (n.has_profile || savedPortalSet.has(n.ssid)));
    const others = state.networks.filter((n) => !n.connected && !n.has_profile && !savedPortalSet.has(n.ssid));

    const nodes = [];
    for (const net of connected) {
      nodes.push(createWifiRow(net, savedPortalSet));
    }
    if (known.length) {
      const label = document.createElement("div");
      label.className = "wifi-section-label";
      label.textContent = "已知网络";
      nodes.push(label);
      for (const net of known) {
        nodes.push(createWifiRow(net, savedPortalSet));
      }
    }
    if (others.length) {
      const label = document.createElement("div");
      label.className = "wifi-section-label";
      label.textContent = "其他网络";
      nodes.push(label);
      for (const net of others) {
        nodes.push(createWifiRow(net, savedPortalSet));
      }
    }
    container.replaceChildren(...nodes);
  }

  // ---------- IPC ----------
  async function refreshDashboard() {
    if (!invoke) return;
    const request = ++state.dashboardRequest;
    const refreshBtn = $("btn-header-refresh");
    try {
      const data = await withDelayedBusy(
        () => invoke("get_dashboard"),
        {
          onShow: () => refreshBtn?.classList.add("spinning"),
          onHide: () => refreshBtn?.classList.remove("spinning"),
        },
      );
      if (request !== state.dashboardRequest) return;
      renderDashboard(data);
      return data.check;
    } catch (err) {
      if (request === state.dashboardRequest) showToast(String(err), "bad");
    }
  }

  async function rescanWifi(active = true) {
    if (!invoke || state.scanBusy) return;
    state.scanBusy = true;
    const showSkel = !state.hasScannedOnce && !state.networks.length;
    if (showSkel) {
      clearTimeout(state.skelTimer);
      state.skelTimer = setTimeout(() => {
        if (!state.hasScannedOnce && !state.networks.length) {
          state.skelVisible = true;
          state.skelShownAt = Date.now();
          renderWifiSkeleton();
        }
      }, 300);
    }
    try {
      const res = await invoke("scan_wifi", { active });
      state.networks = res.networks || [];
      state.scanError = res.error || "";
      state.hasScannedOnce = true;
      updateSsidDatalist();
      const finishRender = () => {
        state.skelVisible = false;
        renderWifiList();
        renderOverviewSideCards();
      };
      clearTimeout(state.skelTimer);
      if (state.skelVisible) {
        const wait = Math.max(0, 500 - (Date.now() - state.skelShownAt));
        if (wait > 0) setTimeout(finishRender, wait);
        else finishRender();
      } else {
        finishRender();
      }
    } catch (e) {
      state.scanError = String(e);
      state.hasScannedOnce = true;
      clearTimeout(state.skelTimer);
      state.skelVisible = false;
      renderWifiList();
    } finally {
      state.scanBusy = false;
    }
  }

  function onClickConnectWifi(net) {
    if (state.connectingSsid) return;
    if (net.secured && !net.has_profile) {
      if (net.auth_type === "enterprise") {
        showToast("企业 802.1X 网络需先在系统 Wi-Fi 首次登录", "warn");
        return;
      }
      openJoinDialog(net);
      return;
    }
    doConnectWifi(net);
  }

  async function doConnectWifi(net) {
    if (!invoke || state.connectingSsid) return;
    state.connectingSsid = net.ssid;
    const startProfileRequest = state.profileRequest;
    renderWifiList();
    try {
      const res = await invoke("connect_wifi_network", {
        request: {
          ssid: net.ssid,
          ssidBytes: net.ssid_bytes,
          secured: net.secured,
          hasProfile: net.has_profile,
          profileName: net.profile_name,
          authType: net.auth_type,
          cipherType: net.cipher_type,
          passphrase: null,
        },
      });
      if (res.status === "need-wifi-password") {
        state.connectingSsid = "";
        renderWifiList();
        openJoinDialog(net);
        return;
      }
      const tag = res.protocol ? `（${res.protocol}）` : "";
      showToast(res.ok ? `${res.label}${tag}` : (res.reason || res.label), res.severity);
      await handleAuthResult(res, net.ssid, { profileRequest: startProfileRequest });
      await refreshDashboard();
      await rescanWifi(false);
    } catch (e) {
      showToast(String(e), "bad");
    } finally {
      state.connectingSsid = "";
      renderWifiList();
    }
  }

  async function doDisconnectWifi() {
    if (!invoke) return;
    const prevSsid = state.dashboard?.wifi?.ssid || "Wi-Fi";
    try {
      const msg = await invoke("disconnect_wifi");
      recordActivity(prevSsid, "已断开", "muted");
      showToast(msg, "muted");
      await refreshDashboard();
      await rescanWifi(false);
    } catch (e) {
      showToast(String(e), "bad");
    }
  }

  async function doForgetWifi(net) {
    if (!invoke) return;
    try {
      const msg = await invoke("forget_wifi", {
        ssid: net.ssid,
        profileName: net.profile_name || null,
      });
      showToast(msg, "muted");
      await rescanWifi(false);
    } catch (e) {
      showToast(String(e), "bad");
    }
  }

  async function doToggleAutoConnect(net) {
    if (!invoke) return;
    const next = !net.auto_connect;
    try {
      const msg = await invoke("set_wifi_auto_connect", {
        ssid: net.ssid,
        profileName: net.profile_name || null,
        enabled: next,
      });
      showToast(msg, "muted");
      await rescanWifi(false);
    } catch (e) {
      showToast(String(e), "bad");
    }
  }

  async function doHeroAction() {
    if (!invoke || state.busy) return;
    if (state.dashboard?.check?.online) {
      const check = await refreshDashboard();
      if (check) showToast(check.online ? "网络正常" : $("ov-badge").textContent, check.severity);
      return;
    }
    await doConnect();
  }

  async function doConnect() {
    if (!invoke || state.busy) return;
    state.busy = true;
    const btn = $("btn-connect-now");
    btn.disabled = true;
    const startProfileRequest = state.profileRequest;
    try {
      const ssid = state.dashboard?.wifi?.ssid || state.dashboard?.config?.wifi_ssid || "";
      const res = await withDelayedBusy(
        () => invoke("connect_and_login", { ssid }),
        {
          onShow: () => setBtnSpinner(btn, true),
          onHide: () => setBtnSpinner(btn, false),
        },
      );
      const tag = res.protocol ? `（${res.protocol}）` : "";
      showToast(res.ok ? `${res.label}${tag}` : (res.reason || res.label), res.severity);
      await handleAuthResult(res, ssid, { profileRequest: startProfileRequest });
      const editingOther = state.currentPage === "settings"
        && (startProfileRequest !== state.profileRequest || (state.editingSsid && state.editingSsid !== ssid));
      if (!res.ok && res.status !== "need-credentials" && state.currentPage === "settings" && state.authFallback && !editingOther) {
        navigate("overview");
      }
      await refreshDashboard();
    } catch (e) {
      showToast(String(e), "bad");
    } finally {
      state.busy = false;
      btn.disabled = false;
      if (state.dashboard) renderDashboard(state.dashboard);
    }
  }

  async function doOpenPortalFallback(mode = "browser") {
    if (!invoke) return;
    const ssid = state.dashboard?.wifi?.ssid;
    const explicitUrl = (ssid && state.authFallback?.ssid === ssid && state.authFallback.portalUrl)
      || state.dashboard?.check?.portal_url
      || (ssid && state.editingSsid === ssid && $("in-portal").value.trim())
      || null;
    try {
      const msg = await invoke("open_portal_fallback", {
        url: explicitUrl,
        ssid,
        mode,
      });
      showToast(msg, "good");
    } catch (e) {
      showToast(String(e), "warn");
    }
  }

  const diagDialog = $("diag-dialog");
  if (diagDialog && !("closedBy" in HTMLDialogElement.prototype)) {
    const outside = (e) => {
      const r = diagDialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    let pressedOutside = false;
    diagDialog.addEventListener("pointerdown", (e) => { pressedOutside = outside(e); });
    diagDialog.addEventListener("pointerup", (e) => {
      if (pressedOutside && outside(e)) diagDialog.close();
    });
  }

  async function doExportDiagnostics() {
    if (!invoke || state.diagBusy) return;
    state.diagBusy = true;
    const triggers = [$("btn-fallback-diag"), $("btn-export-diag"), $("ov-tool-diag")].filter(Boolean);
    triggers.forEach((b) => { b.disabled = true; });
    showToast("正在采集脱敏诊断信息…", "muted");
    try {
      const res = await invoke("export_diagnostics");
      $("diag-path").textContent = `已保存：${res.path}`;
      $("diag-preview").value = res.content || "";
      showToast(res.summary || "已导出脱敏诊断信息", "good");
      if (diagDialog && !diagDialog.open) {
        diagDialog.showModal();
      }
    } catch (e) {
      showToast(String(e), "bad");
    } finally {
      state.diagBusy = false;
      triggers.forEach((b) => { b.disabled = false; });
    }
  }

  async function doSave() {
    if (!invoke || state.saveBusy || state.targetBusy) return;
    const mode = document.querySelector('input[name="wifi_mode"]:checked')?.value || "open";
    const ssid = $("in-ssid").value.trim();
    if (!ssid || state.editingSsid !== ssid) return;
    const request = state.profileRequest;
    const payload = {
      wifi_ssid: ssid,
      wifi_connect_mode: mode,
      portal_auth_enabled: $("in-portal-auth").checked,
      browser_fallback: false,
      portal_url: $("in-portal").value.trim(),
      username: $("in-account").value.trim(),
      service_option: $("in-service").value.trim(),
      password: $("in-password").value,
      autofill_click: true,
      user_selector: "",
      password_selector: "",
      submit_selector: "",
      custom_url: $("in-custom-url").value.trim(),
      custom_user: $("in-custom-user").value.trim(),
      custom_password: $("in-custom-pass").value.trim(),
      enable_auto: false,
    };
    state.saveBusy = true;
    syncSaveAndTargetControls();
    const saveBtn = $("btn-save");
    try {
      await withDelayedBusy(
        () => invoke("save_settings", { payload }),
        {
          onShow: () => setBtnSpinner(saveBtn, true),
          onHide: () => setBtnSpinner(saveBtn, false),
        },
      );
      if (request === state.profileRequest) {
        state.profileDirty = false;
        setDirtyIndicator(false);
        if (payload.password && $("in-password").value === payload.password) {
          $("in-password").value = "";
          $("in-password").placeholder = "已保存（留空不改）";
        }
      }
      showToast(`已保存 ${ssid}`, "good");
      await refreshDashboard();
    } catch (e) {
      showToast(String(e), "bad");
    } finally {
      state.saveBusy = false;
      syncSaveAndTargetControls();
    }
  }

  // ---------- Bindings ----------
  $("btn-header-refresh").addEventListener("click", () => {
    refreshDashboard();
    rescanWifi(true);
  });
  $("btn-connect-now").addEventListener("click", doHeroAction);
  $("btn-test-conn").addEventListener("click", doConnect);
  $("btn-save").addEventListener("click", doSave);

  $("btn-fallback-browser")?.addEventListener("click", () => doOpenPortalFallback("browser"));
  $("btn-fallback-webview")?.addEventListener("click", () => doOpenPortalFallback("webview"));
  $("btn-fallback-diag")?.addEventListener("click", doExportDiagnostics);
  $("btn-fallback-dismiss")?.addEventListener("click", () => {
    state.authFallback = null;
    renderFallbackCard();
  });

  $("btn-diag-close")?.addEventListener("click", () => diagDialog?.close());
  $("btn-diag-open-dir")?.addEventListener("click", () => {
    invoke?.("open_external", { target: "diagnostics-dir" }).catch((e) => showToast(String(e), "warn"));
  });
  $("btn-diag-copy")?.addEventListener("click", async () => {
    const text = $("diag-preview")?.value || "";
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      showToast("已复制脱敏诊断信息", "good");
    } catch (_) {
      $("diag-preview")?.select();
      showToast("已选中诊断文本，请按 Ctrl+C 复制", "muted");
    }
  });

  [
    "in-portal",
    "in-account",
    "in-password",
    "in-service",
    "in-custom-url",
    "in-custom-user",
    "in-custom-pass",
  ].forEach((id) => {
    $(id)?.addEventListener("input", () => {
      state.profileDirty = true;
      setDirtyIndicator(Boolean(state.editingSsid));
    });
  });
  $("in-portal-auth")?.addEventListener("change", () => {
    state.profileDirty = true;
    setDirtyIndicator(Boolean(state.editingSsid));
  });
  document.querySelectorAll('input[name="wifi_mode"]').forEach((r) => {
    r.addEventListener("change", () => {
      state.profileDirty = true;
      setDirtyIndicator(Boolean(state.editingSsid));
    });
  });

  $("in-ssid").addEventListener("input", () => {
    state.settingsInitialized = true;
    state.profileRequest++;
    syncSaveAndTargetControls();
  });
  $("in-ssid").addEventListener("change", () => {
    const val = $("in-ssid").value.trim();
    if (val !== state.editingSsid) loadProfileForSsid(val);
  });

  $("btn-probe-inline").addEventListener("click", async () => {
    if (!invoke) return;
    const ssid = $("in-ssid").value.trim();
    const request = state.profileRequest;
    const probeBtn = $("btn-probe-inline");
    try {
      const res = await withDelayedBusy(
        () => invoke("probe_portal_cmd", { ssid: ssid || null }),
        {
          onShow: () => setBtnSpinner(probeBtn, true),
          onHide: () => setBtnSpinner(probeBtn, false),
        },
      );
      if (request !== state.profileRequest || ssid !== state.editingSsid) return;
      if (res.ok && res.url) {
        $("in-portal").value = res.url;
        state.profileDirty = true;
        setDirtyIndicator(true);
      }
      showToast(res.label, res.severity);
    } catch (e) {
      showToast(String(e), "bad");
    }
  });

  $("btn-toggle-pwd").addEventListener("click", () => {
    const inp = $("in-password");
    const isPwd = inp.type === "password";
    inp.type = isPwd ? "text" : "password";
    setEyeButtonState($("btn-toggle-pwd"), isPwd);
    inp.focus();
  });

  $("target-ssid").addEventListener("change", async (e) => {
    const target = e.target;
    const ssid = target.value;
    if (!invoke || !ssid || state.saveBusy || state.targetBusy) return;
    state.targetBusy = true;
    syncSaveAndTargetControls();
    try {
      await invoke("set_target_ssid", { ssid });
      showToast(`后台目标已切换到 ${ssid}`, "good");
      await refreshDashboard();
    } catch (err) {
      target.value = state.dashboard?.config?.wifi_ssid || "";
      showToast(String(err), "warn");
    } finally {
      state.targetBusy = false;
      syncSaveAndTargetControls();
    }
  });

  $("toggle-auto").addEventListener("change", async (e) => {
    if (!invoke) return;
    const wanted = e.target.checked;
    try {
      const updated = await invoke("toggle_auto_connect", { enabled: wanted });
      if (updated && state.dashboard) {
        state.dashboard.config = updated;
        syncAutoConnectControl(updated);
      }
      showToast(wanted ? "已开启自动连接" : "已关闭自动连接", "muted");
    } catch (err) {
      e.target.checked = !wanted;
      showToast(String(err), "warn");
    }
  });

  $("toggle-autostart").addEventListener("change", async (e) => {
    if (!invoke) return;
    const wanted = e.target.checked;
    try {
      await invoke("set_autostart", { enabled: wanted });
      showToast(wanted ? "已开启开机启动" : "已关闭开机启动", "muted");
    } catch (err) {
      e.target.checked = !wanted;
      showToast(String(err), "bad");
    }
  });

  $("btn-open-portal").addEventListener("click", () => doOpenPortalFallback("browser"));
  $("btn-open-portal-webview")?.addEventListener("click", () => doOpenPortalFallback("webview"));
  $("btn-export-diag")?.addEventListener("click", doExportDiagnostics);
  $("btn-open-log").addEventListener("click", () => invoke?.("open_external", { target: "log-file" }));
  $("btn-open-datadir").addEventListener("click", () => invoke?.("open_external", { target: "data-dir" }));
  $("btn-open-wifi").addEventListener("click", () => invoke?.("open_external", { target: "wifi-settings" }));

  $("hero-info")?.addEventListener("click", (e) => {
    if (wideQuery?.matches) return;
    const ip = state.dashboard?.wifi?.ip_address;
    if (!ip) return;
    if (e.target === $("ov-net-detail")) {
      copyText(ip);
      return;
    }
    state.showNetDetail = !state.showNetDetail;
    const el = $("ov-net-detail");
    if (el) el.hidden = !state.showNetDetail || !el.textContent;
  });

  $("ov-detail-ip-row")?.addEventListener("click", () => {
    copyText(state.dashboard?.wifi?.ip_address);
  });
  $("ov-detail-gw-row")?.addEventListener("click", () => {
    copyText(state.dashboard?.wifi?.gateway);
  });

  $("ov-tool-diag")?.addEventListener("click", doExportDiagnostics);
  $("ov-tool-log")?.addEventListener("click", () => invoke?.("open_external", { target: "log-file" }));
  $("ov-tool-wifi")?.addEventListener("click", () => invoke?.("open_external", { target: "wifi-settings" }));

  // ---------- Startup ----------
  if (invoke) {
    initUpdates().catch((err) => { updateMessage.textContent = String(err); });
    tauri.event.listen("update-phase", (e) => { $("update-detail").textContent = e.payload; });
    refreshDashboard();
    rescanWifi(true);

    // 原生 WlanRegisterNotification 事件实时推送（防抖 250ms）
    let eventTimer = null;
    tauri?.event?.listen?.("wifi-changed", () => {
      if (joinDialog?.open || diagDialog?.open) return;
      clearTimeout(eventTimer);
      eventTimer = setTimeout(() => {
        refreshDashboard();
        rescanWifi(false);
      }, 250);
    });

    // 可见时每 60 秒刷新状态，概览页每 30 秒主动扫描。
    setInterval(() => {
      if (!document.hidden && !joinDialog?.open && !diagDialog?.open) refreshDashboard();
    }, 60000);
    setInterval(() => {
      if (!document.hidden && !joinDialog?.open && !diagDialog?.open && state.currentPage === "overview") rescanWifi(true);
    }, 30000);
  }
})();
