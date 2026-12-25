// AirPass — Minimalist Apple Sequoia Full Wi-Fi & Network Assistant Controller

(() => {
  const tauri = window.__TAURI__;
  const invoke = tauri?.core?.invoke;
  const appWindow = tauri?.window?.getCurrentWindow?.();

  const PAGE_TITLES = { overview: "网络", settings: "设置" };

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
    settingsInitialized: false,
    joinContext: null,
    joinBusy: false,
    showNetDetail: false,
  };

  const $ = (id) => document.getElementById(id);

  // ---------- Toast ----------
  let toastTimer = null;
  function showToast(msg, severity = "good") {
    const el = $("toast");
    const dot = $("toast-dot");
    $("toast-msg").textContent = msg;
    dot.dataset.severity = severity || "muted";
    el.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.hidden = true; }, 3400);
  }

  // ---------- Appearance ----------
  const metaScheme = document.querySelector('meta[name="color-scheme"]');
  function applyTheme(mode) {
    if (mode === "light" || mode === "dark") {
      metaScheme.content = mode;
      try { localStorage.setItem("color-scheme", mode); } catch (_) {}
    } else {
      metaScheme.content = "light dark";
      try { localStorage.removeItem("color-scheme"); } catch (_) {}
    }
    const r = document.querySelector(`input[name="theme_mode"][value="${mode}"]`);
    if (r) r.checked = true;
  }
  applyTheme((() => {
    try { return localStorage.getItem("color-scheme") || "system"; } catch (_) { return "system"; }
  })());
  document.querySelectorAll('input[name="theme_mode"]').forEach((r) => {
    r.addEventListener("change", () => applyTheme(r.value));
  });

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
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "q") {
      e.preventDefault();
      doWindowAction("exit");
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
  }
  document.querySelectorAll(".nav-item").forEach((b) => {
    b.addEventListener("click", () => navigate(b.dataset.page));
  });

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
    $("btn-join-submit").disabled = busy;
    $("btn-join-submit").textContent = busy ? "加入中…" : "加入";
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
    $("btn-join-eye").textContent = "显示";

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
    $("btn-join-eye").textContent = isPwd ? "隐藏" : "显示";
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
    try {
      const secured = ctx.isOther ? passphrase.length > 0 : true;
      const res = await invoke("connect_wifi_network", {
        ssid,
        secured,
        hasProfile: false,
        profileName: null,
        authType: secured ? (ctx.auth_type || "WPA2PSK") : "open",
        cipherType: secured ? (ctx.cipher_type || "AES") : "none",
        passphrase: passphrase || null,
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
      if (res.status === "need-credentials") {
        $("in-ssid").value = ssid;
        await loadProfileForSsid(ssid);
        if (res.portal_url) $("in-portal").value = res.portal_url;
        navigate("settings");
      }
      await refreshDashboard();
      await rescanWifi(false);
    } catch (err) {
      setJoinBusy(false);
      setJoinError(String(err));
      shakeJoinDialog();
    }
  });

  // ---------- Profile Binding ----------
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
  }

  async function loadProfileForSsid(ssid) {
    if (!invoke) return;
    state.editingSsid = ssid;
    try {
      const prof = await invoke("get_profile", { ssid });
      fillProfileFields(prof);
    } catch (_) {}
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

  // ---------- Render ----------
  function renderDashboard(data) {
    state.dashboard = data;
    const { wifi, check, autostart, config, last_protocol } = data;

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
      state.editingSsid = initialSsid;
      fillProfileFields({
        portal_url: config.portal_url,
        username: config.username,
        service_option: config.service_option,
        connect_mode: config.wifi_connect_mode,
        portal_auth_enabled: config.portal_auth_enabled,
        has_password: config.has_password,
        password_valid: config.password_valid,
        custom_url: config.custom_url,
        custom_user: config.custom_user,
        custom_password: config.custom_password,
      });
    }

    $("toggle-auto").checked = Boolean(config.auto_enabled);
    $("toggle-autostart").checked = Boolean(autostart.enabled);

    updateSsidDatalist();
    renderWifiList();
  }

  function renderWifiList() {
    const container = $("wifi-list");
    container.innerHTML = "";
    const savedPortalSet = new Set(state.dashboard?.config?.saved_ssids || []);
    $("wifi-count").textContent = state.networks.length ? `${state.networks.length}` : "";

    if (!state.networks.length) {
      const div = document.createElement("div");
      div.className = "empty-hint";
      div.textContent = state.scanError || "未发现附近网络";
      container.appendChild(div);
      return;
    }

    for (const net of state.networks) {
      const row = document.createElement("div");
      row.className = "wifi-item";

      const icon = document.createElement("div");
      icon.className = "wifi-icon";
      icon.innerHTML = `<svg viewBox="0 0 20 20" fill="none">
        <path d="M3.5 8.5C7.1 5.2 12.9 5.2 16.5 8.5" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" opacity="${net.signal >= 65 ? 1 : 0.22}"/>
        <path d="M6.3 11.6C8.4 9.7 11.6 9.7 13.7 11.6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" opacity="${net.signal >= 35 ? 1 : 0.22}"/>
        <circle cx="10" cy="14.7" r="1.4" fill="currentColor"/>
      </svg>`;

      const main = document.createElement("div");
      main.className = "wifi-main";
      const name = document.createElement("span");
      name.className = "wifi-name";
      name.textContent = net.ssid;
      main.appendChild(name);
      if (savedPortalSet.has(net.ssid)) {
        const b = document.createElement("span");
        b.className = "pill pill-accent";
        b.textContent = "已配置";
        main.appendChild(b);
      }

      const right = document.createElement("div");
      right.className = "wifi-right";

      if (net.secured) {
        const lock = document.createElement("span");
        lock.className = "wifi-lock";
        lock.title = AUTH_LABELS[net.auth_type] || "加密网络";
        lock.innerHTML = `<svg viewBox="0 0 14 14" fill="none"><rect x="3" y="6.2" width="8" height="5.8" rx="1.5" stroke="currentColor" stroke-width="1.3"/><path d="M4.8 6.2V4.5a2.2 2.2 0 1 1 4.4 0v1.7" stroke="currentColor" stroke-width="1.3"/></svg>`;
        right.appendChild(lock);
      }

      const pct = document.createElement("span");
      pct.className = "wifi-pct";
      pct.textContent = `${net.signal}%`;
      right.appendChild(pct);

      if (net.connected) {
        if (net.has_profile) {
          const autoBtn = document.createElement("button");
          autoBtn.className = `row-ghost-btn${net.auto_connect ? " active" : ""}`;
          autoBtn.type = "button";
          autoBtn.title = net.auto_connect ? "已开启自动连接（点击关闭）" : "点击开启自动连接";
          autoBtn.textContent = "自动";
          autoBtn.disabled = Boolean(state.connectingSsid);
          autoBtn.addEventListener("click", () => doToggleAutoConnect(net));
          right.appendChild(autoBtn);
        }

        const disc = document.createElement("button");
        disc.className = "row-ghost-btn";
        disc.type = "button";
        disc.textContent = "断开";
        disc.disabled = Boolean(state.connectingSsid);
        disc.addEventListener("click", doDisconnectWifi);
        right.appendChild(disc);

        const b = document.createElement("span");
        b.className = "pill pill-good";
        b.textContent = "已连接";
        right.appendChild(b);
      } else {
        if (net.has_profile) {
          const autoBtn = document.createElement("button");
          autoBtn.className = `row-ghost-btn${net.auto_connect ? " active" : ""}`;
          autoBtn.type = "button";
          autoBtn.title = net.auto_connect ? "已开启自动连接（点击关闭）" : "点击开启自动连接";
          autoBtn.textContent = "自动";
          autoBtn.disabled = Boolean(state.connectingSsid);
          autoBtn.addEventListener("click", () => doToggleAutoConnect(net));
          right.appendChild(autoBtn);

          const fgt = document.createElement("button");
          fgt.className = "row-ghost-btn danger";
          fgt.type = "button";
          fgt.textContent = "忽略";
          fgt.disabled = Boolean(state.connectingSsid);
          fgt.addEventListener("click", () => doForgetWifi(net));
          right.appendChild(fgt);
        }

        const btn = document.createElement("button");
        btn.className = "btn btn-tinted btn-sm";
        btn.type = "button";
        const isConnecting = state.connectingSsid === net.ssid;
        btn.disabled = Boolean(state.connectingSsid);
        btn.textContent = isConnecting ? "连接中…" : "连接";
        btn.addEventListener("click", () => onClickConnectWifi(net));
        right.appendChild(btn);
      }

      row.append(icon, main, right);
      container.appendChild(row);
    }
  }

  // ---------- IPC ----------
  async function refreshDashboard() {
    if (!invoke) return;
    $("btn-header-refresh").classList.add("spinning");
    try {
      renderDashboard(await invoke("get_dashboard"));
    } finally {
      $("btn-header-refresh").classList.remove("spinning");
    }
  }

  async function rescanWifi(active = true) {
    if (!invoke || state.scanBusy) return;
    state.scanBusy = true;
    try {
      const res = await invoke("scan_wifi", { active });
      state.networks = res.networks || [];
      state.scanError = res.error || "";
      updateSsidDatalist();
      renderWifiList();
    } catch (e) {
      state.scanError = String(e);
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
    renderWifiList();
    try {
      const res = await invoke("connect_wifi_network", {
        ssid: net.ssid,
        secured: net.secured,
        hasProfile: net.has_profile,
        profileName: net.profile_name || null,
        authType: net.auth_type || null,
        cipherType: net.cipher_type || null,
        passphrase: null,
      });
      if (res.status === "need-wifi-password") {
        state.connectingSsid = "";
        renderWifiList();
        openJoinDialog(net);
        return;
      }
      const tag = res.protocol ? `（${res.protocol}）` : "";
      showToast(res.ok ? `${res.label}${tag}` : (res.reason || res.label), res.severity);
      if (res.status === "need-credentials") {
        $("in-ssid").value = net.ssid;
        await loadProfileForSsid(net.ssid);
        if (res.portal_url) $("in-portal").value = res.portal_url;
        navigate("settings");
      }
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
    try {
      const msg = await invoke("disconnect_wifi");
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
      await refreshDashboard();
      showToast("网络正常", "good");
      return;
    }
    await doConnect();
  }

  async function doConnect() {
    if (!invoke || state.busy) return;
    state.busy = true;
    const btn = $("btn-connect-now");
    btn.disabled = true;
    btn.textContent = "处理中…";
    try {
      const res = await invoke("connect_and_login");
      const tag = res.protocol ? `（${res.protocol}）` : "";
      showToast(res.ok ? `${res.label}${tag}` : (res.reason || res.label), res.severity);
      if (res.status === "need-credentials") {
        const curSsid = state.dashboard?.wifi?.ssid || "";
        if (curSsid) {
          $("in-ssid").value = curSsid;
          await loadProfileForSsid(curSsid);
        }
        if (res.portal_url) $("in-portal").value = res.portal_url;
        navigate("settings");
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

  async function doSave() {
    if (!invoke) return;
    const mode = document.querySelector('input[name="wifi_mode"]:checked')?.value || "open";
    const ssid = $("in-ssid").value.trim();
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
    try {
      await invoke("save_settings", { payload });
      $("in-password").value = "";
      showToast(ssid ? `已保存 ${ssid}` : "已保存", "good");
      await refreshDashboard();
      if (ssid) await loadProfileForSsid(ssid);
    } catch (e) {
      showToast(String(e), "bad");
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

  $("in-ssid").addEventListener("change", () => {
    const val = $("in-ssid").value.trim();
    if (val !== state.editingSsid) loadProfileForSsid(val);
  });

  $("btn-probe-inline").addEventListener("click", async () => {
    if (!invoke) return;
    const ssid = $("in-ssid").value.trim();
    try {
      const res = await invoke("probe_portal_cmd", { ssid: ssid || null });
      if (res.ok && res.url) $("in-portal").value = res.url;
      showToast(res.label, res.severity);
    } catch (e) {
      showToast(String(e), "bad");
    }
  });

  $("btn-toggle-pwd").addEventListener("click", () => {
    const inp = $("in-password");
    const isPwd = inp.type === "password";
    inp.type = isPwd ? "text" : "password";
    $("btn-toggle-pwd").textContent = isPwd ? "隐藏" : "显示";
  });

  $("toggle-auto").addEventListener("change", async (e) => {
    if (!invoke) return;
    const wanted = e.target.checked;
    try {
      await invoke("toggle_auto_connect", { enabled: wanted });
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

  $("btn-open-portal").addEventListener("click", () => invoke?.("open_external", { target: "portal" }).catch((e) => showToast(String(e), "warn")));
  $("btn-open-log").addEventListener("click", () => invoke?.("open_external", { target: "log-file" }));
  $("btn-open-datadir").addEventListener("click", () => invoke?.("open_external", { target: "data-dir" }));
  $("btn-open-wifi").addEventListener("click", () => invoke?.("open_external", { target: "wifi-settings" }));

  $("hero-info")?.addEventListener("click", (e) => {
    const ip = state.dashboard?.wifi?.ip_address;
    if (!ip) return;
    if (e.target === $("ov-net-detail") && navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(ip).then(() => showToast(`已复制 ${ip}`, "good")).catch(() => {});
      return;
    }
    state.showNetDetail = !state.showNetDetail;
    const el = $("ov-net-detail");
    if (el) el.hidden = !state.showNetDetail || !el.textContent;
  });

  // ---------- Startup ----------
  if (invoke) {
    refreshDashboard();
    rescanWifi(true);

    // 原生 WlanRegisterNotification 事件实时推送（防抖 250ms，0 轮询延迟）
    let eventTimer = null;
    tauri?.event?.listen?.("wifi-changed", () => {
      if (joinDialog?.open) return;
      clearTimeout(eventTimer);
      eventTimer = setTimeout(() => {
        refreshDashboard();
        rescanWifi(false);
      }, 250);
    });

    // 低频兜底刷新（60s），平时完全由系统事件驱动
    setInterval(() => {
      if (!document.hidden && !joinDialog?.open) refreshDashboard();
    }, 60000);
    setInterval(() => {
      if (!document.hidden && !joinDialog?.open && state.currentPage === "overview") rescanWifi(true);
    }, 30000);
  }
})();
