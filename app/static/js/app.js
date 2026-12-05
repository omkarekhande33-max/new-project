/* COOKIES CTF — Shared Client Helpers (CSRF-aware fetch, WebAuthn device enrollment) */

(function () {
  const SKIP_LOADING_SELECTOR = [
    ".theme-btn",
    ".wc-theme-btn",
    ".password-toggle-btn",
    "#vp-toggle-pw",
    "#copy-invite-token-btn",
    "[data-no-loading]",
  ].join(",");

  let _activeTriggerBtn = null;
  let _pageUnloading = false;

  function isTrackableButton(el) {
    if (!el || el.nodeType !== 1) return false;
    if (el.tagName !== "BUTTON" && el.tagName !== "INPUT") return false;
    if (el.tagName === "INPUT" && !["submit", "button"].includes((el.type || "").toLowerCase())) return false;
    if (el.matches(SKIP_LOADING_SELECTOR)) return false;
    const onclickAttr = el.getAttribute("onclick") || "";
    if (
      onclickAttr.includes("closePopup") ||
      onclickAttr.includes("copyEmailPreview") ||
      onclickAttr.includes(".style.display='none'")
    ) {
      return false;
    }
    return true;
  }

  function setButtonLoading(btn, isLoading) {
    if (!btn) return;
    if (isLoading) {
      if (btn.dataset.loading !== "1") {
        if (btn.dataset.idleHtml === undefined) {
          btn.dataset.idleHtml = btn.innerHTML;
        }
        const baseText = (btn.textContent || "Processing").trim().replace(/\.{2,}$/, "");
        btn.textContent = "";
        btn.appendChild(document.createTextNode(baseText));
        const dots = document.createElement("span");
        dots.className = "btn-dots";
        dots.setAttribute("aria-hidden", "true");
        dots.innerHTML = "<span>.</span><span>.</span><span>.</span>";
        btn.appendChild(dots);
        btn.dataset.loading = "1";
      }
      btn.disabled = true;
      btn.classList.add("is-loading");
      btn.setAttribute("aria-busy", "true");
    } else {
      if (_pageUnloading) return;
      if (btn.dataset.idleHtml !== undefined) {
        btn.innerHTML = btn.dataset.idleHtml;
        delete btn.dataset.idleHtml;
      }
      btn.disabled = false;
      btn.classList.remove("is-loading");
      btn.removeAttribute("aria-busy");
      delete btn.dataset.loading;
    }
  }

  function armTriggerButton(btn) {
    if (!isTrackableButton(btn)) return;
    if (btn.dataset.loading !== "1") {
      btn.dataset.idleHtml = btn.innerHTML;
    }
    _activeTriggerBtn = btn;
    setTimeout(() => {
      if (_activeTriggerBtn === btn) _activeTriggerBtn = null;
    }, 0);
  }

  async function withTrackedButton(explicitBtn, fn) {
    const btn = explicitBtn || _activeTriggerBtn;
    const trackable = Boolean(btn && isTrackableButton(btn));
    if (trackable) {
      btn._pendingOps = (btn._pendingOps || 0) + 1;
      setButtonLoading(btn, true);
    }
    try {
      return await fn();
    } finally {
      if (trackable) {
        setTimeout(() => {
          btn._pendingOps = Math.max(0, (btn._pendingOps || 1) - 1);
          if (btn._pendingOps === 0) {
            setButtonLoading(btn, false);
          }
        }, 80);
      }
    }
  }

  window.addEventListener("beforeunload", () => {
    _pageUnloading = true;
  });

  window.addEventListener("pageshow", () => {
    _pageUnloading = false;
    document.querySelectorAll('button[data-loading="1"], input[data-loading="1"]').forEach((btn) => {
      btn._pendingOps = 0;
      setButtonLoading(btn, false);
    });
  });

  document.addEventListener(
    "click",
    (e) => {
      const btn = e.target && e.target.closest ? e.target.closest('button, input[type="submit"], input[type="button"]') : null;
      if (!btn || !isTrackableButton(btn)) return;
      if (btn.dataset.loading === "1" || btn.disabled) {
        e.preventDefault();
        e.stopImmediatePropagation();
        return;
      }
      armTriggerButton(btn);
    },
    true
  );

  document.addEventListener(
    "submit",
    (e) => {
      const form = e.target;
      if (!form || !form.querySelector) return;
      const submitter = e.submitter || form.querySelector('button[type="submit"], button:not([type]), input[type="submit"]');
      if (submitter && isTrackableButton(submitter)) {
        if (submitter.dataset.loading === "1" || submitter.disabled) {
          e.preventDefault();
          e.stopImmediatePropagation();
          return;
        }
        armTriggerButton(submitter);
      }
    },
    true
  );

  document.addEventListener("submit", (e) => {
    if (e.defaultPrevented) return;
    const form = e.target;
    if (!form || !form.querySelector) return;
    const submitter = e.submitter || form.querySelector('button[type="submit"], button:not([type]), input[type="submit"]');
    if (submitter && isTrackableButton(submitter)) {
      setButtonLoading(submitter, true);
    }
  });

  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  async function apiFetch(url, options = {}) {
    return withTrackedButton(options.button || null, async () => {
      const fetchOpts = Object.assign({}, options);
      delete fetchOpts.button;
      const headers = Object.assign(
        { "Content-Type": "application/json" },
        fetchOpts.headers || {}
      );
      const method = (fetchOpts.method || "GET").toUpperCase();
      if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
        const csrf = getCsrfToken();
        if (csrf) {
          headers["X-CSRF-Token"] = csrf;
        }
      }
      const resp = await fetch(url, Object.assign({}, fetchOpts, { headers, credentials: "same-origin" }));
      let data = {};
      const ct = resp.headers.get("content-type") || "";
      if (ct.includes("application/json")) {
        data = await resp.json();
      } else {
        data = { detail: await resp.text() };
      }
      if (!resp.ok) {
        let msg = data.message || `Request failed (${resp.status})`;
        if (Array.isArray(data.detail)) {
          msg = data.detail.map((item) => item.msg || JSON.stringify(item)).join("; ");
        } else if (typeof data.detail === "string" && data.detail) {
          msg = data.detail;
        }
        if (resp.status === 404 && msg === "Not Found") {
          msg = `${method} ${url} returned 404 Not Found — the running Python server is still using old routes. Stop all running 'python run.py' processes on port 8000, restart 'python run.py', then refresh.`;
        }
        throw new Error(msg);
      }
      if (["POST", "PUT", "PATCH", "DELETE"].includes(method) && typeof BroadcastChannel === "function") {
        try {
          new BroadcastChannel("cookies-ctf-live").postMessage({ ts: Date.now() });
        } catch (_bcErr) {
          // ignore
        }
      }
      return data;
    });
  }

  function showNotice(targetId, kind, message) {
    const el = document.getElementById(targetId);
    if (!el) return;
    el.className = `alert alert-${kind}`;
    el.textContent = message;
    el.style.display = "block";
  }

  function b64UrlToUint8Array(b64url) {
    const pad = "=".repeat((4 - (b64url.length % 4)) % 4);
    const base64 = (b64url + pad).replace(/-/g, "+").replace(/_/g, "/");
    const raw = atob(base64);
    const out = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
    return out;
  }

  function arrayBufferToB64Url(buf) {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  async function enrollDeviceWithWebAuthn(labelInputId, noticeId) {
    const labelEl = document.getElementById(labelInputId);
    const label = labelEl ? labelEl.value.trim() : "Competition Laptop";
    if (label.length < 2) {
      showNotice(noticeId, "error", "Please enter a short label for your device.");
      return;
    }

    return withTrackedButton(_activeTriggerBtn, async () => {
      try {
        const chData = await apiFetch("/api/v1/devices/challenge", {
          method: "POST",
          body: JSON.stringify({ purpose: "register" }),
        });

        let credentialId = "";
        let publicKeyB64 = "";
        let attestationType = "webauthn";

        if (window.PublicKeyCredential && navigator.credentials) {
          try {
            const cred = await navigator.credentials.create({
              publicKey: {
                challenge: b64UrlToUint8Array(chData.challenge_b64),
                rp: chData.rp,
                user: {
                  id: b64UrlToUint8Array(chData.user.id),
                  name: chData.user.name,
                  displayName: chData.user.displayName,
                },
                pubKeyCredParams: [
                  { type: "public-key", alg: -7 },
                  { type: "public-key", alg: -257 },
                ],
                timeout: 45000,
                attestation: "none",
              },
            });
            credentialId = cred.id;
            publicKeyB64 = arrayBufferToB64Url(cred.response.attestationObject);
          } catch (webauthnErr) {
            // Fallback only when browser/environment lacks hardware/platform authenticator
            const keyPair = await crypto.subtle.generateKey(
              { name: "ECDSA", namedCurve: "P-256" },
              true,
              ["sign", "verify"]
            );
            const exported = await crypto.subtle.exportKey("spki", keyPair.publicKey);
            const randBytes = new Uint8Array(16);
            crypto.getRandomValues(randBytes);
            credentialId = "bk_" + arrayBufferToB64Url(randBytes.buffer);
            publicKeyB64 = arrayBufferToB64Url(exported);
            attestationType = "browser-key";
          }
        } else {
          const randBytes = new Uint8Array(16);
          crypto.getRandomValues(randBytes);
          credentialId = "bk_" + arrayBufferToB64Url(randBytes.buffer);
          attestationType = "browser-key";
        }

        const res = await apiFetch("/api/v1/devices/enroll", {
          method: "POST",
          body: JSON.stringify({
            label,
            credential_id: credentialId,
            public_key_b64: publicKeyB64,
            attestation_type: attestationType,
            challenge_b64: chData.challenge_b64,
          }),
        });
        showNotice(noticeId, "success", res.message);
        setTimeout(() => window.location.reload(), 900);
      } catch (err) {
        showNotice(noticeId, "error", err.message);
      }
    });
  }

  async function logout() {
    try {
      await apiFetch("/api/v1/auth/logout", { method: "POST", body: "{}" });
      window.location.href = "/login";
    } catch (err) {
      window.location.href = "/login";
    }
  }

  async function apiUpload(url, formData, options = {}) {
    return withTrackedButton(options.button || null, async () => {
      const headers = {};
      const csrf = getCsrfToken();
      if (csrf) headers["X-CSRF-Token"] = csrf;
      const resp = await fetch(url, {
        method: "POST",
        headers,
        body: formData,
        credentials: "same-origin",
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        throw new Error(data.detail || `Upload failed (${resp.status})`);
      }
      return data;
    });
  }

  let _countdownSkewMs = 0;
  let _countdownStarted = false;

  function updateServerSkew() {
    const serverIso = document.body.getAttribute("data-server-utc");
    const serverMs = serverIso ? Date.parse(serverIso) : Date.now();
    if (!Number.isNaN(serverMs)) {
      _countdownSkewMs = serverMs - Date.now();
    }
  }

  function formatDur(sec) {
    if (sec <= 0) return "00:00:00";
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    const s = sec % 60;
    const pad = (n) => String(n).padStart(2, "0");
    return (d > 0 ? d + "d " : "") + `${pad(h)}:${pad(m)}:${pad(s)}`;
  }

  function tickCountdowns() {
    const els = document.querySelectorAll("[data-countdown-target]");
    if (!els.length) return;
    const nowServer = Date.now() + _countdownSkewMs;
    els.forEach((el) => {
      const targetMs = Date.parse(el.getAttribute("data-countdown-target"));
      if (Number.isNaN(targetMs)) return;
      const diffSec = Math.max(0, Math.floor((targetMs - nowServer) / 1000));
      el.textContent = formatDur(diffSec);
    });
  }

  function updateServerClock() {
    const el = document.querySelector('[data-live-section="server-time"]');
    if (!el) return;
    const nowIso = new Date(Date.now() + _countdownSkewMs).toISOString();
    el.textContent = `Server Time: ${formatTime(nowIso)}`;
  }

  function initCountdowns() {
    updateServerSkew();
    tickCountdowns();
    updateServerClock();
    if (!_countdownStarted) {
      _countdownStarted = true;
      setInterval(() => {
        tickCountdowns();
        updateServerClock();
      }, 1000);
    }
  }

  let _toastTimer = null;
  function showLiveToast(message) {
    const el = document.getElementById("live-toast");
    if (!el || !message) return;
    el.textContent = message;
    el.style.display = "block";
    if (_toastTimer) clearTimeout(_toastTimer);
    _toastTimer = setTimeout(() => {
      el.style.display = "none";
    }, 3500);
  }

  function showPopup({ badge, title, body, href, linkText }) {
    const modal = document.getElementById("live-popup-modal");
    if (!modal) return;
    const badgeEl = document.getElementById("live-popup-badge");
    const titleEl = document.getElementById("live-popup-title");
    const bodyEl = document.getElementById("live-popup-body");
    const linkEl = document.getElementById("live-popup-link");
    if (badgeEl) badgeEl.textContent = badge || "NOTIFICATION";
    if (titleEl) titleEl.textContent = title || "Update";
    if (bodyEl) bodyEl.textContent = body || "";
    if (linkEl) {
      if (href) {
        linkEl.href = href;
        linkEl.textContent = linkText || "Open";
        linkEl.style.display = "inline-flex";
      } else {
        linkEl.style.display = "none";
      }
    }
    modal.style.display = "flex";
  }

  function closePopup() {
    const modal = document.getElementById("live-popup-modal");
    if (modal) modal.style.display = "none";
  }

  let _liveRefreshInFlight = false;
  let _liveRefreshQueued = null;

  async function refreshLiveNow(opts = {}) {
    await applyLiveRefresh(Object.assign({ scope: "manual", forceSection: true }, opts));
  }

  async function applyLiveRefresh(evtData) {
    if (document.body.getAttribute("data-live-enabled") === "false") return;
    const myId = document.body.getAttribute("data-user-id") || "";
    const isAdmin = document.body.getAttribute("data-is-admin") === "true";
    const pageTab = document.body.getAttribute("data-page-tab") || "";
    const forceSection = Boolean(evtData && evtData.forceSection);

    if (evtData && evtData.scope === "user_status" && evtData.target_user_id != null) {
      if (myId && String(evtData.target_user_id) !== String(myId)) return;
    }

    if (evtData && evtData.scope === "support_ticket") {
      if (!isAdmin) return;
      showPopup({
        badge: "NEW SUPPORT MESSAGE",
        title: "Participant Question Received",
        body: evtData.message || "A participant sent a new support question.",
        href: "/admin/support",
        linkText: "Open Support Desk",
      });
      if (pageTab !== "support" && !forceSection) return;
    } else if (evtData && evtData.scope === "support_reply") {
      if (!myId || String(evtData.target_user_id) !== String(myId)) return;
      if (!isAdmin) {
        showPopup({
          badge: "ORGANIZER REPLY",
          title: "Organizer Replied to Your Question",
          body: evtData.message || "An organizer replied to your support message.",
          href: "/support",
          linkText: "View Reply",
        });
      }
      if (pageTab !== "support" && !forceSection) return;
    } else if (isAdmin && window.location.pathname.startsWith("/admin") && pageTab !== "support" && !forceSection) {
      return;
    }

    if (_liveRefreshInFlight) {
      _liveRefreshQueued = evtData;
      return;
    }
    _liveRefreshInFlight = true;

    try {
      const resp = await fetch(window.location.href, {
        cache: "no-store",
        credentials: "same-origin",
        headers: { "X-Live-Sync": "1" },
      });
      if (!resp.ok) return;
      const html = await resp.text();
      const doc = new DOMParser().parseFromString(html, "text/html");
      if (!doc || !doc.body) return;

      const oldStatus = document.body.getAttribute("data-user-status") || "";
      const newStatus = doc.body.getAttribute("data-user-status") || "";
      const newUtc = doc.body.getAttribute("data-server-utc");
      if (newUtc) {
        document.body.setAttribute("data-server-utc", newUtc);
        updateServerSkew();
      }

      const redirected = resp.url && new URL(resp.url).pathname !== window.location.pathname;
      if (redirected || newStatus !== oldStatus) {
        document.body.setAttribute("data-user-status", newStatus);
        const curHeader = document.querySelector("header.site-header");
        const newHeader = doc.querySelector("header.site-header");
        if (curHeader && newHeader) curHeader.replaceWith(newHeader);
        const curMain = document.querySelector("main.main-content");
        const newMain = doc.querySelector("main.main-content");
        if (curMain && newMain) curMain.replaceWith(newMain);
        if (redirected) window.history.replaceState(null, "", resp.url);
      } else {
        const flippedIds = new Set(
          Array.from(document.querySelectorAll(".challenge-flip-wrap.show-original[data-challenge-id]"))
            .map((el) => el.getAttribute("data-challenge-id"))
        );

        const active = document.activeElement;
        const isEditingInput =
          active && ["INPUT", "TEXTAREA", "SELECT"].includes(active.tagName);

        document.querySelectorAll("[data-live-section]").forEach((curEl) => {
          const key = curEl.getAttribute("data-live-section");
          if (!key) return;
          if (!forceSection && isEditingInput && curEl.contains(active)) return;
          const nextEl = doc.querySelector(`[data-live-section="${key}"]`);
          if (nextEl && curEl.innerHTML !== nextEl.innerHTML) {
            curEl.innerHTML = nextEl.innerHTML;
          }
        });

        flippedIds.forEach((cid) => {
          const card = document.querySelector(`.challenge-flip-wrap[data-challenge-id="${cid}"]`);
          if (card) card.classList.add("show-original");
        });
      }

      tickCountdowns();
      updateServerClock();
      if (evtData && evtData.message && evtData.scope !== "manual") {
        showLiveToast(evtData.message);
      }
    } catch (_err) {
      // Silently ignore transient network hiccups during live sync
    } finally {
      _liveRefreshInFlight = false;
      if (_liveRefreshQueued) {
        const next = _liveRefreshQueued;
        _liveRefreshQueued = null;
        applyLiveRefresh(next);
      }
    }
  }

  function initLiveSync() {
    if (document.body.getAttribute("data-live-enabled") === "false") return;
    let knownVersion = null;
    let checkInFlight = false;

    function handleEventPayload(payload) {
      if (!payload || typeof payload.version !== "number") return;
      if (knownVersion === null) {
        knownVersion = payload.version;
        return;
      }
      if (payload.version !== knownVersion) {
        knownVersion = payload.version;
        applyLiveRefresh(payload);
      }
    }

    async function checkVersion(forceCheck = false) {
      if (checkInFlight) return;
      if (!forceCheck && document.visibilityState === "hidden") return;
      checkInFlight = true;
      try {
        const r = await fetch(`/api/v1/live/version?_=${Date.now()}`, {
          cache: "no-store",
          credentials: "same-origin",
        });
        if (r.ok) {
          handleEventPayload(await r.json());
        }
      } catch (_e) {
        // ignore transient network glitches
      } finally {
        checkInFlight = false;
      }
    }

    checkVersion(true);
    setInterval(() => checkVersion(false), 1500);
    window.addEventListener("focus", () => checkVersion(true));
    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "visible") checkVersion(true);
    });

    if (typeof BroadcastChannel === "function") {
      try {
        const bc = new BroadcastChannel("cookies-ctf-live");
        bc.onmessage = () => checkVersion(true);
      } catch (_bcErr) {
        // ignore
      }
    }
  }

  function formatTime(iso) {
    if (!iso) return "—";
    const ms = Date.parse(iso);
    if (Number.isNaN(ms)) return String(iso);
    const d = new Date(ms + 330 * 60 * 1000);
    const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    const day = String(d.getUTCDate()).padStart(2, "0");
    const mon = months[d.getUTCMonth()];
    const yr = d.getUTCFullYear();
    const h24 = d.getUTCHours();
    const ampm = h24 >= 12 ? "PM" : "AM";
    const h12 = String(h24 % 12 || 12).padStart(2, "0");
    const min = String(d.getUTCMinutes()).padStart(2, "0");
    return `${day} ${mon} ${yr}, ${h12}:${min} ${ampm} IST`;
  }

  const VALID_THEMES = ["light", "light-dark", "dark"];

  function syncThemeButtons(theme) {
    document.querySelectorAll(".theme-btn[data-theme-choice]").forEach((btn) => {
      const active = btn.getAttribute("data-theme-choice") === theme;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    });
  }

  function setTheme(theme) {
    const resolved = VALID_THEMES.includes(theme) ? theme : "light";
    document.documentElement.setAttribute("data-theme", resolved);
    try {
      localStorage.setItem("cookies_ctf_theme", resolved);
    } catch (_e) {
      // ignore storage errors
    }
    syncThemeButtons(resolved);
    return resolved;
  }

  function initThemeSwitcher() {
    const current = document.documentElement.getAttribute("data-theme") || "light";
    syncThemeButtons(VALID_THEMES.includes(current) ? current : "light");
    document.addEventListener("click", (e) => {
      const btn = e.target && e.target.closest ? e.target.closest(".theme-btn[data-theme-choice]") : null;
      if (!btn) return;
      const choice = btn.getAttribute("data-theme-choice");
      if (choice) setTheme(choice);
    });
    window.addEventListener("storage", (e) => {
      if (e.key === "cookies_ctf_theme" && e.newValue && VALID_THEMES.includes(e.newValue)) {
        document.documentElement.setAttribute("data-theme", e.newValue);
        syncThemeButtons(e.newValue);
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initThemeSwitcher();
    initCountdowns();
    initLiveSync();
    const modal = document.getElementById("live-popup-modal");
    if (modal) {
      modal.addEventListener("click", (e) => {
        if (e.target === modal) closePopup();
      });
    }
  });

  async function deleteMyTeam(target, teamName, noticeId, redirectUrl) {
    let teamId = target;
    let resolvedName = teamName;
    let resolvedNoticeId = noticeId;
    let resolvedRedirect = redirectUrl;
    if (target && typeof target === "object" && target.dataset) {
      teamId = Number(target.dataset.teamId);
      resolvedName = target.dataset.teamName || "";
      resolvedNoticeId = target.dataset.noticeId || null;
      resolvedRedirect = target.dataset.redirectUrl || "";
    }
    const label = resolvedName ? `"${resolvedName}"` : `#${teamId}`;
    if (!confirm(`Delete team ${label}? All team solves, scores, and invites will be permanently removed.`)) return;
    try {
      await apiFetch(`/api/v1/teams/${teamId}`, { method: "DELETE" });
      if (resolvedRedirect) {
        window.location.href = resolvedRedirect;
      } else {
        window.location.reload();
      }
    } catch (err) {
      if (resolvedNoticeId) showNotice(resolvedNoticeId, "error", err.message);
      else showLiveToast(err.message);
    }
  }

  window.CookiesCTF = {
    apiFetch,
    apiUpload,
    showNotice,
    enrollDeviceWithWebAuthn,
    formatTime,
    showPopup,
    closePopup,
    refreshLiveNow,
    setTheme,
    setButtonLoading,
    deleteMyTeam,
    logout,
  };
})();
