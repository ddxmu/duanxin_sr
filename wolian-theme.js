(() => {
  "use strict";

  const isAdmin = window.location.port === "8350";
  const menuLabel = isAdmin ? "风格模版" : "风格设计";
  const menuGroup = isAdmin ? "系统设置" : "服务与设置";
  const storageKey = `wolian-theme-${isAdmin ? "admin" : "user"}`;
  const preferenceScope = isAdmin ? "admin" : "user";
  const themeApi = "/api/wolian-theme";
  const themeClasses = [
    "wl-theme-ocean",
    "wl-theme-mint",
    "wl-theme-night",
    "wl-theme-violet",
    "wl-theme-sunset",
  ];
  const themes = [
    {
      key: "ocean",
      name: "海蓝企业",
      description: "清晰稳重，适合日常运营和管理工作台。",
      primary: "#1677ff",
      accent: "#e6f4ff",
      surface: "#ffffff",
      ink: "#17345f",
    },
    {
      key: "mint",
      name: "青绿服务",
      description: "轻盈亲和，突出服务状态与处理进度。",
      primary: "#0f8a72",
      accent: "#e5f8f2",
      surface: "#fbfffd",
      ink: "#164b43",
    },
    {
      key: "night",
      name: "夜幕商务",
      description: "深色高对比，适合长时间使用和集中监控。",
      primary: "#6ea8ff",
      accent: "#1f355d",
      surface: "#141d33",
      ink: "#e8f0ff",
    },
    {
      key: "violet",
      name: "紫晶智控",
      description: "现代科技感，适合数据分析和智能运营场景。",
      primary: "#7048d8",
      accent: "#f0eaff",
      surface: "#ffffff",
      ink: "#38266f",
    },
    {
      key: "sunset",
      name: "暖橙活力",
      description: "温暖醒目，让重点提醒和操作更容易被发现。",
      primary: "#e66a2c",
      accent: "#fff0e6",
      surface: "#fffdfb",
      ink: "#71351f",
    },
  ];

  const getStoredTheme = () => {
    try {
      return window.localStorage.getItem(storageKey) || "";
    } catch (_error) {
      return "";
    }
  };

  const saveTheme = (key) => {
    try {
      if (key) window.localStorage.setItem(storageKey, key);
      else window.localStorage.removeItem(storageKey);
    } catch (_error) {
      // Local storage may be unavailable in private browsing; the visual change still applies.
    }
  };

  const syncThemePreference = async (key) => {
    try {
      await fetch(`${themeApi}/preference`, {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scope: preferenceScope, theme_key: key || null }),
      });
    } catch (_error) {
      // The browser fallback remains available if the optional theme store is unavailable.
    }
  };

  const loadRemotePreference = async () => {
    try {
      const response = await fetch(`${themeApi}/preference?scope=${preferenceScope}`, {
        credentials: "same-origin",
        cache: "no-store",
      });
      if (!response.ok) return;
      const payload = await response.json();
      if (payload && typeof payload.theme_key === "string") {
        applyTheme(payload.theme_key, false);
        saveTheme(payload.theme_key);
      }
    } catch (_error) {
      // Keep the local browser preference as a safe fallback.
    }
  };

  const applyTheme = (key, persist = false) => {
    const validKey = themes.some((theme) => theme.key === key) ? key : "";
    themeClasses.forEach((className) => document.body.classList.remove(className));
    if (validKey) document.body.classList.add(`wl-theme-${validKey}`);
    if (persist) saveTheme(validKey);
    updateStudioState(validKey);
  };

  const exactText = (element, text) =>
    element && element.textContent && element.textContent.trim() === text;

  const findExact = (text) => {
    const selectors = [
      ".ant-menu-submenu-title",
      ".ant-menu-item",
      "[role='menuitem']",
      "a",
      "button",
    ];
    const elements = Array.from(document.querySelectorAll(selectors.join(",")));
    return elements.find((element) => exactText(element, text));
  };

  const findSubmenu = () => {
    const anchors = isAdmin
      ? ["子账号管理", "用户管理"]
      : ["退订记录", "回调地址"];
    const candidates = Array.from(document.querySelectorAll("ul, [role='menu']"))
      .filter((element) => anchors.every((anchor) => element.textContent.includes(anchor)))
      .sort((left, right) => left.textContent.length - right.textContent.length);
    return candidates[0] || null;
  };

  const createMenuEntry = (reference) => {
    const entry = document.createElement("li");
    entry.className = reference?.className || "ant-menu-item";
    entry.classList.add("wl-theme-menu-entry");
    entry.dataset.wlThemeEntry = "true";
    entry.setAttribute("role", "menuitem");
    entry.innerHTML = `<span class="wl-theme-menu-icon" aria-hidden="true">✦</span><span>${menuLabel}</span>`;
    entry.addEventListener("click", (event) => {
      event.preventDefault();
      event.stopPropagation();
      openStudio();
    });
    return entry;
  };

  const insertMenuEntry = (submenu) => {
    if (!submenu || submenu.querySelector("[data-wl-theme-entry='true']")) return;
    const labels = isAdmin ? ["用户管理", "运维监控"] : ["回调地址", "白名单", "退订记录"];
    const children = Array.from(submenu.children);
    const reference = children.find((child) => labels.some((label) => child.textContent.includes(label)));
    const entry = createMenuEntry(reference);
    if (reference) reference.insertAdjacentElement("afterend", entry);
    else submenu.appendChild(entry);
  };

  const ensureMenuEntry = () => {
    if (document.querySelector("[data-wl-theme-entry='true']")) return;
    const submenu = findSubmenu();
    if (submenu) {
      insertMenuEntry(submenu);
      return;
    }

    const group = findExact(menuGroup);
    if (!group || group.dataset.wlThemeListener === "true") return;
    group.dataset.wlThemeListener = "true";
    group.addEventListener("click", () => window.setTimeout(ensureMenuEntry, 40));
  };

  const updateStudioState = (activeKey) => {
    const studio = document.getElementById("wl-theme-studio");
    if (!studio) return;
    studio.querySelectorAll("[data-theme-card]").forEach((card) => {
      const isActive = card.dataset.themeCard === activeKey;
      card.classList.toggle("is-active", isActive);
      const button = card.querySelector("[data-theme-apply]");
      if (button) button.textContent = isActive ? "已应用" : "应用主题";
      const badge = card.querySelector(".wl-theme-active-badge");
      if (badge) badge.hidden = !isActive;
    });
  };

  const showToast = (message) => {
    const toast = document.createElement("div");
    toast.className = "wl-theme-toast";
    toast.textContent = message;
    document.body.appendChild(toast);
    window.setTimeout(() => toast.classList.add("is-visible"), 20);
    window.setTimeout(() => {
      toast.classList.remove("is-visible");
      window.setTimeout(() => toast.remove(), 220);
    }, 2200);
  };

  const closeStudio = () => {
    const studio = document.getElementById("wl-theme-studio");
    if (!studio) return;
    studio.classList.remove("is-visible");
    window.setTimeout(() => studio.remove(), 180);
  };

  const openStudio = () => {
    const existing = document.getElementById("wl-theme-studio");
    if (existing) {
      existing.classList.add("is-visible");
      return;
    }

    const activeKey = getStoredTheme();
    const studio = document.createElement("div");
    studio.id = "wl-theme-studio";
    studio.className = "wl-theme-backdrop";
    studio.setAttribute("role", "dialog");
    studio.setAttribute("aria-modal", "true");
    studio.innerHTML = `
      <section class="wl-theme-sheet" aria-labelledby="wl-theme-title">
        <header class="wl-theme-header">
          <div>
            <p class="wl-theme-eyebrow">${isAdmin ? "系统设置 / 用户管理" : "服务与设置"}</p>
            <h2 id="wl-theme-title">${menuLabel}</h2>
            <p class="wl-theme-subtitle">选择一套界面风格，立即应用到当前${isAdmin ? "管理端" : "用户端"}。</p>
          </div>
          <button class="wl-theme-close" type="button" aria-label="关闭">×</button>
        </header>
        <div class="wl-theme-grid">
          ${themes
            .map(
              (theme) => `
                <article class="wl-theme-card${activeKey === theme.key ? " is-active" : ""}" data-theme-card="${theme.key}" style="--wl-card-primary:${theme.primary};--wl-card-accent:${theme.accent};--wl-card-surface:${theme.surface};--wl-card-ink:${theme.ink};">
                  <div class="wl-theme-preview" aria-hidden="true">
                    <div class="wl-theme-preview-top"><span></span><i></i><i></i><i></i></div>
                    <div class="wl-theme-preview-body"><b></b><em></em><em></em><em></em><strong></strong></div>
                  </div>
                  <div class="wl-theme-card-copy">
                    <div class="wl-theme-card-title-row"><h3>${theme.name}</h3><span class="wl-theme-active-badge"${activeKey === theme.key ? "" : " hidden"}>当前</span></div>
                    <p>${theme.description}</p>
                    <button type="button" data-theme-apply="${theme.key}">${activeKey === theme.key ? "已应用" : "应用主题"}</button>
                  </div>
                </article>`
            )
            .join("")}
        </div>
        <footer class="wl-theme-footer">
          <span>主题设置会保存在当前浏览器，可随时切换。</span>
          <button type="button" class="wl-theme-reset">恢复系统默认</button>
        </footer>
      </section>`;

    document.body.appendChild(studio);
    window.setTimeout(() => studio.classList.add("is-visible"), 20);
    studio.querySelector(".wl-theme-close").addEventListener("click", closeStudio);
    studio.querySelector(".wl-theme-reset").addEventListener("click", () => {
      applyTheme("", true);
      syncThemePreference("");
      showToast("已恢复系统默认风格");
    });
    studio.querySelectorAll("[data-theme-apply]").forEach((button) => {
      button.addEventListener("click", () => {
        const key = button.dataset.themeApply;
        applyTheme(key, true);
        syncThemePreference(key);
        showToast("主题已应用");
      });
    });
    studio.addEventListener("click", (event) => {
      if (event.target === studio) closeStudio();
    });
    updateStudioState(activeKey);
  };

  const boot = () => {
    applyTheme(getStoredTheme());
    loadRemotePreference();
    ensureMenuEntry();
    const observer = new MutationObserver(() => ensureMenuEntry());
    observer.observe(document.body, { childList: true, subtree: true });
    window.setInterval(ensureMenuEntry, 1200);
    window.addEventListener("hashchange", () => window.setTimeout(ensureMenuEntry, 160));
    window.addEventListener("keydown", (event) => {
      if (event.key === "Escape") closeStudio();
    });
  };

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot, { once: true });
  else boot();
})();
