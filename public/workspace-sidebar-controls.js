(() => {
  "use strict";
  const STORAGE_KEY = "securechat.workspaceSidebarCollapsed";
  const desktop = () => window.matchMedia("(min-width: 681px)").matches;

  function setupSidebar(sidebar) {
    const shell = sidebar.closest(".workspace-shell");
    const brand = sidebar.querySelector(".brand");
    const profile = sidebar.querySelector(".profile-card");
    if (!shell || !brand || !profile) return;

    let toggle = sidebar.querySelector("#workspace-sidebar-toggle");
    if (!toggle) {
      toggle = document.createElement("button");
      toggle.id = "workspace-sidebar-toggle";
      toggle.className = "workspace-sidebar-toggle";
      toggle.type = "button";
      toggle.addEventListener("click", () => {
        const collapsed = !shell.classList.contains("is-sidebar-collapsed");
        shell.classList.toggle("is-sidebar-collapsed", collapsed);
        updateToggle(toggle, collapsed);
        try { localStorage.setItem(STORAGE_KEY, String(collapsed)); } catch {}
      });
      brand.append(toggle);
    }

    const avatar = profile.querySelector(".profile-avatar");
    const copy = profile.querySelector(".profile-copy");
    if (avatar && copy && !profile.querySelector(".profile-settings-link")) {
      const link = document.createElement("a");
      link.className = "profile-settings-link";
      link.href = "/settings.html";
      link.setAttribute("aria-label", "ユーザー設定を開く");
      profile.insertBefore(link, avatar);
      link.append(avatar, copy);
    }

    let collapsed = false;
    try { collapsed = localStorage.getItem(STORAGE_KEY) === "true"; } catch {}
    shell.classList.toggle("is-sidebar-collapsed", collapsed);
    updateToggle(toggle, collapsed);
  }

  function updateToggle(button, collapsed) {
    button.textContent = collapsed ? "»" : "«";
    button.setAttribute("aria-expanded", String(!collapsed));
    button.setAttribute("aria-label", collapsed ? "サイドバーを展開" : "サイドバーを折りたたむ");
    button.title = collapsed ? "サイドバーを展開" : "サイドバーを折りたたむ";
  }

  document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll(".workspace-sidebar").forEach(setupSidebar);
  }, { once: true });
})();
