(() => {
  const appInfo = window.Capacitor?.Plugins?.CineBaseAppInfo;
  const notifications = window.Capacitor?.Plugins?.CineBaseNotifications;
  const isMobileApp = Boolean(appInfo || window.Capacitor?.getPlatform?.() === "android");
  const userId = document.body?.dataset?.userId || "";
  const csrf = document.querySelector('meta[name="cinebase-csrf"]')?.getAttribute("content") || "";
  const seenKey = "cinebaseSeenNotificationIds";
  const seen = (() => {
    try { return new Set(JSON.parse(sessionStorage.getItem(seenKey) || "[]").map(String)); }
    catch { return new Set(); }
  })();

  const saveSeen = () => {
    try { sessionStorage.setItem(seenKey, JSON.stringify(Array.from(seen).slice(-80))); } catch {}
  };

  document.querySelectorAll("[data-selection-form]").forEach((form) => {
    const toggle = form.querySelector("[data-selection-toggle]");
    const cancel = form.querySelector("[data-selection-cancel]");
    const selectAll = form.querySelector("[data-select-all]");
    const itemBoxes = () => Array.from(form.querySelectorAll("input[name='item_ids[]']"));
    const setSelectionMode = (active) => {
      form.classList.toggle("selection-on", active);
      if (toggle) toggle.textContent = active ? "Selection on" : "Select titles";
      if (!active) {
        itemBoxes().forEach((box) => { box.checked = false; });
        if (selectAll) selectAll.checked = false;
      }
    };
    toggle?.addEventListener("click", () => setSelectionMode(!form.classList.contains("selection-on")));
    cancel?.addEventListener("click", () => setSelectionMode(false));
    selectAll?.addEventListener("change", () => {
      itemBoxes().forEach((box) => { box.checked = selectAll.checked; });
    });
    form.querySelectorAll(".select-card .card").forEach((card) => {
      card.addEventListener("click", (event) => {
        if (!form.classList.contains("selection-on")) return;
        event.preventDefault();
        const box = card.closest(".select-card")?.querySelector("input[name='item_ids[]']");
        if (box) box.checked = !box.checked;
      });
    });
  });

  const showToast = (item) => {
    const toast = document.createElement("a");
    toast.className = "cinebase-toast";
    toast.href = item.media_id ? `?page=item&id=${item.media_id}` : "?page=dashboard";
    toast.innerHTML = "<strong></strong><span></span><button type='button' aria-label='Dismiss'>×</button>";
    toast.querySelector("strong").textContent = item.title || "CineBase alert";
    toast.querySelector("span").textContent = item.body || "A tracked movie or episode is available.";
    toast.querySelector("button").addEventListener("click", (event) => {
      event.preventDefault();
      toast.remove();
    });
    document.body.appendChild(toast);
    window.setTimeout(() => toast.remove(), 9000);
  };

  const requestPermission = async () => {
    if (document.body?.dataset?.notifyApp !== "1") return;
    if (notifications?.requestPermission) {
      try { await notifications.requestPermission(); } catch {}
      return;
    }
    if ("Notification" in window && Notification.permission === "default") {
      try { await Notification.requestPermission(); } catch {}
    }
  };

  const fire = async (item) => {
    if (document.body?.dataset?.notifyApp === "1" && notifications?.notify) {
      try {
        await notifications.notify({
          id: Number(item.id) || Math.floor(Date.now() % 100000),
          title: item.title || "CineBase alert",
          body: item.body || "A tracked movie or episode is available.",
          mediaId: Number(item.media_id || 0)
        });
        showToast(item);
        return;
      } catch {}
    }
    if (document.body?.dataset?.notifyApp === "1" && "Notification" in window && Notification.permission === "granted") {
      try {
        const popup = new Notification(item.title || "CineBase alert", {
          body: item.body || "A tracked movie or episode is available.",
          icon: "assets/icon.png?v=106",
          tag: `cinebase-${item.id}`
        });
        popup.onclick = () => {
          window.focus();
          window.location.href = item.media_id ? `?page=item&id=${item.media_id}` : "?page=dashboard";
        };
        showToast(item);
        return;
      } catch {}
    }
    showToast(item);
  };

  const poll = async () => {
    if (!userId) return;
    try {
      const response = await fetch("?page=api_notifications&t=" + Date.now(), {
        cache: "no-store",
        headers: csrf ? { "X-CSRF-Token": csrf } : {}
      });
      if (!response.ok) return;
      const payload = await response.json();
      if (!payload?.ok) return;
      document.body.dataset.notifyApp = payload.notify_app ? "1" : "0";
      const fresh = (payload.notifications || []).filter((item) => !seen.has(String(item.id))).reverse();
      for (const item of fresh) {
        seen.add(String(item.id));
        await fire(item);
      }
      if (fresh.length) saveSeen();
    } catch {}
  };

  if (userId) {
    requestPermission().finally(() => {
      poll();
      window.setInterval(poll, 60000);
    });
  }
})();
