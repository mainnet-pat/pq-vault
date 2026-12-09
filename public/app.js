(() => {
  const filterButtons = Array.from(document.querySelectorAll("[data-filter]"));
  const schemeCards = Array.from(document.querySelectorAll("[data-category]"));

  function applyFilter(filter) {
    for (const btn of filterButtons) {
      const active = btn.getAttribute("data-filter") === filter;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    }
    for (const card of schemeCards) {
      const cats = (card.getAttribute("data-category") || "").split(/\s+/).filter(Boolean);
      const visible = filter === "all" || cats.includes(filter);
      card.classList.toggle("hidden", !visible);
    }
  }

  for (const btn of filterButtons) {
    btn.addEventListener("click", () => {
      applyFilter(btn.getAttribute("data-filter") || "all");
    });
  }

  const copyBtn = document.getElementById("copy-proof-txid");
  if (copyBtn) {
    const txid = copyBtn.getAttribute("data-txid") || "";
    let resetTimer = null;
    copyBtn.addEventListener("click", async () => {
      if (!txid) return;
      try {
        await navigator.clipboard.writeText(txid);
        const orig = copyBtn.getAttribute("data-orig-label") || copyBtn.textContent || "Copy Hybrid TXID";
        copyBtn.setAttribute("data-orig-label", orig);
        copyBtn.textContent = "Copied TXID";
        copyBtn.classList.add("copied");
        if (resetTimer !== null) clearTimeout(resetTimer);
        resetTimer = setTimeout(() => {
          copyBtn.textContent = orig;
          copyBtn.classList.remove("copied");
          resetTimer = null;
        }, 1600);
      } catch {
        // ignore clipboard permission errors
      }
    });
  }
})();
