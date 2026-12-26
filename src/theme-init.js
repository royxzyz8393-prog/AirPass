try {
  const saved = localStorage.getItem("color-scheme");
  if (saved === "light" || saved === "dark") {
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) meta.content = saved;
  }
  const mat = localStorage.getItem("airpass-material");
  document.documentElement.dataset.material =
    mat === "mica" || mat === "glass" ? mat : "solid";
  const wc = localStorage.getItem("airpass-win-controls");
  document.documentElement.dataset.winControls =
    wc === "win" ? "win" : "mac";
} catch (_) {}
