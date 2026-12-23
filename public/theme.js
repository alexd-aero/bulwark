// The theme, set before the page is painted (dark unless you chose otherwise).
(() => {
  let want = "dark";
  try { want = localStorage.getItem("bulwark-theme") || "dark"; } catch { /* no storage: dark */ }
  const light = matchMedia("(prefers-color-scheme: light)");
  const apply = () => {
    document.documentElement.dataset.theme = want === "auto" ? (light.matches ? "light" : "dark") : want;
    document.documentElement.dataset.themeChoice = want;
    window.dispatchEvent(new Event("bulwark-theme"));
  };
  window.bulwarkTheme = (v) => { want = v; try { localStorage.setItem("bulwark-theme", v); } catch { /* this visit only */ } apply(); };
  light.addEventListener("change", apply);
  apply();
})();
