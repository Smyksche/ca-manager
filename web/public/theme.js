// Sets light/dark before the first render so that nothing flashes.
// Lives in its own file because the CSP does not allow inline scripts.
(function () {
  var pref = "system";
  try {
    pref = localStorage.getItem("ca-manager-theme") || "system";
  } catch (e) {}
  var dark = pref === "dark" || (pref === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.classList.toggle("dark", dark);
})();
