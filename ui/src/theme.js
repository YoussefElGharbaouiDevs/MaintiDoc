/** Thème choisi sur ce navigateur : « auto » suit le réglage du système. */
export const theme = () => { try { return localStorage.getItem("theme") ?? "auto"; } catch { return "auto"; } };
export function applyTheme(value = theme()) {
  try { localStorage.setItem("theme", value); } catch { /* Stockage refusé : le choix vaut pour cette page. */ }
  if (value === "auto") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = value;
}
