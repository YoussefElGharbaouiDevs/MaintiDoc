/** Appels à l’API. L’en-tête prouve que la demande vient de cette page. */
export async function call(path, { method = "GET", json, form } = {}) {
  let response;
  try {
    response = await fetch(`/api/${path}`, {
      method,
      credentials: "same-origin",
      headers: { "X-Requested-With": "cybersecassist", ...(json ? { "Content-Type": "application/json" } : {}) },
      body: json ? JSON.stringify(json) : form,
    });
  } catch {
    throw new Error("Le serveur ne répond pas. Vérifiez qu’il est démarré.");
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(typeof data.detail === "string" ? data.detail : "Certains champs sont incorrects.");
    error.status = response.status;
    if (response.status === 401 && path !== "login") window.dispatchEvent(new Event("session-ended"));
    throw error;
  }
  return data;
}

export const when = (value) =>
  new Date(typeof value === "number" ? value * 1000 : value).toLocaleString("fr-FR", { dateStyle: "medium", timeStyle: "short" });

export const day = (value) => (value ? new Date(value).toLocaleDateString("fr-FR", { dateStyle: "medium" }) : "");
