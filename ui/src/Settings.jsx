import { useCallback, useEffect, useState } from "react";
import { call, day } from "./api.js";
import { Notice, Page, useAction } from "./parts.jsx";

const FEEDS = { kev: "CISA KEV", nvd: "NVD", epss: "EPSS", openphish: "OpenPhish" };

function Accounts({ onChange }) {
  const [data, setData] = useState(null);
  const [run, { busy, error }] = useAction();
  const load = useCallback(() => call("admin/signups").then(setData).catch(() => setData(null)), []);
  useEffect(() => { load(); }, [load]);
  if (!data) return null;
  const decide = (event, id) => {
    event.preventDefault();
    const values = new FormData(event.currentTarget);
    const accept = event.nativeEvent.submitter.value === "yes";
    run(async () => { await call(`admin/signups/${id}`, { method: "POST", json: { accept, role: values.get("role"), group: values.get("group") } }); await load(); onChange(); });
  };
  return (
    <section className="border-t-2 border-ink py-6">
      <h2 className="mb-3 text-xl">Comptes en attente</h2>
      {data.requests.length === 0 && <p>Aucune demande.</p>}
      {data.requests.map((r) => (
        <form key={r.id} onSubmit={(e) => decide(e, r.id)} className="mb-4 flex flex-wrap items-end gap-3">
          <p className="w-40 py-2 font-semibold [overflow-wrap:anywhere]">{r.login}</p>
          <label>Rôle<select name="role" className="field mt-1"><option value="employee">Employé</option><option value="analyst">Analyste</option></select></label>
          <label className="w-36">Groupe<input name="group" className="field mt-1" defaultValue={data.group} required /></label>
          <button className="main-button" value="yes" disabled={busy}>Accepter</button>
          <button className="plain-button" value="no" disabled={busy}>Refuser</button>
        </form>
      ))}
      <Notice error>{error}</Notice>
    </section>
  );
}

export default function Settings({ me, refresh }) {
  const [status, setStatus] = useState(null);
  const [code, setCode] = useState(null);
  const [tgCode, setTgCode] = useState(null);
  const [run, { busy, error }] = useAction();
  useEffect(() => { call("status").then(setStatus).catch(() => setStatus(null)); }, []);
  return (
    <Page title="Réglages">
      <section className="pb-6">
        <h2 className="mb-3 text-xl">Votre compte</h2>
        <p>{me.login}, {me.analyst ? "analyste" : "employé"} du groupe {me.group}.</p>
      </section>
      <section className="border-t-2 border-ink py-6">
        <h2 className="mb-3 text-xl">Telegram</h2>
        {!me.telegram?.enabled ? <p>Telegram n’est pas activé sur ce serveur.</p> : me.telegram.chat ? (
          <><p>Lié au compte Telegram {me.telegram.chat}.</p><button className="plain-button mt-3" disabled={busy} onClick={() => run(async () => { await call("telegram", { method: "DELETE" }); refresh(); })}>Dissocier Telegram</button></>
        ) : tgCode ? <Notice>Envoyez <strong>LIER {tgCode.code}</strong> {me.telegram.bot ? <>à <strong>@{me.telegram.bot}</strong></> : "au bot Telegram du service"}. Le code est valable {tgCode.minutes} minutes.</Notice>
          : <><p className="max-w-[65ch]">Posez vos questions depuis Telegram (texte ou capture d’écran). Les messages passent par les serveurs de Telegram, puis de {me.destinations} : n’y envoyez ni mot de passe ni donnée confidentielle. {me.data_warning}</p><button className="main-button mt-3" disabled={busy} onClick={() => run(async () => setTgCode(await call("telegram/code", { method: "POST" })))}>Lier mon Telegram</button></>}
        <Notice error>{error}</Notice>
      </section>
      <section className="border-t-2 border-ink py-6">
        <h2 className="mb-3 text-xl">WhatsApp</h2>
        {!me.whatsapp.enabled ? <p>WhatsApp n’est pas activé sur ce serveur.</p> : me.whatsapp.phone ? (
          <><p>Lié au numéro qui finit par {me.whatsapp.phone}.</p><button className="plain-button mt-3" disabled={busy} onClick={() => run(async () => { await call("whatsapp", { method: "DELETE" }); refresh(); })}>Dissocier WhatsApp</button></>
        ) : code ? <Notice>Envoyez <strong>LIER {code.code}</strong> au numéro WhatsApp du service. Le code est valable {code.minutes} minutes.</Notice>
          : <><p className="max-w-[65ch]">Posez vos questions depuis WhatsApp. Les messages passent par les serveurs de Meta, puis de {me.destinations} : n’y envoyez ni mot de passe ni donnée confidentielle. {me.data_warning}</p><button className="main-button mt-3" disabled={busy} onClick={() => run(async () => setCode(await call("whatsapp/code", { method: "POST" })))}>Lier mon WhatsApp</button></>}
        <Notice error>{error}</Notice>
      </section>
      {me.admin && <Accounts onChange={refresh} />}
      {status && (
        <section className="border-t-2 border-ink py-6">
          <h2 className="mb-3 text-xl">Modèles et données de menace</h2>
          {status.models.map((m, i) => <p key={m.model}>{i ? "En relais" : "Modèle"} : {m.model}, hébergé par {m.host}</p>)}
          {!status.models.length && <Notice error>Aucune clé d’API : ajoutez GROQ_API_KEY ou GEMINI_API_KEY dans le fichier .env, puis redémarrez l’application.</Notice>}
          <p className="[overflow-wrap:anywhere]">Reranker : {status.reranker}</p>
          {status.reranker_is_original && <Notice>Le reranker affiné est absent : la version d’origine est utilisée.</Notice>}
          <ul className="mt-3">{Object.entries(status.feeds).map(([k, f]) => <li key={k}><strong>{FEEDS[k]}</strong> : {f.available ? `${f.rows.toLocaleString("fr-FR")} entrées, copie du ${day(f.snapshot_date)}` : "à télécharger"}{f.warning ? `. ${f.warning}` : ""}</li>)}</ul>
        </section>
      )}
    </Page>
  );
}
