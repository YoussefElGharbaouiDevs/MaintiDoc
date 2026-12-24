import { useCallback, useEffect, useState } from "react";
import { call, day } from "./api.js";
import { Choices, Notice, Page, useAction } from "./parts.jsx";
import { applyTheme, theme } from "./theme.js";
import { reading, setReading } from "./voice.js";

const FEEDS = { kev: ["CISA KEV", "failles exploitées"], nvd: ["NVD", "fiches CVE"], epss: ["EPSS", "risque d’exploitation"], openphish: ["OpenPhish", "liens piégés"] };

const Section = ({ title, children }) => (
  <section className="grid gap-x-10 gap-y-3 border-t border-line py-7 first:border-0 first:pt-0 md:grid-cols-[13rem_minmax(0,1fr)]"><h2 className="text-lg">{title}</h2><div className="min-w-0 space-y-4">{children}</div></section>
);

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
    <Section title="Comptes en attente">
      {data.requests.length === 0 && <p className="text-soft">Aucune demande.</p>}
      {data.requests.map((r) => (
        <form key={r.id} onSubmit={(e) => decide(e, r.id)} className="box flex flex-wrap items-end gap-3 p-4">
          <p className="w-full font-semibold [overflow-wrap:anywhere]">{r.login}</p>
          <label className="text-sm">Rôle<select name="role" className="field mt-1 text-base"><option value="employee">Employé</option><option value="analyst">Analyste</option></select></label>
          <label className="w-36 text-sm">Groupe<input name="group" className="field mt-1 text-base" defaultValue={data.group} required /></label>
          <button className="main-button" value="yes" disabled={busy}>Accepter</button>
          <button className="plain-button" value="no" disabled={busy}>Refuser</button>
        </form>
      ))}
      <Notice error>{error}</Notice>
    </Section>
  );
}

/** Liaison d’une messagerie : même parcours pour Telegram et WhatsApp. */
function Channel({ me, refresh, name, path, enabled, linked, servers, target }) {
  const [code, setCode] = useState(null);
  const [run, { busy, error }] = useAction();
  return (
    <Section title={name}>
      {!enabled ? <p className="text-soft">Non activé sur ce serveur.</p> : linked ? (
        <><p>{linked}</p><button className="plain-button" disabled={busy} onClick={() => run(async () => { await call(path, { method: "DELETE" }); setCode(null); await refresh(); })}>Dissocier {name}</button></>
      ) : code ? <Notice>Envoyez <strong>LIER {code.code}</strong> {target}. Le code est valable {code.minutes} minutes.</Notice>
        : <><p className="max-w-[65ch] text-soft">Posez vos questions depuis {name}. Les messages passent par les serveurs de {servers}, puis de {me.destinations} : n’y envoyez ni mot de passe ni donnée confidentielle. {me.data_warning}</p><button className="main-button" disabled={busy} onClick={() => run(async () => setCode(await call(`${path}/code`, { method: "POST" })))}>Lier mon {name}</button></>}
      <Notice error>{error}</Notice>
    </Section>
  );
}

export default function Settings({ me, refresh }) {
  const [status, setStatus] = useState(null);
  const [look, setLook] = useState(theme);
  const [aloud, setAloud] = useState(reading);
  useEffect(() => { call("status").then(setStatus).catch(() => setStatus(null)); }, []);
  return (
    <Page title="Réglages">
      <Section title="Votre compte"><p><strong>{me.login}</strong>, {me.analyst ? "analyste" : "employé"} du groupe {me.group}{me.admin ? ", administrateur" : ""}</p></Section>
      <Section title="Apparence"><Choices label="Thème" value={look} options={[["auto", "Automatique"], ["light", "Clair"], ["dark", "Sombre"]]} onChange={(v) => { setLook(v); applyTheme(v); }} /></Section>
      <Section title="Lecture des réponses">
        <Choices label="Lecture automatique" value={aloud} options={[["voice", "Après une question dictée"], ["always", "Toujours"], ["never", "Jamais"]]} onChange={(v) => { setAloud(v); setReading(v); }} />
        <p className="max-w-[65ch] text-soft">La réponse est lue dès qu’elle arrive, par une voix installée sur cet appareil. Choisissez « Jamais » dans un bureau partagé ; le bouton Écouter reste disponible.</p>
      </Section>
      {me.admin && <Accounts onChange={refresh} />}
      <Channel me={me} refresh={refresh} name="Telegram" path="telegram" enabled={me.telegram?.enabled} linked={me.telegram?.chat && `Lié au compte ${me.telegram.chat}.`} servers="Telegram" target={me.telegram?.bot ? <>à <strong>@{me.telegram.bot}</strong></> : "au bot Telegram du service"} />
      <Channel me={me} refresh={refresh} name="WhatsApp" path="whatsapp" enabled={me.whatsapp.enabled} linked={me.whatsapp.phone && `Lié au numéro qui finit par ${me.whatsapp.phone}.`} servers="Meta" target="au numéro WhatsApp du service" />
      {status && (
        <>
          <Section title="Modèles">
            {status.models.map((m, i) => <p key={m.model} className="[overflow-wrap:anywhere]"><strong>{m.model}</strong><span className="block text-sm text-soft">{i ? "En relais" : "En premier"}, hébergé par {m.host}</span></p>)}
            {!status.models.length && <Notice error>Aucune clé d’API : ajoutez GROQ_API_KEY ou GEMINI_API_KEY dans le fichier .env, puis redémarrez l’application.</Notice>}
            {status.speech.length > 0 && <p className="[overflow-wrap:anywhere]"><strong>{status.speech.map((s) => s.model).join(", puis ")}</strong><span className="block text-sm text-soft">Transcrit les questions dictées, hébergé par {status.speech.map((s) => s.host).join(", puis ")}</span></p>}
            <p className="[overflow-wrap:anywhere]"><strong>{status.reranker}</strong><span className="block text-sm text-soft">Classe les passages, sur cette machine</span></p>
            {status.reranker_is_original && <Notice>Le reranker affiné est absent : la version d’origine est utilisée.</Notice>}
          </Section>
          <Section title="Données de menace">
            <ul className="grid gap-3 sm:grid-cols-2">{Object.entries(status.feeds).map(([k, f]) => (
              <li key={k} className="box p-4"><p className="font-semibold">{FEEDS[k][0]}</p><p className="text-sm text-soft">{FEEDS[k][1]}</p>
                <p className="mt-2 text-2xl font-bold">{f.available ? f.rows.toLocaleString("fr-FR") : "À télécharger"}</p>{f.available && <p className="text-sm text-soft">Copie du {day(f.snapshot_date)}</p>}
                {f.warning && <p className="mt-1 text-sm font-semibold text-alarm">{f.warning}</p>}</li>))}</ul>
          </Section>
        </>
      )}
    </Page>
  );
}
