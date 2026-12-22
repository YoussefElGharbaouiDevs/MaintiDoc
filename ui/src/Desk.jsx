import { useCallback, useEffect, useState } from "react";
import { call, when } from "./api.js";
import { Badge, LEVELS, Notice, Page, useAction } from "./parts.jsx";

const STATES = { pending: "À relire", approved: "Ticket créé", rejected: "Refusé" };
const STATUSES = { open: "Ouvert", in_progress: "En cours", contained: "Contenu", closed: "Clos" };

/** Relecture : tant que le formulaire diffère du contenu enregistré, l’approbation est bloquée. */
function Review({ draft, me, onDone }) {
  const [form, setForm] = useState(draft);
  const [refusing, setRefusing] = useState(false);
  const [reason, setReason] = useState("");
  const [run, { busy, error }] = useAction();
  useEffect(() => { setForm(draft); }, [draft]);
  const changed = ["title", "description", "category", "severity"].some((k) => form[k] !== draft[k]);
  const field = (key) => ({ value: form[key], onChange: (e) => setForm({ ...form, [key]: e.target.value }) });
  const options = (values) => Object.entries(values).map(([k, v]) => <option key={k} value={k}>{v}</option>);
  const act = (path, json, method = "POST") => run(async () => { await call(`drafts/${draft.id}${path}`, { method, json }); await onDone(); });

  return (
    <div className="space-y-4">
      <p>Signalé par {draft.reporter} ({draft.group}) le {when(draft.created)}{draft.channel === "whatsapp" ? ", depuis WhatsApp" : ""}.</p>
      <label className="block">Titre<input className="field mt-1" maxLength={160} {...field("title")} /></label>
      <div className="grid gap-4 sm:grid-cols-2">
        <label>Catégorie<select className="field mt-1" {...field("category")}>{options(me.labels.categories)}</select></label>
        <label>Gravité<select className="field mt-1" {...field("severity")}>{options(me.labels.levels)}</select></label>
      </div>
      <label className="block">Description<textarea rows={10} className="field mt-1" maxLength={6000} {...field("description")} /></label>
      {draft.evidence.length > 0 && <div><p className="font-semibold">Éléments relevés</p><ul className="list-disc pl-5 [overflow-wrap:anywhere]">{draft.evidence.map((e, i) => <li key={i}>{e}</li>)}</ul></div>}
      <Notice error>{error}</Notice>
      {refusing ? (
        <div className="space-y-3 bg-sky p-4">
          <label className="block">Motif du refus, visible par la personne<input className="field mt-1" maxLength={400} value={reason} onChange={(e) => setReason(e.target.value)} /></label>
          <button className="main-button" disabled={busy || !reason.trim()} onClick={() => act("/reject", { reason })}>Refuser le signalement</button>{" "}
          <button className="plain-button" onClick={() => setRefusing(false)}>Annuler</button>
        </div>
      ) : (
        <div className="flex flex-wrap items-center gap-3">
          {changed
            ? <button className="main-button" disabled={busy} onClick={() => act("", { title: form.title, description: form.description, category: form.category, severity: form.severity }, "PATCH")}>Enregistrer les changements</button>
            : <button className="main-button" disabled={busy} onClick={() => act("/approve", { digest: draft.digest })}>Approuver et créer le ticket</button>}
          <button className="plain-button" disabled={busy} onClick={() => setRefusing(true)}>Refuser</button>
          {changed && <span>Enregistrez avant d’approuver : seul le contenu affiché et enregistré peut l’être.</span>}
        </div>
      )}
    </div>
  );
}

export function Reports({ me, onCount }) {
  const [drafts, setDrafts] = useState(null);
  const [current, setCurrent] = useState(null);
  const [problem, setProblem] = useState("");
  const load = useCallback(async () => {
    try {
      const data = await call("drafts");
      setDrafts(data.drafts);
      onCount(data.drafts.filter((d) => d.status === "pending").length);
    } catch (e) { setProblem(e.message); }
  }, [onCount]);
  useEffect(() => { load(); }, [load]);
  const draft = drafts?.find((d) => d.id === current);
  return (
    <Page title={me.analyst ? "Signalements à traiter" : "Mes signalements"} action={<button className="plain-button" onClick={load}>Actualiser</button>}>
      <Notice error>{problem}</Notice>
      {drafts?.length === 0 && <p>{me.analyst ? "Aucun signalement. Ils arrivent ici quand une personne signale une réponse." : "Vous n’avez rien signalé. Après une analyse, choisissez « Signaler à l’équipe sécurité »."}</p>}
      <ul>
        {drafts?.map((d) => (
          <li key={d.id} className="border-t-2 border-ink py-3 first:border-t-0">
            <button className="flex w-full flex-wrap items-center gap-x-4 gap-y-1 text-left" aria-expanded={current === d.id} onClick={() => setCurrent(current === d.id ? null : d.id)}>
              <Badge level={d.severity}>{me.labels.levels[d.severity]}</Badge>
              <span className="min-w-0 flex-1 font-semibold [overflow-wrap:anywhere]">{d.title}</span>
              <span>{STATES[d.status]}{d.incident_id ? ` ${d.incident_id}` : ""}</span>
            </button>
            {draft?.id === d.id && (
              <div className="mt-4 max-w-3xl">
                {me.analyst && d.status === "pending" ? <Review draft={d} me={me} onDone={load} /> : (
                  <><p>Envoyé le {when(d.created)}.</p>{d.reason && <Notice>Refusé : {d.reason}</Notice>}<p className="mt-3 whitespace-pre-wrap [overflow-wrap:anywhere]">{d.description}</p></>
                )}
              </div>
            )}
          </li>
        ))}
      </ul>
    </Page>
  );
}

export function Incidents({ me }) {
  const [data, setData] = useState(null);
  const [filter, setFilter] = useState({ status: "", level: "" });
  const [problem, setProblem] = useState("");
  const load = useCallback(() => call("incidents").then(setData).catch((e) => setProblem(e.message)), []);
  useEffect(() => { load(); }, [load]);
  const change = async (id, status) => {
    try { await call(`incidents/${id}`, { method: "PATCH", json: { status } }); setProblem(""); } catch (e) { setProblem(e.message); }
    load();
  };
  const shown = data?.incidents.filter((i) => (!filter.status || i.status === filter.status) && (!filter.level || i.severity === filter.level));
  return (
    <Page title={me.analyst ? "Incidents" : "Mes incidents"}>
      <Notice error>{problem}</Notice>
      <div className="mb-4 flex flex-wrap gap-4">
        <label>Statut<select className="field mt-1" value={filter.status} onChange={(e) => setFilter({ ...filter, status: e.target.value })}><option value="">Tous</option>{Object.entries(STATUSES).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label>
        <label>Gravité<select className="field mt-1" value={filter.level} onChange={(e) => setFilter({ ...filter, level: e.target.value })}><option value="">Toutes</option>{LEVELS.map((l) => <option key={l} value={l}>{me.labels.levels[l]}</option>)}</select></label>
      </div>
      {shown?.length === 0 && <p>Aucun incident avec ces critères.</p>}
      <ul>
        {shown?.map((i) => (
          <li key={i.id} className="border-t-2 border-ink py-3 first:border-t-0">
            <details>
              <summary className="flex flex-wrap items-center gap-x-4 gap-y-1 list-none">
                <Badge level={i.severity}>{me.labels.levels[i.severity]}</Badge>
                <span className="min-w-0 flex-1 font-semibold [overflow-wrap:anywhere]">{i.title}</span>
                <span>{i.id}</span><span className="w-20">{STATUSES[i.status]}</span>
              </summary>
              <div className="mt-3 max-w-3xl space-y-2">
                <p>{me.labels.categories[i.category]}, groupe {i.group}, le {when(i.created)}, par {i.reporter}.</p>
                <p className="whitespace-pre-wrap [overflow-wrap:anywhere]">{i.description}</p>
                {i.actions_taken && <p><strong>Actions menées :</strong> {i.actions_taken}</p>}
                {me.analyst && <label className="flex items-center gap-3">Changer le statut<select className="field w-auto" value={i.status} onChange={(e) => change(i.id, e.target.value)}>{Object.entries(STATUSES).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label>}
              </div>
            </details>
          </li>
        ))}
      </ul>
    </Page>
  );
}
