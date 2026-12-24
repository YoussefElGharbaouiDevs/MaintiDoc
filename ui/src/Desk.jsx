import { useCallback, useEffect, useState } from "react";
import { call, day, when } from "./api.js";
import Icon from "./icons.jsx";
import { Badge, Choices, Empty, LEVELS, Notice, Page, Row, Split, useAction } from "./parts.jsx";

const STATES = { pending: "À relire", approved: "Ticket créé", rejected: "Refusé" };
const STATUSES = { open: "Ouvert", in_progress: "En cours", contained: "Contenu", closed: "Clos" };
const BAR = { low: "bg-low", medium: "bg-medium", high: "bg-high", critical: "bg-critical" };

const Found = ({ items }) => items?.length > 0 && (
  <div><p className="font-semibold">Éléments relevés</p><ul className="mt-1 list-disc space-y-1 pl-5 [overflow-wrap:anywhere]">{items.map((e, i) => <li key={i}>{e}</li>)}</ul></div>
);

/** Relecture : tant que le formulaire diffère du contenu enregistré, l’approbation est bloquée. */
function Review({ draft, me, onDone }) {
  const [form, setForm] = useState(draft);
  const [refusing, setRefusing] = useState(false);
  const [reason, setReason] = useState("");
  const [run, { busy, error }] = useAction();
  useEffect(() => { setForm(draft); }, [draft]);
  const changed = ["title", "description", "category", "severity"].some((k) => form[k] !== draft[k]);
  const field = (key) => ({ value: form[key], onChange: (e) => setForm({ ...form, [key]: e.target.value }) });
  const act = (path, json, method = "POST") => run(async () => { await call(`drafts/${draft.id}${path}`, { method, json }); await onDone(); });
  return (
    <div className="space-y-5">
      <label className="block font-semibold">Titre<input className="field mt-1.5 font-normal" maxLength={160} {...field("title")} /></label>
      <div className="grid gap-5 sm:grid-cols-2">
        <label className="font-semibold">Catégorie<select className="field mt-1.5 font-normal" {...field("category")}>{Object.entries(me.labels.categories).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label>
        <div><p className="mb-1.5 font-semibold">Gravité</p><Choices label="Gravité" value={form.severity} options={LEVELS.map((l) => [l, me.labels.levels[l]])} onChange={(severity) => setForm({ ...form, severity })} /></div>
      </div>
      <label className="block font-semibold">Description<textarea rows={9} className="field mt-1.5 font-normal" maxLength={6000} {...field("description")} /></label>
      <Found items={draft.evidence} />
      <Notice error>{error}</Notice>
      {refusing ? (
        <div className="space-y-4 rounded-lg bg-sunk p-4">
          <label className="block font-semibold">Motif du refus, visible par la personne<input autoFocus className="field mt-1.5 font-normal" maxLength={400} value={reason} onChange={(e) => setReason(e.target.value)} /></label>
          <div className="flex flex-wrap gap-3"><button className="main-button" disabled={busy || !reason.trim()} onClick={() => act("/reject", { reason })}>Refuser le signalement</button><button className="plain-button" onClick={() => setRefusing(false)}>Annuler</button></div>
        </div>
      ) : (
        <div className="flex flex-wrap items-center gap-3 border-t border-line pt-5">
          {changed
            ? <button className="main-button" disabled={busy} onClick={() => act("", { title: form.title, description: form.description, category: form.category, severity: form.severity }, "PATCH")}>Enregistrer les changements</button>
            : <button className="main-button" disabled={busy} onClick={() => act("/approve", { digest: draft.digest })}><Icon name="check" />{busy ? "Création du ticket…" : "Approuver et créer le ticket"}</button>}
          <button className="plain-button" disabled={busy} onClick={() => setRefusing(true)}>Refuser</button>
          {changed && <p className="text-sm text-soft">Enregistrez avant d’approuver : seul le contenu enregistré peut l’être.</p>}
        </div>
      )}
    </div>
  );
}

export function Reports({ me, onCount }) {
  const [drafts, setDrafts] = useState(null);
  const [current, setCurrent] = useState(null);
  const [state, setState] = useState("");
  const [problem, setProblem] = useState("");
  const load = useCallback(async () => {
    try {
      const data = await call("drafts");
      setDrafts(data.drafts);
      setProblem("");
      onCount(data.drafts.filter((d) => d.status === "pending").length);
    } catch (e) { setProblem(e.message); }
  }, [onCount]);
  useEffect(() => { load(); }, [load]);
  const shown = drafts?.filter((d) => !state || d.status === state);
  const draft = drafts?.find((d) => d.id === current);
  const waiting = drafts?.filter((d) => d.status === "pending").length ?? 0;
  return (
    <Page title={me.analyst ? "Signalements" : "Mes signalements"} lead={me.analyst ? (waiting ? `${waiting} à relire. Aucun ticket n’est créé sans votre accord.` : "Tout est relu. Aucun ticket n’est créé sans votre accord.") : "Un analyste relit chaque signalement avant de créer un ticket."}
      action={<button className="plain-button" onClick={load}>Actualiser</button>}>
      <Notice error>{problem}</Notice>
      {drafts?.length === 0 ? <Empty title="Aucun signalement">{me.analyst ? "Ils arrivent ici quand une personne signale une réponse." : "Après une analyse, choisissez « Signaler » pour prévenir l’équipe sécurité."}</Empty> : drafts && (
        <Split onBack={() => setCurrent(null)}
          list={<><Choices label="Filtrer par état" value={state} options={[["", "Tous"], ...Object.entries(STATES)]} onChange={setState} />
            <ul className="mt-3 space-y-1">{shown.map((d) => <li key={d.id}><Row active={current === d.id} onClick={() => setCurrent(d.id)} level={d.severity} title={d.title}>{STATES[d.status]}{d.incident_id ? ` ${d.incident_id}` : ""}, {day(d.created)}</Row></li>)}</ul>
            {!shown.length && <p className="p-3 text-soft">Aucun signalement dans cet état.</p>}</>}
          detail={draft && (
            <div key={draft.id} className="box p-5 sm:p-7">
              <div className="mb-5 flex flex-wrap items-center gap-3 text-soft"><Badge level={draft.severity}>{me.labels.levels[draft.severity]}</Badge><span>{STATES[draft.status]}{draft.incident_id ? ` ${draft.incident_id}` : ""}</span><span>{draft.reporter} ({draft.group}), {when(draft.created)}{draft.channel === "whatsapp" ? ", depuis WhatsApp" : draft.channel === "telegram" ? ", depuis Telegram" : ""}</span></div>
              {me.analyst && draft.status === "pending" ? <Review draft={draft} me={me} onDone={load} /> : (
                <div className="space-y-5"><h2 className="text-2xl [overflow-wrap:anywhere]">{draft.title}</h2>{draft.reason && <Notice>Refusé : {draft.reason}</Notice>}<p className="max-w-[70ch] whitespace-pre-wrap [overflow-wrap:anywhere]">{draft.description}</p><Found items={draft.evidence} /></div>
              )}
            </div>
          )} />
      )}
    </Page>
  );
}

export function Incidents({ me }) {
  const [data, setData] = useState(null);
  const [current, setCurrent] = useState(null);
  const [filter, setFilter] = useState({ status: "", level: "", text: "" });
  const [problem, setProblem] = useState("");
  const load = useCallback(() => call("incidents").then(setData).catch((e) => setProblem(e.message)), []);
  useEffect(() => { load(); }, [load]);
  const change = async (id, status) => {
    try { await call(`incidents/${id}`, { method: "PATCH", json: { status } }); setProblem(""); } catch (e) { setProblem(e.message); }
    load();
  };
  const all = data?.incidents ?? [];
  const active = all.filter((i) => i.status !== "closed");
  const words = filter.text.trim().toLowerCase();
  const shown = all.filter((i) => (filter.status ? i.status === filter.status : !filter.level || i.status !== "closed") && (!filter.level || i.severity === filter.level)
    && (!words || `${i.id} ${i.title} ${me.labels.categories[i.category]}`.toLowerCase().includes(words)));
  const incident = all.find((i) => i.id === current);
  return (
    <Page title={me.analyst ? "Incidents" : "Mes incidents"} lead={data && (active.length ? `${active.length} encore à traiter sur ${all.length}.` : `${all.length} au total, aucun à traiter.`)}>
      <Notice error>{problem}</Notice>
      {active.length > 0 && (
        <section aria-label="Incidents à traiter par gravité" className="mb-8">
          <div aria-hidden="true" className="flex h-4 gap-1">{[...LEVELS].reverse().map((l) => { const n = active.filter((i) => i.severity === l).length; return n > 0 && <span key={l} className={`rounded-md ${BAR[l]}`} style={{ flexGrow: n }} />; })}</div>
          <div className="mt-3 grid grid-cols-2 gap-x-6 gap-y-2 sm:grid-cols-4">{[...LEVELS].reverse().map((l) => (
            <button key={l} aria-pressed={filter.level === l} onClick={() => setFilter({ ...filter, level: filter.level === l ? "" : l })} className={`rounded-lg px-3 py-2 text-left ${filter.level === l ? "bg-tint" : "hover:bg-sunk"}`}>
              <span className="block text-3xl font-bold">{active.filter((i) => i.severity === l).length}</span><span className="flex items-center gap-2 text-soft"><span className={`size-2.5 rounded-full ${BAR[l]}`} />{me.labels.levels[l]}</span>
            </button>))}</div>
        </section>
      )}
      {data && !all.length ? <Empty title="Aucun incident">Un incident apparaît ici quand un analyste approuve un signalement.</Empty> : data && (
        <>
          <div className="mb-5 flex flex-wrap items-center gap-3">
            <Choices label="Statut" value={filter.status} options={[["", "Tous"], ...Object.entries(STATUSES)]} onChange={(status) => setFilter({ ...filter, status })} />
            <label className="relative min-w-52 flex-1 sm:max-w-xs"><span className="sr-only">Rechercher un incident</span><Icon name="search" size={18} className="absolute top-3.5 left-3 text-soft" /><input type="search" className="field pl-10" placeholder="Rechercher" value={filter.text} onChange={(e) => setFilter({ ...filter, text: e.target.value })} /></label>
            {filter.level && <button className="quiet-button" onClick={() => setFilter({ ...filter, level: "" })}><Icon name="close" size={16} />{filter.status ? "Gravité" : "À traiter, gravité"} {me.labels.levels[filter.level].toLowerCase()}</button>}
          </div>
          <Split onBack={() => setCurrent(null)}
            list={<><ul className="space-y-1 lg:max-h-[36rem] lg:overflow-y-auto">{shown.map((i) => <li key={i.id}><Row active={current === i.id} onClick={() => setCurrent(i.id)} level={i.severity} title={i.title}>{i.id}, {STATUSES[i.status].toLowerCase()}, {day(i.created)}</Row></li>)}</ul>{!shown.length && <p className="p-3 text-soft">Aucun incident avec ces critères.</p>}</>}
            detail={incident && (
              <div className="box space-y-5 p-5 sm:p-7">
                <div className="flex flex-wrap items-center gap-3 text-soft"><Badge level={incident.severity}>{me.labels.levels[incident.severity]}</Badge><span>{incident.id}</span><span>{me.labels.categories[incident.category]}</span></div>
                <h2 className="text-2xl [overflow-wrap:anywhere]">{incident.title}</h2>
                <p className="text-soft">Groupe {incident.group}, {when(incident.created)}, par {incident.reporter}</p>
                {me.analyst ? <div><p className="mb-1.5 font-semibold">Statut</p><Choices label="Statut de l’incident" value={incident.status} options={Object.entries(STATUSES)} onChange={(s) => change(incident.id, s)} /></div> : <p><strong>Statut :</strong> {STATUSES[incident.status]}</p>}
                <p className="max-w-[70ch] whitespace-pre-wrap [overflow-wrap:anywhere]">{incident.description}</p>
                {incident.actions_taken && <div><p className="font-semibold">Actions menées</p><p>{incident.actions_taken}</p></div>}
                {incident.resolution && <div><p className="font-semibold">Résolution</p><p>{incident.resolution}</p></div>}
                <Found items={incident.evidence} />
              </div>
            )} />
        </>
      )}
    </Page>
  );
}
