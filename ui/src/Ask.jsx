import { useCallback, useEffect, useRef, useState } from "react";
import { call, day, when } from "./api.js";
import { Badge, Dial, Notice, Working, useAction } from "./parts.jsx";

const EXAMPLES = [
  "J’ai cliqué sur un lien dans un e-mail suspect, que faire ?",
  "La faille CVE-2024-3400 est-elle exploitée en ce moment ?",
  "Mes fichiers ont une extension inconnue et il y a une note de rançon.",
];
const TOOLS = { check_kev: "Catalogue CISA KEV", lookup_cve: "Fiche NVD", get_epss: "Score EPSS", check_url: "Contrôle des liens", check_asset_exposure: "Exposition de l’équipement", get_incident_history: "Historique", get_open_tickets: "Tickets ouverts" };
const VERDICTS = { strong_indicators: "Plusieurs indices forts de tromperie", some_indicators: "Quelques indices à vérifier", no_known_indicator: "Aucun indice connu, ce qui ne prouve pas que le message est sûr", known_malicious: "Signalé comme malveillant", suspicious: "Suspect" };
const MARK = { high: "bg-critical", medium: "bg-high", low: "bg-medium" };

function Attach({ kind, accept, label, file, onFile }) {
  const input = useRef(null);
  return file ? (
    <span className="flex items-center gap-2 bg-sky px-3 py-1.5">
      <span className="max-w-44 truncate">{file.name}</span>
      <button type="button" className="font-bold" aria-label={`Retirer ${file.name}`} onClick={() => onFile(kind, null)}>✕</button>
    </span>
  ) : (
    <>
      <button type="button" className="text-button px-1 py-1.5" onClick={() => input.current.click()}>{label}</button>
      <input ref={input} type="file" accept={accept} hidden onChange={(e) => { onFile(kind, e.target.files[0] ?? null); e.target.value = ""; }} />
    </>
  );
}

function Composer({ onSent, start }) {
  const [text, setText] = useState("");
  const [files, setFiles] = useState({ email: null, image: null });
  const [over, setOver] = useState(false);
  const [run, { busy, error }] = useAction();
  const setFile = (kind, file) => setFiles((now) => ({ ...now, [kind]: file }));
  const take = (list) => {
    for (const file of list) setFile(file.name.toLowerCase().endsWith(".eml") ? "email" : "image", file);
  };
  useEffect(() => { if (start.text) setText(start.text); }, [start]);

  const send = (event) => {
    event?.preventDefault();
    if (busy || (!text.trim() && !files.email && !files.image)) return;
    run(async () => {
      const form = new FormData();
      form.append("question", text);
      if (files.email) form.append("email", files.email);
      if (files.image) form.append("image", files.image);
      const { id } = await call("messages", { method: "POST", form });
      setText("");
      setFiles({ email: null, image: null });
      onSent(id);
    });
  };
  return (
    <form onSubmit={send} onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)}
      onDrop={(e) => { e.preventDefault(); setOver(false); take(e.dataTransfer.files); }}
      className={`border-2 border-ink ${over ? "bg-sky" : "bg-white"}`}>
      <label className="sr-only" htmlFor="question">Votre question</label>
      <textarea id="question" rows={3} value={text} maxLength={20000} onChange={(e) => setText(e.target.value)}
        onPaste={(e) => { if (e.clipboardData.files.length) { e.preventDefault(); take(e.clipboardData.files); } }}
        onKeyDown={(e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) send(); }}
        className="block w-full resize-y px-4 py-3 outline-none" placeholder="Décrivez ce qui se passe, ou collez l’e-mail, le lien ou le numéro CVE" />
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-t-2 border-ink px-3 py-2">
        <Attach kind="image" accept="image/png,image/jpeg,image/webp" label="Joindre une capture" file={files.image} onFile={setFile} />
        <Attach kind="email" accept=".eml" label="Joindre un e-mail .eml" file={files.email} onFile={setFile} />
        <button className="main-button ml-auto" disabled={busy}>Analyser</button>
      </div>
      {error && <div className="p-3"><Notice error>{error}</Notice></div>}
    </form>
  );
}

function Source({ source }) {
  const web = /^https:\/\//.test(source.url ?? "") ? source.url : null;
  const tool = source.kind === "tool";
  return (
    <li id={source.number ? `source-${source.number}` : undefined} className="border-t-2 border-ink py-3 first:border-t-0">
      <p className="flex gap-3 font-semibold">
        {source.number && <span className="grid size-6 shrink-0 place-items-center bg-ink text-sm text-white">{source.number}</span>}
        <span>{tool ? TOOLS[source.title] ?? source.title : source.title}</span>
      </p>
      {!tool && source.section && <p className="mt-1">{source.section}{source.page ? `, page ${source.page}` : ""}</p>}
      {source.kind === "passage" && (
        <details className="mt-1"><summary className="text-act">Lire le passage</summary><p className="mt-2 border-l-4 border-act pl-3 whitespace-pre-wrap [overflow-wrap:anywhere]">{source.excerpt}</p></details>
      )}
      {web && <a className="text-button" href={web} target="_blank" rel="noreferrer noopener">Ouvrir le document d’origine</a>}
      {source.attribution && <p className="mt-1 text-sm">{source.attribution}</p>}
    </li>
  );
}

function Tool({ name, result }) {
  if (result.error) return <div className="border-t-2 border-ink py-3"><p className="font-semibold">{TOOLS[name] ?? name}</p><p>Consultation refusée ou impossible.</p></div>;
  const rows = result.results ?? result.incidents ?? result.tickets ?? result.exposures ?? [];
  const line = (row) => {
    if (name === "check_kev") return `${row.cve} : ${row.listed ? `exploitée, ajoutée le ${day(row.date_added)}` : "absente du catalogue"}`;
    if (name === "lookup_cve") return `${row.cve} : ${row.found ? (row.cvss ? `CVSS ${row.cvss.score} (${row.cvss.severity}, v${row.cvss.version})` : "score non attribué") : "absente de la copie locale"}`;
    if (name === "get_epss") return `${row.cve} : ${row.found ? `${(row.probability_30_days * 100).toFixed(1)} % de risque d’exploitation sous 30 jours` : "sans score"}`;
    if (name === "check_url") return `${row.host ?? row.url} : ${VERDICTS[row.verdict].toLowerCase()}`;
    if (name === "check_asset_exposure") return `${row.cve}, ${row.software}${row.version_check === "affected" ? "" : ", version à vérifier"}`;
    return `${row.id} : ${row.title}`;
  };
  const date = result.snapshot_date ?? result.kev?.snapshot_date;
  return (
    <div className="border-t-2 border-ink py-3">
      <p className="font-semibold">{TOOLS[name] ?? name}</p>
      {date && <p>Copie locale du {day(date)}</p>}
      {result.available === false && <p>{result.note}</p>}
      {result.warning && <p className="font-semibold">{result.warning}</p>}
      <ul className="mt-1 list-disc pl-5 [overflow-wrap:anywhere]">{rows.map((row, i) => <li key={i}>{line(row)}</li>)}</ul>
      {result.available !== false && !rows.length && <p>Aucun résultat.</p>}
    </div>
  );
}

function Indicators({ items }) {
  return (
    <ul className="mt-2 space-y-2">
      {items.map((i) => <li key={i.text} className="flex gap-3"><span className={`mt-1.5 size-3 shrink-0 ${MARK[i.level]}`} aria-hidden="true" /><span className="[overflow-wrap:anywhere]">{i.text}</span></li>)}
    </ul>
  );
}

function Evidence({ id, result }) {
  const { email, capture } = result;
  return (
    <aside aria-label="Preuves" className="lg:border-l-2 lg:border-ink lg:pl-6">
      <h3 className="text-lg">Ce qui appuie la réponse</h3>
      {result.sources.length ? <ol className="mt-2">{result.sources.map((s) => <Source key={s.id} source={s} />)}</ol> : <p className="mt-2">Aucune source retenue.</p>}
      {email && (
        <div className="mt-4">
          <h3 className="text-lg">L’e-mail transmis</h3>
          <p className="mt-1 font-semibold">{VERDICTS[email.verdict]}</p>
          <p className="[overflow-wrap:anywhere]">De : {email.headers.from || "inconnu"}</p>
          <Indicators items={email.indicators} />
        </div>
      )}
      {capture && (
        <div className="mt-4">
          <h3 className="text-lg">La capture transmise</h3>
          <p className="mt-1 font-semibold">{VERDICTS[capture.verdict]}</p>
          <p className="text-sm">Texte lu par le modèle, à confirmer. L’e-mail d’origine (.eml) donne plus d’indices.</p>
          <Indicators items={capture.indicators} />
        </div>
      )}
      {result.tools.length > 0 && <div className="mt-4"><h3 className="mb-2 text-lg">Données consultées</h3>{result.tools.map((t) => <Tool key={t.name} {...t} />)}</div>}
      {result.figures.map((f, i) => (
        <figure key={f.id} className="mt-4"><img className="w-full border-2 border-ink" src={`/api/messages/${id}/figures/${i}`} alt={f.caption} /><figcaption className="mt-1 text-sm">{f.title}{f.page ? `, page ${f.page}` : ""}</figcaption></figure>
      ))}
      {result.consulted.filter((s) => s.kind === "passage").length > 0 && (
        <details className="mt-4"><summary className="font-semibold text-act">Passages lus mais non retenus</summary><ul>{result.consulted.filter((s) => s.kind === "passage").map((s) => <Source key={s.id} source={s} />)}</ul></details>
      )}
      <details className="mt-4"><summary className="font-semibold text-act">Détails techniques</summary>
        <p className="mt-2">{result.attempts > 1 ? "Deux essais" : "Un essai"}, {Math.round(result.seconds)} s. Vérification : {result.check}</p>
        <ul className="[overflow-wrap:anywhere]">{Object.entries(result.versions).map(([k, v]) => <li key={k}>{k} : {v}</li>)}</ul>
      </details>
    </aside>
  );
}

function Answer({ message, onChange }) {
  const { result } = message;
  const [run, { busy, error }] = useAction();
  const steps = result.answer.split(/\n+/).filter(Boolean);
  return (
    <div className="grid gap-8 lg:grid-cols-[minmax(0,1.35fr)_minmax(0,1fr)]">
      <div>
        {result.severity && (
          <div className="mb-5 flex flex-wrap items-center gap-5 bg-sky p-4">
            <Dial level={result.severity.level} label={result.severity.label} />
            <div className="min-w-48 flex-1">
              <p className="text-xl font-bold">{result.category_label}, gravité {result.severity.label.toLowerCase()}</p>
              <p>Proposition à confirmer par un analyste.</p>
              <ul className="mt-1">{result.severity.reasons.map((r) => <li key={r}>{r.replace(" · ", ", ").toLowerCase().replace(/^./, (c) => c.toUpperCase())}</li>)}</ul>
            </div>
          </div>
        )}
        {result.observation?.summary && <p className="mb-4"><strong>Lu sur la capture, à confirmer :</strong> {result.observation.summary}</p>}
        <div className="max-w-[68ch] space-y-3 text-lg">{steps.map((line, i) => {
          const step = /^(\d+)[.)]\s*(.*)$/.exec(line);
          return step ? <p key={i} className="grid grid-cols-[1.75rem_1fr]"><span className="font-bold">{step[1]}.</span><span>{step[2]}</span></p> : <p key={i}>{line}</p>;
        })}</div>
        {result.sources.length > 0 && <p className="mt-3 flex flex-wrap gap-2">Sources : {result.sources.map((s) => <a key={s.id} href={`#source-${s.number}`} className="grid size-6 place-items-center bg-ink text-sm text-white" aria-label={`Source ${s.number}`}>{s.number}</a>)}</p>}
        {result.uncertainties.length > 0 && <div className="mt-4"><p className="font-semibold">Ce qui reste à vérifier</p><ul className="list-disc pl-5">{result.uncertainties.map((u) => <li key={u}>{u}</li>)}</ul></div>}
        {!result.supported && <p className="mt-4 font-semibold">Cette réponse n’a pas pu être confirmée par les sources.</p>}
        <p className="mt-5 text-sm">Conseil produit par un modèle d’IA à partir de guides publics. En cas d’incident réel, prévenez aussi l’équipe sécurité.</p>
        {result.incident && (
          <div className="mt-5">
            {message.draft_id ? <Notice>Signalement transmis. Suivez-le dans Signalements.</Notice> : (
              <button className="main-button" disabled={busy} onClick={() => run(async () => { await call(`messages/${message.id}/report`, { method: "POST" }); onChange(); })}>Signaler à l’équipe sécurité</button>
            )}
            <Notice error>{error}</Notice>
          </div>
        )}
      </div>
      <Evidence id={message.id} result={result} />
    </div>
  );
}

export default function Ask({ me }) {
  const [messages, setMessages] = useState(null);
  const [current, setCurrent] = useState(null);
  const [start, setStart] = useState({ text: "" });
  const [problem, setProblem] = useState("");
  const load = useCallback(() => call("messages").then((d) => { setMessages(d.messages); setProblem(""); }).catch((e) => setProblem(e.message)), []);
  const pending = messages?.some((m) => m.status === "waiting" || m.status === "running");

  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (!pending) return undefined;
    const timer = setInterval(load, 1500);
    return () => clearInterval(timer);
  }, [pending, load]);

  const message = messages?.find((m) => m.id === current);
  const remove = async (id) => {
    try { await call(`messages/${id}`, { method: "DELETE" }); setCurrent(null); load(); } catch (e) { setProblem(e.message); }
  };
  return (
    <div className="mx-auto w-full max-w-7xl px-4 py-6 sm:px-8">
      <Composer start={start} onSent={(id) => { setCurrent(id); load(); }} />
      <p className="mt-2 text-sm">Votre demande est traitée par {me.destinations}, service externe : mots de passe, numéros et adresses reconnus sont masqués avant l’envoi, mais pas les noms, et une capture part telle quelle. N’y mettez aucune donnée confidentielle. {me.data_warning} Les liens et pièces jointes ne sont jamais ouverts. Vos demandes sont supprimées après 30 jours.</p>
      {problem && <div className="mt-4"><Notice error>{problem}</Notice></div>}
      {!message && (
        <div className="mt-8 grid gap-10 lg:grid-cols-2">
          <div>
            <h2 className="mb-3 text-xl">Pour commencer</h2>
            <ul className="space-y-2">{EXAMPLES.map((text) => <li key={text}><button className="w-full bg-sky px-4 py-3 text-left hover:underline" onClick={() => { setStart({ text }); document.getElementById("question").focus(); }}>{text}</button></li>)}</ul>
          </div>
          <div>
            <h2 className="mb-3 text-xl">Vos demandes</h2>
            {messages?.length === 0 && <p>Elles apparaîtront ici.</p>}
            <ul>{messages?.map((m) => (
              <li key={m.id} className="border-t-2 border-ink first:border-t-0">
                <button className="flex w-full items-start justify-between gap-4 py-3 text-left hover:underline" onClick={() => setCurrent(m.id)}>
                  <span className="line-clamp-2 [overflow-wrap:anywhere]">{m.request.question}</span>
                  {m.result?.severity ? <Badge level={m.result.severity.level}>{m.result.severity.label}</Badge> : <span className="shrink-0">{m.status === "done" ? when(m.created) : m.status === "failed" ? "Échec" : "En cours"}</span>}
                </button>
              </li>))}</ul>
          </div>
        </div>
      )}
      {message && (
        <article className="mt-8">
          <div className="mb-6 flex flex-col items-start justify-between gap-3 border-b-2 border-ink pb-4 md:flex-row">
            <div className="min-w-0 flex-1">
              <h2 className="line-clamp-4 max-w-[60ch] text-xl [overflow-wrap:anywhere]">{message.request.question}</h2>
              <p className="mt-1 text-sm">{when(message.created)}{message.request.attachments.length > 0 && `, avec ${message.request.attachments.join(" et ")}`}</p>
            </div>
            <div className="flex gap-4">
              <button className="text-button" onClick={() => setCurrent(null)}>Toutes les demandes</button>
              {["done", "failed"].includes(message.status) && <button className="text-button" onClick={() => remove(message.id)}>Supprimer</button>}
            </div>
          </div>
          {message.status === "done" ? <Answer message={message} onChange={load} />
            : message.status === "failed" ? <Notice error>{message.stage}</Notice>
              : <><Working>{message.stage}</Working><p className="mt-2">Le modèle tourne sur ce serveur. Une réponse peut prendre quelques minutes, vous pouvez quitter la page.</p></>}
        </article>
      )}
    </div>
  );
}
