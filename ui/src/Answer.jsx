import { useCallback, useEffect, useRef, useState } from "react";
import { call, day, when } from "./api.js";
import Icon from "./icons.jsx";
import { Confirm, Dot, Empty, FILL, Fold, LEVELS, Notice, useAction } from "./parts.jsx";
import { read, reading, script, stopReading, wasSpoken } from "./voice.js";

const TOOLS = { check_kev: "Catalogue CISA KEV", lookup_cve: "Fiche NVD", get_epss: "Score EPSS", check_url: "Contrôle des liens", check_asset_exposure: "Exposition de l’équipement", get_incident_history: "Incidents similaires", get_open_tickets: "Tickets ouverts" };
const VERDICTS = { strong_indicators: "Plusieurs indices forts de tromperie", some_indicators: "Quelques indices à vérifier", no_known_indicator: "Aucun indice connu, ce qui ne prouve pas que le message est sûr", known_malicious: "Signalé comme malveillant", suspicious: "Suspect" };
const INDICATOR = { high: "critical", medium: "high", low: "medium" };
/** Étapes du graphe, telles que le serveur les annonce. */
const STAGES = [["Lecture de la demande", ["En attente", "Analyse de la demande", "Lecture de la capture"]], ["Tri : est-ce un incident ?", ["Tri de la demande"]], ["Consultation des outils", ["Consultation des outils"]],
  ["Recherche dans les guides", ["Recherche dans les guides"]], ["Rédaction de la réponse", ["Rédaction de la réponse"]], ["Vérification des sources", ["Vérification des sources"]]];
/** Une phrase de constat (« Ce message présente… ») n’est pas une étape à cocher. */
const FINDING = /^(ce|cet|cette|ces|le (message|lien|courriel|mail)|la (capture|faille|vulnérabilité)|l[’'](e-mail|image)|aucune?|non|oui|this|the|no|yes)\b/i;

function Progress({ message }) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => { const timer = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(timer); }, []);
  const at = Math.max(0, STAGES.findIndex(([, names]) => names.includes(message.stage)));
  const started = typeof message.created === "number" ? message.created * 1000 : Date.parse(message.created);
  const seconds = Math.max(0, Math.round((now - started) / 1000));
  return (
    <div className="box mt-8 p-6 sm:p-8">
      <div className="flex flex-wrap items-baseline justify-between gap-2"><h2 className="text-2xl">Analyse en cours</h2><p className="text-soft">{seconds} s</p></div>
      <p className="sr-only" role="status">{STAGES[at][0]}</p>
      <ol className="mt-6">{STAGES.map(([label], i) => (
        <li key={label} aria-current={i === at ? "step" : undefined} className="relative flex gap-4 pb-5 last:pb-0">
          {i < STAGES.length - 1 && <span aria-hidden="true" className={`absolute top-8 bottom-1 left-[15px] w-0.5 ${i < at ? "bg-act" : "bg-line"}`} />}
          <span aria-hidden="true" className={`grid size-8 shrink-0 place-items-center rounded-full ${i < at ? "bg-act text-act-ink" : i === at ? "turning border-[3px] border-act border-t-transparent" : "border-2 border-line"}`}>{i < at && <Icon name="check" size={18} />}</span>
          <span className={`pt-1 text-lg ${i === at ? "font-semibold" : i < at ? "" : "text-soft"}`}>{label}</span>
        </li>))}</ol>
      <p className="mt-6 text-soft">Comptez en général 20 secondes à 2 minutes. Vous pouvez quitter cette page : la réponse restera dans vos demandes.</p>
    </div>
  );
}

function Severity({ result }) {
  const { severity } = result;
  const index = LEVELS.indexOf(severity.level);
  return (
    <section aria-label="Gravité proposée" className={`mt-6 flex flex-wrap items-center justify-between gap-x-10 gap-y-5 rounded-box p-6 sm:p-8 ${FILL[severity.level]}`}>
      <div className="min-w-0 flex-1 basis-72">
        <p className="text-4xl font-bold tracking-tight [overflow-wrap:anywhere] sm:text-5xl">{result.category_label}</p>
        <p className="mt-1 text-xl font-semibold">Gravité {severity.label.toLowerCase()}</p>
        <p className="mt-3">{severity.reasons.map((r) => r.replace(" · ", ", ").toLowerCase().replace(/^./, (c) => c.toUpperCase()).replace("(kev)", "(KEV)").replace("internet", "Internet").replace(/\.$/, "")).join(". ")}.</p>
        <p className="mt-1 text-sm">Proposition à confirmer par un analyste.</p>
      </div>
      <div aria-hidden="true" className="scale flex h-24 items-end gap-2">
        {LEVELS.map((l, i) => <span key={l} className={`block w-8 rounded-md sm:w-10 ${i <= index ? "bg-current" : "border-2 border-current opacity-45"}`} style={{ height: `${40 + i * 20}%` }} />)}
      </div>
    </section>
  );
}

function Steps({ message }) {
  const { result } = message;
  const lines = result.answer.split(/\n+/).map((l) => l.replace(/^\s*(\d+[.)]|[-•])\s*/, "").trim()).filter(Boolean);
  const key = `steps:${message.id}`;
  const [ticked, setTicked] = useState(() => { try { return JSON.parse(sessionStorage.getItem(key)) ?? []; } catch { return []; } });
  const toggle = (i) => {
    const next = ticked.includes(i) ? ticked.filter((n) => n !== i) : [...ticked, i];
    setTicked(next);
    try { sessionStorage.setItem(key, JSON.stringify(next)); } catch { /* Les coches restent sur cette page. */ }
  };
  if (!result.incident || result.status !== "answered") return <div className="max-w-[68ch] space-y-3 text-lg">{lines.map((l, i) => <p key={i}>{l}</p>)}</div>;
  const findings = lines.filter((l) => FINDING.test(l)), actions = lines.filter((l) => !FINDING.test(l));
  return (
    <>
      {findings.map((l) => <p key={l} className="mb-4 max-w-[68ch] text-lg">{l}</p>)}
      {actions.length > 0 && (
        <>
          <div className="flex flex-wrap items-baseline justify-between gap-2"><h2 className="text-2xl">Que faire maintenant</h2><p className="text-sm text-soft">{ticked.length} sur {actions.length} faites</p></div>
          <ol className="box mt-3 divide-y divide-line overflow-hidden">{actions.map((l, i) => {
            const done = ticked.includes(i);
            return (
              <li key={i}><label className="flex cursor-pointer items-start gap-4 px-4 py-4 hover:bg-sunk sm:px-5">
                <input type="checkbox" className="peer sr-only" checked={done} onChange={() => toggle(i)} />
                <span aria-hidden="true" className={`grid size-8 shrink-0 place-items-center rounded-full font-bold outline-offset-2 outline-act peer-focus-visible:outline-3 ${done ? "bg-act text-act-ink" : "border-2 border-act text-act"}`}>{done ? <Icon name="check" size={18} /> : i + 1}</span>
                <span className={`min-w-0 pt-0.5 text-lg [overflow-wrap:anywhere] ${done ? "text-soft line-through" : ""}`}>{l}</span>
              </label></li>
            );
          })}</ol>
        </>
      )}
    </>
  );
}

const Block = ({ title, children }) => <section className="border-t border-line pt-5 first:border-0 first:pt-0"><h3 className="text-lg">{title}</h3><div className="mt-3">{children}</div></section>;

function Source({ source }) {
  const web = /^https:\/\//.test(source.url ?? "") ? source.url : null;
  return (
    <li className="flex gap-3">
      <span className="grid size-7 shrink-0 place-items-center rounded-md bg-tint text-sm font-bold text-act">{source.number ?? "·"}</span>
      <div className="min-w-0">
        <p className="font-semibold">{source.kind === "tool" ? TOOLS[source.title] ?? source.title : source.title}</p>
        {source.kind !== "tool" && source.section && <p className="text-sm text-soft [overflow-wrap:anywhere]">{source.section}{source.page ? `, page ${source.page}` : ""}</p>}
        {source.kind === "passage" && <Fold label="Lire le passage" className="mt-1 text-sm"><p className="max-h-72 overflow-y-auto rounded-lg bg-sunk p-3 whitespace-pre-wrap [overflow-wrap:anywhere]">{source.excerpt}</p></Fold>}
        {web && <a className="text-link mt-1 inline-flex items-center gap-1.5 text-sm" href={web} target="_blank" rel="noreferrer noopener">Document d’origine<Icon name="link" size={15} /></a>}
        {source.attribution && <p className="mt-1 text-sm text-soft">{source.attribution}</p>}
      </div>
    </li>
  );
}

const Findings = ({ items }) => items.length > 0 && (
  <ul className="mt-3 space-y-2.5">{items.map((i) => <li key={i.text} className="flex gap-3"><span className="mt-1.5"><Dot level={INDICATOR[i.level]} /></span><span className="min-w-0 [overflow-wrap:anywhere]">{i.text}</span></li>)}</ul>
);

/** Résultat d’un outil : [libellé, valeur, précision] par ligne. */
function facts(name, row) {
  if (name === "check_kev") return [row.cve, row.listed ? "Exploitée" : "Non listée", row.listed ? `ajoutée au catalogue le ${day(row.date_added)}` : "absente du catalogue KEV"];
  if (name === "lookup_cve") return [row.cve, row.cvss ? `${row.cvss.score} / 10` : row.found ? "Sans score" : "Inconnue", row.cvss ? `CVSS v${row.cvss.version}, ${row.cvss.severity}` : row.found ? "score non attribué" : "absente de la copie locale"];
  if (name === "get_epss") return [row.cve, row.found ? (row.probability_30_days >= 0.9995 ? "> 99,9 %" : `${(row.probability_30_days * 100).toFixed(1).replace(".", ",")} %`) : "Sans score", row.found ? "de risque d’exploitation sous 30 jours" : ""];
  if (name === "check_url") return [row.host ?? row.url, VERDICTS[row.verdict], ""];
  if (name === "check_asset_exposure") return [row.cve, row.software, row.version_check === "affected" ? "version touchée" : "version à vérifier"];
  return [row.id, row.title, ""];
}

function Tool({ name, result }) {
  const rows = result.results ?? result.incidents ?? result.tickets ?? result.exposures ?? [];
  const date = result.snapshot_date ?? result.kev?.snapshot_date;
  const big = ["check_kev", "lookup_cve", "get_epss"].includes(name);
  return (
    <div className="box p-4">
      <p className="text-sm font-semibold text-soft">{TOOLS[name] ?? name}</p>
      {result.error ? <p className="mt-1">Consultation refusée ou impossible.</p> : rows.map((row, i) => {
        const [label, value, detail] = facts(name, row);
        return <div key={i} className="mt-2 [overflow-wrap:anywhere]"><p className={big ? "text-2xl font-bold" : "font-semibold"}>{value}</p><p className="text-sm text-soft">{label}{detail && `, ${detail}`}</p></div>;
      })}
      {!result.error && result.available !== false && !rows.length && <p className="mt-1">Aucun résultat.</p>}
      {result.available === false && <p className="mt-1">{result.note}</p>}
      {result.warning && <p className="mt-2 text-sm font-semibold text-alarm">{result.warning}</p>}
      {date && <p className="mt-2 text-sm text-soft">Copie locale du {day(date)}</p>}
    </div>
  );
}

function Evidence({ id, result }) {
  const { email, capture } = result;
  const unused = result.consulted.filter((s) => s.kind === "passage");
  return (
    <aside aria-label="Preuves" className="space-y-6">
      {email && (
        <Block title="L’e-mail transmis">
          <p className="font-semibold">{VERDICTS[email.verdict]}</p>
          <p className="text-sm text-soft [overflow-wrap:anywhere]">De : {email.headers.from || "inconnu"}</p>
          <Findings items={email.indicators} />
        </Block>
      )}
      {capture && (
        <Block title="La capture transmise">
          <p className="font-semibold">{VERDICTS[capture.verdict]}</p>
          <Findings items={capture.indicators} />
          <p className="mt-3 text-sm text-soft">Texte lu par le modèle, à confirmer. L’e-mail d’origine (.eml) donne plus d’indices.</p>
        </Block>
      )}
      <Block title="Sources de la réponse">
        {result.sources.length ? <ol className="space-y-5">{result.sources.map((s) => <Source key={s.id} source={s} />)}</ol> : <p>Aucune source retenue.</p>}
      </Block>
      {result.figures.map((f, i) => (
        <figure key={f.id}><img className="w-full rounded-lg border border-line bg-white" src={`/api/messages/${id}/figures/${i}`} alt={f.caption} /><figcaption className="mt-1 text-sm text-soft">{f.title}{f.page ? `, page ${f.page}` : ""}</figcaption></figure>
      ))}
      <div className="space-y-3 border-t border-line pt-5 text-sm">
        {unused.length > 0 && <Fold label={`Passages lus mais non retenus (${unused.length})`}><ul className="mt-3 space-y-5">{unused.map((s) => <Source key={s.id} source={s} />)}</ul></Fold>}
        <Fold label="Détails techniques">
          <p>{result.attempts > 1 ? "Deux essais" : "Un essai"}, {Math.round(result.seconds)} s.</p>
          <p className="mt-2">Vérification : {result.check}</p>
          <dl className="mt-3 [overflow-wrap:anywhere]">{Object.entries(result.versions).map(([k, v]) => <div key={k} className="mt-1"><dt className="inline text-soft">{k} : </dt><dd className="inline">{v}</dd></div>)}</dl>
        </Fold>
      </div>
    </aside>
  );
}

function Listen({ result, auto }) {
  const [on, setOn] = useState(false);
  const [problem, setProblem] = useState("");
  const play = useCallback(async () => {
    setProblem(""); setOn(true);
    try { await read(script(result)); } catch (e) { setProblem(e.message); }
    setOn(false);
  }, [result]);
  const first = useRef(auto), start = useRef(play);
  useEffect(() => { if (first.current) start.current(); return stopReading; }, []);
  if (!window.speechSynthesis) return null;
  return (
    <>
      <button className="plain-button" onClick={on ? stopReading : play}><Icon name={on ? "stop" : "sound"} />{on ? "Arrêter la lecture" : "Écouter"}</button>
      {problem && <p role="status" className="w-full text-sm text-soft">{problem}</p>}
    </>
  );
}

function Result({ message, onChange, fresh }) {
  const { result } = message;
  const [run, { busy, error }] = useAction();
  const [copied, setCopied] = useState(false);
  const copy = () => navigator.clipboard?.writeText(result.answer).then(() => { setCopied(true); setTimeout(() => setCopied(false), 2000); }).catch(() => {});
  return (
    <>
      {result.severity ? <Severity result={result} /> : <p className="mt-2 text-soft">{result.category_label}</p>}
      <div className="mt-8 grid gap-10 xl:grid-cols-[minmax(0,1fr)_22rem]">
        <div className="min-w-0 space-y-6">
          {result.tools.length > 0 && <div className="grid gap-3 sm:grid-cols-[repeat(auto-fit,minmax(12rem,1fr))]">{result.tools.map((t) => <Tool key={t.name} {...t} />)}</div>}
          {result.observation?.summary && <div className="rounded-lg bg-sunk px-4 py-3"><p className="text-sm text-soft">Lu sur la capture, à confirmer</p><p>{result.observation.summary}</p></div>}
          <div><Steps message={message} /></div>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
            <Listen result={result} auto={fresh && (reading() === "always" || (reading() === "voice" && wasSpoken(message.id)))} />
            {result.supported ? <p className="flex items-center gap-2 font-semibold"><Icon name="check" className="text-act" />Vérifiée avec ses sources</p>
              : <p className="flex items-center gap-2 font-semibold text-alarm"><Icon name="warn" />Non confirmée par les sources</p>}
            <button className="quiet-button" onClick={copy}><Icon name="copy" size={18} />{copied ? "Copié" : "Copier"}</button>
          </div>
          {result.uncertainties.length > 0 && <div className="rounded-lg bg-sunk px-4 py-3"><p className="font-semibold">Ce qui reste à vérifier</p><ul className="mt-1 list-disc pl-5">{result.uncertainties.map((u) => <li key={u}>{u}</li>)}</ul></div>}
          {result.incident && (message.draft_id ? <Notice>Signalement transmis. <a className="text-link" href="#signalements">Le suivre dans Signalements</a></Notice> : (
            <div className="flex flex-wrap items-center justify-between gap-4 rounded-box bg-tint p-5">
              <div className="min-w-0 flex-1 basis-60"><p className="text-lg font-semibold">Prévenir l’équipe sécurité</p><p className="text-soft">Un analyste relira le dossier avant de créer un ticket.</p></div>
              <button className="main-button" disabled={busy} onClick={() => run(async () => { await call(`messages/${message.id}/report`, { method: "POST" }); await onChange(); })}><Icon name="flag" />{busy ? "Envoi…" : "Signaler"}</button>
            </div>
          ))}
          <Notice error>{error}</Notice>
          <p className="text-sm text-soft">Conseil produit par une IA à partir de guides publics. En cas d’incident réel, prévenez aussi l’équipe sécurité.</p>
        </div>
        <Evidence id={message.id} result={result} />
      </div>
    </>
  );
}

export default function Answer({ message, onChange }) {
  const [asking, setAsking] = useState(false);
  const [problem, setProblem] = useState("");
  const fresh = useRef(["waiting", "running"].includes(message?.status)); // Rouvrir une ancienne réponse ne la lit pas.
  if (!message) return <div className="mx-auto max-w-3xl p-8"><Empty title="Demande introuvable">Elle a peut-être été supprimée. <a className="text-link" href="#demander">Faire une nouvelle demande</a></Empty></div>;
  const { request, status } = message;
  const remove = async () => {
    try { await call(`messages/${message.id}`, { method: "DELETE" }); location.hash = "demander"; await onChange(); } catch (e) { setProblem(e.message); }
  };
  const long = request.question.length > 180 || request.question.split("\n").length > 2;
  return (
    <article className="mx-auto w-full max-w-6xl px-4 py-6 sm:px-8 sm:py-10">
      <div className="flex items-start justify-between gap-4">
        <div className="min-w-0">
          <h1 className={`max-w-[60ch] text-2xl whitespace-pre-line [overflow-wrap:anywhere] ${long ? "line-clamp-2" : ""}`}>{request.question}</h1>
          <p className="mt-1.5 flex flex-wrap items-center gap-x-3 text-sm text-soft">{when(message.created)}{request.attachments.map((a) => <span key={a} className="inline-flex items-center gap-1.5"><Icon name={a.toLowerCase().endsWith(".eml") ? "mail" : "image"} size={16} />{a}</span>)}</p>
          {long && <Fold label="Voir la demande entière" className="mt-1 text-sm"><p className="max-h-80 overflow-y-auto rounded-lg bg-sunk p-4 whitespace-pre-wrap [overflow-wrap:anywhere]">{request.question}</p></Fold>}
        </div>
        {["done", "failed"].includes(status) && <button className="quiet-button" aria-label="Supprimer cette demande" title="Supprimer cette demande" onClick={() => setAsking(true)}><Icon name="trash" /></button>}
      </div>
      {problem && <div className="mt-4"><Notice error>{problem}</Notice></div>}
      {status === "done" ? <Result message={message} onChange={onChange} fresh={fresh.current} />
        : status === "failed" ? <div className="mt-8 space-y-4"><Notice error>{message.stage}</Notice><a className="plain-button" href="#demander">Faire une nouvelle demande</a></div>
          : <Progress message={message} />}
      {asking && <Confirm title="Supprimer cette demande ?" action="Supprimer" onConfirm={remove} onClose={() => setAsking(false)}>La question et la réponse seront effacées définitivement. Un signalement déjà transmis est conservé.</Confirm>}
    </article>
  );
}
