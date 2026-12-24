import { StrictMode, useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import Answer from "./Answer.jsx";
import { call } from "./api.js";
import Ask from "./Ask.jsx";
import mark from "./assets/icon.svg";
import { Incidents, Reports } from "./Desk.jsx";
import Entry from "./Entry.jsx";
import Icon from "./icons.jsx";
import { Dot, Guard, Notice } from "./parts.jsx";
import Settings from "./Settings.jsx";
import "./style.css";
import { applyTheme } from "./theme.js";

const VIEWS = { signalements: ["Signalements", "flag"], incidents: ["Incidents", "list"], reglages: ["Réglages", "gear"] };
/** #demander, #demande/<identifiant>, #signalements… : le bouton Retour du navigateur fonctionne. */
const place = () => {
  const [view, id] = location.hash.slice(1).split("/");
  return view === "demande" && id ? { view, id } : { view: VIEWS[view] ? view : "demander", id: null };
};

function History({ messages, id }) {
  if (!messages) return null;
  if (!messages.length) return <p className="px-3 text-sm text-soft">Vos demandes apparaîtront ici.</p>;
  return (
    <ul className="space-y-0.5">{messages.map((m) => (
      <li key={m.id}>
        <a href={`#demande/${m.id}`} aria-current={m.id === id ? "page" : undefined} className={`flex min-h-10 items-center gap-3 rounded-lg px-3 ${m.id === id ? "bg-tint font-semibold" : "hover:bg-line/50"}`}>
          {["waiting", "running"].includes(m.status) ? <span role="img" aria-label="En cours" className="turning size-2.5 shrink-0 rounded-full border-2 border-act border-t-transparent" /> : <Dot level={m.result?.severity?.level} />}
          <span className="truncate">{m.request.question}</span>
        </a>
      </li>))}</ul>
  );
}

function App() {
  const [me, setMe] = useState(undefined);
  const [where, setWhere] = useState(place);
  const [open, setOpen] = useState(false);
  const [count, setCount] = useState(0);
  const [messages, setMessages] = useState(null);
  const [problem, setProblem] = useState("");
  const refresh = useCallback(() => call("me").then(setMe).catch(() => setMe(null)), []);
  const load = useCallback(() => call("messages").then((d) => { setMessages(d.messages); setProblem(""); }).catch((e) => setProblem(e.message)), []);
  const pending = messages?.some((m) => m.status === "waiting" || m.status === "running");

  useEffect(() => {
    refresh();
    const ended = () => { setMe(null); setMessages(null); };
    const moved = () => { setWhere(place()); setOpen(false); };
    const key = (e) => { if (e.key === "Escape") setOpen(false); };
    window.addEventListener("session-ended", ended);
    window.addEventListener("hashchange", moved);
    window.addEventListener("keydown", key);
    return () => { window.removeEventListener("session-ended", ended); window.removeEventListener("hashchange", moved); window.removeEventListener("keydown", key); };
  }, [refresh]);
  useEffect(() => { if (me) load(); }, [me, load]);
  useEffect(() => {
    if (!me || !pending) return undefined;
    const timer = setInterval(load, 1200);
    return () => clearInterval(timer);
  }, [me, pending, load]);
  useEffect(() => {
    if (me?.analyst) call("drafts?pending=true").then((d) => setCount(d.drafts.length)).catch(() => {});
  }, [me, where.view]);
  useEffect(() => { document.getElementById("main")?.scrollTo(0, 0); }, [where]);

  if (me === undefined) return null;
  if (!me) return <Entry onEnter={refresh} />;
  const badge = { signalements: me.analyst ? count : 0, reglages: me.waiting_accounts };
  const message = messages?.find((m) => m.id === where.id);
  const leave = async () => { await call("logout", { method: "POST" }).catch(() => {}); setMe(null); setMessages(null); location.hash = ""; };
  return (
    <div className="flex h-dvh">
      {open && <button aria-label="Fermer le menu" className="fixed inset-0 z-10 bg-black/50 lg:hidden" onClick={() => setOpen(false)} />}
      <aside className={`fixed inset-y-0 left-0 z-20 flex w-72 flex-col bg-sunk transition-transform lg:visible lg:static lg:translate-x-0 ${open ? "" : "invisible -translate-x-full"}`}>
        <a href="#demander" className="flex items-center gap-3 px-5 py-5 text-lg font-bold"><img src={mark} alt="" className="size-8" />CyberSecAssist</a>
        <div className="px-3"><a href="#demander" className="main-button w-full"><Icon name="plus" />Nouvelle demande</a></div>
        <nav aria-label="Principal" className="mt-4 space-y-0.5 px-3">
          {Object.entries(VIEWS).map(([key, [label, icon]]) => (
            <a key={key} href={`#${key}`} aria-current={where.view === key ? "page" : undefined}
              className={`flex min-h-11 items-center gap-3 rounded-lg px-3 font-semibold ${where.view === key ? "bg-tint text-act" : "hover:bg-line/50"}`}>
              <Icon name={icon} />{label}{badge[key] > 0 && <span className="ml-auto rounded-full bg-act px-2 text-sm text-act-ink">{badge[key]}</span>}
            </a>
          ))}
        </nav>
        <h2 className="mt-6 px-6 text-sm text-soft">Vos demandes</h2>
        <div className="mt-2 min-h-0 flex-1 overflow-y-auto px-3 pb-3"><History messages={messages} id={where.id} /></div>
        <div className="flex items-center gap-3 border-t border-line px-5 py-3">
          <span aria-hidden="true" className="grid size-9 shrink-0 place-items-center rounded-full bg-tint font-bold text-act uppercase">{me.login[0]}</span>
          <span className="min-w-0 flex-1 leading-tight"><span className="block truncate font-semibold">{me.login}</span><span className="text-sm text-soft">{me.analyst ? "Analyste" : "Employé"}, {me.group}</span></span>
          <button className="quiet-button px-2" aria-label="Se déconnecter" title="Se déconnecter" onClick={leave}><Icon name="out" /></button>
        </div>
      </aside>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center gap-2 border-b border-line px-2 py-1 lg:hidden">
          <button className="quiet-button text-ink" aria-label="Ouvrir le menu" aria-expanded={open} onClick={() => setOpen(true)}><Icon name="menu" /></button>
          <span className="font-bold">CyberSecAssist</span>
        </header>
        <main id="main" className="relative min-h-0 flex-1 overflow-y-auto">
          {problem && <div className="mx-auto max-w-3xl p-4"><Notice error>{problem}</Notice></div>}
          <Guard key={`${where.view}/${where.id}`}>
          {where.view === "demander" && <Ask me={me} onSent={async (id) => { await load(); location.hash = `demande/${id}`; }} />}
          {where.view === "demande" && messages && <Answer key={where.id} message={message} onChange={load} />}
          {where.view === "signalements" && <Reports me={me} onCount={setCount} />}
          {where.view === "incidents" && <Incidents me={me} />}
          {where.view === "reglages" && <Settings me={me} refresh={refresh} />}
          </Guard>
        </main>
      </div>
    </div>
  );
}

applyTheme();
createRoot(document.getElementById("root")).render(<StrictMode><App /></StrictMode>);
