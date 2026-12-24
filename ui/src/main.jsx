import { StrictMode, useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { call } from "./api.js";
import Ask from "./Ask.jsx";
import { Incidents, Reports } from "./Desk.jsx";
import Entry from "./Entry.jsx";
import Settings from "./Settings.jsx";
import "./style.css";

const VIEWS = { demander: "Demander", signalements: "Signalements", incidents: "Incidents", reglages: "Réglages" };
const fromAddress = () => (VIEWS[location.hash.slice(1)] ? location.hash.slice(1) : "demander");

function App() {
  const [me, setMe] = useState(undefined);
  const [view, setView] = useState(fromAddress);
  const [count, setCount] = useState(0);
  const refresh = useCallback(() => call("me").then(setMe).catch(() => setMe(null)), []);

  useEffect(() => {
    refresh();
    const ended = () => setMe(null);
    const moved = () => setView(fromAddress());
    window.addEventListener("session-ended", ended);
    window.addEventListener("hashchange", moved);
    return () => { window.removeEventListener("session-ended", ended); window.removeEventListener("hashchange", moved); };
  }, [refresh]);
  useEffect(() => {
    if (me?.analyst) call("drafts?pending=true").then((d) => setCount(d.drafts.length)).catch(() => {});
  }, [me, view]);

  if (me === undefined) return null;
  if (!me) return <Entry onEnter={refresh} />;
  const badge = { signalements: me.analyst ? count : 0, reglages: me.waiting_accounts };
  return (
    <div className="flex min-h-dvh flex-col">
      <header className="flex flex-wrap items-center justify-between gap-x-8 gap-y-1 bg-ink px-4 text-white sm:px-8">
        <p className="py-3 text-lg font-bold">CyberSecAssist</p>
        <button className="order-2 py-3 font-semibold underline underline-offset-4 md:order-3" onClick={async () => { await call("logout", { method: "POST" }).catch(() => {}); setMe(null); }}>Se déconnecter</button>
        <nav aria-label="Principal" className="order-3 -mx-1 flex w-full overflow-x-auto md:order-2 md:w-auto md:flex-1">
          {Object.entries(VIEWS).map(([key, label]) => (
            <a key={key} href={`#${key}`} aria-current={view === key ? "page" : undefined}
              className={`shrink-0 px-2 py-3 font-semibold sm:px-3 outline-offset-[-3px] focus-visible:outline-white ${view === key ? "bg-white text-ink" : "hover:underline"}`}>
              {label}{badge[key] > 0 && <span className="ml-2 bg-medium px-1.5 text-ink">{badge[key]}</span>}
            </a>
          ))}
        </nav>
      </header>
      <main className="flex-1">
        {view === "demander" && <Ask me={me} />}
        {view === "signalements" && <Reports me={me} onCount={setCount} />}
        {view === "incidents" && <Incidents me={me} />}
        {view === "reglages" && <Settings me={me} refresh={refresh} />}
      </main>
    </div>
  );
}

createRoot(document.getElementById("root")).render(<StrictMode><App /></StrictMode>);
