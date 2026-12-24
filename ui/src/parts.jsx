import { Component, useEffect, useRef, useState } from "react";
import Icon from "./icons.jsx";

export const LEVELS = ["low", "medium", "high", "critical"];
const DOT = { low: "bg-low", medium: "bg-medium", high: "bg-high", critical: "bg-critical" };
/** Couleurs fixes dans les deux thèmes : le texte noir ou blanc est choisi pour rester lisible sur chacune. */
export const FILL = { low: "bg-low text-white", medium: "bg-medium text-[#14161a]", high: "bg-high text-[#14161a]", critical: "bg-critical text-white" };

export const Dot = ({ level }) => <span aria-hidden="true" className={`block size-2.5 shrink-0 rounded-full ${DOT[level] ?? "bg-line"}`} />;

export const Badge = ({ level, children }) => (
  <span className={`inline-flex shrink-0 rounded-md px-2 py-0.5 text-sm font-semibold ${FILL[level]}`}>{children}</span>
);

export const Notice = ({ error, children }) =>
  children ? (
    <div role={error ? "alert" : "status"} className={`flex gap-3 rounded-lg px-4 py-3 ${error ? "bg-critical text-white" : "bg-tint"}`}>
      <Icon name={error ? "warn" : "check"} className="mt-0.5" /><div className="min-w-0 [overflow-wrap:anywhere]">{children}</div>
    </div>
  ) : null;

export const Fold = ({ label, children, className = "" }) => (
  <details className={`fold ${className}`}><summary><Icon name="chevron" size={16} />{label}</summary><div className="mt-2">{children}</div></details>
);

export const Empty = ({ title, children }) => (
  <div className="rounded-box bg-sunk px-6 py-12 text-center"><p className="text-lg font-semibold">{title}</p><p className="mx-auto mt-1 max-w-md text-soft">{children}</p></div>
);

export const Page = ({ title, lead, children, action }) => (
  <section className="mx-auto w-full max-w-6xl px-4 py-6 sm:px-8 sm:py-10">
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div><h1 className="text-3xl">{title}</h1>{lead && <p className="mt-1 text-soft">{lead}</p>}</div>
      {action}
    </div>
    {children}
  </section>
);

/** Une page qui échoue affiche un message, jamais un écran vide. Cas courant : interface mise à jour, serveur pas encore redémarré. */
export class Guard extends Component {
  state = { failed: false };
  static getDerivedStateFromError() { return { failed: true }; }
  render() {
    return this.state.failed ? (
      <div className="mx-auto max-w-3xl space-y-4 p-4 sm:p-8">
        <Notice error>Cette page n’a pas pu s’afficher. Si l’application vient d’être mise à jour, arrêtez le serveur, relancez-le, puis rechargez la page.</Notice>
        <button className="plain-button" onClick={() => location.reload()}>Recharger la page</button>
      </div>
    ) : this.props.children;
  }
}

/** Liste à gauche, détail à droite ; sur téléphone, le détail remplace la liste. */
export function Split({ list, detail, onBack }) {
  return (
    <div className="grid items-start gap-6 lg:grid-cols-[minmax(0,22rem)_minmax(0,1fr)]">
      <div className={detail ? "hidden lg:block" : ""}>{list}</div>
      <div className={detail ? "" : "hidden lg:block"}>
        {detail ? <><button className="quiet-button -ml-3 mb-2 lg:hidden" onClick={onBack}><Icon name="back" />Retour à la liste</button>{detail}</>
          : <Empty title="Rien de sélectionné">Choisissez un élément de la liste pour en voir le détail.</Empty>}
      </div>
    </div>
  );
}

export const Row = ({ active, onClick, level, title, children }) => (
  <button onClick={onClick} aria-current={active ? "true" : undefined}
    className={`flex w-full items-start gap-3 rounded-lg px-3 py-3 text-left transition-colors ${active ? "bg-tint" : "hover:bg-sunk"}`}>
    <span className="mt-1.5"><Dot level={level} /></span>
    <span className="min-w-0 flex-1"><span className="line-clamp-2 font-semibold [overflow-wrap:anywhere]">{title}</span><span className="mt-0.5 block text-sm text-soft">{children}</span></span>
  </button>
);

/** Choix unique affiché en entier, plus rapide qu’une liste déroulante. */
export const Choices = ({ label, value, options, onChange }) => (
  <div role="group" aria-label={label} className="inline-flex max-w-full flex-wrap gap-1 rounded-lg bg-sunk p-1">
    {options.map(([key, text]) => (
      <button key={key} type="button" aria-pressed={value === key} onClick={() => onChange(key)}
        className={`min-h-9 rounded-md px-3 text-sm font-semibold ${value === key ? "bg-picked text-ink shadow-sm" : "text-soft hover:text-ink"}`}>{text}</button>
    ))}
  </div>
);

export function Confirm({ title, children, action, onConfirm, onClose }) {
  const box = useRef(null);
  useEffect(() => { box.current.showModal(); }, []);
  return (
    <dialog ref={box} onClose={onClose} aria-labelledby="confirm-title" className="m-auto w-[min(28rem,calc(100vw-2rem))] rounded-box bg-panel p-6 text-ink">
      <h2 id="confirm-title" className="text-xl">{title}</h2>
      <p className="mt-2 text-soft">{children}</p>
      <div className="mt-6 flex flex-wrap justify-end gap-3">
        <button className="plain-button" onClick={() => box.current.close()}>Annuler</button>
        <button className="inline-flex min-h-11 items-center rounded-lg bg-critical px-4 font-semibold text-white hover:brightness-90" onClick={() => { box.current.close(); onConfirm(); }}>{action}</button>
      </div>
    </dialog>
  );
}

/** Lance une action, bloque le bouton pendant l’attente et affiche l’erreur éventuelle. */
export function useAction() {
  const [state, setState] = useState({ busy: false, error: "" });
  const run = async (action) => {
    setState({ busy: true, error: "" });
    try {
      const value = await action();
      setState({ busy: false, error: "" });
      return value;
    } catch (error) {
      setState({ busy: false, error: error.message });
      return undefined;
    }
  };
  return [run, state];
}
