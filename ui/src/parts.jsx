import { useState } from "react";

export const LEVELS = ["low", "medium", "high", "critical"];
const FILL = { low: "var(--color-low)", medium: "var(--color-medium)", high: "var(--color-high)", critical: "var(--color-critical)" };
const BADGE = { low: "bg-low text-white", medium: "bg-medium text-ink", high: "bg-high text-ink", critical: "bg-critical text-white" };

function wedge(index) {
  const point = (turn, radius) => {
    const angle = Math.PI * (1 - turn);
    return `${60 + radius * Math.cos(angle)} ${60 - radius * Math.sin(angle)}`;
  };
  const [from, to] = [index / 4 + 0.006, (index + 1) / 4 - 0.006];
  return `M${point(from, 56)}A56 56 0 0 1 ${point(to, 56)}L${point(to, 27)}A27 27 0 0 0 ${point(from, 27)}Z`;
}

/** Cadran de gravité, sur le modèle des panneaux de risque d’incendie. */
export function Dial({ level, label }) {
  const index = LEVELS.indexOf(level);
  return (
    <svg viewBox="0 0 120 68" className="w-40 shrink-0" role="img" aria-label={`Gravité proposée : ${label}`}>
      {LEVELS.map((name, i) => (
        <path key={name} d={wedge(i)} fill={FILL[name]} stroke={i === index ? "var(--color-ink)" : "none"} strokeWidth="2.5" />
      ))}
      <g className="needle" style={{ transform: `rotate(${-90 + (index + 0.5) * 45}deg)` }}>
        <path d="M57.5 60 60 18l2.5 42z" fill="var(--color-ink)" />
      </g>
      <circle cx="60" cy="60" r="6" fill="var(--color-ink)" />
    </svg>
  );
}

export const Badge = ({ level, children }) => (
  <span className={`inline-block w-20 shrink-0 rounded-sm px-2 py-0.5 text-center text-sm font-semibold ${BADGE[level]}`}>{children}</span>
);

export const Notice = ({ error, children }) =>
  children ? (
    <p role={error ? "alert" : "status"} className={`border-l-8 px-4 py-2 ${error ? "border-critical bg-white" : "border-act bg-sky"}`}>{children}</p>
  ) : null;

export function Working({ children }) {
  return (
    <p role="status" className="flex items-center gap-3 font-semibold">
      <span className="working flex items-end gap-1" aria-hidden="true">
        {[0, 1, 2].map((i) => <span key={i} className="block h-2 w-1.5 bg-act" />)}
      </span>
      {children}
    </p>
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

export const Page = ({ title, children, action }) => (
  <section className="mx-auto w-full max-w-5xl px-4 py-6 sm:px-8">
    <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
      <h1 className="text-2xl">{title}</h1>
      {action}
    </div>
    {children}
  </section>
);
