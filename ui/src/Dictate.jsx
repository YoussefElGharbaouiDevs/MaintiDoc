import { useEffect, useRef, useState } from "react";
import { call } from "./api.js";
import Icon from "./icons.jsx";
import { MAX_SECONDS, record } from "./voice.js";

const clock = (s) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;

/** Le texte reconnu est rendu à la personne : elle le relit avant l’envoi. */
export default function Dictate({ disabled, onText, onError, onActive }) {
  const [phase, setPhase] = useState("idle");
  const [seconds, setSeconds] = useState(0);
  const session = useRef(null), bar = useRef(null), gone = useRef(false), finish = useRef(null), begin = useRef(null);
  useEffect(() => { gone.current = false; return () => { gone.current = true; session.current?.cancel(); session.current = null; }; }, []);
  const move = (next) => { setPhase(next); onActive(next !== "idle"); };

  const start = async () => {
    onError(""); move("opening");
    try {
      const opened = await record();
      if (gone.current) { opened.cancel(); return; }
      session.current = opened; setSeconds(0); move("recording");
    } catch (e) { onError(e.message); move("idle"); }
  };
  const cancel = () => { session.current?.cancel(); session.current = null; move("idle"); };
  const stop = async () => {
    const current = session.current;
    if (!current) return;
    session.current = null; move("sending");
    try {
      const form = new FormData();
      form.append("audio", await current.stop(), "question.wav");
      const { text } = await call("transcriptions", { method: "POST", form });
      if (!gone.current) onText(text);
    } catch (e) { if (!gone.current) onError(e.message); }
    if (!gone.current) { move("idle"); setTimeout(() => { if (document.activeElement === document.body) begin.current?.focus(); }); }
  };
  finish.current = stop;
  useEffect(() => {
    if (phase !== "recording") return undefined;
    const from = Date.now();
    const timer = setInterval(() => {
      const passed = Math.floor((Date.now() - from) / 1000);
      setSeconds(passed);
      if (bar.current && session.current) bar.current.style.transform = `scaleX(${session.current.level()})`;
      if (passed >= MAX_SECONDS) finish.current();
    }, 100);
    return () => clearInterval(timer);
  }, [phase]);

  if (phase === "recording") return (
    <div className="flex w-full flex-wrap items-center gap-3 px-2">
      <span aria-hidden="true" className="size-3 rounded-full bg-critical" />
      <span role="status" className="font-semibold">Parlez, je vous écoute</span>
      <span className="text-soft">{clock(seconds)} / {clock(MAX_SECONDS)}</span>
      <span aria-hidden="true" className="h-2 min-w-16 flex-1 overflow-hidden rounded-full bg-line"><span ref={bar} style={{ transform: "scaleX(0)" }} className="block h-full origin-left bg-act transition-transform duration-100" /></span>
      <button type="button" className="quiet-button" onClick={cancel}>Annuler</button>
      <button type="button" autoFocus className="main-button" onClick={stop}><Icon name="check" />Terminer</button>
    </div>
  );
  if (phase === "sending") return <p role="status" className="flex min-h-11 w-full items-center gap-3 px-3 font-semibold"><span aria-hidden="true" className="turning size-5 rounded-full border-[3px] border-act border-t-transparent" />Transcription en cours</p>;
  return <button ref={begin} type="button" className="quiet-button" disabled={disabled || phase === "opening"} onClick={start}><Icon name="mic" />Dicter</button>;
}
