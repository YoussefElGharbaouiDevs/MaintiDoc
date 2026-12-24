import { useEffect, useRef, useState } from "react";
import { call } from "./api.js";
import Dictate from "./Dictate.jsx";
import Icon from "./icons.jsx";
import { Fold, Notice, useAction } from "./parts.jsx";
import { canRecord, markSpoken } from "./voice.js";

const TRAP = `De : Service RH <rh@paie-verif.test>
Objet : URGENT salaire suspendu

Votre salaire est suspendu. Confirmez vos identifiants avant 18 h :
https://paie-verif.test/connexion`;
const EXAMPLES = [
  ["mail", "Un message suspect", "Essayer avec un faux e-mail des RH", TRAP],
  ["key", "Un mot de passe donné", "J’ai cliqué sur un lien et saisi mon mot de passe, que faire ?", "J’ai cliqué sur un lien dans un e-mail suspect et saisi mon mot de passe, que faire ?"],
  ["lock", "Des fichiers bloqués", "Mes fichiers sont chiffrés et on me demande une rançon", "Mes fichiers sont chiffrés et on me demande de payer une rançon, que faire ?"],
  ["bug", "Une faille à vérifier", "La faille CVE-2024-3400 est-elle exploitée ?", "La faille CVE-2024-3400 est-elle exploitée en ce moment ?"],
];

function Attached({ kind, file, onRemove }) {
  const [preview, setPreview] = useState(null);
  useEffect(() => {
    if (kind !== "image") return undefined;
    const url = URL.createObjectURL(file);
    setPreview(url);
    return () => URL.revokeObjectURL(url);
  }, [kind, file]);
  return (
    <span className="flex max-w-full items-center gap-3 rounded-lg border border-line bg-sunk py-1.5 pr-1 pl-2">
      {preview ? <img src={preview} alt="" className="size-10 rounded object-cover" /> : <Icon name={kind === "image" ? "image" : "mail"} />}
      <span className="max-w-48 truncate text-sm font-semibold">{file.name}</span>
      <button type="button" className="quiet-button px-2" aria-label={`Retirer ${file.name}`} onClick={onRemove}><Icon name="close" size={16} /></button>
    </span>
  );
}

function Pick({ icon, accept, label, onFile }) {
  const input = useRef(null);
  return (
    <>
      <button type="button" className="quiet-button" onClick={() => input.current.click()}><Icon name={icon} />{label}</button>
      <input ref={input} type="file" accept={accept} hidden aria-label={label} onChange={(e) => { onFile(e.target.files[0] ?? null); e.target.value = ""; }} />
    </>
  );
}

export default function Ask({ me, onSent }) {
  const [text, setText] = useState("");
  const [files, setFiles] = useState({ email: null, image: null });
  const [over, setOver] = useState(false);
  const [run, { busy, error }] = useAction();
  const [talking, setTalking] = useState(false);
  const [deaf, setDeaf] = useState("");
  const [spoken, setSpoken] = useState(false);
  const area = useRef(null);
  const setFile = (kind, file) => setFiles((now) => ({ ...now, [kind]: file }));
  const take = (list) => { for (const file of list) setFile(file.name.toLowerCase().endsWith(".eml") ? "email" : "image", file); };
  const ready = text.trim() || files.email || files.image;

  const send = (event) => {
    event?.preventDefault();
    if (busy || talking || !ready) return;
    run(async () => {
      const form = new FormData();
      form.append("question", text);
      if (files.email) form.append("email", files.email);
      if (files.image) form.append("image", files.image);
      const { id } = await call("messages", { method: "POST", form });
      if (spoken && text.trim()) markSpoken(id);
      await onSent(id);
    });
  };
  return (
    <div className="mx-auto flex min-h-full w-full max-w-3xl flex-col justify-center px-4 py-10 sm:px-8">
      <h1 className="text-4xl sm:text-5xl">Que se passe-t-il ?</h1>
      <p className="mt-3 text-lg text-soft">Collez un message suspect, ajoutez une capture ou décrivez le problème. Vous saurez quoi faire, sources à l’appui.</p>
      <form onSubmit={send} onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)}
        onDrop={(e) => { e.preventDefault(); setOver(false); take(e.dataTransfer.files); }}
        className={`mt-7 rounded-2xl border-2 bg-panel shadow-lg shadow-black/5 focus-within:border-act ${over ? "border-act bg-tint" : "border-line"}`}>
        <label className="sr-only" htmlFor="question">Votre question</label>
        <textarea ref={area} id="question" rows={4} value={text} maxLength={20000} onChange={(e) => setText(e.target.value)}
          onPaste={(e) => { if (e.clipboardData.files.length) { e.preventDefault(); take(e.clipboardData.files); } }}
          onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing && !text.includes("\n")) { e.preventDefault(); send(); } else if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) send(); }}
          className="block max-h-[50dvh] w-full resize-none bg-transparent px-5 pt-4 pb-2 text-lg outline-none [field-sizing:content]" placeholder="J’ai reçu un e-mail étrange qui me demande…" />
        {(files.email || files.image) && (
          <div className="flex flex-wrap gap-2 px-4 pb-2">
            {Object.entries(files).map(([kind, file]) => file && <Attached key={kind} kind={kind} file={file} onRemove={() => setFile(kind, null)} />)}
          </div>
        )}
        <div className="flex flex-wrap items-center gap-1 p-2">
          {canRecord() && <Dictate disabled={busy} onActive={setTalking} onError={setDeaf} onText={(heard) => { setText((now) => (now.trim() ? `${now.trimEnd()} ${heard}` : heard)); setSpoken(true); area.current.focus(); }} />}
          {!talking && (
            <>
              <Pick icon="image" accept="image/png,image/jpeg,image/webp" label="Capture" onFile={(f) => setFile("image", f)} />
              <Pick icon="mail" accept=".eml" label="E-mail (.eml)" onFile={(f) => setFile("email", f)} />
              <button className="main-button ml-auto" disabled={busy || !ready}>{busy ? "Envoi…" : "Analyser"}<Icon name="send" /></button>
            </>
          )}
        </div>
      </form>
      {spoken && !talking && text.trim() && <p className="mt-3 font-semibold">Relisez le texte reconnu, corrigez-le si besoin, puis lancez l’analyse.</p>}
      {(error || deaf) && <div className="mt-3"><Notice error>{error || deaf}</Notice></div>}
      <div className="mt-3 text-sm text-soft">
        <p>Traité par {me.destinations}, service externe. N’envoyez aucune donnée confidentielle : les noms et le contenu des captures ne sont pas masqués. {me.data_warning}</p>
        <Fold label="Ce que deviennent vos données" className="mt-1">Mots de passe, numéros et adresses reconnus dans le texte sont masqués avant l’envoi. Une question dictée part telle quelle pour être transcrite : rien n’y est masqué, alors ne prononcez aucun mot de passe. L’application ne garde que le texte. Les réponses sont lues par une voix de cet appareil. Les liens et pièces jointes ne sont jamais ouverts. Vos demandes sont supprimées après 30 jours.</Fold>
      </div>
      <h2 className="mt-9 text-base text-soft">Ou partez d’une situation</h2>
      <ul className="mt-3 grid gap-3 sm:grid-cols-2">{EXAMPLES.map(([icon, title, hint, value]) => (
        <li key={title}>
          <button className="box flex h-full w-full items-start gap-4 p-4 text-left transition-colors hover:border-act" onClick={() => { setText(value); area.current.focus(); }}>
            <span className="grid size-10 shrink-0 place-items-center rounded-lg bg-tint text-act"><Icon name={icon} /></span>
            <span><span className="block font-semibold">{title}</span><span className="text-sm text-soft">{hint}</span></span>
          </button>
        </li>))}</ul>
    </div>
  );
}
