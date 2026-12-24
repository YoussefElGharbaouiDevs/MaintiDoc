import { useEffect, useState } from "react";
import { call } from "./api.js";
import mark from "./assets/icon.svg";
import { Notice, useAction } from "./parts.jsx";

const Flag = ({ n, children }) => <mark className="relative rounded bg-medium px-1 text-[#14161a]">{children}<sup className="ml-1 font-bold">{n}</sup></mark>;

/** Le produit en une image : un e-mail piégé, annoté. Exemple fictif. */
function Example() {
  return (
    <figure className="w-full max-w-lg">
      <div className="-rotate-2 rounded-box bg-white p-6 text-[#14161a] shadow-2xl shadow-black/30 sm:p-7">
        <p className="text-sm text-[#555b66]">De : Service RH &lt;rh@<Flag n="1">paie-verif.test</Flag>&gt;</p>
        <p className="mt-1 text-xl font-bold"><Flag n="2">URGENT</Flag> salaire suspendu</p>
        <p className="mt-4">Bonjour, votre salaire est suspendu. <Flag n="3">Confirmez vos identifiants</Flag> avant 18 h pour débloquer le versement.</p>
        <span className="mt-5 inline-block rounded-md bg-[#dcdfe4] px-4 py-2 font-semibold">Me connecter</span>
      </div>
      <figcaption className="relative mt-5 ml-6 rounded-box bg-critical p-5 text-white shadow-xl shadow-black/20 sm:ml-14">
        <p className="text-lg font-bold">Ne cliquez pas, signalez-le.</p>
        <ol className="mt-1.5 list-decimal pl-5"><li>Domaine inconnu de l’entreprise</li><li>Pression pour agir vite</li><li>Demande de mot de passe</li></ol>
      </figcaption>
      <p className="mt-3 ml-6 text-sm sm:ml-14">Exemple fictif</p>
    </figure>
  );
}

export default function Entry({ onEnter }) {
  const [creating, setCreating] = useState(false);
  const [setup, setSetup] = useState(null);
  const [sent, setSent] = useState(false);
  const [run, { busy, error }] = useAction();

  useEffect(() => {
    call("setup").then((data) => {
      setSetup(data);
      setCreating(data.first_account_is_admin);
    }).catch(() => setSetup(null));
  }, []);

  const submit = (event) => {
    event.preventDefault();
    const values = Object.fromEntries(new FormData(event.currentTarget));
    run(async () => {
      if (creating && values.password !== values.again) throw new Error("Les deux mots de passe sont différents.");
      const result = await call(creating ? "signup" : "login", { method: "POST", json: { login: values.login, password: values.password } });
      if (creating && !result.ready) {
        setSent(true);
        setCreating(false);
      } else onEnter();
    });
  };

  return (
    <main className="grid min-h-dvh lg:grid-cols-[1.15fr_1fr]">
      <div className="flex flex-col gap-10 overflow-hidden bg-field px-6 py-8 text-white sm:px-12 lg:justify-between lg:py-12">
        <p className="flex items-center gap-3 text-xl font-bold"><img src={mark} alt="" className="size-9 rounded-[10px] ring-2 ring-white/40" />CyberSecAssist</p>
        <h1 className="max-w-xl text-4xl sm:text-5xl">Un doute sur un message ? Demandez avant de cliquer.</h1>
        <div className="hidden lg:block"><Example /></div>
      </div>
      <form onSubmit={submit} className="mx-auto flex w-full max-w-md flex-col justify-center gap-5 px-6 py-12">
        <div><h2 className="text-3xl">{creating ? "Créer un compte" : "Se connecter"}</h2><p className="mt-1 text-soft">{creating ? "Un identifiant et un mot de passe suffisent." : "Retrouvez vos demandes et vos signalements."}</p></div>
        {sent && <Notice>Demande envoyée. Vous pourrez vous connecter quand l’administrateur l’aura acceptée.</Notice>}
        {creating && setup?.first_account_is_admin && <Notice>Ce premier compte sera administrateur et analyste.</Notice>}
        {setup && setup.stage !== "configured" && !setup.first_account_is_admin && <Notice>Aucun administrateur n’existe encore. Créez-le sur le serveur avec la commande indiquée dans le README.</Notice>}
        <label className="font-semibold">Identifiant<input name="login" className="field mt-1.5 font-normal" autoComplete="username" required maxLength={64} pattern="[A-Za-z0-9][A-Za-z0-9_.\-]*" title="Lettres, chiffres, point, tiret" /></label>
        <label className="font-semibold">Mot de passe<input name="password" type="password" className="field mt-1.5 font-normal" autoComplete={creating ? "new-password" : "current-password"} required minLength={creating ? 12 : 1} maxLength={256} />{creating && <span className="mt-1 block text-sm font-normal text-soft">12 caractères au minimum</span>}</label>
        {creating && <label className="font-semibold">Répéter le mot de passe<input name="again" type="password" className="field mt-1.5 font-normal" autoComplete="new-password" required /></label>}
        <Notice error>{error}</Notice>
        <button className="main-button" disabled={busy}>{creating ? "Créer mon compte" : "Se connecter"}</button>
        <button type="button" className="text-link w-fit" onClick={() => setCreating(!creating)}>{creating ? "J’ai déjà un compte" : "Demander un compte"}</button>
      </form>
    </main>
  );
}
