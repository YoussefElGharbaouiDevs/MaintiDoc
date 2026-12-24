import { useEffect, useState } from "react";
import { call } from "./api.js";
import { Dial, Notice, useAction } from "./parts.jsx";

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
    <main className="grid min-h-dvh lg:grid-cols-[1.1fr_1fr]">
      <div className="flex flex-col justify-between gap-10 bg-ink px-6 py-8 text-white sm:px-12 lg:py-14">
        <p className="text-lg font-bold">CyberSecAssist</p>
        <div className="max-w-xl">
          <h1 className="text-3xl sm:text-5xl">Un message louche, un poste bizarre ? Demandez avant de cliquer.</h1>
          <p className="mt-5 max-w-md text-lg">Collez l’e-mail, joignez la capture ou posez la question. Vous recevez les bons gestes, avec leurs sources, et l’équipe sécurité garde la décision.</p>
        </div>
        <div className="hidden w-fit rounded-t-full bg-white px-6 pt-6 lg:block"><Dial level="medium" label="exemple" /></div>
      </div>
      <form onSubmit={submit} className="mx-auto flex w-full max-w-md flex-col justify-center gap-4 px-6 py-10">
        <h2 className="text-2xl">{creating ? "Créer un compte" : "Se connecter"}</h2>
        {sent && <Notice>Demande envoyée. Vous pourrez vous connecter quand l’administrateur l’aura acceptée.</Notice>}
        {creating && setup?.first_account_is_admin && <Notice>Ce premier compte sera administrateur et analyste.</Notice>}
        {setup && setup.stage !== "configured" && !setup.first_account_is_admin && <Notice>Aucun administrateur n’existe encore. Créez-le sur le serveur avec la commande indiquée dans le README.</Notice>}
        <label>Identifiant<input name="login" className="field mt-1" autoComplete="username" required maxLength={64} pattern="[A-Za-z0-9][A-Za-z0-9_.\-]*" title="Lettres, chiffres, point, tiret" /></label>
        <label>Mot de passe<input name="password" type="password" className="field mt-1" autoComplete={creating ? "new-password" : "current-password"} required minLength={creating ? 12 : 1} maxLength={256} /></label>
        {creating && <label>Répéter le mot de passe<input name="again" type="password" className="field mt-1" autoComplete="new-password" required /></label>}
        {creating && <p>12 caractères au minimum.</p>}
        <Notice error>{error}</Notice>
        <button className="main-button" disabled={busy}>{creating ? "Créer mon compte" : "Se connecter"}</button>
        <button type="button" className="text-button w-fit" onClick={() => setCreating(!creating)}>{creating ? "J’ai déjà un compte" : "Demander un compte"}</button>
      </form>
    </main>
  );
}
