/** Question dictée et réponse lue. L’enregistrement part au serveur pour être transcrit ; la lecture reste sur cet appareil. */
const RATE = 16000;
export const MAX_SECONDS = 120;
export const canRecord = () => Boolean(navigator.mediaDevices?.getUserMedia && window.MediaRecorder && window.OfflineAudioContext);

const REFUSED = { NotAllowedError: "Micro refusé. Autorisez-le depuis la barre d’adresse, puis réessayez.", NotFoundError: "Aucun micro détecté.", NotReadableError: "Le micro est utilisé par une autre application." };

/** WAV mono 16 kHz : lu par les deux services, quel que soit le format du navigateur. */
async function toWav(blob) {
  const reader = new AudioContext();
  let sound;
  try { sound = await reader.decodeAudioData(await blob.arrayBuffer()); } catch { throw new Error("Enregistrement trop court ou illisible. Réessayez."); } finally { reader.close(); }
  const offline = new OfflineAudioContext(1, Math.max(1, Math.min(Math.ceil(sound.duration * RATE), MAX_SECONDS * RATE)), RATE);
  const source = offline.createBufferSource();
  source.buffer = sound;
  source.connect(offline.destination);
  source.start();
  const samples = (await offline.startRendering()).getChannelData(0);
  const view = new DataView(new ArrayBuffer(44 + samples.length * 2));
  const word = (at, text) => [...text].forEach((c, i) => view.setUint8(at + i, c.charCodeAt(0)));
  word(0, "RIFF"); view.setUint32(4, 36 + samples.length * 2, true); word(8, "WAVEfmt ");
  view.setUint32(16, 16, true); view.setUint16(20, 1, true); view.setUint16(22, 1, true);
  view.setUint32(24, RATE, true); view.setUint32(28, RATE * 2, true); view.setUint16(32, 2, true); view.setUint16(34, 16, true);
  word(36, "data"); view.setUint32(40, samples.length * 2, true);
  samples.forEach((s, i) => view.setInt16(44 + i * 2, Math.max(-1, Math.min(1, s)) * 32767, true));
  return new Blob([view], { type: "audio/wav" });
}

/** Ouvre le micro. stop() rend le WAV, cancel() jette tout, level() donne le volume de 0 à 1. */
export async function record() {
  let stream;
  try { stream = await navigator.mediaDevices.getUserMedia({ audio: true }); } catch (e) { throw new Error(REFUSED[e.name] ?? "Le micro ne répond pas."); }
  const context = new AudioContext();
  const meter = context.createAnalyser();
  context.createMediaStreamSource(stream).connect(meter);
  const wave = new Float32Array(meter.fftSize);
  const recorder = new MediaRecorder(stream);
  const parts = [];
  recorder.ondataavailable = (e) => parts.push(e.data);
  const ended = new Promise((resolve) => { recorder.onstop = resolve; });
  recorder.start();
  const close = async () => {
    if (recorder.state !== "inactive") recorder.stop();
    await ended;
    stream.getTracks().forEach((t) => t.stop());
    if (context.state !== "closed") await context.close();
  };
  return {
    level: () => { meter.getFloatTimeDomainData(wave); return Math.min(1, wave.reduce((max, v) => Math.max(max, Math.abs(v)), 0) * 1.6); },
    stop: async () => { await close(); return toWav(new Blob(parts, { type: recorder.mimeType })); },
    cancel: close,
  };
}

/* ------------------------------------------------------------ lecture */

const READING = "reading";
/** never, voice (après une question dictée) ou always. */
export const reading = () => { try { return localStorage.getItem(READING) ?? "voice"; } catch { return "voice"; } };
export const setReading = (value) => { try { localStorage.setItem(READING, value); } catch { /* Le choix vaut pour cette page. */ } };

export const markSpoken = (id) => { try { sessionStorage.setItem(`voice:${id}`, "1"); } catch { /* Pas de lecture automatique. */ } };
export const wasSpoken = (id) => { try { return sessionStorage.getItem(`voice:${id}`) === "1"; } catch { return false; } };

const EN = /\b(the|is|are|your|you|it|this|that|do|not|and|of|to|in|on|a|an|for|with|any)\b/gi;
const FR = /\b(le|la|les|un|une|des|du|de|est|sont|votre|vos|vous|ce|cette|que|ne|pas|et|en|dans|sur|pour|avec)\b/gi;
export function language(text) {
  if ((text.match(/[\u0600-\u06ff]/g) ?? []).length > text.length / 4) return "ar";
  return (text.match(EN) ?? []).length > (text.match(FR) ?? []).length ? "en" : "fr";
}

/** La liste des voix arrive parfois après le chargement de la page. */
function voices() {
  const now = speechSynthesis.getVoices();
  if (now.length) return Promise.resolve(now);
  return new Promise((resolve) => {
    const done = () => { clearTimeout(timer); speechSynthesis.removeEventListener("voiceschanged", done); resolve(speechSynthesis.getVoices()); };
    const timer = setTimeout(done, 1500);
    speechSynthesis.addEventListener("voiceschanged", done);
  });
}

export function script(result) {
  const { severity, answer, uncertainties } = result;
  const english = language(answer) === "en";
  const lines = answer.split(/\n+/).map((l) => l.replace(/^\s*[-•]\s*/, "").replace(/^\s*(\d+)[.)]\s*/, "$1 : ")).filter((l) => l.trim());
  return [severity && !english && `${result.category_label}. Gravité ${severity.label.toLowerCase()}, à confirmer par un analyste.`, ...lines,
    uncertainties.length > 0 && `${english ? "Still to be checked" : "Ce qui reste à vérifier"} : ${uncertainties.join(" ")}`]
    .filter(Boolean).map((l) => l.replace(/https?:\/\/([^\s/?#]+)\S*/gi, "$1").replace(/[*_`#]/g, ""));
}

let turn = 0;
export function stopReading() { turn += 1; window.speechSynthesis?.cancel(); }

/** Une phrase à la fois : certains navigateurs coupent les textes longs. Se termine à la fin ou à l’arrêt. */
export async function read(lines) {
  if (!window.speechSynthesis) throw new Error("Ce navigateur ne sait pas lire à voix haute.");
  stopReading();
  const mine = turn;
  const wanted = language(lines.join(" "));
  // Voix installées seulement : une voix en ligne enverrait la réponse à un autre service.
  const voice = (await voices()).find((v) => v.localService && v.lang.toLowerCase().startsWith(wanted));
  if (!voice) throw new Error("Aucune voix installée sur cet appareil pour la langue de cette réponse.");
  const sentences = lines.flatMap((l) => l.split(/(?<=[.!?])\s+/)).filter(Boolean);
  for (const sentence of sentences) {
    if (mine !== turn) return;
    await new Promise((resolve, reject) => {
      const speech = new SpeechSynthesisUtterance(sentence);
      speech.voice = voice; speech.lang = voice.lang;
      let heard = false;
      speech.onstart = () => { heard = true; };
      // Certains navigateurs annoncent la fin sans avoir parlé : le dire plutôt que de rester muet.
      speech.onend = () => (heard || mine !== turn ? resolve() : reject(new Error("Ce navigateur n’a pas pu lire la réponse. Essayez avec Chrome ou Edge.")));
      speech.onerror = (e) => (["canceled", "interrupted"].includes(e.error) ? resolve()
        : reject(new Error(e.error === "not-allowed" ? "Cliquez sur Écouter pour lancer la lecture." : "La lecture à voix haute a échoué.")));
      speechSynthesis.speak(speech);
    });
  }
}
