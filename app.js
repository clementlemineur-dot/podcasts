"use strict";
{
/* =========================================================== réglages */
const CLIENT_ID = (window.PODCAST_CONFIG || {}).clientId || "";
const AUTH = "https://login.microsoftonline.com/consumers/oauth2/v2.0";
const GRAPH = "https://graph.microsoft.com/v1.0";
const SCOPES = "openid profile offline_access User.Read Files.Read";
const REDIRECT = new URL("./", location.href).href;
const AUDIO_EXT = /\.(m4a|mp3|aac|mp4|wav)$/i;
const SPEEDS = [0.75, 0.85, 1, 1.1, 1.25, 1.5];
const URL_TTL = 45 * 60e3;          // les liens de téléchargement OneDrive vivent environ 1 h

const $ = s => document.querySelector(s);
const audio = $("#audio");
const standalone = navigator.standalone === true || matchMedia("(display-mode: standalone)").matches;

/* =========================================================== stockage local */
const store = {
  get(k, d = null) { try { const v = localStorage.getItem("pod." + k); return v == null ? d : JSON.parse(v); } catch { return d; } },
  set(k, v) { try { localStorage.setItem("pod." + k, JSON.stringify(v)); } catch { /* plein */ } },
  del(k) { localStorage.removeItem("pod." + k); }
};

/* =========================================================== état */
let folder = store.get("folder");
let episodes = [], listT = 0, cur = null, srcUrlT = 0;
let wantPlay = false, pendingSeek = null, lastT = 0, recovering = false, dragging = false, lastSave = 0;
let speed = store.get("speed", 1);
let positions = store.get("pos", {});
let navStack = [], navDirs = [];
let subsOpen = false, subsFor = "", lineEls = [], curLine = -1, userScroll = false, userTm = 0;

/* =========================================================== utilitaires */
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmt = s => { s = Math.max(0, Math.floor(s || 0)); const h = Math.floor(s / 3600), m = Math.floor(s % 3600 / 60), r = String(s % 60).padStart(2, "0"); return h ? `${h}:${String(m).padStart(2, "0")}:${r}` : `${m}:${r}`; };
const minutes = s => s >= 3600 ? `${Math.floor(s / 3600)} h ${String(Math.floor(s % 3600 / 60)).padStart(2, "0")}` : `${Math.max(1, Math.round(s / 60))} min`;
const niceTitle = b => b.replace(/_+/g, " ").replace(/\s+/g, " ").trim();
const fmtSpeed = v => String(v).replace(".", ",") + "×";
const dur = () => (isFinite(audio.duration) && audio.duration > 0) ? audio.duration : (cur?.dur || 0);
function hashStr(s) { let h = 2166136261; for (const c of s) { h ^= c.codePointAt(0); h = Math.imul(h, 16777619) >>> 0; } return h; }
const initials = t => t.split(/\s+/).filter(w => /^[\p{L}\p{N}]/u.test(w)).slice(0, 2).map(w => w[0].toUpperCase()).join("") || "♪";
function toast(msg, ms = 4500) { const t = $("#toast"); t.textContent = msg; t.hidden = false; clearTimeout(toast.tm); toast.tm = setTimeout(() => { t.hidden = true; }, ms); }
function accueilMsg(m) { const p = $("#accueil-msg"); p.textContent = m; p.hidden = !m; }

/* =========================================================== connexion Microsoft (OAuth 2 + PKCE, sans bibliothèque) */
const b64url = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const randomStr = n => b64url(crypto.getRandomValues(new Uint8Array(n)));

async function login(prompt) {
  const verifier = randomStr(48), state = randomStr(16);
  const challenge = b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  store.set("pkce", { verifier, state });
  const p = new URLSearchParams({ client_id: CLIENT_ID, response_type: "code", redirect_uri: REDIRECT, response_mode: "query",
    scope: SCOPES, code_challenge: challenge, code_challenge_method: "S256", state });
  if (prompt) p.set("prompt", prompt);
  const hint = store.get("hint");
  if (hint && prompt !== "select_account") p.set("login_hint", hint);
  location.assign(`${AUTH}/authorize?${p}`);
}

async function tokenRequest(params) {
  const r = await fetch(`${AUTH}/token`, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: CLIENT_ID, scope: SCOPES, ...params }) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) { const e = new Error(j.error_description?.split("\r\n")[0] || j.error || `jeton ${r.status}`); e.code = j.error; throw e; }
  return j;
}

function saveTokens(j, fresh) {
  const now = Date.now(), t = store.get("tok") || {};
  t.access = j.access_token; t.exp = now + (j.expires_in - 120) * 1000;
  if (j.refresh_token) t.refresh = j.refresh_token;
  if (fresh) t.rexp = now + 23.5 * 3600e3;        // jeton de renouvellement d'une app web : 24 h
  if (j.id_token) {
    try { const c = JSON.parse(atob(j.id_token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/"))); if (c.preferred_username || c.email) store.set("hint", c.preferred_username || c.email); } catch { /* sans importance */ }
  }
  store.set("tok", t);
}

async function handleRedirect() {
  const q = new URLSearchParams(location.search);
  if (!q.has("code") && !q.has("error")) return null;
  history.replaceState(null, "", REDIRECT);
  const pk = store.get("pkce"); store.del("pkce");
  if (!pk || q.get("state") !== pk.state) return "state";
  if (q.has("error")) return q.get("error");
  saveTokens(await tokenRequest({ grant_type: "authorization_code", code: q.get("code"), redirect_uri: REDIRECT, code_verifier: pk.verifier }), true);
  store.del("silentAt");
  return "ok";
}

const authError = () => Object.assign(new Error("reconnexion nécessaire"), { auth: true });
let refreshing = null;
async function getToken(force) {
  const t = store.get("tok");
  if (!t) throw authError();
  if (!force && t.access && Date.now() < t.exp) return t.access;
  if (!t.refresh) throw authError();
  refreshing ??= tokenRequest({ grant_type: "refresh_token", refresh_token: t.refresh })
    .then(j => { saveTokens(j, false); return j.access_token; })
    .finally(() => { refreshing = null; });
  try { return await refreshing; }
  catch (e) {
    if (e.code === "invalid_grant" || e.code === "interaction_required") { const tt = store.get("tok") || {}; delete tt.refresh; delete tt.access; store.set("tok", tt); throw authError(); }
    throw e;
  }
}

function needReconnect() {
  if (!audio.paused) { toast("Session Microsoft expirée : reconnecte-toi quand tu auras fini d'écouter."); return; }
  savePos();
  if (Date.now() - store.get("silentAt", 0) > 60e3) { store.set("silentAt", Date.now()); login("none"); return; }
  show("accueil"); accueilMsg("Ta session Microsoft a expiré. Reconnecte-toi.");
}

/* =========================================================== Microsoft Graph (OneDrive) */
async function graph(path, retry = true) {
  const tok = await getToken();
  const r = await fetch(path.startsWith("http") ? path : GRAPH + path, { headers: { Authorization: "Bearer " + tok } });
  if (r.status === 401 && retry) { await getToken(true); return graph(path, false); }
  if (!r.ok) { const j = await r.json().catch(() => ({})); throw Object.assign(new Error(j.error?.message || `erreur ${r.status}`), { status: r.status }); }
  return r.json();
}
const items = () => folder?.driveId ? `/drives/${encodeURIComponent(folder.driveId)}/items` : "/me/drive/items";
async function listChildren(id, base = items()) {
  let url = `${base}/${encodeURIComponent(id)}/children?$top=500`, out = [];
  while (url) { const j = await graph(url); out = out.concat(j.value || []); url = j["@odata.nextLink"] || null; }
  return out;
}
async function freshUrl(it, force) {
  if (!force && it.url && Date.now() - it.urlT < URL_TTL) return it.url;
  const j = await graph(`${items()}/${encodeURIComponent(it.id)}?select=id,@microsoft.graph.downloadUrl`);
  it.url = j["@microsoft.graph.downloadUrl"]; it.urlT = Date.now();
  if (!it.url) throw new Error("lien de lecture indisponible");
  return it.url;
}

/* le lien collé : adresse de la page OneDrive, lien de partage, ou simple chemin */
const encPath = p => p.split("/").filter(Boolean).map(encodeURIComponent).join("/");
const byPath = p => graph(encPath(p) ? `/me/drive/root:/${encPath(p)}` : "/me/drive/root");
async function resolveFolder(input) {
  input = input.trim();
  const tries = [];
  if (/^https?:\/\//i.test(input)) {
    let u; try { u = new URL(input); } catch { throw new Error("Ce lien n'est pas valide."); }
    const id = u.searchParams.get("id") || u.searchParams.get("resid") || "";
    if (id.startsWith("/personal/")) {
      const rest = id.split("/").filter(Boolean).slice(3).join("/");     // /personal/<cid>/Documents/<chemin>
      tries.push(() => byPath(rest), () => byPath("Documents/" + rest));
    } else if (/^[0-9a-f]+!\w+$/i.test(id)) {
      tries.push(() => graph(`/me/drive/items/${encodeURIComponent(id)}`));
    }
    tries.push(() => graph(`/shares/u!${b64url(new TextEncoder().encode(input))}/driveItem`));
  } else {
    tries.push(() => byPath(input));
  }
  for (const t of tries) { try { const it = await t(); if (it.folder) return it; } catch (e) { if (e.auth) throw e; } }
  throw new Error("Dossier introuvable avec ce lien. Essaie « Parcourir mon OneDrive » juste en dessous.");
}

/* =========================================================== vues */
function show(v) {
  for (const s of document.querySelectorAll(".vue")) s.hidden = s.id !== "v-" + v;
  syncMini();
}
const syncMini = () => { $("#mini").hidden = !(cur && !$("#v-liste").hidden); };
function openSheet(id) {
  const s = $("#" + id); s.classList.add("ouverte"); s.setAttribute("aria-hidden", "false"); document.body.classList.add("bloque");
  if (id === "paroles") { subsOpen = true; const key = cur ? cur.id + (cur.data ? ":ok" : "") : ""; if (key !== subsFor || !cur?.data) renderSubs(); else updateLine(true); }
}
function closeSheet(id) {
  const s = $("#" + id); s.classList.remove("ouverte"); s.setAttribute("aria-hidden", "true");
  if (id === "paroles") subsOpen = false;
  if (!document.querySelector(".feuille.ouverte")) document.body.classList.remove("bloque");
}

function paintCover(el, ep, big) {
  el.style.setProperty("--h", 215 + hashStr(ep.title) % 100);
  if (ep.coverUrl) { el.innerHTML = `<img alt="" src="${esc(ep.coverUrl)}">`; return; }
  if (!big) { el.textContent = initials(ep.title); return; }
  let s = hashStr(ep.title) % 2147483646 + 1;
  const rnd = () => (s = s * 16807 % 2147483647) / 2147483647;
  const bars = Array.from({ length: 30 }, () => `<i style="height:${Math.round(16 + rnd() * 84)}%"></i>`).join("");
  el.innerHTML = `<div class="cover-titre">${esc(ep.title)}</div><div class="cover-onde">${bars}</div>`;
}

/* ---------- liste */
function setEtat(m) { const p = $("#liste-etat"); p.textContent = m; p.hidden = !m; }
function renderList() {
  $("#liste-dossier").textContent = folder ? folder.name : "";
  const ul = $("#episodes");
  if (!episodes.length) { ul.innerHTML = ""; setEtat(listT ? `Aucun fichier audio dans « ${folder?.name || ""} ».` : "Chargement…"); return; }
  setEtat("");
  const playing = !audio.paused;
  ul.innerHTML = episodes.map((ep, i) => {
    const p = positions[ep.id], d = ep.dur || p?.d;
    let meta = d ? minutes(d) : "";
    if (p?.done) meta = "Écouté";
    else if (p?.t > 5 && d) meta = `Reste ${minutes(d - p.t)}`;
    const pct = p?.done ? 100 : (p?.t && d ? Math.min(100, p.t / d * 100) : 0);
    return `<li><button class="ep${ep === cur ? " actif" : ""}" data-i="${i}">
      <span class="cover petit" data-c="${i}"></span>
      <span class="ep-corps"><span class="ep-titre">${esc(ep.title)}</span>
        <span class="ep-meta"><span>${esc(meta)}</span>${ep.sub ? '<span class="tag">Sous-titres</span>' : ""}</span>
        ${pct ? `<span class="ep-prog"><i style="width:${pct.toFixed(1)}%"></i></span>` : ""}</span>
      <svg class="ep-etat" aria-hidden="true"><use href="#${ep === cur && playing ? "i-pause" : "i-play"}"/></svg></button></li>`;
  }).join("");
  ul.querySelectorAll("[data-c]").forEach(el => paintCover(el, episodes[+el.dataset.c], false));
}

async function refreshList(quiet) {
  if (!folder) return;
  if (!quiet && !episodes.length) setEtat("Chargement…");
  $("#btn-maj").classList.add("tourne");
  try {
    const kids = await listChildren(folder.id);
    const now = Date.now();
    const subDir = kids.find(k => k.folder && k.name.toLowerCase() === "sous-titres");
    const subFiles = new Map();
    if (subDir) for (const s of await listChildren(subDir.id)) { s.url = s["@microsoft.graph.downloadUrl"]; s.urlT = now; subFiles.set(s.name.toLowerCase(), s); }
    const old = new Map(episodes.map(e => [e.id, e]));
    const titres = store.get("titres", {});
    episodes = kids.filter(k => k.file && AUDIO_EXT.test(k.name)).map(k => {
      const base = k.name.replace(/\.[^.]+$/, "");
      const ep = old.get(k.id) || { id: k.id, data: null, title: titres[k.id] || niceTitle(base) };
      Object.assign(ep, { name: k.name, base, date: k.lastModifiedDateTime || "", sub: subFiles.get(base.toLowerCase() + ".json") || null, subFiles });
      if (k["@microsoft.graph.downloadUrl"]) { ep.url = k["@microsoft.graph.downloadUrl"]; ep.urlT = now; }
      if (!ep.dur && k.audio?.duration) ep.dur = k.audio.duration / 1000;
      return ep;
    }).sort((a, b) => b.date.localeCompare(a.date) || a.name.localeCompare(b.name));
    listT = now;
    renderList();
  } catch (e) {
    if (e.auth) return needReconnect();
    if (!episodes.length) setEtat("Impossible de lire le dossier : " + e.message);
    else toast("Actualisation impossible : " + e.message);
  } finally { $("#btn-maj").classList.remove("tourne"); }
}

/* ---------- choix du dossier */
function errDossier(m) { const p = $("#dossier-err"); p.textContent = m; p.hidden = !m; }
async function openChooser() {
  show("dossier"); $("#dossier-retour").hidden = !folder; errDossier("");
  $("#nav-liste").innerHTML = `<li class="etat">Chargement…</li>`; $("#btn-choisir").hidden = true;
  try { navStack = [await graph("/me/drive/root")]; await renderNav(); }
  catch (e) { if (e.auth) needReconnect(); else $("#nav-liste").innerHTML = `<li class="etat">${esc(e.message)}</li>`; }
}
async function renderNav() {
  const here = navStack.at(-1), ul = $("#nav-liste");
  $("#nav-chemin").textContent = ["OneDrive", ...navStack.slice(1).map(x => x.name)].join(" / ");
  ul.innerHTML = `<li class="etat">Chargement…</li>`;
  try {
    const kids = await listChildren(here.id, "/me/drive/items");
    navDirs = kids.filter(k => k.folder).sort((a, b) => a.name.localeCompare(b.name, "fr"));
    const nAudio = kids.filter(k => k.file && AUDIO_EXT.test(k.name)).length;
    ul.innerHTML = (navStack.length > 1 ? `<li><button data-up="1"><svg><use href="#i-left"/></svg><span>Dossier parent</span></button></li>` : "")
      + navDirs.map((d, i) => `<li><button data-i="${i}"><svg><use href="#i-folder"/></svg><span>${esc(d.name)}</span><span class="n">${esc(d.folder.childCount ?? "")}</span></button></li>`).join("")
      || `<li class="etat">Aucun sous-dossier.</li>`;
    const b = $("#btn-choisir");
    b.hidden = !!here.root;
    b.textContent = `Choisir « ${here.name} »` + (nAudio ? ` (${nAudio} fichier${nAudio > 1 ? "s" : ""} audio)` : "");
  } catch (e) { if (e.auth) needReconnect(); else ul.innerHTML = `<li class="etat">${esc(e.message)}</li>`; }
}
async function chooseFolder(it) {
  if (cur) { savePos(); audio.pause(); audio.removeAttribute("src"); audio.load(); cur = null; }
  folder = { id: it.id, name: it.name, driveId: it.parentReference?.driveId || null };
  store.set("folder", folder); store.del("last");
  episodes = []; listT = 0;
  show("liste"); renderList();
  await refreshList();
}

/* ---------- lecteur */
function renderPlayer() {
  if (!cur) return;
  $("#lect-titre").textContent = cur.title;
  $("#lect-auteur").textContent = cur.data?.auteur || folder?.name || "";
  $("#lect-dossier").textContent = folder?.name || "";
  $("#mini-titre").textContent = cur.title;
  $("#par-titre").textContent = cur.title;
  paintCover($("#lect-cover"), cur, true);
  paintCover($("#mini-cover"), cur, false);
  $("#b-vitesse").textContent = `Vitesse ${fmtSpeed(speed)}`;
  syncMini(); renderPlayState(); renderTime();
}
function renderPlayState() {
  const playing = !audio.paused && !audio.ended;
  for (const id of ["#b-play", "#mini-play", "#p-play"]) {
    const b = $(id); b.querySelector("use").setAttribute("href", playing ? "#i-pause" : "#i-play"); b.setAttribute("aria-label", playing ? "Pause" : "Lecture");
  }
  document.querySelectorAll(".ep-etat use").forEach(u => u.setAttribute("href", "#i-play"));
  const a = document.querySelector(".ep.actif .ep-etat use"); if (a && playing) a.setAttribute("href", "#i-pause");
}
function renderTime() {
  const d = dur(), t = pendingSeek ?? audio.currentTime ?? 0, pct = d ? Math.min(100, t / d * 100) : 0;
  if (!dragging) {
    const s = $("#seek"); s.value = Math.round(pct * 10); s.style.setProperty("--p", pct + "%");
    $("#t-ecoule").textContent = fmt(t); $("#t-reste").textContent = "-" + fmt(d - t);
  }
  $("#mini-barre").style.width = pct + "%"; $("#par-barre").style.width = pct + "%";
  $("#mini-temps").textContent = d ? `${fmt(t)} / ${fmt(d)}` : fmt(t);
  $("#par-temps").textContent = d ? `${fmt(t)} / ${fmt(d)}` : "";
}

function setSource(ep, url) {
  const p = positions[ep.id];
  if (pendingSeek == null) pendingSeek = p && !p.done && p.t > 3 ? p.t : null;
  audio.defaultPlaybackRate = speed;
  audio.src = url; srcUrlT = ep.urlT;
  audio.playbackRate = speed;
}
function doPlay() {
  wantPlay = true;
  audio.play().catch(e => { wantPlay = false; renderPlayState(); if (e.name === "NotAllowedError") toast("Touche le bouton lecture pour démarrer."); });
}
function playEpisode(ep) {
  if (cur && cur !== ep) savePos();
  cur = ep; store.set("last", ep.id); pendingSeek = null;
  renderPlayer(); renderList(); mediaMeta(ep);
  if (ep.url && Date.now() - ep.urlT < URL_TTL) { setSource(ep, ep.url); doPlay(); }      // synchrone : exigé par l'iPhone
  else freshUrl(ep).then(u => { if (cur === ep) { setSource(ep, u); doPlay(); } }).catch(errLecture);
  loadSubs(ep);
}
function restore(ep) {
  cur = ep; pendingSeek = null;
  if (ep.url) setSource(ep, ep.url);
  renderPlayer(); renderList(); mediaMeta(ep); loadSubs(ep);
}
function togglePlay(force) {
  if (!cur) return;
  const play = force ?? audio.paused;
  if (!play) { wantPlay = false; audio.pause(); return; }
  if (!audio.src || Date.now() - srcUrlT > URL_TTL) {          // lien expiré : on le renouvelle à la même position
    const t = lastT || audio.currentTime || 0;
    if (cur.url && Date.now() - cur.urlT < URL_TTL && cur.urlT !== srcUrlT) { pendingSeek = t > 1 ? t : null; setSource(cur, cur.url); doPlay(); return; }
    wantPlay = true;
    freshUrl(cur, true).then(u => { pendingSeek = t > 1 ? t : null; setSource(cur, u); doPlay(); }).catch(errLecture);
    return;
  }
  doPlay();
}
function setTime(t) {
  const d = dur(); t = Math.max(0, d ? Math.min(t, d - 0.5) : t);
  if (pendingSeek != null || audio.readyState === 0) pendingSeek = t; else audio.currentTime = t;
  lastT = t; renderTime(); updateLine(true);
}
const skip = s => { if (cur) setTime((pendingSeek ?? audio.currentTime) + s); };
function neighbour(dir) {
  if (!cur) return;
  if (dir < 0 && audio.currentTime > 10) { setTime(0); return; }
  const i = episodes.indexOf(cur) + dir;
  if (i >= 0 && i < episodes.length) playEpisode(episodes[i]);
}
function cycleSpeed() {
  speed = SPEEDS[(SPEEDS.indexOf(speed) + 1) % SPEEDS.length] || 1;
  store.set("speed", speed);
  audio.defaultPlaybackRate = audio.playbackRate = speed;
  $("#b-vitesse").textContent = `Vitesse ${fmtSpeed(speed)}`;
  posState();
}
function savePos() {
  if (!cur || pendingSeek != null) return;
  const t = audio.currentTime, d = dur();
  if (!(t > 0)) return;
  const p = positions[cur.id] || {};
  p.d = d ? Math.round(d) : p.d; p.at = Date.now();
  p.done = !!(d && t > d - 20); p.t = p.done ? 0 : Math.round(t);
  positions[cur.id] = p; store.set("pos", positions);
}
function errLecture(e) {
  wantPlay = false; renderPlayState();
  if (e?.auth) { toast("Session Microsoft expirée."); needReconnect(); }
  else toast("Lecture impossible : " + (e?.message || "problème de réseau"));
}
async function recover() {
  if (!cur || recovering || !audio.getAttribute("src")) return;
  cur.fails = (cur.fails || 0) + 1;
  if (cur.fails > 3) { errLecture(new Error("fichier illisible")); return; }
  recovering = true;
  const t = lastT, again = wantPlay;
  try { const u = await freshUrl(cur, true); pendingSeek = t > 1 ? t : null; setSource(cur, u); if (again) await audio.play(); }
  catch (e) { errLecture(e); }
  finally { setTimeout(() => { recovering = false; }, 8000); }
}

/* ---------- écran de verrouillage */
function mediaMeta(ep) {
  if (!("mediaSession" in navigator)) return;
  try {
    navigator.mediaSession.metadata = new MediaMetadata({ title: ep.title, artist: ep.data?.auteur || "Podcasts EN", album: folder?.name || "",
      artwork: [{ src: new URL("icon-512.png", REDIRECT).href, sizes: "512x512", type: "image/png" }] });
  } catch { /* non pris en charge */ }
}
function posState() {
  try {
    if (navigator.mediaSession?.setPositionState && isFinite(audio.duration) && audio.duration > 0)
      navigator.mediaSession.setPositionState({ duration: audio.duration, playbackRate: audio.playbackRate || 1, position: Math.min(audio.currentTime, audio.duration) });
  } catch { /* non pris en charge */ }
}
function mediaHandlers() {
  if (!("mediaSession" in navigator)) return;
  const set = (a, f) => { try { navigator.mediaSession.setActionHandler(a, f); } catch { /* action inconnue */ } };
  set("play", () => togglePlay(true));
  set("pause", () => togglePlay(false));
  set("seekbackward", d => skip(-(d?.seekOffset || 15)));
  set("seekforward", d => skip(d?.seekOffset || 30));
  set("seekto", d => { if (d?.seekTime != null) setTime(d.seekTime); });
}

/* ---------- sous-titres */
async function loadSubs(ep) {
  if (ep.data || !ep.sub || ep.subLoading) return;
  ep.subLoading = true; ep.subErr = "";
  try {
    const r = await fetch(await freshUrl(ep.sub));
    if (!r.ok) throw new Error("erreur " + r.status);
    const d = await r.json();
    if (!Array.isArray(d.phrases)) throw new Error("format inattendu");
    ep.data = d;
    if (d.titre) { ep.title = d.titre; const t = store.get("titres", {}); t[ep.id] = d.titre; store.set("titres", t); }
    if (d.duree && !ep.dur) ep.dur = d.duree;
    if (d.pochette) { const f = ep.subFiles?.get(String(d.pochette).toLowerCase()); if (f) ep.coverUrl = await freshUrl(f).catch(() => null); }
    if (ep === cur) { renderPlayer(); mediaMeta(ep); if (subsOpen) renderSubs(); }
    renderList();
  } catch (e) {
    ep.subErr = e.auth ? "reconnexion nécessaire" : e.message;
    if (ep === cur && subsOpen) renderSubs();
  } finally { ep.subLoading = false; }
}
function renderSubs() {
  const box = $("#lignes"), msg = $("#par-msg"), d = cur?.data;
  lineEls = []; curLine = -1;
  subsFor = cur ? cur.id + (d ? ":ok" : "") : "";
  if (!d) {
    box.replaceChildren(); msg.hidden = false;
    msg.textContent = !cur ? "Aucun épisode en cours." : !cur.sub ? "Pas encore de sous-titres pour cet épisode. Sur ton PC, double-clique « Preparer les podcasts »."
      : cur.subErr ? `Sous-titres illisibles (${cur.subErr}).` : "Chargement des sous-titres…";
    if (cur?.sub && !cur.subLoading && cur.subErr) loadSubs(cur);
    return;
  }
  msg.hidden = true;
  const frag = document.createDocumentFragment();
  d.phrases.forEach((p, i) => {
    const el = document.createElement("p"); el.className = "l"; el.dataset.i = i;
    const en = document.createElement("span"); en.className = "en"; en.textContent = p.en; el.append(en);
    if (p.fr) { const fr = document.createElement("span"); fr.className = "fr"; fr.textContent = p.fr; el.append(fr); }
    frag.append(el); lineEls.push(el);
  });
  box.replaceChildren(frag);
  userScroll = false; $("#revenir").hidden = true;
  updateLine(true);
}
function lineAt(t) {
  const ph = cur.data.phrases; let lo = 0, hi = ph.length - 1, ans = -1;
  while (lo <= hi) { const m = (lo + hi) >> 1; if (ph[m].debut <= t + 0.2) { ans = m; lo = m + 1; } else hi = m - 1; }
  return ans;
}
function updateLine(jump) {
  if (!subsOpen || !cur?.data || !lineEls.length) return;
  const i = Math.max(0, lineAt(pendingSeek ?? audio.currentTime));
  if (i !== curLine) { lineEls[curLine]?.classList.remove("cur"); lineEls[i]?.classList.add("cur"); curLine = i; scrollToLine(jump); }
  else if (jump) scrollToLine(true);
}
function scrollToLine(jump) {
  if (userScroll) return;
  const el = lineEls[curLine], box = $("#lignes"); if (!el) return;
  const calme = matchMedia("(prefers-reduced-motion: reduce)").matches;
  box.scrollTo({ top: el.offsetTop - box.clientHeight * 0.3, behavior: jump || calme ? "auto" : "smooth" });
}
function replayLine() {
  if (!cur?.data) { skip(-5); return; }
  const ph = cur.data.phrases, t = pendingSeek ?? audio.currentTime;
  let i = Math.max(0, lineAt(t));
  if (t - ph[i].debut < 1.2 && i > 0) i--;
  setTime(ph[i].debut);
  if (audio.paused) togglePlay(true);
}
function toggleFr() {
  const off = document.body.classList.toggle("sans-fr");
  store.set("fr", !off); $("#p-fr").setAttribute("aria-pressed", String(!off));
  updateLine(true);
}

/* =========================================================== événements */
function bindUI() {
  $("#btn-login").onclick = () => login(store.get("tok") ? "" : "select_account");
  $("#btn-lien").onclick = async () => {
    const v = $("#lien").value; if (!v.trim()) { errDossier("Colle d'abord un lien."); return; }
    errDossier(""); $("#btn-lien").disabled = true;
    try { await chooseFolder(await resolveFolder(v)); } catch (e) { if (e.auth) needReconnect(); else errDossier(e.message); }
    finally { $("#btn-lien").disabled = false; }
  };
  $("#lien").addEventListener("keydown", e => { if (e.key === "Enter") $("#btn-lien").click(); });
  $("#nav-liste").onclick = e => {
    const b = e.target.closest("button"); if (!b) return;
    if (b.dataset.up) navStack.pop(); else navStack.push(navDirs[+b.dataset.i]);
    renderNav();
  };
  $("#btn-choisir").onclick = () => chooseFolder(navStack.at(-1));
  $("#dossier-retour").onclick = () => show("liste");

  $("#episodes").onclick = e => { const b = e.target.closest(".ep"); if (!b) return; const ep = episodes[+b.dataset.i]; if (ep !== cur) playEpisode(ep); openSheet("lecteur"); };
  $("#btn-maj").onclick = () => refreshList();
  $("#btn-reglages").onclick = () => { renderReglages(); openSheet("reglages"); };
  $("#mini-ouvrir").onclick = () => openSheet("lecteur");
  $("#mini-play").onclick = () => togglePlay();

  $("#lect-fermer").onclick = () => closeSheet("lecteur");
  $("#lect-soustitres").onclick = () => openSheet("paroles");
  $("#b-play").onclick = () => togglePlay();
  $("#p-play").onclick = () => togglePlay();
  $("#b-moins").onclick = () => skip(-15);
  $("#b-plus").onclick = () => skip(30);
  $("#b-prec").onclick = () => neighbour(-1);
  $("#b-suiv").onclick = () => neighbour(1);
  $("#b-vitesse").onclick = cycleSpeed;
  const seek = $("#seek");
  seek.addEventListener("input", () => {
    dragging = true; const d = dur(), t = seek.value / 1000 * d;
    seek.style.setProperty("--p", seek.value / 10 + "%");
    $("#t-ecoule").textContent = fmt(t); $("#t-reste").textContent = "-" + fmt(d - t);
  });
  seek.addEventListener("change", () => { const d = dur(); dragging = false; if (d) setTime(seek.value / 1000 * d); });

  $("#par-fermer").onclick = () => closeSheet("paroles");
  $("#p-phrase").onclick = replayLine;
  $("#p-fr").onclick = toggleFr;
  const box = $("#lignes");
  const userStart = () => { userScroll = true; $("#revenir").hidden = false; clearTimeout(userTm); };
  const userEnd = () => { clearTimeout(userTm); userTm = setTimeout(() => { userScroll = false; $("#revenir").hidden = true; scrollToLine(false); }, 7000); };
  box.addEventListener("touchstart", userStart, { passive: true });
  box.addEventListener("touchend", userEnd, { passive: true });
  box.addEventListener("wheel", () => { userStart(); userEnd(); }, { passive: true });
  box.addEventListener("click", e => {
    const l = e.target.closest(".l"); if (!l || !cur?.data) return;
    clearTimeout(userTm); userScroll = false; $("#revenir").hidden = true;
    setTime(cur.data.phrases[+l.dataset.i].debut);
    if (audio.paused) togglePlay(true);
  });
  $("#revenir").onclick = () => { clearTimeout(userTm); userScroll = false; $("#revenir").hidden = true; scrollToLine(false); };

  $("#reg-fermer").onclick = () => closeSheet("reglages");
  $("#reg-changer").onclick = () => { closeSheet("reglages"); openChooser(); };
  $("#reg-deco").onclick = logout;

  audio.addEventListener("loadedmetadata", () => {
    if (pendingSeek != null) { try { audio.currentTime = pendingSeek; lastT = pendingSeek; } catch { /* réessai à la lecture */ } pendingSeek = null; }
    if (cur && isFinite(audio.duration)) cur.dur = audio.duration;
    renderTime(); updateLine(true);
  });
  audio.addEventListener("timeupdate", () => {
    if (pendingSeek == null) lastT = audio.currentTime;
    renderTime(); updateLine(false);
    const now = Date.now();
    if (now - lastSave > 5000) { lastSave = now; savePos(); posState(); }
  });
  audio.addEventListener("play", renderPlayState);
  audio.addEventListener("playing", () => { if (cur) cur.fails = 0; renderPlayState(); });
  audio.addEventListener("pause", () => { renderPlayState(); savePos(); renderList(); });
  audio.addEventListener("ended", () => {
    wantPlay = false;
    if (cur) { positions[cur.id] = { t: 0, d: Math.round(dur()), done: true, at: Date.now() }; store.set("pos", positions); }
    renderPlayState(); renderList();
  });
  audio.addEventListener("ratechange", posState);
  audio.addEventListener("error", recover);
  mediaHandlers();

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "hidden") savePos();
    else if (folder && store.get("tok") && listT && Date.now() - listT > 40 * 60e3) refreshList(true);
  });
  window.addEventListener("pagehide", savePos);
}

function renderReglages() {
  const m = store.get("me");
  $("#reg-compte").textContent = m ? [m.nom, m.mail].filter(Boolean).join("\n") : "Compte connecté";
  $("#reg-dossier").textContent = folder ? folder.name : "Aucun dossier choisi";
}
async function loadMe() {
  try { const m = await graph("/me"); store.set("me", { nom: m.displayName || "", mail: m.userPrincipalName || m.mail || "" }); } catch { /* facultatif */ }
}
function logout() {
  if (!confirm("Se déconnecter de ce compte Microsoft ?")) return;
  savePos(); audio.pause();
  ["tok", "folder", "me", "hint", "last", "silentAt", "titres", "pkce"].forEach(k => store.del(k));
  location.assign(`${AUTH}/logout?post_logout_redirect_uri=${encodeURIComponent(REDIRECT)}`);
}
function msgErreur(code) {
  return { access_denied: "Connexion annulée.", state: "La connexion n'a pas abouti, réessaie.", consent_required: "Il faut accepter l'accès à tes fichiers." }[code]
    || `Microsoft a répondu : ${code}`;
}

/* =========================================================== démarrage */
async function start() {
  bindUI();
  const fr = store.get("fr", true) !== false;
  document.body.classList.toggle("sans-fr", !fr); $("#p-fr").setAttribute("aria-pressed", String(fr));
  if (!standalone && /iPhone|iPad|iPod/.test(navigator.userAgent)) $("#astuce-install").hidden = false;
  if (!CLIENT_ID) { show("accueil"); $("#btn-login").hidden = true; accueilMsg("Il manque l'identifiant Microsoft de l'app (fichier config.js)."); return; }

  let r = null;
  try { r = await handleRedirect(); } catch (e) { r = "token"; accueilMsg("Connexion refusée : " + e.message); }
  const tok = store.get("tok");
  if (!tok || (!tok.refresh && !tok.access)) {
    if (tok && r === null && Date.now() - store.get("silentAt", 0) > 60e3) { store.set("silentAt", Date.now()); return login("none"); }
    show("accueil"); if (r && r !== "ok" && r !== "token") accueilMsg(tok ? "Ta session Microsoft a expiré. Reconnecte-toi." : msgErreur(r));
    return;
  }
  if (!tok.refresh || Date.now() > (tok.rexp || 0)) {            // reconnexion silencieuse quotidienne
    if (r === null && Date.now() - store.get("silentAt", 0) > 60e3) { store.set("silentAt", Date.now()); return login("none"); }
    show("accueil"); accueilMsg("Ta session Microsoft a expiré. Reconnecte-toi."); return;
  }
  loadMe();
  if (!folder) return openChooser();
  show("liste"); renderList();
  await refreshList();
  const ep = episodes.find(e => e.id === store.get("last"));
  if (ep && !cur) restore(ep);
  setInterval(() => { if (document.visibilityState === "visible" && audio.paused && listT && Date.now() - listT > 40 * 60e3) refreshList(true); }, 60e3);
}
start();
}
