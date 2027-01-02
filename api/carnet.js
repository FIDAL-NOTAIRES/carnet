// ============================================================
// CARNET — api/carnet.js — lot 1 (04/11/2026) ; signatures, export, contrôle des doublons (05/11/2026) ;
//   lot 3 (16/11/2026) : comptes des personnes et accès aux outils ; refondu le 19/11/2026 : PROFILS à interrupteurs
//   (Immobilier, Famille, Affaires, International, Premium, Admin général) + colonne « version payante »
//   26/11/2026 : colonne « actes et taxes » (accès au dossier des actes taxés), à part des profils, emportée par l'admin général
// Annuaire commun des associés et collaborateurs de FIDAL Notaires.
// Fonction serveur UNIQUE à actions (limite Vercel Hobby : 12 fonctions).
//
// Appel de l'écran d'administration : POST /api/carnet { action, ... }
//   En-tête Authorization: Bearer <jeton> (sauf actions "etat" et "connexion")
// Appel des autres outils (lecture seule, de serveur à serveur) :
//   GET /api/carnet?action=lecture[&inactifs=1]   en-tête  X-Carnet-Cle: <clé de l'outil>
// Appel des personnes (page d'accueil et outils, depuis le navigateur, origines autorisées seulement) :
//   POST /api/carnet { action: "p_connexion" | "p_changer" | "p_moi" | "p_oubli", ... }
//
// Variables d'environnement Vercel :
//   DATABASE_URL            chaîne Neon (rôle matrice_owner, projet neon-fuchsia-pillow)
//   CARNET_MDP              mot de passe de l'administrateur (JFD seul)
//   CARNET_CLE_CHIFFREMENT  clé AES-256 en base64 (32 octets) — copie de secours sur clé physique
//   CARNET_SECRET           secret de signature des sessions (valeur aléatoire longue, posée le 28/12/2026) ; à défaut, dérivé du mot de passe
//   CARNET_SECOURS_MDP      (facultatif) « 1 » rouvre, EN SECOURS, la connexion de l'administration par le mot de passe partagé CARNET_MDP
//                           (fermée par défaut depuis le 28/12/2026 : l'administration s'ouvre par la connexion personnelle + code du téléphone)
//   (29/12/2026 : vraie déconnexion — table carnet_revocation créée par la fonction ; bibliothèque Excel servie par GET ?action=xlsx)
//   CARNET_ORIGINES         (facultatif) origines supplémentaires autorisées à connecter les personnes, séparées par des virgules
// ============================================================

const { neon } = require("@neondatabase/serverless");
const crypto = require("crypto");
const { ronde } = require("../lib/ronde");

// 28/12/2026 (JFD, vocal) : la session de l'écran d'administration ne tient plus qu'UNE HEURE (au lieu de huit)
const DUREE_SESSION_MS = 60 * 60 * 1000;
const CHAMPS_CHIFFRES = ["fonction", "service", "ligne2", "telephone", "portable", "courriel"];
// 05/11 : couleurs de la charte proposées pour le nom dans la signature (défaut = bleu-vert du modèle de JFD)
const COULEURS = ["#33838B", "#0F2238", "#657D96", "#E3CC7A", "#82AA98", "#FF982D", "#6DD5DC"];   // charte officielle sauf le jaune (05/11 soir)
const LIBELLES = { nom: "nom", prenom: "prénom", civilite: "civilité", categorie: "catégorie", initiales: "initiales", site_id: "site",
  fonction: "fonction", service: "service", telephone: "téléphone", portable: "portable", courriel: "courriel", sans_signature: "sans signature", ligne2: "deuxième ligne de signature", couleur: "couleur du nom" };

// ---------- utilitaires ----------
const sha256 = (t) => crypto.createHash("sha256").update(String(t), "utf8").digest();
function egalSur(a, b) { return crypto.timingSafeEqual(sha256(a), sha256(b)); }
function secretSession() { return sha256("carnet:" + (process.env.CARNET_SECRET || process.env.CARNET_MDP || "")); }
function signer(exp) { return crypto.createHmac("sha256", secretSession()).update(String(exp)).digest("base64url"); }
function creerJeton() { const exp = Date.now() + DUREE_SESSION_MS; return `${exp}.${signer(exp)}`; }
function jetonValide(j) {
  if (!j || typeof j !== "string") return false;
  const [e, s] = j.split(".");
  const exp = Number(e);
  if (!s || !Number.isFinite(exp) || exp < Date.now()) return false;
  const att = signer(exp);
  return att.length === s.length && crypto.timingSafeEqual(Buffer.from(att), Buffer.from(s));
}
function texte(v, max = 200) { return String(v == null ? "" : v).replace(/\s+/g, " ").trim().slice(0, max); }
function lireCorps(req) {
  if (req.body && typeof req.body === "object") return req.body;
  if (typeof req.body === "string" && req.body) { try { return JSON.parse(req.body); } catch { return {}; } }
  return {};
}

// ---------- comptes des personnes (lot 3, 16/11/2026) ----------
const DUREE_PERSONNE_MS = 10 * 60 * 60 * 1000;          // durée d'une connexion de personne (à confirmer par JFD)
const DUREE_PROVISOIRE_MS = 7 * 24 * 60 * 60 * 1000;    // validité d'un mot de passe provisoire
// 30/11/2026 — LANCEUR FIDAL Apps (téléphone) : connexion de SEPT JOURS (arbitrage de JFD du 19/11), accordée seulement quand
// la demande vient du lanceur ; coupure à tout moment par réinitialisation du mot de passe dans CARNET (le jeton émis avant
// la date du mot de passe est refusé). Même forme de jeton que la connexion de dix heures (les outils ne la distinguent pas) ;
// seule la signature diffère, ce qui permet de retrouver la date d'émission.
const DUREE_LANCEUR_MS = 7 * 24 * 60 * 60 * 1000;
const ORIGINE_LANCEUR = "https://fidal-apps.vercel.app";
const MDP_LONGUEUR_MIN = 10;
const ESSAIS_MAX = 5, BLOCAGE_MS = 15 * 60 * 1000;
// 28/12/2026 (revue de sécurité, accord de JFD) — COMPTEUR D'ESSAIS : l'essai est RÉSERVÉ dans la base AVANT toute vérification, en une
// seule requête (la base sérialise les écritures d'une même ligne). Des essais envoyés au même instant ne peuvent donc plus passer
// à plus de ESSAIS_MAX : au-delà, la requête ne rend aucune ligne et l'essai est refusé sans que le mot de passe soit regardé.
const finBlocage = () => new Date(Date.now() + BLOCAGE_MS).toISOString();
async function reserverEssai(sql, personneId) {
  const r = await sql`UPDATE carnet_compte SET echecs = COALESCE(echecs, 0) + 1 WHERE personne_id = ${personneId}
    AND (bloque_jusqua IS NULL OR bloque_jusqua <= NOW()) AND COALESCE(echecs, 0) < ${ESSAIS_MAX} RETURNING echecs`;
  if (r.length) return true;
  await sql`UPDATE carnet_compte SET echecs = 0, bloque_jusqua = ${finBlocage()}::timestamptz WHERE personne_id = ${personneId}
    AND COALESCE(echecs, 0) >= ${ESSAIS_MAX} AND (bloque_jusqua IS NULL OR bloque_jusqua <= NOW())`;
  return false;
}
// essai manqué : au seuil, le compte est bloqué (l'essai est déjà compté par la réservation)
async function echecEssai(sql, personneId) {
  await sql`UPDATE carnet_compte SET echecs = 0, bloque_jusqua = ${finBlocage()}::timestamptz WHERE personne_id = ${personneId} AND COALESCE(echecs, 0) >= ${ESSAIS_MAX}`;
}
// l'essai n'était pas une erreur (mot de passe juste, code du téléphone à demander, accès fermé par la plage) : la réservation est rendue
async function rendreEssai(sql, personneId) {
  await sql`UPDATE carnet_compte SET echecs = GREATEST(COALESCE(echecs, 0) - 1, 0) WHERE personne_id = ${personneId}`;
}
// même garde pour la connexion de secours par le mot de passe partagé (une seule ligne, clé « admin_mdp »)
let gardePrete = false;
async function gardeReserver(sql, cle) {
  if (!gardePrete) { await sql`CREATE TABLE IF NOT EXISTS carnet_garde (cle TEXT PRIMARY KEY, echecs INTEGER NOT NULL DEFAULT 0, bloque_jusqua TIMESTAMPTZ)`; gardePrete = true; }
  const r = await sql`INSERT INTO carnet_garde (cle, echecs) VALUES (${cle}, 1)
    ON CONFLICT (cle) DO UPDATE SET echecs = carnet_garde.echecs + 1
    WHERE (carnet_garde.bloque_jusqua IS NULL OR carnet_garde.bloque_jusqua <= NOW()) AND carnet_garde.echecs < ${ESSAIS_MAX} RETURNING echecs`;
  if (r.length) return true;
  await sql`UPDATE carnet_garde SET echecs = 0, bloque_jusqua = ${finBlocage()}::timestamptz WHERE cle = ${cle}
    AND echecs >= ${ESSAIS_MAX} AND (bloque_jusqua IS NULL OR bloque_jusqua <= NOW())`;
  return false;
}
async function gardeEchec(sql, cle) { await sql`UPDATE carnet_garde SET echecs = 0, bloque_jusqua = ${finBlocage()}::timestamptz WHERE cle = ${cle} AND echecs >= ${ESSAIS_MAX}`; }
async function gardeRaz(sql, cle) { await sql`UPDATE carnet_garde SET echecs = 0, bloque_jusqua = NULL WHERE cle = ${cle}`; }
// 29/12/2026 (JFD, vocal : « tu fais une complète ») — VRAIE DÉCONNEXION : la connexion que l'on quitte est ANNULÉE CÔTÉ SERVEUR.
// Jusqu'ici « Se déconnecter » effaçait seulement la connexion du poste : une copie restait valable jusqu'à son terme.
// L'empreinte de la connexion quittée est rangée dans carnet_revocation jusqu'à son terme (table créée par la fonction) ; toute
// vérification d'une connexion (personne ou administration) regarde d'abord cette table. Pas de délai de retour (arbitrage du 29/12) :
// la personne se reconnecte avec son mot de passe ; son poste reste reconnu (sept jours) pour le code du téléphone.
let revocPrete = false;
const cleRevoc = (jeton) => "j:" + sha256("revocation:" + String(jeton)).toString("base64url");
async function preparerRevoc(sql) {
  if (revocPrete) return;
  await sql`CREATE TABLE IF NOT EXISTS carnet_revocation (cle TEXT PRIMARY KEY, expire TIMESTAMPTZ NOT NULL, le TIMESTAMPTZ NOT NULL DEFAULT NOW())`;
  revocPrete = true;
}
async function revoquer(sql, jeton, expMs) {
  await preparerRevoc(sql);
  await sql`DELETE FROM carnet_revocation WHERE expire < NOW()`;
  const terme = new Date(Number.isFinite(expMs) && expMs > Date.now() ? expMs : Date.now() + 60000).toISOString();
  await sql`INSERT INTO carnet_revocation (cle, expire) VALUES (${cleRevoc(jeton)}, ${terme}::timestamptz) ON CONFLICT (cle) DO NOTHING`;
}
async function estRevoque(sql, jeton) {
  await preparerRevoc(sql);
  return (await sql`SELECT 1 FROM carnet_revocation WHERE cle = ${cleRevoc(jeton)} LIMIT 1`).length > 0;
}
// connexion d'une personne : signature et terme (lireJetonPersonne), puis « n'a pas été quittée »
async function jetonPersonne(sql, jeton) {
  const j = lireJetonPersonne(jeton);
  if (!j || (await estRevoque(sql, jeton))) return null;
  return j;
}
// 15/12/2026 (JFD : « on fait tout » sur PARTAGE) : PARTAGE AMIABLE se connecte par CARNET ; son adresse est inscrite ici,
// en dur, pour ne pas avoir à recoller la valeur entière de la variable secrète CARNET_ORIGINES
// 27/12/2026 (JFD) : DUMETZ, appli personnelle de JFD, se connecte par CARNET ; l'appli vérifie elle-même, côté serveur, que c'est lui
const ORIGINES_PERSONNES = ["https://phare-ashy.vercel.app", ORIGINE_LANCEUR, "https://partage-amiable.vercel.app", "https://dumetz.vercel.app"]
  .concat(String(process.env.CARNET_ORIGINES || "").split(",").map((x) => x.trim().replace(/\/+$/, "")).filter(Boolean));
// le jeton d'une personne n'a pas la forme de celui de l'administrateur et n'est pas signé sur la même donnée :
// il ne peut jamais ouvrir l'écran d'administration
function signerPersonne(id, exp, long) { return crypto.createHmac("sha256", secretSession()).update(`${long ? "personne-lanceur" : "personne"}:${id}:${exp}`).digest("base64url"); }
function creerJetonPersonne(id, long) { const exp = Date.now() + (long ? DUREE_LANCEUR_MS : DUREE_PERSONNE_MS); return { jeton: `p.${id}.${exp}.${signerPersonne(id, exp, long)}`, expire: exp, long: !!long }; }
function lireJetonPersonne(j) {
  const m = /^p\.(\d+)\.(\d+)\.([A-Za-z0-9_-]+)$/.exec(String(j || ""));
  if (!m) return null;
  const id = Number(m[1]), exp = Number(m[2]);
  if (!Number.isFinite(exp) || exp < Date.now()) return null;
  const egal = (att) => att.length === m[3].length && crypto.timingSafeEqual(Buffer.from(att), Buffer.from(m[3]));
  if (egal(signerPersonne(id, exp, false))) return { id, emis: exp - DUREE_PERSONNE_MS, long: false };
  if (egal(signerPersonne(id, exp, true))) return { id, emis: exp - DUREE_LANCEUR_MS, long: true };
  return null;
}
function hacherMdp(mdp, sel) { return crypto.scryptSync(String(mdp), String(sel), 32).toString("base64url"); }
function mdpEgal(mdp, sel, empreinte) {
  const a = Buffer.from(hacherMdp(mdp, sel)), b = Buffer.from(String(empreinte));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
// mot de passe provisoire : trois groupes de quatre signes, sans caractères qui se confondent (0/o, 1/l/i)
function mdpProvisoire() {
  const signes = "abcdefghjkmnpqrstuvwxyz23456789";
  let t = "";
  for (let i = 0; i < 12; i++) t += signes[crypto.randomInt(signes.length)] + (i % 4 === 3 && i < 11 ? "-" : "");
  return t;
}
function sansAccents(t) { return String(t || "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase(); }
// identifiant = les initiales de la fiche (arbitrage du 16/11/2026 au soir) ; à défaut prénom.nom
function baseIdentifiant(p) {
  const net = (t) => sansAccents(t).replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
  return net(p.initiales).replace(/-/g, "") || [net(p.prenom), net(p.nom)].filter(Boolean).join(".") || "personne";
}
const attendre = (ms) => new Promise((x) => setTimeout(x, ms));
// 19/11/2026 : les droits d'une personne se déduisent de ses profils allumés.
//   outil ouvert (1) = outil « libre » (ouvert à tous) OU présent dans un profil allumé OU profil « tous » (admin général) allumé ;
//   niveau 2 = lecture payante, si la colonne « version payante » est allumée et que l'outil en a une (FUSION, MONETA).
//   19/11/2026 (soir) : l'admin général emporte tout, version payante comprise.
function calculerAcces(profils, payante, outils) {
  const tous = profils.some((p) => p.tous);
  if (tous) payante = true;
  const ouverts = new Set();
  for (const p of profils) for (const id of (typeof p.outils === "string" ? JSON.parse(p.outils) : (p.outils || []))) ouverts.add(id);
  const acces = {};
  for (const o of outils) if (o.libre || tous || ouverts.has(o.id)) acces[o.id] = payante && o.premium ? 2 : 1;
  return acces;
}
async function accesDe(sql, personneId) {
  const [profils, pers, outils] = await Promise.all([
    sql`SELECT p.tous, p.outils FROM carnet_profil_personne pp JOIN carnet_profil p ON p.id = pp.profil WHERE pp.personne_id = ${personneId}`,
    sql`SELECT version_payante FROM carnet_personne WHERE id = ${personneId}`,
    sql`SELECT id, premium, libre FROM carnet_outil`]);
  return calculerAcces(profils, !!(pers.length && pers[0].version_payante), outils);
}
// 14/12/2026 : personnes dont un profil allumé ouvre « fidaltestmaitre » (Test Maître) ; en cas d'erreur, ensemble vide
async function testeursMaitre(sql) {
  try {
    const r = await sql`SELECT pp.personne_id, p.outils FROM carnet_profil_personne pp JOIN carnet_profil p ON p.id = pp.profil`;
    const ids = new Set();
    for (const x of r) {
      const o = typeof x.outils === "string" ? JSON.parse(x.outils || "[]") : (x.outils || []);
      if (Array.isArray(o) && o.includes("fidaltestmaitre")) ids.add(x.personne_id);
    }
    return ids;
  } catch (e) { console.error("[carnet] testeursMaitre", e); return new Set(); }
}
// 26/11/2026 : la colonne « actes et taxes » ouvre le dossier des actes taxés (contrôle des calculateurs) ; l'admin général l'emporte.
//   La colonne est lue par to_jsonb : tant que le script carnet_lot4 n'a pas été joué dans Neon, la réponse est simplement « non ».
async function actesTaxesDe(sql, personneId) {
  const [adm, pers] = await Promise.all([
    sql`SELECT 1 FROM carnet_profil_personne pp JOIN carnet_profil p ON p.id = pp.profil WHERE pp.personne_id = ${personneId} AND p.tous LIMIT 1`,
    sql`SELECT (to_jsonb(carnet_personne)->>'actes_taxes') AS actes_taxes FROM carnet_personne WHERE id = ${personneId}`]);
  return adm.length > 0 || !!(pers.length && pers[0].actes_taxes === "true");
}
// 08/12/2026 : administrateur général = profil « tous » (Admin général) allumé
async function adminGeneralDe(sql, personneId) {
  try { return (await sql`SELECT 1 FROM carnet_profil_personne pp JOIN carnet_profil p ON p.id = pp.profil WHERE pp.personne_id = ${personneId} AND p.tous LIMIT 1`).length > 0; }
  catch { return false; }
}
// profils allumés d'office à la création d'une fiche (19/11/2026) : associé = les cinq profils métiers et Premium ; les autres : aucun
const PROFILS_ASSOCIE = ["immobilier", "famille", "affaires", "international", "premium"];
async function profilsParDefaut(sql, personneId, categorie) {
  if (categorie !== "associe") return;
  try {
    for (const pr of PROFILS_ASSOCIE)
      await sql`INSERT INTO carnet_profil_personne (personne_id, profil) SELECT ${personneId}, id FROM carnet_profil WHERE id = ${pr} ON CONFLICT DO NOTHING`;
  } catch { /* tables des profils pas encore créées : rien à faire */ }
}
// adresse de l'administrateur, rendue aux personnes pour leurs demandes d'accès (variable CARNET_CONTACT, sinon la fiche de JFD)
async function contactAdmin(sql) {
  if (process.env.CARNET_CONTACT) return texte(process.env.CARNET_CONTACT, 200);
  try {
    const r = await sql`SELECT courriel_c FROM carnet_personne WHERE actif AND categorie = 'associe' AND lower(nom) = 'dumetz' ORDER BY id LIMIT 1`;
    return r.length ? dechiffrer(r[0].courriel_c) : "";
  } catch { return ""; }
}
class Refus extends Error { constructor(code, message, extra) { super(message); this.code = code; this.extra = extra || null; } }

/* ==================================================================
   08/12/2026 — PLAGE D'ACCÈS ET ACCÈS D'URGENCE (arbitrages vocaux de JFD du 08/12/2026)
   - Les personnes n'accèdent aux outils que de 8 h à 19 h, heure de Paris, les jours ouvrés (lundi à vendredi, hors jours
     fériés) ; la connexion se refait chaque jour (une connexion d'un jour antérieur ne vaut plus) — au lieu des sept jours
     d'avant. Motif de JFD : le gain de temps est tel qu'il n'y a pas de sens à travailler de nuit dessus, et la plage limite
     l'usage personnel.
   - Hors plage, l'écran de fermeture : « La soirée est à vous. Rendez-vous demain dès 8 heures. » ; le vendredi soir et le
     week-end : « Le week-end est à vous. Rendez-vous lundi dès 8 heures. » ; un message propre à chaque jour férié ; le
     rendez-vous est toujours donné au PREMIER JOUR OUVRÉ (week-ends et fériés sautés).
   - Bouton « Demander un accès d'urgence » : la PREMIÈRE demande de la semaine ouvre UNE HEURE d'office ; les suivantes
     sont validées par JFD. Les week-ends et jours fériés : pas d'heure d'office, accès sur l'accord de JFD seulement.
   - CHOIX DE CLAUDE, à confirmer par JFD : l'administrateur général (profil « Admin général ») n'est pas soumis à la plage ;
     un accès accordé par JFD vaut une heure à compter de son accord ; avant 8 h un jour ouvré, l'écran dit « L'étude ouvre
     à 8 heures ».
   Jours fériés : liste de l'article L3133-1 du code du travail (1er janvier, lundi de Pâques, 1er mai, 8 mai, Ascension,
   lundi de Pentecôte, 14 juillet, 15 août, 1er novembre, 11 novembre, 25 décembre).
   Table carnet_urgence : script carnet_lot8_urgence.sql à jouer dans Neon (CARNET ne crée pas ses tables).
   LOT 10 (08/12/2026 soir ; arbitrages vocaux de JFD du 08/12, vers 20 h) :
   - la plage NE S'APPLIQUE PAS à l'administrateur général, NI aux NOTAIRES ASSOCIÉS (catégorie « associé »), NI aux NOTAIRES
     SALARIÉS (fonction qui commence par « Notaire », hors « Notaire stagiaire ») ;
   - un accès d'urgence ACCORDÉ PAR JFD vaut POUR LA JOURNÉE, jusqu'à MINUIT (heure de Paris) ; l'heure d'office reste une heure ;
   - même bouton et mêmes règles dès qu'on est hors plage (avant 8 h comme après 19 h) : déjà le cas, confirmé ;
   - p_moi et p_connexion disent à l'outil QUAND l'accès de la personne prendra fin (« plage.fin ») : les outils préviennent
     15, 10 et 5 minutes avant, puis montrent l'écran de fermeture à l'heure dite ;
   - une demande qui attend l'accord rend l'adresse de JFD, pour que PLATEFORME ouvre chez la personne un COURRIEL DÉJÀ RÉDIGÉ.
   ================================================================== */
const PLAGE = { debut: 8, fin: 19 };
const HEURE_MS = 3600 * 1000;
function paris(d) {
  const o = {}; new Intl.DateTimeFormat("fr-FR", { timeZone: "Europe/Paris", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false, weekday: "short" })
    .formatToParts(d || new Date()).forEach((x) => { o[x.type] = x.value; });
  return { a: +o.year, m: +o.month, j: +o.day, h: +o.hour % 24, mn: +o.minute };
}
function paques(a) {   // dimanche de Pâques (algorithme de Meeus)
  const b = a % 19, c = Math.floor(a / 100), d = a % 100, e = Math.floor(c / 4), f = c % 4, g = Math.floor((c + 8) / 25), h = Math.floor((c - g + 1) / 3);
  const i = (19 * b + c - e - h + 15) % 30, k = Math.floor(d / 4), l = d % 4, mm = (32 + 2 * f + 2 * k - i - l) % 7, n = Math.floor((b + 11 * i + 22 * mm) / 451);
  const mois = Math.floor((i + mm - 7 * n + 114) / 31), jour = ((i + mm - 7 * n + 114) % 31) + 1;
  return Date.UTC(a, mois - 1, jour);
}
const cleJour = (a, m, j) => a + "-" + m + "-" + j;
function feries(a) {
  const P = paques(a), plus = (n) => { const d = new Date(P + n * 864e5); return cleJour(d.getUTCFullYear(), d.getUTCMonth() + 1, d.getUTCDate()); };
  return { [cleJour(a, 1, 1)]: "Bonne année !", [plus(1)]: "Joyeuses Pâques !", [cleJour(a, 5, 1)]: "Bon 1er mai !", [cleJour(a, 5, 8)]: "8 mai : jour de mémoire.",
    [plus(39)]: "Bonne fête de l'Ascension !", [plus(50)]: "Bon lundi de Pentecôte !", [cleJour(a, 7, 14)]: "Bon 14 juillet !", [cleJour(a, 8, 15)]: "Bon 15 août !",
    [cleJour(a, 11, 1)]: "Bonne Toussaint.", [cleJour(a, 11, 11)]: "11 novembre : jour de mémoire.", [cleJour(a, 12, 25)]: "Joyeux Noël !" };
}
// jour civil (a, m, j) : jour de la semaine (0 = dimanche), férié, ouvré
function jourCivil(a, m, j) {
  const js = new Date(Date.UTC(a, m - 1, j)).getUTCDay(), ferie = feries(a)[cleJour(a, m, j)] || null;
  return { js, ferie, ouvre: js >= 1 && js <= 5 && !ferie };
}
const JOURS = ["dimanche", "lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi"];
const MOIS = ["janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre", "novembre", "décembre"];
// le premier jour ouvré après le jour civil donné, et son libellé (« demain », « lundi », « mardi 2 janvier »)
function prochainOuvre(a, m, j) {
  const t0 = Date.UTC(a, m - 1, j);
  for (let n = 1; n <= 15; n++) {
    const d = new Date(t0 + n * 864e5), c = jourCivil(d.getUTCFullYear(), d.getUTCMonth() + 1, d.getUTCDate());
    if (c.ouvre) return { n, libelle: n === 1 ? "demain" : n <= 6 ? JOURS[c.js] : JOURS[c.js] + " " + (d.getUTCDate() === 1 ? "1er" : d.getUTCDate()) + " " + MOIS[d.getUTCMonth()] };
  }
  return { n: 0, libelle: "au prochain jour ouvré" };
}
// état de la plage à l'instant donné : { ouvert, ouvre (jour ouvré), debutJour (heure d'ouverture du jour, en ms), ferme: écran }
function plage(maintenant) {
  const t = maintenant || Date.now(), p = paris(new Date(t)), c = jourCivil(p.a, p.m, p.j);
  const minutes = p.h * 60 + p.mn, debutJour = t - (minutes - PLAGE.debut * 60) * 60000 - (t % 60000);
  const ouvert = c.ouvre && p.h >= PLAGE.debut && p.h < PLAGE.fin;
  if (ouvert) return { ouvert: true, ouvre: true, debutJour };
  const suivant = prochainOuvre(p.a, p.m, p.j), rdv = "Rendez-vous " + suivant.libelle + " dès 8 heures.";
  let titre, texte;
  if (c.ouvre && p.h < PLAGE.debut) { titre = "L'étude ouvre à 8 heures."; texte = "Rendez-vous ce matin dès 8 heures."; }
  else if (c.ferie) { titre = c.ferie; texte = "L'étude est fermée aujourd'hui. " + rdv; }
  else if (c.js === 0 || c.js === 6 || (c.js === 5 && suivant.n >= 3)) { titre = "Le week-end est à vous."; texte = rdv; }
  else { titre = "La soirée est à vous."; texte = rdv; }
  return { ouvert: false, ouvre: c.ouvre, debutJour, ferme: { titre, texte, urgence: true } };
}
// lundi de la semaine en cours (heure de Paris), pour compter la « première demande de la semaine »
function lundiSemaine(maintenant) {
  const p = paris(new Date(maintenant || Date.now())), js = new Date(Date.UTC(p.a, p.m - 1, p.j)).getUTCDay();
  return (maintenant || Date.now()) - (((js + 6) % 7) * 24 * 60 + p.h * 60 + p.mn) * 60000;
}
const estAdminGeneral = (sql, personneId) => adminGeneralDe(sql, personneId);   // profil « Admin général » (tous)
// lot 10 : hors plage pour l'administrateur général, les notaires associés et les notaires salariés
const NOTAIRE = /^\s*notaire(?!\s+stagiaire)\b/i;
async function libreDePlage(sql, personneId) {
  if (await estAdminGeneral(sql, personneId)) return true;
  try {
    const r = await sql`SELECT categorie, fonction_c FROM carnet_personne WHERE id = ${personneId}`;
    if (!r.length) return false;
    return r[0].categorie === "associe" || NOTAIRE.test(dechiffrer(r[0].fonction_c) || "");
  } catch { return false; }
}
// lot 10 : minuit (heure de Paris) du jour en cours, en ms
function minuitParis(maintenant) {
  const t = maintenant || Date.now(), p = paris(new Date(t));
  return t - (t % 60000) + ((24 * 60) - (p.h * 60 + p.mn)) * 60000;
}
// lot 10 : quand l'accès de la personne prend-il fin ? null = pas de fin (hors plage pour elle)
function finAcces(pl, urgenceFin) {
  const finJour = pl.ouvert ? pl.debutJour + (PLAGE.fin - PLAGE.debut) * HEURE_MS : 0;
  return Math.max(finJour, urgenceFin || 0) || null;
}
// accès d'urgence en cours (accordé d'office ou par JFD) ; table absente : aucun
async function urgenceEnCours(sql, personneId) {
  try { const r = await sql`SELECT fin FROM carnet_urgence WHERE personne_id = ${personneId} AND statut IN ('auto', 'accordee') AND debut <= NOW() AND fin > NOW() ORDER BY fin DESC LIMIT 1`;
    return r.length ? new Date(r[0].fin).getTime() : 0; }
  catch { return 0; }
}
const refusFerme = (pl, extra) => new Refus(423, pl.ferme.titre + " " + pl.ferme.texte, Object.assign({ ferme: pl.ferme }, extra || {}));
// demande d'accès d'urgence, faite à l'écran de fermeture (mot de passe déjà vérifié)
async function demanderUrgence(sql, k, pl, motif) {
  try {
    if (pl.ouvre) {   // jour ouvré, hors heures : la première demande de la semaine ouvre une heure d'office
      const deja = await sql`SELECT 1 FROM carnet_urgence WHERE personne_id = ${k.personne_id} AND statut = 'auto' AND demande_le >= ${new Date(lundiSemaine()).toISOString()}::timestamptz LIMIT 1`;
      if (!deja.length) {
        const fin = new Date(Date.now() + HEURE_MS).toISOString();
        await sql`INSERT INTO carnet_urgence (personne_id, statut, motif, debut, fin) VALUES (${k.personne_id}, 'auto', ${motif}, NOW(), ${fin}::timestamptz)`;
        await journaliser(sql, k.personne_id, nomComplet(k), "accès d'urgence ouvert d'office (une heure)", motif || null, "personne");
        return { accorde: true };
      }
    }
    const enAttente = await sql`SELECT 1 FROM carnet_urgence WHERE personne_id = ${k.personne_id} AND statut = 'attente' AND demande_le > NOW() - INTERVAL '12 hours' LIMIT 1`;
    if (!enAttente.length) {
      await sql`INSERT INTO carnet_urgence (personne_id, statut, motif) VALUES (${k.personne_id}, 'attente', ${motif})`;
      await journaliser(sql, k.personne_id, nomComplet(k), "accès d'urgence demandé (accord de l'administrateur)", motif || null, "personne");
    }
    // lot 10 : l'adresse de JFD part avec la réponse, pour le courriel déjà rédigé qu'ouvre PLATEFORME
    return { accorde: false, attente: true, contact: await contactAdmin(sql), personne: nomComplet(k),
      message: (pl.ouvre ? "Votre heure d'urgence de la semaine a déjà servi : " : "Le week-end et les jours fériés, ")
      + "la demande est transmise à Jean-François Dumetz. Envoyez-lui aussi le courriel préparé. Dès son accord, vous pourrez vous connecter jusqu'à minuit." };
  } catch (e) {
    if (/carnet_urgence/.test(String(e && e.message))) return { accorde: false, indisponible: true, message: "L'accès d'urgence n'est pas encore en service : prévenez Jean-François Dumetz." };
    throw e;
  }
}

// ---------- DOUBLE AUTHENTIFICATION (30/11/2026 ; décidée par JFD le 27/11 : un code d'application de téléphone pour chaque
// collaborateur, tenu dans CARNET) ----------
// Codes à six chiffres changeant toutes les 30 s (norme TOTP, compatible Google Authenticator, Microsoft Authenticator…).
// Secret chiffré dans la base (même clé que les coordonnées). Un poste reconnu n'est pas redemandé pendant POSTE_JOURS jours ;
// la réinitialisation du mot de passe ou de la double authentification le fait oublier. Huit codes de secours à usage unique.
// Tant que la variable CARNET_DOUBLE_EXIGEE ne vaut pas « 1 », l'activation est proposée, pas imposée.
// Durée par poste : 7 jours (arbitrée par JFD le 28/12/2026). Choix de Claude, NON ARBITRÉS par JFD : huit codes de secours, mise en vigueur par la variable,
// remise à zéro par l'administrateur seul, refus sur les écrans de connexion propres aux outils tant qu'ils ne savent pas
// demander le code (la personne passe par PLATEFORME ou le lanceur).
// 28/12/2026 (JFD, vocal : « ça fait beaucoup, 30 ») : un poste reconnu ne l'est plus que SEPT jours (au lieu de trente)
const POSTE_JOURS = 7, POSTE_MS = POSTE_JOURS * 24 * 60 * 60 * 1000;
const doubleExigee = () => String(process.env.CARNET_DOUBLE_EXIGEE || "") === "1";
let colonnesDouble = false;
// 01/12/2026 : le rôle de connexion de CARNET n'est pas propriétaire de carnet_compte, donc ALTER TABLE est refusé
// (« must be owner », même avec IF NOT EXISTS). On regarde d'abord si les colonnes existent ; on ne tente l'ajout
// que s'il en manque, et un refus ne bloque plus jamais la connexion (les colonnes s'ajoutent par le script SQL dans Neon).
const COLONNES_DOUBLE = ["totp_c", "totp_actif", "totp_le", "totp_pas", "secours", "poste_le"];
async function preparerDouble(sql) {
  if (colonnesDouble) return;
  try {
    const r = await sql`SELECT column_name FROM information_schema.columns WHERE table_name = 'carnet_compte' AND column_name = ANY(${COLONNES_DOUBLE})`;
    if (r.length >= COLONNES_DOUBLE.length) { colonnesDouble = true; return; }
    await sql`ALTER TABLE carnet_compte ADD COLUMN IF NOT EXISTS totp_c TEXT`;
    await sql`ALTER TABLE carnet_compte ADD COLUMN IF NOT EXISTS totp_actif BOOLEAN NOT NULL DEFAULT FALSE`;
    await sql`ALTER TABLE carnet_compte ADD COLUMN IF NOT EXISTS totp_le TIMESTAMPTZ`;
    await sql`ALTER TABLE carnet_compte ADD COLUMN IF NOT EXISTS totp_pas BIGINT NOT NULL DEFAULT 0`;
    await sql`ALTER TABLE carnet_compte ADD COLUMN IF NOT EXISTS secours JSONB NOT NULL DEFAULT '[]'::jsonb`;
    await sql`ALTER TABLE carnet_compte ADD COLUMN IF NOT EXISTS poste_le TIMESTAMPTZ`;
    colonnesDouble = true;
  } catch (e) {
    console.error("[carnet] colonnes de la double authentification absentes : jouer carnet_lot6_double.sql dans Neon", e && e.message);
  }
}
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function base32(buf) { let bits = 0, val = 0, out = ""; for (const b of buf) { val = (val << 8) | b; bits += 8; while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; } } if (bits > 0) out += B32[(val << (5 - bits)) & 31]; return out; }
function deBase32(s) { const t = String(s).toUpperCase().replace(/[^A-Z2-7]/g, ""); let bits = 0, val = 0; const out = []; for (const c of t) { val = (val << 5) | B32.indexOf(c); bits += 5; if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; } } return Buffer.from(out); }
function codeAuPas(secret, pas) {
  const m = Buffer.alloc(8); m.writeBigUInt64BE(BigInt(pas));
  const h = crypto.createHmac("sha1", deBase32(secret)).update(m).digest(), o = h[h.length - 1] & 15;
  return String(((h.readUInt32BE(o) & 0x7fffffff) % 1000000)).padStart(6, "0");
}
// rend le pas accepté (fenêtre de ±1 pas, soit ±30 s), ou 0
function verifierCode(secret, code, dernierPas) {
  const c = String(code || "").replace(/\s/g, ""); if (!/^\d{6}$/.test(c)) return 0;
  const p = Math.floor(Date.now() / 30000);
  for (const d of [0, -1, 1]) { const q = p + d; if (q > Number(dernierPas || 0) && codeAuPas(secret, q) === c) return q; }
  return 0;
}
const empreinteSecours = (c) => crypto.createHash("sha256").update("secours:" + String(c).toUpperCase().replace(/[^A-Z0-9]/g, "")).digest("base64url");
function codesSecours() { return Array.from({ length: 8 }, () => { const t = base32(crypto.randomBytes(7)).slice(0, 10); return t.slice(0, 5) + "-" + t.slice(5); }); }
function signerPoste(id, exp, mdpLe, posteLe) { return crypto.createHmac("sha256", secretSession()).update(`poste:${id}:${exp}:${mdpLe}:${posteLe}`).digest("base64url"); }
const ms = (d) => (d ? new Date(d).getTime() : 0);
function creerPoste(k) { const exp = Date.now() + POSTE_MS; return `poste.${k.personne_id}.${exp}.${signerPoste(k.personne_id, exp, ms(k.mdp_le), ms(k.poste_le))}`; }
function posteValide(jeton, k) {
  const m = /^poste\.(\d+)\.(\d+)\.([A-Za-z0-9_-]+)$/.exec(String(jeton || ""));
  if (!m || Number(m[1]) !== Number(k.personne_id) || Number(m[2]) < Date.now()) return false;
  const att = signerPoste(k.personne_id, Number(m[2]), ms(k.mdp_le), ms(k.poste_le));
  return att.length === m[3].length && crypto.timingSafeEqual(Buffer.from(att), Buffer.from(m[3]));
}
const etatDouble = (k) => ({ actif: !!(k && k.totp_actif), exigee: doubleExigee() });
// 28/12/2026 (revue de sécurité, constat 4 ; JFD : « OK », le code du téléphone devient obligatoire pour tous) — quand la variable
// CARNET_DOUBLE_EXIGEE vaut « 1 », un compte qui n'a PAS inscrit son téléphone se connecte encore (il en a besoin pour s'inscrire),
// mais le SERVEUR ne lui ouvre plus aucun outil : ses accès sont rendus vides, comme pour un mot de passe provisoire, jusqu'à
// l'inscription. Jusqu'ici la règle n'était qu'affichée ; la page seule la faisait respecter.
const RECENT_MS = 15 * 60 * 1000;
async function exigerRecent(sql, j, k, mdp) {
  if (j.emis > Date.now() - RECENT_MS) return;
  if (!mdp) throw new Refus(401, "Par sécurité, reconnectez-vous : l'inscription du téléphone se fait dans le quart d'heure qui suit la connexion.");
  if (!(await reserverEssai(sql, j.id))) throw new Refus(429, "Trop d'essais : réessayez dans 15 minutes.");
  if (!mdpEgal(String(mdp), k.sel, k.empreinte)) { await echecEssai(sql, j.id); await attendre(600); throw new Refus(401, "Mot de passe incorrect."); }
  await rendreEssai(sql, j.id);
}
const doubleManque = (k) => doubleExigee() && !(k && k.totp_actif);


// actions ouvertes aux personnes (sans session d'administrateur)
// ---------- FIDAL Test (12/12/2026, arbitrages vocaux de JFD du 12/12) ----------
// Réservé aux TESTEURS : outil « fidaltest » ouvert par un profil (colonne « FIDAL Test » du tableau des accès,
// = ligne de carnet_outil) ; l'administrateur général voit tout. Le journal commun garde chaque OUVERTURE d'outil
// par un testeur et chaque RETOUR (appréciation par étoiles sur plusieurs critères + commentaires), par appli.
// Résumé pour le courriel d'un lundi sur deux : GET ?action=test_resume&cle=<FIDALTEST_CLE> (24 caractères au moins).
const TEST_OUTILS = { histo: "HISTO", paint: "PAINT", redpar: "REDPAR", travaux: "TRAVAUX", vitis: "VITIS", partage: "PARTAGE", volt: "VOLT" };   // VITIS ajouté le 12/12/2026 ; PARTAGE le 14/12/2026 (Test Maître)
/* 14/12/2026 (JFD, vocal) — DEUX NIVEAUX DE TEST : « FIDAL Test » pour les petites applis (colonne « FIDAL Test »,
   outil « fidaltest ») et « Test Maître » pour les outils maîtres mis à l'essai (colonne « Test Maître », outil
   « fidaltestmaitre ») ; deux colonnes distinctes pour donner l'un, l'autre ou les deux. VITIS = Test Maître. */
const TEST_NIVEAU = { vitis: "maitre", partage: "maitre", volt: "maitre" };   // 02/01/2027 (JFD) : VOLT en Test Maître   // 14/12/2026 (JFD) : PARTAGE ajouté à Test Maître
const droitTest = (outil) => (TEST_NIVEAU[outil] === "maitre" ? "fidaltestmaitre" : "fidaltest");
const TEST_CRITERES = { ergonomie: "Ergonomie", facilite: "Facilité de prise en main", rapidite: "Rapidité", fiabilite: "Fiabilité des résultats", utilite: "Utilité au quotidien" };
const TEST_COMMENTAIRES = { bien: "Ce qui fonctionne bien", bloque: "Ce qui bloque ou manque", idee: "Suggestion d'amélioration" };
async function preparerTest(sql) {
  await sql`CREATE TABLE IF NOT EXISTS carnet_test (id SERIAL PRIMARY KEY, personne_id INTEGER NOT NULL, genre TEXT NOT NULL,
    outil TEXT NOT NULL, notes JSONB, commentaires JSONB, le TIMESTAMPTZ NOT NULL DEFAULT NOW())`;
  // 15/12/2026 (JFD « on code tout ») : retour traité (« Vous l'avez demandé, c'est fait »), photo d'écran, défi, vote
  await sql`ALTER TABLE carnet_test ADD COLUMN IF NOT EXISTS traite_le TIMESTAMPTZ`;
  await sql`ALTER TABLE carnet_test ADD COLUMN IF NOT EXISTS reponse TEXT`;
  await sql`CREATE TABLE IF NOT EXISTS carnet_test_photo (test_id INTEGER PRIMARY KEY, donnees TEXT NOT NULL)`;
  await sql`CREATE TABLE IF NOT EXISTS carnet_test_reglage (cle TEXT PRIMARY KEY, valeur JSONB NOT NULL, le TIMESTAMPTZ NOT NULL DEFAULT NOW())`;
  await sql`CREATE TABLE IF NOT EXISTS carnet_test_vote (personne_id INTEGER PRIMARY KEY, choix TEXT NOT NULL, le TIMESTAMPTZ NOT NULL DEFAULT NOW())`;
}
/* 15/12/2026 — TEMPS GAGNÉ : dans le « Retour de test », le testeur dit combien de temps la tâche lui aurait pris sans
   l'outil et combien elle a pris avec (minutes) ; rangé dans notes.temps_sans / notes.temps_avec. */
const TEST_TEMPS_MAX = 2400;
const minutesTest = (v) => { const n = Math.round(Number(v)); return n >= 0 && n <= TEST_TEMPS_MAX ? n : null; };
/* 15/12/2026 — VOTE pour le prochain outil : candidats réglables par l'administrateur général (t_reglage) ;
   ceux-ci valent tant qu'il n'en a pas posé d'autres. */
const TEST_VOTE_DEFAUT = [
  { id: "moneta", nom: "MONETA", phrase: "Le clausier : retrouver et monter les clauses d'un acte." },
  { id: "countdown", nom: "COUNTDOWN", phrase: "Le calcul des frais d'acte, poste par poste." },
  { id: "consult", nom: "CONSULT", phrase: "Transformer un échange oral avec le client en consultation écrite." }
];
async function reglageTest(sql, cle, defaut) {
  const r = await sql`SELECT valeur, le FROM carnet_test_reglage WHERE cle = ${cle}`;
  return r.length ? { valeur: r[0].valeur, le: new Date(r[0].le).toISOString() } : { valeur: defaut, le: null };
}
async function testeur(sql, c) {
  const j = await jetonPersonne(sql, c.jeton);
  if (!j) throw new Refus(401, "Connexion expirée, reconnectez-vous.");
  const r = await sql`SELECT c.provisoire, c.mdp_le, p.prenom, p.nom, p.actif FROM carnet_compte c JOIN carnet_personne p ON p.id = c.personne_id WHERE c.personne_id = ${j.id}`;
  if (!r.length || !r[0].actif || j.emis < new Date(r[0].mdp_le).getTime() - 2000) throw new Refus(401, "Connexion expirée, reconnectez-vous.");
  if (r[0].provisoire) throw new Refus(400, "Choisissez d'abord votre mot de passe.");
  const admin = await estAdminGeneral(sql, j.id);
  const droits = admin ? {} : await accesDe(sql, j.id);
  if (!admin && !(droits.fidaltest > 0) && !(droits.fidaltestmaitre > 0)) throw new Refus(403, "FIDAL Test est réservé aux testeurs désignés.");
  await preparerTest(sql);
  return { id: j.id, admin, droits, nom: nomComplet(r[0]) };
}
// 14/12/2026 : un testeur n'agit que sur les outils de son niveau (FIDAL Test ou Test Maître) ; l'administrateur général sur tous
function outilTesteur(t, outil, refus) {
  if (!TEST_OUTILS[outil]) throw new Refus(400, refus || "Outil inconnu.");
  if (!t.admin && !(t.droits[droitTest(outil)] > 0))
    throw new Refus(403, TEST_NIVEAU[outil] === "maitre" ? "Cet outil est réservé aux testeurs « Test Maître »." : "Cet outil est réservé aux testeurs « FIDAL Test ».");
}
function lignesTest(rows) {
  return rows.map((x) => ({ id: Number(x.id), genre: x.genre, outil: x.outil, nom_outil: TEST_OUTILS[x.outil] || x.outil, testeur: [x.prenom, x.nom].filter(Boolean).join(" "),
    notes: x.notes || null, commentaires: x.commentaires || null, le: new Date(x.le).toISOString(),
    traite_le: x.traite_le ? new Date(x.traite_le).toISOString() : null, reponse: x.reponse || null, photo: !!x.a_photo }));
}
async function resumeTest(sql, jours) {
  await preparerTest(sql);
  const n = Math.min(Math.max(parseInt(jours, 10) || 14, 1), 92);
  const rows = await sql`SELECT t.*, (ph.test_id IS NOT NULL) AS a_photo, p.prenom, p.nom FROM carnet_test t JOIN carnet_personne p ON p.id = t.personne_id
    LEFT JOIN carnet_test_photo ph ON ph.test_id = t.id
    WHERE t.le > NOW() - make_interval(days => ${n}::int) ORDER BY t.outil, t.le`;
  const L = lignesTest(rows), parOutil = {};
  for (const id of Object.keys(TEST_OUTILS)) parOutil[id] = { outil: TEST_OUTILS[id], niveau: TEST_NIVEAU[id] === "maitre" ? "Test Maître" : "FIDAL Test", ouvertures: 0, testeurs: [], retours: [], moyennes: {}, erreurs: [], temps: { reponses: 0, sans: 0, avec: 0, gagne: 0 } };
  for (const x of L) {
    const o = parOutil[x.outil]; if (!o) continue;
    if (x.genre === "ouverture") { o.ouvertures++; if (!o.testeurs.includes(x.testeur)) o.testeurs.push(x.testeur); }
    else if (x.genre === "erreur") {   // 13/12/2026 : erreurs regroupées par message (nombre, testeurs, dernière fois)
      const m = (x.commentaires && x.commentaires.message) || "";
      let e = o.erreurs.find((y) => y.message === m);
      if (!e) { e = { message: m, nombre: 0, testeurs: [], derniere: x.le }; o.erreurs.push(e); }
      e.nombre++; if (!e.testeurs.includes(x.testeur)) e.testeurs.push(x.testeur); e.derniere = x.le;
    }
    else if (x.genre === "retour") {
      o.retours.push({ testeur: x.testeur, le: x.le, notes: x.notes, commentaires: x.commentaires, traite_le: x.traite_le, photo: x.photo });
      const sans = x.notes && minutesTest(x.notes.temps_sans), avec = x.notes && minutesTest(x.notes.temps_avec);
      if (sans != null) { o.temps.reponses++; o.temps.sans += sans; o.temps.avec += avec || 0; o.temps.gagne += Math.max(0, sans - (avec || 0)); }
    }
  }
  for (const o of Object.values(parOutil)) for (const k of Object.keys(TEST_CRITERES)) {
    const v = o.retours.map((r) => Number(r.notes && r.notes[k])).filter((x) => x >= 1 && x <= 5);
    o.moyennes[k] = v.length ? Math.round((v.reduce((a, b) => a + b, 0) / v.length) * 10) / 10 : null;
  }
  const total = Object.values(parOutil).reduce((a, o) => ({ reponses: a.reponses + o.temps.reponses, gagne: a.gagne + o.temps.gagne }), { reponses: 0, gagne: 0 });
  const cand = (await reglageTest(sql, "vote", TEST_VOTE_DEFAUT)).valeur;
  const votes = await sql`SELECT choix, COUNT(*)::int AS n FROM carnet_test_vote GROUP BY choix`;
  return { outil: "FIDAL Test", genere_le: new Date().toISOString(), periode_jours: n, criteres: TEST_CRITERES, commentaires: TEST_COMMENTAIRES, par_outil: Object.values(parOutil),
    temps_gagne_minutes: total.gagne, temps_reponses: total.reponses,   // 15/12/2026 : temps gagné déclaré par les testeurs sur la période
    vote: cand.map((c) => ({ nom: c.nom, voix: (votes.find((v) => v.choix === c.id) || {}).n || 0 })) };
}

// ---------- MESURE DE L'USAGE (14/12/2026, piste 4 du 13/12 retenue par JFD, priorité élevée) ----------
// Chaque ouverture d'un outil depuis le lanceur (FIDAL Apps, et FIDAL Test) par une personne connectée est notée :
// qui, quel outil, d'où, quand — JAMAIS le contenu d'un dossier. Une même ouverture répétée dans les deux minutes
// n'est comptée qu'une fois. Lecture réservée à l'écran d'administration de CARNET (vue « Usage »).
const USAGE_SOURCES = ["lanceur", "test", "phare"];
let _usagePret = false;
async function preparerUsage(sql) {
  if (_usagePret) return;
  await sql`CREATE TABLE IF NOT EXISTS carnet_usage (id SERIAL PRIMARY KEY, personne_id INTEGER NOT NULL, outil TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'lanceur', le TIMESTAMPTZ NOT NULL DEFAULT NOW())`;
  await sql`CREATE INDEX IF NOT EXISTS carnet_usage_le ON carnet_usage (le)`;
  _usagePret = true;
}
let _claudePret = false;
async function preparerClaude(sql) {
  if (_claudePret) return;
  await sql`CREATE TABLE IF NOT EXISTS carnet_claude (jour DATE NOT NULL, empreinte TEXT NOT NULL, personne_id INTEGER, courriel_c TEXT,
    nom TEXT, licence TEXT, conversation INTEGER, cowork INTEGER, code INTEGER, unifie INTEGER, periode TEXT,
    le TIMESTAMPTZ NOT NULL DEFAULT NOW(), PRIMARY KEY (jour, empreinte))`;
  _claudePret = true;
}
// 17/12/2026 — consommation Claude : les huit derniers relevés, par membre (lecture pour le tableau de bord)
async function lectureClaude(sql) {
  await preparerClaude(sql);
  const jours = (await sql`SELECT DISTINCT jour FROM carnet_claude ORDER BY jour DESC LIMIT 8`).map((x) => String(x.jour instanceof Date ? x.jour.toISOString().slice(0, 10) : x.jour).slice(0, 10)).reverse();
  if (!jours.length) return { jours: [], dernier: null, periode: null, membres: [] };
  const rows = await sql`SELECT c.*, to_char(c.jour, 'YYYY-MM-DD') AS j, p.prenom, p.nom AS pnom, p.initiales FROM carnet_claude c
    LEFT JOIN carnet_personne p ON p.id = c.personne_id WHERE c.jour >= ${jours[0]} ORDER BY c.jour`;
  const dernier = jours[jours.length - 1], par = new Map();
  for (const x of rows) {
    if (!par.has(x.empreinte)) par.set(x.empreinte, { serie: {}, ligne: null });
    const e = par.get(x.empreinte);
    const total = (x.conversation || 0) + (x.cowork || 0) + (x.code || 0);
    e.serie[x.j] = total;
    if (x.j === dernier) e.ligne = x;
  }
  const membres = [];
  for (const e of par.values()) {
    const x = e.ligne; if (!x) continue;
    let courriel = ""; try { courriel = dechiffrer(x.courriel_c); } catch { courriel = ""; }
    const nomCarnet = [x.prenom, x.pnom].filter(Boolean).join(" ");
    const qui = String(x.initiales || "").replace(/-/g, "").toUpperCase()
      || (nomCarnet ? nomCarnet.split(/[\s-]+/).map((w) => w[0]).join("").toUpperCase().slice(0, 4) : (courriel.split("@")[0] || "?").slice(0, 3).toUpperCase());
    membres.push({ qui, pid: x.personne_id || null, nom: nomCarnet || x.nom || courriel.split("@")[0] || "?", email: courriel, carnet: !!x.personne_id, licence: x.licence,
      conversation: x.conversation, cowork: x.cowork, code: x.code, unifie: x.unifie, serie: jours.map((j) => (j in e.serie ? e.serie[j] : null)) });
  }
  return { jours, dernier, periode: rows.length ? rows[rows.length - 1].periode : null, membres };
}
async function personneConnectee(sql, c) {
  const j = await jetonPersonne(sql, c.jeton);
  if (!j) throw new Refus(401, "Connexion expirée, reconnectez-vous.");
  const r = await sql`SELECT c.mdp_le, p.actif FROM carnet_compte c JOIN carnet_personne p ON p.id = c.personne_id WHERE c.personne_id = ${j.id}`;
  if (!r.length || !r[0].actif || j.emis < new Date(r[0].mdp_le).getTime() - 2000) throw new Refus(401, "Connexion expirée, reconnectez-vous.");
  return j.id;
}

/* 18/12/2026 (JFD, arbitrage du 17/12 au soir) — TEMPS D'UTILISATION MESURÉ, et non plus déclaré : tant qu'un outil est
   ouvert ET visible à l'écran dans le lanceur, la page envoie un signal par minute (u_presence). Une ligne par personne,
   outil et minute ; le cumul donne le temps d'utilisation par outil et par personne. Jamais le contenu d'un dossier. */
let _presencePret = false;
async function preparerPresence(sql) {
  if (_presencePret) return;
  await sql`CREATE TABLE IF NOT EXISTS carnet_presence (personne_id INTEGER NOT NULL, outil TEXT NOT NULL,
    minute TIMESTAMPTZ NOT NULL, source TEXT NOT NULL DEFAULT 'lanceur', PRIMARY KEY (personne_id, outil, minute))`;
  await sql`CREATE INDEX IF NOT EXISTS carnet_presence_minute ON carnet_presence (minute)`;
  _presencePret = true;
}
// 18/12/2026 : personnes actives dont un profil allumé ouvre FIDAL Test ou Test Maître (alertes « testeur inactif », classement)
async function testeursTous(sql) {
  try {
    const r = await sql`SELECT pp.personne_id, p.outils FROM carnet_profil_personne pp JOIN carnet_profil p ON p.id = pp.profil
      JOIN carnet_personne x ON x.id = pp.personne_id WHERE x.actif`;
    const ids = new Set();
    for (const x of r) {
      const o = typeof x.outils === "string" ? JSON.parse(x.outils || "[]") : (x.outils || []);
      if (Array.isArray(o) && (o.includes("fidaltest") || o.includes("fidaltestmaitre"))) ids.add(x.personne_id);
    }
    return ids;
  } catch (e) { console.error("[carnet] testeursTous", e); return new Set(); }
}
// 18/12/2026 : appels payants du mois par outil, lus dans MORNING (/api/couts) de serveur à serveur, avec la connexion de
// l'administrateur ; MORNING muet ou lent → null (le tableau affiche « relevé indisponible »)
async function coutsMorning(jeton) {
  try {
    const r = await fetch("https://connexion-omega.vercel.app/api/couts", { headers: { "X-Carnet-Jeton": String(jeton || "") }, signal: AbortSignal.timeout(9000) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) return { erreur: d.erreur || ("MORNING : erreur " + r.status) };
    return { mois: d.mois, total: d.total, estime_jour: d.estime_jour, total_avec_jour: d.total_avec_jour, facture_jusqu_au: d.facture_jusqu_au,
      outils: (d.outils || []).map((o) => ({ outil: o.outil, cout: o.cout, estime_jour: o.estime_jour, jours_actifs: o.jours_actifs })) };
  } catch (e) { return { erreur: "MORNING ne répond pas" }; }
}

const actionsPersonnes = {
  // mesure de l'usage : une ouverture d'outil (lanceur, FIDAL Test ou PHARE)
  async u_ouverture(sql, c) {
    const id = await personneConnectee(sql, c), outil = texte(c.outil, 30).toLowerCase();
    if (!/^[a-z0-9][a-z0-9_-]{1,29}$/.test(outil)) throw new Refus(400, "Outil inconnu.");
    const source = USAGE_SOURCES.includes(c.source) ? c.source : "lanceur";
    await preparerUsage(sql);
    const deja = await sql`SELECT 1 FROM carnet_usage WHERE personne_id = ${id} AND outil = ${outil} AND le > NOW() - INTERVAL '2 minutes' LIMIT 1`;
    if (!deja.length) await sql`INSERT INTO carnet_usage (personne_id, outil, source) VALUES (${id}, ${outil}, ${source})`;
    return { ok: true };
  },
  // 18/12/2026 — temps d'utilisation mesuré : un signal par minute tant que l'outil est ouvert et visible (voir preparerPresence)
  async u_presence(sql, c) {
    const id = await personneConnectee(sql, c), outil = texte(c.outil, 30).toLowerCase();
    if (!/^[a-z0-9][a-z0-9_-]{1,29}$/.test(outil)) throw new Refus(400, "Outil inconnu.");
    const source = USAGE_SOURCES.includes(c.source) ? c.source : "lanceur";
    await preparerPresence(sql);
    await sql`INSERT INTO carnet_presence (personne_id, outil, minute, source) VALUES (${id}, ${outil}, date_trunc('minute', NOW()), ${source})
      ON CONFLICT DO NOTHING`;
    return { ok: true };
  },
  /* 17/12/2026 (JFD : tableau de consommation Claude par utilisateur, selon la licence de chacun ; formule Team, donc
     pas de clé d'analyse : « robot hebdomadaire ») — u_claude_import : le relevé lu chaque semaine dans l'Analytique de
     claude.ai (Tous les membres : Conversation, Cowork, Sessions Code, Messages unifiés) et dans Membres (type de siège),
     déposé par l'administrateur général depuis le tableau de bord. Une ligne par membre et par jour de relevé ;
     le courriel est chiffré, rapproché des fiches CARNET par son empreinte. Réservé à l'administrateur général. */
  async u_claude_import(sql, c) {
    const id = await personneConnectee(sql, c);
    if (!(await estAdminGeneral(sql, id))) throw new Refus(403, "Réservé à l'administrateur général.");
    const r = c.releve || {};
    const jour = /^\d{4}-\d{2}-\d{2}$/.test(String(r.jour || "")) ? String(r.jour) : new Date().toLocaleDateString("sv-SE", { timeZone: "Europe/Paris" });
    const periode = texte(r.periode, 20) || "30j";
    const membres = Array.isArray(r.membres) ? r.membres.slice(0, 500) : [];
    if (!membres.length) throw new Refus(400, "Relevé vide : aucun membre.");
    await preparerClaude(sql);
    const nb = (v) => { if (v === null || v === undefined || v === "") return null; const n = parseInt(String(v).replace(/[\s\u202f\u00a0]/g, ""), 10); return Number.isFinite(n) && n >= 0 ? n : null; };
    let n = 0, reconnus = 0; const ecartes = [];
    for (const m of membres) {
      const courriel = texte(m && m.email, 200).toLowerCase(), emp = empreinteCourriel(courriel);
      if (!emp) { ecartes.push(texte(m && m.nom, 80) || "(sans courriel)"); continue; }
      const lic = String((m && m.licence) || "").toLowerCase();
      const licence = lic.startsWith("prem") ? "premium" : lic.startsWith("stand") ? "standard" : null;
      const p = await sql`SELECT id FROM carnet_personne WHERE courriel_empreinte = ${emp} LIMIT 1`;
      if (p.length) reconnus++;
      await sql`INSERT INTO carnet_claude (jour, empreinte, personne_id, courriel_c, nom, licence, conversation, cowork, code, unifie, periode)
        VALUES (${jour}, ${emp}, ${p.length ? p[0].id : null}, ${chiffrer(courriel)}, ${texte(m.nom, 80) || null}, ${licence},
          ${nb(m.conversation)}, ${nb(m.cowork)}, ${nb(m.code)}, ${nb(m.unifie)}, ${periode})
        ON CONFLICT (jour, empreinte) DO UPDATE SET personne_id = EXCLUDED.personne_id, courriel_c = EXCLUDED.courriel_c, nom = EXCLUDED.nom,
          licence = EXCLUDED.licence, conversation = EXCLUDED.conversation, cowork = EXCLUDED.cowork, code = EXCLUDED.code,
          unifie = EXCLUDED.unifie, periode = EXCLUDED.periode, le = NOW()`;
      n++;
    }
    return { ok: true, jour, enregistres: n, reconnus, ecartes };
  },
  /* 17/12/2026 (JFD : « priorité du jour », « page à part ») — TABLEAU DE BORD D'UTILISATION, réservé à l'administrateur
     général. 18/12/2026 (les 13 arbitrages du 17/12 au soir) : la page reçoit les comptes BRUTS par personne, outil et jour
     (et par heure sur 48 heures) — ouvertures ET minutes d'utilisation mesurées — et calcule elle-même chaque période
     (24 heures, semaine, mois, depuis l'ouverture) et l'écart avec la période précédente : chiffres, titres et courbes
     suivent le bouton de période. S'y ajoutent : l'activité de la dernière heure comparée à l'habitude à cette heure-là
     (vitesse du globe), les testeurs (alertes, classement), FIDAL Test (avis, erreurs ; temps gagné et vote RETIRÉS),
     la consommation Claude par utilisateur et les appels payants du mois par outil (MORNING). Rien n'est écrit. */
  async u_tableau(sql, c) {
    const id = await personneConnectee(sql, c);
    if (!(await estAdminGeneral(sql, id))) throw new Refus(403, "Tableau de bord réservé à l'administrateur général.");
    await preparerUsage(sql); await preparerTest(sql); await preparerPresence(sql);
    const TZ = "Europe/Paris";
    const [jours, heures, rythme, heure, fluxU, fluxT, err, errMsg, ret, debut, tid, couts] = await Promise.all([
      sql`WITH u AS (SELECT personne_id AS p, outil AS o, to_char(le AT TIME ZONE ${TZ}, 'YYYY-MM-DD') AS j, COUNT(*)::int AS n
            FROM carnet_usage WHERE le > NOW() - INTERVAL '400 days' GROUP BY 1, 2, 3),
          m AS (SELECT personne_id AS p, outil AS o, to_char(minute AT TIME ZONE ${TZ}, 'YYYY-MM-DD') AS j, COUNT(*)::int AS mn
            FROM carnet_presence WHERE minute > NOW() - INTERVAL '400 days' GROUP BY 1, 2, 3)
        SELECT COALESCE(u.p, m.p) AS p, COALESCE(u.o, m.o) AS o, COALESCE(u.j, m.j) AS j, COALESCE(u.n, 0) AS n, COALESCE(m.mn, 0) AS mn
        FROM u FULL JOIN m ON u.p = m.p AND u.o = m.o AND u.j = m.j`,
      sql`WITH u AS (SELECT personne_id AS p, outil AS o, date_trunc('hour', le) AS h, COUNT(*)::int AS n
            FROM carnet_usage WHERE le > NOW() - INTERVAL '49 hours' GROUP BY 1, 2, 3),
          m AS (SELECT personne_id AS p, outil AS o, date_trunc('hour', minute) AS h, COUNT(*)::int AS mn
            FROM carnet_presence WHERE minute > NOW() - INTERVAL '49 hours' GROUP BY 1, 2, 3)
        SELECT COALESCE(u.p, m.p) AS p, COALESCE(u.o, m.o) AS o, COALESCE(u.h, m.h) AS h, COALESCE(u.n, 0) AS n, COALESCE(m.mn, 0) AS mn
        FROM u FULL JOIN m ON u.p = m.p AND u.o = m.o AND u.h = m.h`,
      sql`SELECT EXTRACT(ISODOW FROM le AT TIME ZONE ${TZ})::int AS d, EXTRACT(HOUR FROM le AT TIME ZONE ${TZ})::int AS h, COUNT(*)::int AS n
        FROM carnet_usage WHERE le > NOW() - INTERVAL '30 days' GROUP BY 1, 2`,
      sql`SELECT
          (SELECT COUNT(*)::int FROM carnet_usage WHERE le > NOW() - INTERVAL '1 hour') AS n,
          (SELECT COUNT(*)::int FROM carnet_presence WHERE minute > NOW() - INTERVAL '1 hour') AS mn,
          (SELECT COUNT(*)::float / 28 FROM carnet_usage u, generate_series(1, 28) AS d
            WHERE u.le > NOW() - d * INTERVAL '1 day' - INTERVAL '1 hour' AND u.le <= NOW() - d * INTERVAL '1 day') AS hab_n,
          (SELECT COUNT(*)::float / 28 FROM carnet_presence x, generate_series(1, 28) AS d
            WHERE x.minute > NOW() - d * INTERVAL '1 day' - INTERVAL '1 hour' AND x.minute <= NOW() - d * INTERVAL '1 day') AS hab_mn`,
      sql`SELECT u.le, u.outil, u.source, u.personne_id AS p FROM carnet_usage u ORDER BY u.le DESC LIMIT 60`,
      sql`SELECT t.le, t.outil, t.genre, t.commentaires->>'message' AS message, t.personne_id AS p
        FROM carnet_test t WHERE t.genre IN ('erreur', 'retour') ORDER BY t.le DESC LIMIT 30`,
      sql`SELECT outil, COUNT(*)::int AS t, COUNT(*) FILTER (WHERE le > NOW() - INTERVAL '7 days')::int AS sept
        FROM carnet_test WHERE genre = 'erreur' GROUP BY outil`,
      sql`SELECT t.le, t.outil, t.commentaires->>'message' AS message, t.personne_id AS p
        FROM carnet_test t WHERE t.genre = 'erreur' ORDER BY t.le DESC LIMIT 8`,
      sql`SELECT outil, notes, traite_le FROM carnet_test WHERE genre = 'retour'`,
      sql`SELECT LEAST((SELECT min(le) FROM carnet_usage), (SELECT min(minute) FROM carnet_presence)) AS le`,
      testeursTous(sql),
      coutsMorning(c.jeton)
    ]);
    // personnes citées (activité, journal, erreurs) + testeurs, avec leur dernière activité
    const ids = new Set([...tid]);
    for (const L of [jours, heures, fluxU, fluxT, errMsg]) for (const x of L) if (x.p) ids.add(Number(x.p));
    const liste = [...ids];
    const gens = liste.length ? await sql`SELECT p.id, p.prenom, p.nom, p.initiales, p.actif,
        GREATEST((SELECT max(le) FROM carnet_usage u WHERE u.personne_id = p.id), (SELECT max(minute) FROM carnet_presence x WHERE x.personne_id = p.id)) AS dernier
      FROM carnet_personne p WHERE p.id = ANY(${liste})` : [];
    const ini = (x) => String(x.initiales || "").replace(/-/g, "").toUpperCase()
      || ((String(x.prenom || "")[0] || "") + (String(x.nom || "")[0] || "")).toUpperCase() || "?";
    const iso = (d) => (d ? new Date(d).toISOString() : null);
    const nomDe = new Map(gens.map((g) => [Number(g.id), [g.prenom, g.nom].filter(Boolean).join(" ") || ini(g)]));
    // avis de FIDAL Test : nombre, non traités, notes moyennes par critère (le temps gagné n'est plus compté)
    const parCrit = {}, retOutil = {};
    let nonTraites = 0;
    for (const r of ret) {
      const n = r.notes || {};
      retOutil[r.outil] = (retOutil[r.outil] || 0) + 1;
      if (!r.traite_le) nonTraites++;
      for (const k of Object.keys(TEST_CRITERES)) { const v = Number(n[k]); if (v >= 1 && v <= 5) { (parCrit[k] = parCrit[k] || []).push(v); } }
    }
    const notes = Object.fromEntries(Object.entries(TEST_CRITERES).map(([k, lib]) => {
      const v = parCrit[k] || [];
      return [k, { libelle: lib, moyenne: v.length ? Math.round((v.reduce((a, b) => a + b, 0) / v.length) * 10) / 10 : null, n: v.length }];
    }));
    // journal : nom et prénom (JFD, 17/12), le plus récent en tête
    const flux = fluxU.map((x) => ({ le: iso(x.le), genre: "ouverture", outil: x.outil, source: x.source, p: x.p, nom: nomDe.get(Number(x.p)) || "?" }))
      .concat(fluxT.map((x) => ({ le: iso(x.le), genre: x.genre, outil: x.outil, source: "test", p: x.p, nom: nomDe.get(Number(x.p)) || "?", message: x.message || null })))
      .sort((a, b) => (a.le < b.le ? 1 : -1)).slice(0, 80);
    const h = heure[0] || {};
    return {
      version: 2, maintenant: new Date().toISOString(), depuis: iso(debut[0] && debut[0].le),
      personnes: gens.map((g) => ({ id: Number(g.id), qui: ini(g), nom: nomDe.get(Number(g.id)), actif: !!g.actif, testeur: tid.has(Number(g.id)), dernier: iso(g.dernier) })),
      jours: jours.map((x) => ({ p: Number(x.p), o: x.o, j: x.j, n: x.n, mn: x.mn })),
      heures: heures.map((x) => ({ p: Number(x.p), o: x.o, h: iso(x.h), n: x.n, mn: x.mn })),
      rythme,
      derniere_heure: { n: h.n || 0, mn: h.mn || 0, habitude_n: Math.round((h.hab_n || 0) * 100) / 100, habitude_mn: Math.round((h.hab_mn || 0) * 100) / 100 },
      outils_test: Object.fromEntries(Object.keys(TEST_OUTILS).map((k) => [k, TEST_NIVEAU[k] === "maitre" ? "maitre" : "test"])),
      flux,
      test: {
        outils: TEST_OUTILS, erreurs: err, retours_par_outil: retOutil,
        dernieres_erreurs: errMsg.map((e) => ({ le: iso(e.le), outil: e.outil, message: e.message, nom: nomDe.get(Number(e.p)) || "?" })),
        retours: ret.length, non_traites: nonTraites, notes
      },
      claude: await lectureClaude(sql).catch((e) => { console.error("[carnet] lectureClaude", e); return { jours: [], dernier: null, periode: null, membres: [], erreur: true }; }),
      couts
    };
  },
  // FIDAL Test : ouverture d'un outil par un testeur (traçage au journal)
  async t_ouverture(sql, c) {
    const t = await testeur(sql, c), outil = texte(c.outil, 20);
    outilTesteur(t, outil);
    await sql`INSERT INTO carnet_test (personne_id, genre, outil) VALUES (${t.id}, 'ouverture', ${outil})`;
    return { ok: true };
  },
  // FIDAL Test : retour d'un testeur — une note de 1 à 5 par critère (au moins une), commentaires facultatifs
  async t_retour(sql, c) {
    const t = await testeur(sql, c), outil = texte(c.outil, 20);
    outilTesteur(t, outil, "Choisissez l'outil essayé.");
    const notes = {}, commentaires = {};
    for (const k of Object.keys(TEST_CRITERES)) { const v = Math.round(Number(c.notes && c.notes[k])); if (v >= 1 && v <= 5) notes[k] = v; }
    for (const k of Object.keys(TEST_COMMENTAIRES)) { const v = String((c.commentaires && c.commentaires[k]) || "").trim().slice(0, 2000); if (v) commentaires[k] = v; }
    const sans = minutesTest(c.temps_sans), avec = minutesTest(c.temps_avec);
    const photo = typeof c.photo === "string" && /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(c.photo) && c.photo.length <= 900000 ? c.photo : null;
    if (c.photo && !photo) throw new Refus(400, "Photo refusée (format ou taille) : réessayez avec une capture plus petite.");
    if (!Object.keys(notes).length && !Object.keys(commentaires).length && sans == null && !photo) throw new Refus(400, "Donnez au moins une note ou un commentaire.");
    if (sans != null) { notes.temps_sans = sans; if (avec != null) notes.temps_avec = avec; }
    const r = await sql`INSERT INTO carnet_test (personne_id, genre, outil, notes, commentaires) VALUES (${t.id}, 'retour', ${outil}, ${JSON.stringify(notes)}::jsonb, ${JSON.stringify(commentaires)}::jsonb) RETURNING id`;
    if (photo) await sql`INSERT INTO carnet_test_photo (test_id, donnees) VALUES (${r[0].id}, ${photo})`;
    return { ok: true, id: Number(r[0].id) };
  },
  /* 13/12/2026 (JFD « ok » : erreurs notées automatiquement) — FIDAL Test : une erreur affichée par un outil à un
     testeur est inscrite au journal (genre « erreur », message dans commentaires.message, 300 caractères au plus).
     Le même message, du même testeur, pour le même outil n'est inscrit qu'une fois par tranche de 10 minutes. */
  async t_erreur(sql, c) {
    const t = await testeur(sql, c), outil = texte(c.outil, 20);
    outilTesteur(t, outil);
    const message = String(c.message || "").replace(/\s+/g, " ").trim().slice(0, 300);
    if (!message) throw new Refus(400, "Message vide.");
    const deja = await sql`SELECT 1 FROM carnet_test WHERE personne_id = ${t.id} AND genre = 'erreur' AND outil = ${outil}
      AND commentaires->>'message' = ${message} AND le > NOW() - INTERVAL '10 minutes' LIMIT 1`;
    if (!deja.length) await sql`INSERT INTO carnet_test (personne_id, genre, outil, commentaires) VALUES (${t.id}, 'erreur', ${outil}, ${JSON.stringify({ message })}::jsonb)`;
    return { ok: true };
  },
  // FIDAL Test : le testeur voit ses retours ; l'administrateur général voit le journal complet (retours et ouvertures)
  async t_journal(sql, c) {
    const t = await testeur(sql, c);
    const rows = t.admin
      ? await sql`SELECT t.*, (ph.test_id IS NOT NULL) AS a_photo, p.prenom, p.nom FROM carnet_test t JOIN carnet_personne p ON p.id = t.personne_id LEFT JOIN carnet_test_photo ph ON ph.test_id = t.id ORDER BY t.le DESC LIMIT 500`
      : await sql`SELECT t.*, (ph.test_id IS NOT NULL) AS a_photo, p.prenom, p.nom FROM carnet_test t JOIN carnet_personne p ON p.id = t.personne_id LEFT JOIN carnet_test_photo ph ON ph.test_id = t.id WHERE t.personne_id = ${t.id} AND t.genre = 'retour' ORDER BY t.le DESC LIMIT 200`;
    return { admin: t.admin, outils: TEST_OUTILS, niveaux: TEST_NIVEAU, criteres: TEST_CRITERES, commentaires: TEST_COMMENTAIRES, lignes: lignesTest(rows) };
  },
  /* 15/12/2026 (JFD « on code tout pour voir ce que ça donne ») — ajouts à FIDAL Test :
     t_etat : ce que le testeur voit en arrivant (ses chiffres pour les badges, le défi de la semaine, le vote,
              ses retours traités) ; t_photo : la capture jointe à un retour (son auteur ou l'administrateur général) ;
     t_traiter : l'administrateur général marque un retour « fait », avec un mot de réponse ;
     t_vote : un vote par testeur (modifiable) ; t_reglage : l'administrateur général pose le défi ou les candidats. */
  async t_etat(sql, c) {
    const t = await testeur(sql, c);
    const ouv = await sql`SELECT outil, COUNT(*)::int AS n FROM carnet_test WHERE personne_id = ${t.id} AND genre = 'ouverture' GROUP BY outil`;
    const ret = await sql`SELECT id, outil, notes, le, traite_le, reponse FROM carnet_test WHERE personne_id = ${t.id} AND genre = 'retour' ORDER BY le DESC LIMIT 200`;
    const defi = (await reglageTest(sql, "defi", null));
    const cand = (await reglageTest(sql, "vote", TEST_VOTE_DEFAUT)).valeur;
    const mien = await sql`SELECT choix FROM carnet_test_vote WHERE personne_id = ${t.id}`;
    const votes = await sql`SELECT choix, COUNT(*)::int AS n FROM carnet_test_vote GROUP BY choix`;
    const gagne = ret.reduce((a, x) => { const s = x.notes && minutesTest(x.notes.temps_sans); return s == null ? a : a + Math.max(0, s - (minutesTest(x.notes.temps_avec) || 0)); }, 0);
    let equipe = null;
    if (t.admin) {
      const tous = await sql`SELECT notes FROM carnet_test WHERE genre = 'retour' AND notes ? 'temps_sans'`;
      equipe = tous.reduce((a, x) => a + Math.max(0, (minutesTest(x.notes.temps_sans) || 0) - (minutesTest(x.notes.temps_avec) || 0)), 0);
    }
    return { admin: t.admin, nom: t.nom,
      ouvertures: Object.fromEntries(ouv.map((x) => [x.outil, x.n])),
      retours: ret.map((x) => ({ id: Number(x.id), outil: x.outil, nom_outil: TEST_OUTILS[x.outil] || x.outil, le: new Date(x.le).toISOString(),
        traite_le: x.traite_le ? new Date(x.traite_le).toISOString() : null, reponse: x.reponse || null })),
      temps_gagne_minutes: gagne, temps_gagne_equipe: equipe,
      defi: defi.valeur ? Object.assign({}, defi.valeur, { pose_le: defi.le }) : null,
      vote: { candidats: cand, mon_choix: mien.length ? mien[0].choix : null, voix: Object.fromEntries(votes.map((v) => [v.choix, v.n])) } };
  },
  async t_photo(sql, c) {
    const t = await testeur(sql, c), id = parseInt(c.id, 10);
    const r = await sql`SELECT ph.donnees, t.personne_id FROM carnet_test_photo ph JOIN carnet_test t ON t.id = ph.test_id WHERE ph.test_id = ${id}`;
    if (!r.length || (!t.admin && r[0].personne_id !== t.id)) throw new Refus(404, "Photo introuvable.");
    return { photo: r[0].donnees };
  },
  async t_traiter(sql, c) {
    const t = await testeur(sql, c);
    if (!t.admin) throw new Refus(403, "Réservé à l'administrateur général.");
    const id = parseInt(c.id, 10), annuler = !!c.annuler, reponse = String(c.reponse || "").trim().slice(0, 300);
    const r = annuler
      ? await sql`UPDATE carnet_test SET traite_le = NULL, reponse = NULL WHERE id = ${id} AND genre = 'retour' RETURNING id`
      : await sql`UPDATE carnet_test SET traite_le = NOW(), reponse = ${reponse || null} WHERE id = ${id} AND genre = 'retour' RETURNING id`;
    if (!r.length) throw new Refus(404, "Retour introuvable.");
    return { ok: true };
  },
  async t_vote(sql, c) {
    const t = await testeur(sql, c), choix = texte(c.choix, 30);
    const cand = (await reglageTest(sql, "vote", TEST_VOTE_DEFAUT)).valeur;
    if (!cand.some((x) => x.id === choix)) throw new Refus(400, "Choix inconnu.");
    await sql`INSERT INTO carnet_test_vote (personne_id, choix) VALUES (${t.id}, ${choix})
      ON CONFLICT (personne_id) DO UPDATE SET choix = EXCLUDED.choix, le = NOW()`;
    return { ok: true };
  },
  async t_reglage(sql, c) {
    const t = await testeur(sql, c);
    if (!t.admin) throw new Refus(403, "Réservé à l'administrateur général.");
    if (c.cle === "defi") {
      const texteDefi = String(c.texte || "").trim().slice(0, 300), outil = TEST_OUTILS[c.outil] ? c.outil : null;
      if (!texteDefi) { await sql`DELETE FROM carnet_test_reglage WHERE cle = 'defi'`; return { ok: true }; }
      await sql`INSERT INTO carnet_test_reglage (cle, valeur) VALUES ('defi', ${JSON.stringify({ texte: texteDefi, outil })}::jsonb)
        ON CONFLICT (cle) DO UPDATE SET valeur = EXCLUDED.valeur, le = NOW()`;
      return { ok: true };
    }
    if (c.cle === "vote") {
      const L = (Array.isArray(c.candidats) ? c.candidats : []).slice(0, 6).map((x) => ({
        id: texte(x && x.nom, 30).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, ""), nom: texte(x && x.nom, 30), phrase: texte(x && x.phrase, 160) })).filter((x) => x.id && x.nom);
      if (L.length < 2) throw new Refus(400, "Deux candidats au moins.");
      await sql`INSERT INTO carnet_test_reglage (cle, valeur) VALUES ('vote', ${JSON.stringify(L)}::jsonb)
        ON CONFLICT (cle) DO UPDATE SET valeur = EXCLUDED.valeur, le = NOW()`;
      await sql`DELETE FROM carnet_test_vote`;   // nouveaux candidats : on revote
      return { ok: true };
    }
    throw new Refus(400, "Réglage inconnu.");
  },
  async p_connexion(sql, c) {
    await preparerDouble(sql);
    const identifiant = texte(c.identifiant, 120).toLowerCase(), mdp = String(c.mdp || "");
    const refus = async () => { await attendre(600); throw new Refus(401, "Identifiant ou mot de passe incorrect."); };
    if (!identifiant || !mdp) return refus();
    const r = await sql`SELECT c.*, p.prenom, p.nom, p.actif FROM carnet_compte c JOIN carnet_personne p ON p.id = c.personne_id WHERE c.identifiant = ${identifiant}`;
    if (!r.length) { hacherMdp(mdp, "inconnu"); return refus(); }
    const k = r[0];
    if (k.bloque_jusqua && new Date(k.bloque_jusqua).getTime() > Date.now()) {
      const min = Math.ceil((new Date(k.bloque_jusqua).getTime() - Date.now()) / 60000);
      throw new Refus(429, `Trop d'essais : réessayez dans ${min} minute${min > 1 ? "s" : ""}.`);
    }
    // 28/12/2026 : l'essai est réservé avant de regarder le mot de passe (voir reserverEssai)
    if (!(await reserverEssai(sql, k.personne_id))) throw new Refus(429, "Trop d'essais : réessayez dans 15 minutes.");
    if (!mdpEgal(mdp, k.sel, k.empreinte)) { await echecEssai(sql, k.personne_id); return refus(); }
    if (!k.actif) { await echecEssai(sql, k.personne_id); return refus(); }
    if (k.provisoire && k.expire_le && new Date(k.expire_le).getTime() < Date.now()) {
      await rendreEssai(sql, k.personne_id);
      throw new Refus(401, "Ce mot de passe provisoire a expiré : demandez-en un nouveau.");
    }
    // 30/11/2026 — double authentification : poste reconnu, ou code du téléphone, ou code de secours
    let poste = null;
    if (k.totp_actif) {
      if (posteValide(c.poste, k)) poste = null;
      else if (c.code) {
        const brut = String(c.code).trim(), secret = dechiffrer(k.totp_c);
        let ok = false;
        const pas = secret ? verifierCode(secret, brut, k.totp_pas) : 0;
        if (pas) { ok = true; await sql`UPDATE carnet_compte SET totp_pas = ${pas} WHERE personne_id = ${k.personne_id}`; }
        else {
          const liste = Array.isArray(k.secours) ? k.secours : (typeof k.secours === "string" ? JSON.parse(k.secours) : []);
          const e = empreinteSecours(brut), reste = liste.filter((x) => x !== e);
          if (reste.length < liste.length) { ok = true; await sql`UPDATE carnet_compte SET secours = ${JSON.stringify(reste)}::jsonb WHERE personne_id = ${k.personne_id}`;
            await journaliser(sql, k.personne_id, nomComplet(k), "code de secours utilisé", `${reste.length} restant(s)`, "personne"); }
        }
        if (!ok) { await echecEssai(sql, k.personne_id); await attendre(600); throw new Refus(401, "Code incorrect."); }
        poste = creerPoste(k);
      } else if (c.deux_facteurs === true) { await rendreEssai(sql, k.personne_id); return { code_demande: true }; }
      else { await rendreEssai(sql, k.personne_id); throw new Refus(401, "Votre compte demande le code de votre téléphone : connectez-vous par PLATEFORME ou par le lanceur FIDAL Apps."); }
    }
    // mot de passe et code vérifiés : la suite (plage d'accès) n'est plus un essai manqué
    await rendreEssai(sql, k.personne_id);
    // 08/12/2026 : plage d'accès de 8 h à 19 h, jours ouvrés (le mot de passe et le code sont vérifiés avant d'en rien dire)
    const pl = plage();
    const libre = await libreDePlage(sql, k.personne_id);   // lot 10
    if (!pl.ouvert && !libre && !(await urgenceEnCours(sql, k.personne_id))) {
      // le poste reconnu (code du téléphone déjà consommé) est rendu avec l'écran de fermeture : la demande d'urgence le renverra
      if (c.urgence !== true) throw refusFerme(pl, poste ? { poste } : null);
      const u = await demanderUrgence(sql, k, pl, texte(c.motif, 300));
      if (!u.accorde) throw refusFerme(pl, Object.assign({ urgence: u }, poste ? { poste } : {}));
    }
    await sql`UPDATE carnet_compte SET echecs = 0, bloque_jusqua = NULL, derniere_connexion = NOW() WHERE personne_id = ${k.personne_id}`;
    const j = creerJetonPersonne(k.personne_id, c.lanceur === true && c._origine === ORIGINE_LANCEUR && !k.provisoire);
    const plageFin = libre ? null : finAcces(plage(), await urgenceEnCours(sql, k.personne_id));   // lot 10
    return { jeton: j.jeton, expire: j.expire, provisoire: !!k.provisoire, poste, double: etatDouble(k), personne: { prenom: k.prenom, nom: k.nom }, contact: await contactAdmin(sql),
      plage: { libre, fin: plageFin, urgence: !libre && !plage().ouvert },
      acces: (k.provisoire || doubleManque(k)) ? {} : await accesDe(sql, k.personne_id), actes_taxes: (k.provisoire || doubleManque(k)) ? false : await actesTaxesDe(sql, k.personne_id) };
  },

  // remplacement du mot de passe par la personne elle-même (obligatoire tant qu'il est provisoire)
  async p_changer(sql, c) {
    const j = await jetonPersonne(sql, c.jeton);
    if (!j) throw new Refus(401, "Connexion expirée, reconnectez-vous.");
    const ancien = String(c.ancien || ""), nouveau = String(c.nouveau || "");
    const r = await sql`SELECT c.*, p.actif FROM carnet_compte c JOIN carnet_personne p ON p.id = c.personne_id WHERE c.personne_id = ${j.id}`;
    if (!r.length || !r[0].actif || j.emis < new Date(r[0].mdp_le).getTime() - 2000) throw new Refus(401, "Connexion expirée, reconnectez-vous.");
    // 28/12/2026 (revue de sécurité, constat 5) : les essais de l'ancien mot de passe sont comptés comme ceux de la connexion
    if (!(await reserverEssai(sql, j.id))) throw new Refus(429, "Trop d'essais : réessayez dans 15 minutes.");
    if (!mdpEgal(ancien, r[0].sel, r[0].empreinte)) { await echecEssai(sql, j.id); await attendre(600); throw new Refus(400, "Le mot de passe actuel est incorrect."); }
    await rendreEssai(sql, j.id);
    if (nouveau.length < MDP_LONGUEUR_MIN) throw new Refus(400, `Le nouveau mot de passe doit compter au moins ${MDP_LONGUEUR_MIN} caractères.`);
    if (nouveau.length > 200) throw new Refus(400, "Le nouveau mot de passe est trop long.");
    if (nouveau === ancien) throw new Refus(400, "Le nouveau mot de passe doit être différent de l'ancien.");
    if (r[0].identifiant.length >= 4 && sansAccents(nouveau).includes(r[0].identifiant)) throw new Refus(400, "Le mot de passe ne doit pas contenir votre identifiant.");
    const sel = crypto.randomBytes(16).toString("base64url");
    await sql`UPDATE carnet_compte SET sel = ${sel}, empreinte = ${hacherMdp(nouveau, sel)}, provisoire = FALSE, expire_le = NULL,
              mdp_le = NOW(), demande_le = NULL, echecs = 0, bloque_jusqua = NULL WHERE personne_id = ${j.id}`;
    const p = await sql`SELECT prenom, nom FROM carnet_personne WHERE id = ${j.id}`;
    await journaliser(sql, j.id, nomComplet(p[0]), "mot de passe personnalisé", null, "personne");
    const n = creerJetonPersonne(j.id, j.long || (c.lanceur === true && c._origine === ORIGINE_LANCEUR));
    return { ok: true, jeton: n.jeton, expire: n.expire, provisoire: false, contact: await contactAdmin(sql), acces: await accesDe(sql, j.id), actes_taxes: await actesTaxesDe(sql, j.id) };
  },

  // 29/12/2026 — vraie déconnexion d'une personne : la connexion présentée est annulée jusqu'à son terme (sans effet si elle est déjà expirée)
  async p_deconnexion(sql, c) {
    const jeton = String(c.jeton || "");
    if (lireJetonPersonne(jeton)) await revoquer(sql, jeton, Number(jeton.split(".")[2]));
    return { ok: true };
  },
  // droits de la personne connectée : appelé par la page d'accueil et par chaque outil à son ouverture
  async p_moi(sql, c) {
    const j = await jetonPersonne(sql, c.jeton);
    if (!j) throw new Refus(401, "Connexion expirée, reconnectez-vous.");
    await preparerDouble(sql);
    const r = await sql`SELECT c.provisoire, c.mdp_le, c.totp_actif, p.prenom, p.nom, p.actif FROM carnet_compte c JOIN carnet_personne p ON p.id = c.personne_id WHERE c.personne_id = ${j.id}`;
    if (!r.length || !r[0].actif || j.emis < new Date(r[0].mdp_le).getTime() - 2000) throw new Refus(401, "Connexion expirée, reconnectez-vous.");
    // 08/12/2026 : hors plage, plus d'accès (sauf administrateur général ou accès d'urgence en cours) ; dans la plage, une
    // connexion d'un jour antérieur ne vaut plus : on se connecte chaque matin
    const admin = await estAdminGeneral(sql, j.id), libre = admin || await libreDePlage(sql, j.id);   // lot 10 : notaires hors plage
    let plageFin = null, enUrgence = false;
    if (!libre) {
      const pl = plage(), urgence = await urgenceEnCours(sql, j.id);
      if (!pl.ouvert && !urgence) throw refusFerme(pl);
      if (pl.ouvert && !urgence && j.emis < pl.debutJour - 30 * 60000) throw new Refus(401, "Bonjour ! La connexion se refait chaque matin : reconnectez-vous.");
      plageFin = finAcces(pl, urgence); enUrgence = !pl.ouvert || (urgence > 0 && urgence >= plageFin);
    }
    let urgences;
    if (admin) { try { urgences = (await sql`SELECT u.id, u.motif, u.demande_le, p.prenom, p.nom FROM carnet_urgence u JOIN carnet_personne p ON p.id = u.personne_id
        WHERE u.statut = 'attente' AND u.demande_le > NOW() - INTERVAL '12 hours' ORDER BY u.demande_le`).map((x) => ({ id: Number(x.id), personne: [x.prenom, x.nom].filter(Boolean).join(" "), motif: x.motif || "", le: new Date(x.demande_le).toISOString() })); }
      catch { urgences = undefined; } }
    return { provisoire: !!r[0].provisoire, personne: { prenom: r[0].prenom, nom: r[0].nom }, double: etatDouble(r[0]), contact: await contactAdmin(sql), acces: (r[0].provisoire || doubleManque(r[0])) ? {} : await accesDe(sql, j.id), urgences,
      actes_taxes: (r[0].provisoire || doubleManque(r[0])) ? false : await actesTaxesDe(sql, j.id),
      plage: { libre, fin: plageFin, urgence: enUrgence },   // lot 10 : l'outil prévient avant la fin
      // 08/12/2026 (arbitrage de JFD du 04/12, COMMENTE) : les outils reconnaissent l'administrateur général par sa connexion,
      // et non plus par un mot de passe à part
      admin_general: (r[0].provisoire || doubleManque(r[0])) ? false : await adminGeneralDe(sql, j.id) };
  },

  // 08/12/2026 — l'administrateur général accorde ou refuse un accès d'urgence ; lot 10 : accordé jusqu'à minuit (heure de Paris)
  async p_urgence_decider(sql, c) {
    const j = await jetonPersonne(sql, c.jeton); if (!j) throw new Refus(401, "Connexion expirée, reconnectez-vous.");
    if (!(await estAdminGeneral(sql, j.id))) throw new Refus(403, "Réservé à l'administrateur général.");
    const id = Math.floor(Number(c.id) || 0), oui = c.decision === "accorder";
    if (!id || !["accorder", "refuser"].includes(c.decision)) throw new Refus(400, "Décision illisible.");
    const qui = await sql`SELECT prenom, nom FROM carnet_personne WHERE id = ${j.id}`, nomAdmin = nomComplet(qui[0] || {});
    const r = oui
      ? await sql`UPDATE carnet_urgence SET statut = 'accordee', debut = NOW(), fin = ${new Date(minuitParis()).toISOString()}::timestamptz, decide_par = ${nomAdmin}, decide_le = NOW() WHERE id = ${id} AND statut = 'attente' RETURNING personne_id`
      : await sql`UPDATE carnet_urgence SET statut = 'refusee', decide_par = ${nomAdmin}, decide_le = NOW() WHERE id = ${id} AND statut = 'attente' RETURNING personne_id`;
    if (!r.length) throw new Refus(404, "Demande introuvable ou déjà tranchée.");
    const p = await sql`SELECT prenom, nom FROM carnet_personne WHERE id = ${r[0].personne_id}`;
    await journaliser(sql, r[0].personne_id, nomComplet(p[0] || {}), oui ? "accès d'urgence accordé jusqu'à minuit" : "accès d'urgence refusé", "par " + nomAdmin, "personne");
    return { ok: true, decision: c.decision };
  },

  // 30/11/2026 — inscription à la double authentification : 1) secret proposé (non actif), 2) validé par un premier code
  // 28/12/2026 (revue de sécurité, constat 5 ; JFD : « OK ») : une connexion restée ouverte ne suffit plus pour accrocher un
  // téléphone à un compte. Il faut s'être connecté dans le quart d'heure (le mot de passe vient d'être tapé), ou redonner le mot
  // de passe (champ « mdp », essais comptés). Voir exigerRecent.
  async p_double_init(sql, c) {
    await preparerDouble(sql);
    const j = await jetonPersonne(sql, c.jeton); if (!j) throw new Refus(401, "Connexion expirée, reconnectez-vous.");
    const r = await sql`SELECT c.identifiant, c.totp_actif, c.provisoire, c.mdp_le, c.sel, c.empreinte, p.prenom, p.nom FROM carnet_compte c JOIN carnet_personne p ON p.id = c.personne_id WHERE c.personne_id = ${j.id}`;
    if (!r.length || j.emis < new Date(r[0].mdp_le).getTime() - 2000) throw new Refus(401, "Connexion expirée, reconnectez-vous.");
    if (r[0].provisoire) throw new Refus(400, "Choisissez d'abord votre mot de passe.");
    if (r[0].totp_actif) throw new Refus(400, "La double authentification est déjà active sur votre compte.");
    await exigerRecent(sql, j, r[0], c.mdp);
    const secret = base32(crypto.randomBytes(20));
    await sql`UPDATE carnet_compte SET totp_c = ${chiffrer(secret)} WHERE personne_id = ${j.id}`;
    const libelle = encodeURIComponent("FIDAL Notaires:" + r[0].identifiant);
    return { secret, uri: `otpauth://totp/${libelle}?secret=${secret}&issuer=${encodeURIComponent("FIDAL Notaires")}&algorithm=SHA1&digits=6&period=30` };
  },
  async p_double_valider(sql, c) {
    await preparerDouble(sql);
    const j = await jetonPersonne(sql, c.jeton); if (!j) throw new Refus(401, "Connexion expirée, reconnectez-vous.");
    const r = await sql`SELECT c.*, p.prenom, p.nom FROM carnet_compte c JOIN carnet_personne p ON p.id = c.personne_id WHERE c.personne_id = ${j.id}`;
    if (!r.length || j.emis < new Date(r[0].mdp_le).getTime() - 2000) throw new Refus(401, "Connexion expirée, reconnectez-vous.");
    const k = r[0]; if (k.totp_actif) throw new Refus(400, "La double authentification est déjà active sur votre compte.");
    await exigerRecent(sql, j, k, c.mdp);
    const secret = dechiffrer(k.totp_c); if (!secret) throw new Refus(400, "Recommencez l'inscription.");
    const pas = verifierCode(secret, c.code, 0);
    if (!pas) { await attendre(500); throw new Refus(400, "Code incorrect : vérifiez l'heure du téléphone, puis saisissez le code affiché."); }
    const secours = codesSecours();
    const k2 = (await sql`UPDATE carnet_compte SET totp_actif = TRUE, totp_le = NOW(), totp_pas = ${pas}, secours = ${JSON.stringify(secours.map(empreinteSecours))}::jsonb, poste_le = NOW()
              WHERE personne_id = ${j.id} RETURNING personne_id, mdp_le, poste_le`)[0];
    await journaliser(sql, j.id, nomComplet(k), "double authentification activée", null, "personne");
    return { ok: true, secours, poste: creerPoste(k2), double: { actif: true, exigee: doubleExigee() } };
  },

  // « mot de passe oublié » : la demande est notée, JFD réinitialise depuis le tableau des accès (même réponse que l'identifiant existe ou non)
  async p_oubli(sql, c) {
    const identifiant = texte(c.identifiant, 120).toLowerCase();
    await attendre(400);
    if (identifiant) await sql`UPDATE carnet_compte SET demande_le = NOW() WHERE identifiant = ${identifiant}`;
    return { ok: true, contact: await contactAdmin(sql) };
  },
};

// ---------- CONNEXION DE L'ADMINISTRATION (28/12/2026, revue de sécurité, accord de JFD) ----------
// L'écran d'administration ne s'ouvre plus par le mot de passe partagé, mais par la connexion PERSONNELLE d'un administrateur
// général : identifiant, mot de passe, puis code du téléphone, demandé À CHAQUE FOIS (le poste reconnu ne dispense pas ici).
// Mêmes compteur d'essais et blocage que la connexion des personnes. Sans téléphone inscrit, l'administration reste fermée.
// La réponse est la même pour un mot de passe faux et pour une personne qui n'est pas administrateur général.
async function connexionAdmin(sql, c) {
  await preparerDouble(sql);
  const identifiant = texte(c.identifiant, 120).toLowerCase(), mdp = String(c.mdp || ""), brut = String(c.code || "").trim();
  const refus = async () => { await attendre(600); throw new Refus(401, "Identifiant ou mot de passe incorrect."); };
  if (!identifiant || !mdp) return refus();
  const r = await sql`SELECT c.*, p.prenom, p.nom, p.actif FROM carnet_compte c JOIN carnet_personne p ON p.id = c.personne_id WHERE c.identifiant = ${identifiant}`;
  if (!r.length) { hacherMdp(mdp, "inconnu"); return refus(); }
  const k = r[0], pid = k.personne_id;
  if (k.bloque_jusqua && new Date(k.bloque_jusqua).getTime() > Date.now()) {
    const min = Math.ceil((new Date(k.bloque_jusqua).getTime() - Date.now()) / 60000);
    throw new Refus(429, `Trop d'essais : réessayez dans ${min} minute${min > 1 ? "s" : ""}.`);
  }
  if (!(await reserverEssai(sql, pid))) throw new Refus(429, "Trop d'essais : réessayez dans 15 minutes.");
  if (!mdpEgal(mdp, k.sel, k.empreinte) || !k.actif || k.provisoire || !(await estAdminGeneral(sql, pid))) { await echecEssai(sql, pid); return refus(); }
  if (!k.totp_actif) {
    await rendreEssai(sql, pid);
    throw new Refus(403, "L'administration demande le code de votre téléphone : inscrivez d'abord votre téléphone depuis PLATEFORME, puis revenez ici.");
  }
  if (!brut) { await rendreEssai(sql, pid); return { code_demande: true }; }
  const secret = dechiffrer(k.totp_c);
  let ok = false;
  const pas = secret ? verifierCode(secret, brut, k.totp_pas) : 0;
  if (pas) { ok = true; await sql`UPDATE carnet_compte SET totp_pas = ${pas} WHERE personne_id = ${pid}`; }
  else {
    const liste = Array.isArray(k.secours) ? k.secours : (typeof k.secours === "string" ? JSON.parse(k.secours) : []);
    const e = empreinteSecours(brut), reste = liste.filter((x) => x !== e);
    if (reste.length < liste.length) { ok = true; await sql`UPDATE carnet_compte SET secours = ${JSON.stringify(reste)}::jsonb WHERE personne_id = ${pid}`;
      await journaliser(sql, pid, nomComplet(k), "code de secours utilisé", `${reste.length} restant(s)`, "personne"); }
  }
  if (!ok) { await echecEssai(sql, pid); await attendre(600); throw new Refus(401, "Code incorrect."); }
  await sql`UPDATE carnet_compte SET echecs = 0, bloque_jusqua = NULL, derniere_connexion = NOW() WHERE personne_id = ${pid}`;
  await journaliser(sql, pid, nomComplet(k), "connexion à l'administration", null, "personne");
  return { jeton: creerJeton(), personne: { prenom: k.prenom, nom: k.nom } };
}

// ---------- chiffrement des coordonnées (AES-256-GCM) ----------
function cleChiffrement() {
  const b = Buffer.from(String(process.env.CARNET_CLE_CHIFFREMENT || ""), "base64");
  if (b.length !== 32) throw new Error("Clé de chiffrement absente ou invalide (CARNET_CLE_CHIFFREMENT : 32 octets en base64).");
  return b;
}
function chiffrer(valeur) {
  const v = texte(valeur, 300);
  if (!v) return null;
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", cleChiffrement(), iv);
  const ct = Buffer.concat([c.update(v, "utf8"), c.final()]);
  return "v1:" + Buffer.concat([iv, c.getAuthTag(), ct]).toString("base64");
}
function dechiffrer(enc) {
  if (!enc) return "";
  if (!String(enc).startsWith("v1:")) return "";
  const b = Buffer.from(String(enc).slice(3), "base64");
  const d = crypto.createDecipheriv("aes-256-gcm", cleChiffrement(), b.subarray(0, 12));
  d.setAuthTag(b.subarray(12, 28));
  return Buffer.concat([d.update(b.subarray(28)), d.final()]).toString("utf8");
}
// empreinte du courriel (doublons) : HMAC avec la clé de chiffrement, le courriel n'est jamais stocké en clair
function empreinteCourriel(c) {
  const v = texte(c, 300).toLowerCase();
  if (!v || !v.includes("@")) return null;
  return crypto.createHmac("sha256", cleChiffrement()).update("courriel:" + v).digest("base64url");
}

// ---------- lecture des personnes ----------
async function personnes(sql, avecInactifs) {
  const lignes = avecInactifs
    ? await sql`SELECT p.*, s.nom AS site_nom, s.code_postal AS site_cp, s.adresse AS site_adresse, s.telephone AS site_tel
                FROM carnet_personne p LEFT JOIN carnet_site s ON s.id = p.site_id ORDER BY p.nom, p.prenom`
    : await sql`SELECT p.*, s.nom AS site_nom, s.code_postal AS site_cp, s.adresse AS site_adresse, s.telephone AS site_tel
                FROM carnet_personne p LEFT JOIN carnet_site s ON s.id = p.site_id WHERE p.actif ORDER BY p.nom, p.prenom`;
  return lignes.map((p) => ({
    id: p.id, nom: p.nom, prenom: p.prenom, civilite: p.civilite || "", categorie: p.categorie, initiales: p.initiales || "", sans_signature: !!p.sans_signature,
    actif: p.actif, inactif_le: p.inactif_le, maj_le: p.maj_le,
    ligne2: dechiffrer(p.ligne2_c), couleur: p.couleur || COULEURS[0], homonyme_verifie: !!p.homonyme_verifie,
    fonction: dechiffrer(p.fonction_c), service: dechiffrer(p.service_c), telephone: dechiffrer(p.telephone_c), portable: dechiffrer(p.portable_c), courriel: dechiffrer(p.courriel_c),
    site_id: p.site_id, site: p.site_id ? { nom: p.site_nom, code_postal: p.site_cp || "", adresse: p.site_adresse || "", telephone: p.site_tel || "" } : null,
  }));
}
async function journaliser(sql, personneId, personne, action, champs, origine = "ecran") {
  await sql`INSERT INTO carnet_journal (personne_id, personne, action, champs, origine)
            VALUES (${personneId}, ${personne}, ${action}, ${champs || null}, ${origine})`;
}
const nomComplet = (p) => [p.prenom, p.nom].filter(Boolean).join(" ");

function valider(c) {
  const p = {
    nom: texte(c.nom, 120),
    prenom: texte(c.prenom, 120),
    civilite: ["Monsieur", "Madame"].includes(c.civilite) ? c.civilite : null,
    categorie: c.categorie === "associe" ? "associe" : "collaborateur",
    initiales: texte(c.initiales, 10).toUpperCase() || null,
    site_id: Number.isFinite(parseInt(c.site_id, 10)) ? parseInt(c.site_id, 10) : null,
    fonction: texte(c.fonction, 120), service: texte(c.service, 160), telephone: texte(c.telephone, 40), portable: texte(c.portable, 40), sans_signature: c.sans_signature === true || c.sans_signature === "true", ligne2: texte(c.ligne2, 120), couleur: COULEURS.includes(c.couleur) ? c.couleur : COULEURS[0], courriel: texte(c.courriel, 200).toLowerCase(),
  };
  if (!p.nom) throw new Error("Le nom est obligatoire.");
  if (p.courriel && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(p.courriel)) throw new Error("Courriel invalide : " + p.courriel);
  return p;
}

// ---------- actions de l'administrateur ----------
const actions = {
  async liste(sql) {
    const [liste, sites] = await Promise.all([personnes(sql, true), sql`SELECT * FROM carnet_site ORDER BY nom`]);
    return { personnes: liste, sites };
  },

  async enregistrer(sql, c) {
    const p = valider(c);
    const emp = empreinteCourriel(p.courriel);
    const id = parseInt(c.id, 10);
    if (emp) {
      const autre = Number.isFinite(id)
        ? await sql`SELECT id, prenom, nom FROM carnet_personne WHERE courriel_empreinte = ${emp} AND id <> ${id}`
        : await sql`SELECT id, prenom, nom FROM carnet_personne WHERE courriel_empreinte = ${emp}`;
      if (autre.length) throw new Error(`Ce courriel est déjà celui de ${nomComplet(autre[0])}.`);
    }
    if (!Number.isFinite(id)) {
      const r = await sql`INSERT INTO carnet_personne (nom, prenom, civilite, categorie, initiales, site_id, sans_signature, fonction_c, service_c, ligne2_c, couleur, telephone_c, portable_c, courriel_c, courriel_empreinte)
        VALUES (${p.nom}, ${p.prenom}, ${p.civilite}, ${p.categorie}, ${p.initiales}, ${p.site_id}, ${p.sans_signature},
                ${chiffrer(p.fonction)}, ${chiffrer(p.service)}, ${chiffrer(p.ligne2)}, ${p.couleur}, ${chiffrer(p.telephone)}, ${chiffrer(p.portable)}, ${chiffrer(p.courriel)}, ${emp}) RETURNING id`;
      await journaliser(sql, r[0].id, nomComplet(p), "création", null);
      await profilsParDefaut(sql, r[0].id, p.categorie);
      return { ok: true, id: r[0].id };
    }
    const avant = (await personnes(sql, true)).find((x) => x.id === id);
    if (!avant) throw new Error("Personne introuvable.");
    if (c.service === undefined) p.service = avant.service;   // 05/11 : le champ « service » n'est plus saisi à l'écran, sa valeur est gardée
    const modifies = Object.keys(LIBELLES).filter((k) => String(avant[k] == null ? "" : avant[k]) !== String(p[k] == null ? "" : p[k]));
    if (!modifies.length) return { ok: true, id, inchange: true };
    await sql`UPDATE carnet_personne SET nom = ${p.nom}, prenom = ${p.prenom}, civilite = ${p.civilite}, categorie = ${p.categorie},
              initiales = ${p.initiales}, site_id = ${p.site_id}, sans_signature = ${p.sans_signature}, fonction_c = ${chiffrer(p.fonction)}, service_c = ${chiffrer(p.service)}, ligne2_c = ${chiffrer(p.ligne2)}, couleur = ${p.couleur},
              telephone_c = ${chiffrer(p.telephone)}, portable_c = ${chiffrer(p.portable)}, courriel_c = ${chiffrer(p.courriel)}, courriel_empreinte = ${emp}, maj_le = NOW()
              WHERE id = ${id}`;
    await journaliser(sql, id, nomComplet(p), "correction", modifies.map((k) => LIBELLES[k]).join(", "));
    return { ok: true, id };
  },

  // 05/11 : contrôle des doublons — « ce n'est pas un doublon » : les personnes désignées sortent de l'encadré des homonymes
  async homonyme_ok(sql, c) {
    const ids = (Array.isArray(c.ids) ? c.ids : []).map((x) => parseInt(x, 10)).filter(Number.isFinite);
    if (ids.length < 2) throw new Error("Il faut au moins deux personnes.");
    const r = await sql`UPDATE carnet_personne SET homonyme_verifie = TRUE WHERE id = ANY(${ids}) RETURNING id, prenom, nom`;
    for (const x of r) await journaliser(sql, x.id, nomComplet(x), "homonyme vérifié (pas un doublon)", null);
    return { ok: true };
  },

  async statut(sql, c) {
    const id = parseInt(c.id, 10), actif = !!c.actif;
    const r = await sql`UPDATE carnet_personne SET actif = ${actif}, inactif_le = ${actif ? null : new Date().toISOString()}, maj_le = NOW()
                        WHERE id = ${id} RETURNING prenom, nom`;
    if (!r.length) throw new Error("Personne introuvable.");
    await journaliser(sql, id, nomComplet(r[0]), actif ? "réactivation" : "passage inactif", null);
    return { ok: true };
  },

  async site_enregistrer(sql, c) {
    const nom = texte(c.nom, 80).toUpperCase(), id = parseInt(c.id, 10);
    if (!nom) throw new Error("Le nom du site est obligatoire.");
    const v = [texte(c.code_postal, 10), texte(c.adresse, 200), texte(c.telephone, 40)];
    if (Number.isFinite(id)) await sql`UPDATE carnet_site SET nom = ${nom}, code_postal = ${v[0]}, adresse = ${v[1]}, telephone = ${v[2]} WHERE id = ${id}`;
    else await sql`INSERT INTO carnet_site (nom, code_postal, adresse, telephone) VALUES (${nom}, ${v[0]}, ${v[1]}, ${v[2]})`;
    await journaliser(sql, null, "Site " + nom, Number.isFinite(id) ? "correction du site" : "création du site", null);
    return { ok: true };
  },

  async site_supprimer(sql, c) {
    const id = parseInt(c.id, 10);
    const n = await sql`SELECT COUNT(*)::int AS n FROM carnet_personne WHERE site_id = ${id}`;
    if (n[0].n) throw new Error(`Ce site est encore celui de ${n[0].n} personne${n[0].n > 1 ? "s" : ""} : changez-les de site d'abord.`);
    const r = await sql`DELETE FROM carnet_site WHERE id = ${id} RETURNING nom`;
    if (r.length) await journaliser(sql, null, "Site " + r[0].nom, "suppression du site", null);
    return { ok: true };
  },

  // import initial depuis les deux fichiers du Drive (lus dans le navigateur) ; les doublons de courriel sont écartés
  async importer(sql, c) {
    const lignes = Array.isArray(c.personnes) ? c.personnes.slice(0, 500) : [];
    const sitesIn = Array.isArray(c.sites) ? c.sites.slice(0, 50) : [];
    for (const s of sitesIn) {
      const nom = texte(s.nom, 80).toUpperCase();
      if (!nom) continue;
      await sql`INSERT INTO carnet_site (nom, code_postal, adresse, telephone) VALUES (${nom}, ${texte(s.code_postal, 10)}, ${texte(s.adresse, 200)}, ${texte(s.telephone, 40)})
                ON CONFLICT (nom) DO UPDATE SET
                  code_postal = COALESCE(NULLIF(carnet_site.code_postal, ''), EXCLUDED.code_postal),
                  adresse = COALESCE(NULLIF(carnet_site.adresse, ''), EXCLUDED.adresse),
                  telephone = COALESCE(NULLIF(carnet_site.telephone, ''), EXCLUDED.telephone)`;
    }
    const sites = await sql`SELECT id, nom FROM carnet_site`;
    const idSite = (n) => { const x = sites.find((s) => s.nom === texte(n, 80).toUpperCase()); return x ? x.id : null; };
    let crees = 0; const ecartes = [];
    for (const l of lignes) {
      let p;
      try { p = valider({ ...l, site_id: idSite(l.site) }); } catch (e) { ecartes.push(`${texte(l.prenom)} ${texte(l.nom)} : ${e.message}`); continue; }
      const emp = empreinteCourriel(p.courriel);
      if (emp && (await sql`SELECT 1 FROM carnet_personne WHERE courriel_empreinte = ${emp}`).length) { ecartes.push(`${nomComplet(p)} : déjà présent`); continue; }
      const r = await sql`INSERT INTO carnet_personne (nom, prenom, civilite, categorie, initiales, site_id, sans_signature, fonction_c, service_c, telephone_c, portable_c, courriel_c, courriel_empreinte)
        VALUES (${p.nom}, ${p.prenom}, ${p.civilite}, ${p.categorie}, ${p.initiales}, ${p.site_id}, ${p.sans_signature},
                ${chiffrer(p.fonction)}, ${chiffrer(p.service)}, ${chiffrer(p.telephone)}, ${chiffrer(p.portable)}, ${chiffrer(p.courriel)}, ${emp}) RETURNING id`;
      await journaliser(sql, r[0].id, nomComplet(p), "création", null, c.origine === "ronde" ? "ronde" : "import");
      await profilsParDefaut(sql, r[0].id, p.categorie);
      crees++;
    }
    return { ok: true, crees, ecartes };
  },

  // ronde avec le Drive lancée à la main depuis l'écran (simulation possible : rien n'est écrit)
  async ronde(sql, c) {
    return { ok: true, bilan: await ronde({ sql, personnes, journaliser, importer: actions.importer }, { simulation: !!c.simulation, origine: "ronde" }) };
  },

  // mesure de l'usage : tableau par mois, outil, site et personne (14/12/2026)
  async usage(sql, c) {
    await preparerUsage(sql);
    const mois = /^\d{4}-\d{2}$/.test(String(c.mois || "")) ? String(c.mois) : null;
    const parMois = await sql`SELECT to_char(le AT TIME ZONE 'Europe/Paris', 'YYYY-MM') AS mois, outil, COUNT(*)::int AS n, COUNT(DISTINCT personne_id)::int AS personnes
      FROM carnet_usage WHERE le > NOW() - INTERVAL '13 months' GROUP BY 1, 2 ORDER BY 1, 2`;
    const liste = [...new Set(parMois.map((x) => x.mois))].sort();
    const choisi = mois || liste[liste.length - 1] || null;
    let sites = [], gens = [], total = { n: 0, personnes: 0 };
    if (choisi) {
      sites = await sql`SELECT COALESCE(s.nom, 'Sans site') AS site, COUNT(*)::int AS n, COUNT(DISTINCT u.personne_id)::int AS personnes
        FROM carnet_usage u JOIN carnet_personne p ON p.id = u.personne_id LEFT JOIN carnet_site s ON s.id = p.site_id
        WHERE to_char(u.le AT TIME ZONE 'Europe/Paris', 'YYYY-MM') = ${choisi} GROUP BY 1 ORDER BY 2 DESC`;
      gens = await sql`SELECT p.prenom, p.nom, COALESCE(s.nom, '') AS site, COUNT(*)::int AS n, array_agg(DISTINCT u.outil ORDER BY u.outil) AS outils, max(u.le) AS dernier
        FROM carnet_usage u JOIN carnet_personne p ON p.id = u.personne_id LEFT JOIN carnet_site s ON s.id = p.site_id
        WHERE to_char(u.le AT TIME ZONE 'Europe/Paris', 'YYYY-MM') = ${choisi} GROUP BY p.id, p.prenom, p.nom, s.nom ORDER BY 4 DESC, p.nom`;
      const t = await sql`SELECT COUNT(*)::int AS n, COUNT(DISTINCT personne_id)::int AS personnes FROM carnet_usage WHERE to_char(le AT TIME ZONE 'Europe/Paris', 'YYYY-MM') = ${choisi}`;
      total = t[0];
    }
    return { mois: liste, choisi, total, par_mois: parMois, sites,
      personnes: gens.map((g) => ({ nom: [g.prenom, g.nom].filter(Boolean).join(" "), site: g.site, n: g.n, outils: g.outils, dernier: new Date(g.dernier).toISOString() })) };
  },

  async journal(sql) {
    return { lignes: await sql`SELECT le, personne, action, champs, origine FROM carnet_journal ORDER BY le DESC, id DESC LIMIT 500` };
  },

  async cles(sql) {
    return { cles: await sql`SELECT id, outil, debut, cree_le, revoquee_le, dernier_usage FROM carnet_cle ORDER BY revoquee_le NULLS FIRST, outil` };
  },
  async cle_creer(sql, c) {
    const outil = texte(c.outil, 60);
    if (!outil) throw new Error("Indiquez le nom de l'outil.");
    const cle = "carnet_" + crypto.randomBytes(32).toString("base64url");
    await sql`INSERT INTO carnet_cle (outil, empreinte, debut) VALUES (${outil}, ${sha256(cle).toString("base64url")}, ${cle.slice(0, 12)})`;
    await journaliser(sql, null, "Clé " + outil, "création de clé d'accès", null);
    return { ok: true, cle };   // affichée UNE seule fois
  },
  async cle_revoquer(sql, c) {
    const r = await sql`UPDATE carnet_cle SET revoquee_le = NOW() WHERE id = ${parseInt(c.id, 10)} AND revoquee_le IS NULL RETURNING outil`;
    if (r.length) await journaliser(sql, null, "Clé " + r[0].outil, "révocation de clé d'accès", null);
    return { ok: true };
  },
  // ---------- lot 3 (16/11/2026, refondu le 19/11/2026) : profils d'accès, version payante, comptes ----------
  async acces_lire(sql) {
    const [outils, profils, pers, liens, comptes] = await Promise.all([
      sql`SELECT id, nom, premium, libre FROM carnet_outil ORDER BY ordre, nom`,
      sql`SELECT id, nom, tous, outils FROM carnet_profil ORDER BY ordre, nom`,
      sql`SELECT id, nom, prenom, civilite, categorie, fonction_c, courriel_c, version_payante, (to_jsonb(carnet_personne)->>'actes_taxes') AS actes_taxes FROM carnet_personne WHERE actif ORDER BY nom, prenom`,
      sql`SELECT personne_id, profil FROM carnet_profil_personne`,
      sql`SELECT personne_id, identifiant, provisoire, expire_le, derniere_connexion, demande_le, bloque_jusqua, (to_jsonb(carnet_compte)->>'totp_actif') AS double_actif, (to_jsonb(carnet_compte)->>'totp_le') AS double_le FROM carnet_compte`,
    ]);
    return {
      outils,
      profils: profils.map((x) => ({ id: x.id, nom: x.nom, tous: !!x.tous, outils: typeof x.outils === "string" ? JSON.parse(x.outils) : (x.outils || []) })),
      personnes: pers.map((p) => ({ id: p.id, nom: p.nom, prenom: p.prenom, civilite: p.civilite || "", categorie: p.categorie, fonction: dechiffrer(p.fonction_c),
        courriel: dechiffrer(p.courriel_c), payante: !!p.version_payante, actes: p.actes_taxes === "true" })),
      liens, comptes: comptes.map((x) => Object.assign({}, x, { double_actif: x.double_actif === "true" })), double_exigee: doubleExigee(),
    };
  },

  // un interrupteur de profil : allumé (actif = true) ou éteint ; effet immédiat, même sur une connexion en cours
  async profil_poser(sql, c) {
    const pid = parseInt(c.personne_id, 10), profil = texte(c.profil, 40), actif = c.actif === true || c.actif === "true";
    const [p, pr] = await Promise.all([sql`SELECT prenom, nom FROM carnet_personne WHERE id = ${pid}`, sql`SELECT nom FROM carnet_profil WHERE id = ${profil}`]);
    if (!p.length) throw new Error("Personne introuvable.");
    if (!pr.length) throw new Error("Profil inconnu : " + profil);
    if (actif) await sql`INSERT INTO carnet_profil_personne (personne_id, profil) VALUES (${pid}, ${profil}) ON CONFLICT DO NOTHING`;
    else await sql`DELETE FROM carnet_profil_personne WHERE personne_id = ${pid} AND profil = ${profil}`;
    await journaliser(sql, pid, nomComplet(p[0]), actif ? "profil allumé" : "profil éteint", pr[0].nom);
    return { ok: true };
  },

  // la colonne « version payante » : ouvre la lecture payante de FUSION et MONETA (si la personne a accès à l'outil)
  async payante_poser(sql, c) {
    const pid = parseInt(c.personne_id, 10), actif = c.actif === true || c.actif === "true";
    const p = await sql`UPDATE carnet_personne SET version_payante = ${actif} WHERE id = ${pid} RETURNING prenom, nom`;
    if (!p.length) throw new Error("Personne introuvable.");
    await journaliser(sql, pid, nomComplet(p[0]), actif ? "version payante ouverte" : "version payante fermée", null);
    return { ok: true };
  },

  // la colonne « actes et taxes » (26/11/2026) : ouvre le dossier des actes taxés, à part des profils
  async actes_taxes_poser(sql, c) {
    const pid = parseInt(c.personne_id, 10), actif = c.actif === true || c.actif === "true";
    let p;
    try { p = await sql`UPDATE carnet_personne SET actes_taxes = ${actif} WHERE id = ${pid} RETURNING prenom, nom`; }
    catch (e) { throw new Error("La colonne « actes et taxes » n'existe pas encore : exécutez le script carnet_lot4_profils.sql dans Neon."); }
    if (!p.length) throw new Error("Personne introuvable.");
    await journaliser(sql, pid, nomComplet(p[0]), actif ? "actes et taxes ouvert" : "actes et taxes fermé", null);
    return { ok: true };
  },

  // ouverture du compte ou réinitialisation : un mot de passe provisoire est fabriqué et rendu UNE fois (pour le brouillon de courriel) ;
  // seule son empreinte est gardée. L'identifiant, une fois attribué, ne change plus.
  async compte_ouvrir(sql, c) {
    const pid = parseInt(c.personne_id, 10);
    const p = await sql`SELECT id, prenom, nom, civilite, initiales, actif, courriel_c FROM carnet_personne WHERE id = ${pid}`;
    if (!p.length) throw new Error("Personne introuvable.");
    if (!p[0].actif) throw new Error("Cette personne est inactive : pas de compte.");
    const existant = await sql`SELECT identifiant FROM carnet_compte WHERE personne_id = ${pid}`;
    const mdp = mdpProvisoire(), sel = crypto.randomBytes(16).toString("base64url");
    const expire = new Date(Date.now() + DUREE_PROVISOIRE_MS).toISOString();
    let identifiant;
    if (existant.length) {
      identifiant = existant[0].identifiant;
      await sql`UPDATE carnet_compte SET sel = ${sel}, empreinte = ${hacherMdp(mdp, sel)}, provisoire = TRUE, expire_le = ${expire}::timestamptz,
                mdp_le = NOW(), echecs = 0, bloque_jusqua = NULL, demande_le = NULL WHERE personne_id = ${pid}`;
    } else {
      const base = baseIdentifiant(p[0]);
      const pris = (await sql`SELECT identifiant FROM carnet_compte WHERE identifiant LIKE ${base + "%"}`).map((x) => x.identifiant);
      identifiant = base;
      for (let n = 2; pris.includes(identifiant); n++) identifiant = base + n;
      await sql`INSERT INTO carnet_compte (personne_id, identifiant, sel, empreinte, provisoire, expire_le)
                VALUES (${pid}, ${identifiant}, ${sel}, ${hacherMdp(mdp, sel)}, TRUE, ${expire}::timestamptz)`;
    }
    await journaliser(sql, pid, nomComplet(p[0]), existant.length ? "mot de passe réinitialisé" : "ouverture du compte", null);
    return { ok: true, nouveau: !existant.length, identifiant, mdp, expire_le: expire, courriel: dechiffrer(p[0].courriel_c), prenom: p[0].prenom, nom: p[0].nom, civilite: p[0].civilite || "" };
  },
  // 30/11/2026 — remise à zéro de la double authentification (téléphone perdu ou changé) : la personne se réinscrira ;
  // ses postes reconnus sont oubliés
  async double_raz(sql, c) {
    await preparerDouble(sql);
    const pid = parseInt(c.personne_id, 10);
    const r = await sql`UPDATE carnet_compte SET totp_c = NULL, totp_actif = FALSE, totp_le = NULL, totp_pas = 0, secours = '[]'::jsonb, poste_le = NOW() WHERE personne_id = ${pid} RETURNING identifiant`;
    if (!r.length) throw new Error("Pas de compte pour cette personne.");
    const p = await sql`SELECT prenom, nom FROM carnet_personne WHERE id = ${pid}`;
    await journaliser(sql, pid, p.length ? nomComplet(p[0]) : r[0].identifiant, "double authentification remise à zéro", null);
    return { ok: true };
  },
  // fermeture du compte : la personne ne peut plus se connecter ; ses profils restent notés dans le tableau
  async compte_fermer(sql, c) {
    const pid = parseInt(c.personne_id, 10);
    const r = await sql`DELETE FROM carnet_compte WHERE personne_id = ${pid} RETURNING identifiant`;
    if (r.length) {
      const p = await sql`SELECT prenom, nom FROM carnet_personne WHERE id = ${pid}`;
      await journaliser(sql, pid, p.length ? nomComplet(p[0]) : r[0].identifiant, "fermeture du compte", null);
    }
    return { ok: true };
  },
};

// bibliothèque Excel servie à l'écran d'administration (lue une fois par démarrage de la fonction)
let bibliothequeExcel = null;
function lireBibliothequeExcel() {
  const fs = require("fs"), path = require("path");
  const pistes = [path.join(path.dirname(require.resolve("xlsx")), "dist", "xlsx.full.min.js"), path.join(process.cwd(), "node_modules", "xlsx", "dist", "xlsx.full.min.js")];
  for (const f of pistes) { try { return fs.readFileSync(f); } catch { /* piste suivante */ } }
  throw new Error("xlsx.full.min.js absent du déploiement");
}

// ---------- point d'entrée ----------
module.exports = async (req, res) => {
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  const fin = (code, obj) => { res.statusCode = code; res.end(JSON.stringify(obj)); };

  // lot 3 : la page d'accueil et les outils connectent les personnes depuis le navigateur ; seules les origines listées sont admises,
  // et l'en-tête Authorization n'est pas autorisé d'une autre origine (l'écran d'administration reste réservé à CARNET lui-même)
  const origine = String(req.headers.origin || "");
  res.setHeader("Vary", "Origin");
  if (origine && ORIGINES_PERSONNES.includes(origine)) {
    res.setHeader("Access-Control-Allow-Origin", origine);
    res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type");
    res.setHeader("Access-Control-Max-Age", "600");
  }
  if (req.method === "OPTIONS") { res.statusCode = 204; return res.end(); }

  const manque = ["DATABASE_URL", "CARNET_MDP", "CARNET_CLE_CHIFFREMENT"].filter((v) => !process.env[v]);
  let cleOk = true;
  try { if (!manque.includes("CARNET_CLE_CHIFFREMENT")) cleChiffrement(); } catch { cleOk = false; }

  // ----- lecture par un autre outil (serveur à serveur) -----
  const q = req.query || {};
  // 29/12/2026 (revue de sécurité, constat 7 ; JFD « OK ») — la bibliothèque Excel de l'écran d'administration n'est plus chargée
  // d'un site extérieur : CARNET la sert lui-même, depuis le paquet installé avec le projet (version fixée dans package.json).
  if (req.method === "GET" && q.action === "xlsx") {
    try {
      if (!bibliothequeExcel) bibliothequeExcel = lireBibliothequeExcel();
      res.setHeader("Content-Type", "application/javascript; charset=utf-8");
      res.setHeader("Cache-Control", "public, max-age=604800");
      res.statusCode = 200; return res.end(bibliothequeExcel);
    } catch (e) { console.error("[carnet] bibliothèque Excel", e); return fin(500, { erreur: "Bibliothèque Excel introuvable." }); }
  }
  if (req.method === "GET" && q.action === "lecture") {
    if (manque.length || !cleOk) return fin(503, { erreur: "CARNET n'est pas configuré." });
    const cle = String(req.headers["x-carnet-cle"] || "");
    if (!cle) return fin(401, { erreur: "Clé d'accès absente." });
    try {
      const sql = neon(process.env.DATABASE_URL);
      const r = await sql`UPDATE carnet_cle SET dernier_usage = NOW() WHERE empreinte = ${sha256(cle).toString("base64url")} AND revoquee_le IS NULL RETURNING outil`;
      if (!r.length) { await new Promise((x) => setTimeout(x, 500)); return fin(401, { erreur: "Clé d'accès refusée." }); }
      // 14/12/2026 (JFD) : chaque personne porte « test_maitre » (profil donnant le droit « fidaltestmaitre » allumé) — PARTAGE
      //   ajoute ainsi à sa liste des associés les testeurs qui ont la version complète des tests
      const liste = await personnes(sql, q.inactifs === "1");
      const maitres = await testeursMaitre(sql);
      for (const p of liste) p.test_maitre = maitres.has(p.id);
      return fin(200, { personnes: liste });
    } catch (e) { console.error("[carnet] lecture", e); return fin(500, { erreur: "Erreur serveur" }); }
  }

  // ----- FIDAL Test : résumé des retours pour le courriel d'un lundi sur deux (tâche planifiée, avec sa clé) -----
  if (req.method === "GET" && q.action === "test_resume") {
    const attendu = String(process.env.FIDALTEST_CLE || "");
    if (attendu.length < 24) return fin(503, { erreur: "Résumé fermé : FIDALTEST_CLE absente sur le projet (24 caractères au moins)." });
    if (!egalSur(String(q.cle || ""), attendu)) { await new Promise((x) => setTimeout(x, 500)); return fin(403, { erreur: "Clé refusée." }); }
    if (manque.length || !cleOk) return fin(503, { erreur: "CARNET n'est pas configuré." });
    try { return fin(200, await resumeTest(neon(process.env.DATABASE_URL), q.jours)); }
    catch (e) { console.error("[carnet] test_resume", e); return fin(500, { erreur: "Erreur serveur" }); }
  }

  // ----- ronde mensuelle des coordonnées (tâche planifiée, même clé que le résumé FIDAL Test) -----
  // GET ?action=coordonnees&cle=<FIDALTEST_CLE> : personnes actives dont le poste, le téléphone, le courriel ou le site manque.
  if (req.method === "GET" && q.action === "coordonnees") {
    const attendu = String(process.env.FIDALTEST_CLE || "");
    if (attendu.length < 24) return fin(503, { erreur: "Ronde fermée : FIDALTEST_CLE absente sur le projet." });
    if (!egalSur(String(q.cle || ""), attendu)) { await new Promise((x) => setTimeout(x, 500)); return fin(403, { erreur: "Clé refusée." }); }
    if (manque.length || !cleOk) return fin(503, { erreur: "CARNET n'est pas configuré." });
    try {
      const tous = await personnes(neon(process.env.DATABASE_URL), false);
      const incomplets = [];
      for (const p of tous) {
        const manquants = [];
        if (!p.fonction) manquants.push("poste");
        if (!p.telephone) manquants.push(p.portable ? "téléphone (ligne directe ; portable renseigné)" : "téléphone");
        if (!p.courriel) manquants.push("courriel");
        if (!p.site_id) manquants.push("site");
        if (manquants.length) incomplets.push({ nom: nomComplet(p), categorie: p.categorie, sans_signature: p.sans_signature, maj_le: p.maj_le, manquants });
      }
      return fin(200, { genere_le: new Date().toISOString(), personnes_actives: tous.length, complets: tous.length - incomplets.length, incomplets });
    } catch (e) { console.error("[carnet] coordonnees", e); return fin(500, { erreur: "Erreur serveur" }); }
  }

  // ----- ronde hebdomadaire automatique (tâche planifiée Vercel, dimanche soir) -----
  if (req.method === "GET" && q.action === "ronde") {
    const attendu = process.env.CRON_SECRET ? "Bearer " + process.env.CRON_SECRET : "";
    if (!attendu || String(req.headers["authorization"] || "") !== attendu) return fin(401, { erreur: "Non autorisé" });
    if (manque.length || !cleOk) return fin(503, { erreur: "CARNET n'est pas configuré." });
    const sql = neon(process.env.DATABASE_URL);
    try {
      return fin(200, { ok: true, bilan: await ronde({ sql, personnes, journaliser, importer: actions.importer }, { origine: "ronde" }) });
    } catch (e) {
      console.error("[carnet] ronde", e);
      try { await journaliser(sql, null, "Drive", "ronde hebdomadaire EN ÉCHEC", String(e.message || e).slice(0, 300), "ronde"); } catch {}
      return fin(500, { erreur: e.message || "Erreur serveur" });
    }
  }

  if (req.method !== "POST") return fin(405, { erreur: "Méthode non autorisée" });
  const corps = lireCorps(req);
  const action = texte(corps.action, 40);

  const secoursOuvert = String(process.env.CARNET_SECOURS_MDP || "") === "1";
  if (action === "etat") return fin(200, { pret: !manque.length && cleOk, manque, cle_invalide: !cleOk, secours: secoursOuvert });
  if (manque.length) return fin(500, { erreur: "Variables absentes sur Vercel : " + manque.join(", ") });
  if (!cleOk) return fin(500, { erreur: "CARNET_CLE_CHIFFREMENT invalide : il faut 32 octets en base64." });

  if (actionsPersonnes[action]) {
    try { return fin(200, await actionsPersonnes[action](neon(process.env.DATABASE_URL), Object.assign({}, corps, { _origine: origine }))); }
    catch (e) {
      if (e instanceof Refus) return fin(e.code, Object.assign({ erreur: e.message }, e.extra || {}));
      console.error("[carnet]", action, e);
      return fin(500, { erreur: "Erreur serveur" });
    }
  }

  // 28/12/2026 — l'administration s'ouvre par la connexion personnelle d'un administrateur général + code du téléphone
  if (action === "connexion_admin") {
    try { return fin(200, await connexionAdmin(neon(process.env.DATABASE_URL), corps)); }
    catch (e) {
      if (e instanceof Refus) return fin(e.code, Object.assign({ erreur: e.message }, e.extra || {}));
      console.error("[carnet] connexion_admin", e);
      return fin(500, { erreur: "Erreur serveur" });
    }
  }
  // connexion par le mot de passe partagé : FERMÉE par défaut ; rouverte en secours par la variable CARNET_SECOURS_MDP=1,
  // avec le même blocage (cinq essais, quinze minutes) et une ligne au journal
  if (action === "connexion") {
    if (!secoursOuvert) return fin(403, { erreur: "La connexion par mot de passe partagé est fermée : connectez-vous avec votre identifiant, votre mot de passe et le code de votre téléphone." });
    try {
      const sql = neon(process.env.DATABASE_URL);
      if (!(await gardeReserver(sql, "admin_mdp"))) return fin(429, { erreur: "Trop d'essais : réessayez dans 15 minutes." });
      if (!egalSur(String(corps.mdp || ""), process.env.CARNET_MDP)) {
        await gardeEchec(sql, "admin_mdp");
        await new Promise((x) => setTimeout(x, 800));
        return fin(401, { erreur: "Mot de passe incorrect." });
      }
      await gardeRaz(sql, "admin_mdp");
      await journaliser(sql, null, "Administrateur", "connexion de SECOURS à l'administration par le mot de passe partagé", null, "ecran");
      return fin(200, { jeton: creerJeton() });
    } catch (e) { console.error("[carnet] connexion de secours", e); return fin(500, { erreur: "Erreur serveur" }); }
  }

  const auth = String(req.headers["authorization"] || "");
  const jetonAdmin = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!jetonValide(jetonAdmin)) return fin(401, { erreur: "Session expirée, reconnectez-vous." });
  // 29/12/2026 — vraie déconnexion de l'administration : une session quittée est refusée, même avant son terme
  try {
    const sqlA = neon(process.env.DATABASE_URL);
    if (await estRevoque(sqlA, jetonAdmin)) return fin(401, { erreur: "Session expirée, reconnectez-vous." });
    if (action === "deconnexion") { await revoquer(sqlA, jetonAdmin, Number(jetonAdmin.split(".")[0])); return fin(200, { ok: true }); }
  } catch (e) { console.error("[carnet] révocation", e); return fin(500, { erreur: "Erreur serveur" }); }
  const fn = actions[action];
  if (!fn) return fin(400, { erreur: "Action inconnue : " + action });
  try {
    return fin(200, await fn(neon(process.env.DATABASE_URL), corps, req));
  } catch (e) {
    console.error("[carnet]", action, e);
    return fin(e.message && !/relation|column|syntax/.test(e.message) ? 400 : 500, { erreur: e.message || "Erreur serveur" });
  }
};
