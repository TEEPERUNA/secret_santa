// Lahja-arvonta. Käynnistys: `npm install` ja `npm start`.
//
// Tallennus: jos DATABASE_URL on asetettu (Render), tiedot ovat Postgresissa.
// Muuten paikallisessa data.json-tiedostossa.
//
// Yksityisyys:
// - Liittyessään jokainen keksii oman koodin. Kirjautuminen on nimi + koodi.
//   Palvelin tallentaa vain koodista johdetun tiivisteen (scrypt + suola).
// - Jokaiselle luodaan oma RSA-avainpari, jonka yksityinen avain on lukittu
//   hänen koodillaan. Arvonnassa kunkin lahjansaaja salataan heti hänen
//   julkisella avaimellaan. Kokonaislistaa ei tallenneta eikä lokiteta,
//   joten sitä ei näe tietokannastakaan.

const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { promisify } = require("util");

const PORT = Number(process.env.PORT) || 3000;
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, "data.json");
const INDEX_HTML = path.join(__dirname, "public", "index.html");
const ADMIN_CODE = (process.env.ADMIN_CODE || "").trim().toUpperCase();

// ---------- tallennus ----------

const freshState = () => ({
  adminCode: crypto.randomBytes(4).toString("hex").toUpperCase(),
  drawn: false,
  participants: [], // { id, name, tokenHash, publicKey, privateKey (salattu), gift? }
});

function fileStore() {
  return {
    async load() {
      try { return JSON.parse(fs.readFileSync(DATA_FILE, "utf8")); } catch { return null; }
    },
    async save(s) {
      fs.writeFileSync(DATA_FILE + ".tmp", JSON.stringify(s, null, 2));
      fs.renameSync(DATA_FILE + ".tmp", DATA_FILE);
    },
  };
}

function pgStore(url) {
  const { Pool } = require("pg");
  const pool = new Pool({
    connectionString: url,
    ssl: process.env.PGSSL === "1" ? { rejectUnauthorized: false } : undefined,
  });
  return {
    async load() {
      await pool.query("CREATE TABLE IF NOT EXISTS app_state (id int PRIMARY KEY, data jsonb NOT NULL)");
      const r = await pool.query("SELECT data FROM app_state WHERE id = 1");
      return r.rows[0] ? r.rows[0].data : null;
    },
    async save(s) {
      await pool.query(
        "INSERT INTO app_state (id, data) VALUES (1, $1) ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data",
        [JSON.stringify(s)]
      );
    },
  };
}

const store = process.env.DATABASE_URL ? pgStore(process.env.DATABASE_URL) : fileStore();
let state;

// Muutokset ajetaan yksi kerrallaan, ettei kaksi samanaikaista liittymistä sotke toisiaan.
let queue = Promise.resolve();
const exclusive = (fn) => {
  const run = queue.then(fn);
  queue = run.catch(() => {});
  return run;
};

// ---------- krypto ----------

const generateKeyPair = promisify(crypto.generateKeyPair);
const scrypt = promisify(crypto.scrypt);
const tokenHash = (token) => crypto.createHash("sha256").update("id:" + token).digest("hex");

// Nimi + oma koodi -> pitkä sisäinen avain. Hidas tarkoituksella, ettei koodia voi arvata nopeasti.
async function deriveToken(name, code, salt) {
  const buf = await scrypt(normName(name) + "|" + String(code).trim().toLowerCase(), Buffer.from(salt, "hex"), 32, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  return buf.toString("hex");
}

// Yksinkertainen arvausraja: 8 väärää yritystä / nimi / 15 min.
const fails = new Map();
function checkRate(name) {
  const f = fails.get(normName(name));
  if (f && f.count >= 8 && Date.now() - f.since < 15 * 60 * 1000)
    throw httpErr(429, "Liian monta väärää yritystä. Odota vartti.");
}
function noteFail(name) {
  const k = normName(name), f = fails.get(k);
  if (!f || Date.now() - f.since > 15 * 60 * 1000) fails.set(k, { count: 1, since: Date.now() });
  else f.count++;
}

const makeKeys = (token) =>
  generateKeyPair("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem", cipher: "aes-256-cbc", passphrase: token },
  });

const encryptFor = (publicKey, text) =>
  crypto.publicEncrypt({ key: publicKey, oaepHash: "sha256" }, Buffer.from(text, "utf8")).toString("base64");

const decryptWith = (privateKey, token, data) =>
  crypto.privateDecrypt({ key: privateKey, passphrase: token, oaepHash: "sha256" }, Buffer.from(data, "base64")).toString("utf8");

const safeEqual = (a, b) => {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};

// Satunnainen järjestys, jossa kukaan ei saa itseään.
function derangement(n) {
  for (;;) {
    const p = [...Array(n).keys()];
    for (let i = n - 1; i > 0; i--) {
      const j = crypto.randomInt(i + 1);
      [p[i], p[j]] = [p[j], p[i]];
    }
    if (p.every((v, i) => v !== i)) return p;
  }
}

// ---------- API ----------

const findByToken = (token) =>
  typeof token === "string" && state.participants.find((p) => safeEqual(p.tokenHash, tokenHash(token)));

const normName = (s) => s.trim().toLocaleLowerCase("fi");
const adminCode = () => ADMIN_CODE || state.adminCode;

function requireAdmin(code) {
  if (!safeEqual(String(code || "").trim().toUpperCase(), adminCode()))
    throw httpErr(403, "Väärä koodi.");
}

function httpErr(status, message) {
  return Object.assign(new Error(message), { status });
}

const isClaimed = (p) => !!p.tokenHash;
const cleanName = (n) => (typeof n === "string" ? n.trim().replace(/\s+/g, " ") : "");
const cleanCode = (c) => {
  c = typeof c === "string" ? c.trim() : "";
  if (c.length < 4 || c.length > 40) throw httpErr(400, "Koodissa pitää olla vähintään 4 merkkiä.");
  return c;
};

// Arpoo ja lukitsee jokaisen tuloksen hänen omalla avaimellaan. Ajetaan jonon sisällä.
async function runDraw() {
  const ps = state.participants;
  if (ps.length < 3) throw httpErr(400, "Mukana pitää olla vähintään kolme.");
  const missing = ps.filter((p) => !isClaimed(p)).map((p) => p.name);
  if (missing.length) throw httpErr(400, "Koodi puuttuu vielä: " + missing.join(", "));
  const perm = derangement(ps.length);
  ps.forEach((p, i) => { p.gift = encryptFor(p.publicKey, ps[perm[i]].name); });
  state.drawn = true;
  state.autoDraw = false;
}

const routes = {
  "GET /api/state": async () => ({
    drawn: state.drawn,
    autoDraw: !!state.autoDraw,
    participants: state.participants.map((p) => ({ name: p.name, ready: isClaimed(p) })),
  }),

  // Uusi nimi listalle.
  "POST /api/join": async ({ name, code }) => {
    name = cleanName(name);
    if (!name || name.length > 40) throw httpErr(400, "Kirjoita nimi (max 40 merkkiä).");
    code = cleanCode(code);
    if (state.drawn) throw httpErr(409, "Arvonta on jo tehty.");
    if (state.participants.some((p) => normName(p.name) === normName(name)))
      throw httpErr(409, "Tuo nimi on jo listalla. Klikkaa nimeäsi listassa tai kirjaudu.");
    const salt = crypto.randomBytes(16).toString("hex");
    const token = await deriveToken(name, code, salt);
    const keys = await makeKeys(token); // hidas osa, tehdään ennen jonoa
    return exclusive(async () => {
      if (state.drawn) throw httpErr(409, "Arvonta on jo tehty.");
      if (state.participants.some((p) => normName(p.name) === normName(name)))
        throw httpErr(409, "Tuo nimi on jo listalla.");
      state.participants.push({ id: crypto.randomUUID(), name, salt, tokenHash: tokenHash(token), ...keys });
      await store.save(state);
      return { token, name };
    });
  },

  // Listalla jo olevan nimen ottaminen omaksi: asetetaan oma koodi.
  // Kun viimeinenkin on asettanut koodinsa, arvonta tehdään automaattisesti.
  "POST /api/claim": async ({ name, code }) => {
    name = cleanName(name);
    code = cleanCode(code);
    const salt = crypto.randomBytes(16).toString("hex");
    const target = state.participants.find((p) => normName(p.name) === normName(name));
    if (!target) throw httpErr(404, "Nimeä ei löytynyt listalta.");
    const token = await deriveToken(target.name, code, salt);
    const keys = await makeKeys(token);
    return exclusive(async () => {
      if (state.drawn) throw httpErr(409, "Arvonta on jo tehty.");
      const p = state.participants.find((x) => x.id === target.id);
      if (!p) throw httpErr(404, "Nimeä ei löytynyt listalta.");
      if (isClaimed(p)) throw httpErr(409, "Tälle nimelle on jo valittu koodi. Kirjaudu sillä, tai pyydä järjestäjää nollaamaan se.");
      Object.assign(p, { salt, tokenHash: tokenHash(token), ...keys });
      if (state.autoDraw && state.participants.length >= 3 && state.participants.every(isClaimed)) await runDraw();
      await store.save(state);
      return { token, name: p.name };
    });
  },

  // Kirjautuminen nimellä ja koodilla. Toimii myös vanhalla pitkällä koodilla.
  "POST /api/login": async ({ name, code }) => {
    name = typeof name === "string" ? name.trim() : "";
    code = typeof code === "string" ? code.trim() : "";
    if (!code) throw httpErr(400, "Kirjoita koodisi.");
    if (!name) {
      const old = findByToken(code.toLowerCase());
      if (old) return { token: code.toLowerCase() };
      throw httpErr(400, "Kirjoita nimesi ja koodisi.");
    }
    checkRate(name);
    const p = state.participants.find((x) => normName(x.name) === normName(name));
    if (p && !isClaimed(p)) throw httpErr(409, "Tälle nimelle ei ole vielä koodia. Klikkaa nimeäsi listassa.");
    let token = null;
    if (p && p.salt) token = await deriveToken(p.name, code, p.salt);
    else if (p) token = code.toLowerCase(); // vanha pitkä koodi
    if (!p || !safeEqual(p.tokenHash, tokenHash(token))) {
      noteFail(name);
      throw httpErr(403, "Nimi tai koodi ei täsmää.");
    }
    return { token };
  },

  "POST /api/me": async ({ token }) => {
    const me = findByToken(token);
    if (!me) throw httpErr(404, "Koodilla ei löytynyt ketään.");
    const out = { name: me.name, drawn: state.drawn };
    if (state.drawn && me.gift) out.giftTo = decryptWith(me.privateKey, token, me.gift);
    return out;
  },

  "POST /api/leave": ({ token }) => exclusive(async () => {
    if (state.drawn) throw httpErr(409, "Arvonta on jo tehty.");
    const me = findByToken(token);
    if (!me) throw httpErr(404, "Koodilla ei löytynyt ketään.");
    state.participants = state.participants.filter((p) => p !== me);
    await store.save(state);
    return { ok: true };
  }),

  "POST /api/draw": ({ adminCode }) => exclusive(async () => {
    requireAdmin(adminCode);
    if (state.drawn) throw httpErr(409, "Arvonta on jo tehty.");
    await runDraw();
    await store.save(state);
    return { ok: true, count: state.participants.length };
  }),

  // Uusi arvonta samoilla nimillä. Jokaisen salasanaksi tulee nimi + 1 (esim. erik1),
  // ja arvonta tehdään heti.
  "POST /api/redraw": ({ adminCode }) => exclusive(async () => {
    requireAdmin(adminCode);
    if (state.participants.length < 3) throw httpErr(400, "Mukana pitää olla vähintään kolme.");
    const fresh = await Promise.all(state.participants.map(async (p) => {
      const salt = crypto.randomBytes(16).toString("hex");
      const token = await deriveToken(p.name, normName(p.name).replace(/\s+/g, "") + "1", salt);
      return { id: p.id, name: p.name, salt, tokenHash: tokenHash(token), ...(await makeKeys(token)) };
    }));
    state.participants = fresh;
    state.drawn = false;
    state.autoDraw = false;
    await runDraw();
    await store.save(state);
    return { ok: true };
  }),

  // Järjestäjä voi vapauttaa nimen, jos joku unohti koodinsa tai valitsi väärän nimen (ennen arvontaa).
  "POST /api/unclaim": ({ adminCode, name }) => exclusive(async () => {
    requireAdmin(adminCode);
    if (state.drawn) throw httpErr(409, "Arvonta on jo tehty.");
    const i = state.participants.findIndex((p) => p.name === name);
    if (i < 0) throw httpErr(404, "Nimeä ei löytynyt.");
    state.participants[i] = { id: state.participants[i].id, name: state.participants[i].name };
    await store.save(state);
    return { ok: true };
  }),

  "POST /api/remove": ({ adminCode, name }) => exclusive(async () => {
    requireAdmin(adminCode);
    if (state.drawn) throw httpErr(409, "Arvonta on jo tehty.");
    const before = state.participants.length;
    state.participants = state.participants.filter((p) => p.name !== name);
    if (state.participants.length === before) throw httpErr(404, "Nimeä ei löytynyt.");
    if (state.autoDraw && state.participants.length >= 3 && state.participants.every(isClaimed)) await runDraw();
    await store.save(state);
    return { ok: true };
  }),

  "POST /api/reset": ({ adminCode }) => exclusive(async () => {
    requireAdmin(adminCode);
    state = { ...freshState(), adminCode: state.adminCode };
    await store.save(state);
    return { ok: true };
  }),

  "POST /api/admin-check": async ({ adminCode }) => {
    requireAdmin(adminCode);
    return { ok: true };
  },
};

// ---------- HTTP ----------

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://x");
  try {
    if (req.method === "GET" && (url.pathname === "/" || url.pathname === "/index.html")) {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
      return res.end(fs.readFileSync(INDEX_HTML));
    }
    if (req.method === "GET" && url.pathname === "/healthz") return res.end("ok");
    const handler = routes[`${req.method} ${url.pathname}`];
    if (!handler) throw httpErr(404, "Ei löytynyt.");
    let body = {};
    if (req.method === "POST") {
      let raw = "";
      for await (const chunk of req) {
        raw += chunk;
        if (raw.length > 10_000) throw httpErr(413, "Liian suuri pyyntö.");
      }
      try { body = raw ? JSON.parse(raw) : {}; } catch { throw httpErr(400, "Virheellinen pyyntö."); }
    }
    const out = await handler(body);
    res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" });
    res.end(JSON.stringify(out));
  } catch (e) {
    const status = e.status || 500;
    if (status === 500) console.error("Virhe:", e.message); // ei koskaan arvontatietoja
    res.writeHead(status, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: status === 500 ? "Jotain meni vikaan, yritä uudestaan." : e.message }));
  }
});

(async () => {
  state = (await store.load()) || freshState();
  await store.save(state);
  server.listen(PORT, "0.0.0.0", () => {
    console.log(`Käynnissä portissa ${PORT}.`);
    if (!ADMIN_CODE) console.log(`Järjestäjän koodi: ${state.adminCode}`);
  });
})().catch((e) => {
  console.error("Käynnistys epäonnistui:", e.message);
  process.exit(1);
});
