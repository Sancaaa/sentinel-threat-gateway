/* Offline acceptance tests: docs/PEMBAGIAN_TUGAS_DEV_RAMA.md section 6.
 * Run: node scripts/test_gateway_routing.js
 * Negative control: node scripts/test_gateway_routing.js --source-ref 9e46af8
 * Needs Python requirements + pytest (uses .venv or SENTINEL_TEST_PYTHON).
 * No npm install, source slicing, real credentials, HTTP, WhatsApp, or LLM.
 * The WHOLE gateway runs in a VM, including startServer and session recovery.
 */
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const vm = require("node:vm");
const { spawnSync, execFileSync } = require("node:child_process");

// Node requires this flag for a VM dynamic import hook/SyntheticModule. Re-exec
// so both local and CI entrypoints remain `node scripts/test_gateway_routing.js`.
if (typeof vm.SyntheticModule !== "function") {
  const child = spawnSync(process.execPath, ["--experimental-vm-modules", __filename,
    ...process.argv.slice(2)], { stdio: "inherit" });
  if (child.error) throw child.error;
  process.exit(child.status ?? 1);
}

const ROOT = path.resolve(__dirname, "..");
const args = process.argv.slice(2);
assert(args.length === 0 || (args.length === 2 && args[0] === "--source-ref"
  && /^[a-zA-Z0-9_.\/-]+$/.test(args[1])), "Usage: [--source-ref COMMIT]");
const source = args.length
  ? execFileSync("git", ["show", `${args[1]}:wa_gateway/index.js`], { cwd: ROOT, encoding: "utf8" })
  : fs.readFileSync(path.join(ROOT, "wa_gateway/index.js"), "utf8");
const A = "628111000001", B = "628111000002", X = "628999000003", BOT = "628111000099";
const LIDS = { [A]: "900000000001", [B]: "900000000002", [BOT]: "900000000099" };
const GROUP = "120000000001@g.us", URL = "https://sentinel-fixture.invalid/example";
const pn = n => `${n}@s.whatsapp.net`;
const lid = n => `${LIDS[n]}@lid`;
let sequence = 0;
function message({ remote = pn(X), participant, fromMe = false, content, id } = {}) {
  return { key: { remoteJid: remote, participant, fromMe, id: id || `fixture-${++sequence}` },
    message: content || { conversation: URL }, pushName: "Synthetic sender",
    messageTimestamp: Math.floor(Date.now() / 1000) };
}
const plain = text => ({ conversation: text });
const clone = value => JSON.parse(JSON.stringify(value));
const flush = () => new Promise(resolve => setImmediate(resolve));

class Events {
  constructor() { this.events = new Map(); }
  on(name, fn) { this.events.set(name, [...(this.events.get(name) || []), fn]); return this; }
  removeAllListeners(name) { this.events.delete(name); }
  listeners(name) { return this.events.get(name) || []; }
  async emit(name, data) { for (const fn of [...this.listeners(name)]) await fn(data); }
}

async function harness({ users = [A, B], restoreOnly = false, missingCreds = [], quarantine, env: envTambahan } = {}) {
  const fixtureRoot = fs.mkdtempSync(path.join(os.tmpdir(), "sentinel-gateway-test-"));
  const gatewayDir = path.join(fixtureRoot, "wa_gateway");
  fs.mkdirSync(gatewayDir);
  const within = candidate => {
    const resolved = path.resolve(candidate);
    const relative = path.relative(fixtureRoot, resolved);
    assert(relative === "" || (!relative.startsWith("..") && !path.isAbsolute(relative)),
      `Gateway filesystem access escaped fixture: ${resolved}`);
    return resolved;
  };
  const sandboxFs = {};
  for (const method of ["existsSync", "readdirSync", "readFileSync", "writeFileSync", "mkdirSync", "rmSync", "openSync"]) {
    sandboxFs[method] = (file, ...rest) => fs[method](within(file), ...rest);
  }
  // Deskriptor hanya bisa didapat lewat openSync yang sudah dicek `within`.
  sandboxFs.writeSync = (fd, ...rest) => fs.writeSync(fd, ...rest);
  sandboxFs.closeSync = fd => fs.closeSync(fd);
  sandboxFs.rm = (file, options, callback) => {
    const checked = within(file);
    try { fs.rmSync(checked, options); callback(null); } catch (error) { callback(error); }
  };
  const writeJSON = (file, data) => fs.writeFileSync(file, JSON.stringify(data));
  writeJSON(path.join(gatewayDir, "wa_active_users.json"), users);
  for (const owner of [BOT, ...users]) {
    const folder = path.join(gatewayDir, `auth_info_baileys${owner === BOT ? "" : `_${owner}`}`);
    fs.mkdirSync(folder);
    if (!missingCreds.includes(owner)) writeJSON(path.join(folder, "creds.json"), {
      registered: true, me: { id: `${owner}:7@s.whatsapp.net`, lid: `${LIDS[owner]}:7@lid` },
    });
    writeJSON(path.join(folder, `lid-mapping-${owner}.json`), LIDS[owner]);
    writeJSON(path.join(folder, `lid-mapping-${LIDS[owner]}_reverse.json`), owner);
  }

  const posts = [], sends = [], logs = [], sockets = [], timers = new Map(), routes = new Map();
  let now = 0, timerId = 0, listening = false, failNextPost = false;
  const app = {
    use() {},
    get(route, ...handlers) { routes.set(`GET ${route}`, handlers); },
    post(route, ...handlers) { routes.set(`POST ${route}`, handlers); },
    listen(port, ready) { assert.equal(port, 3000); listening = true; ready(); },
  };
  const express = Object.assign(() => app, { json: () => () => {} });
  const logger = Object.fromEntries(["trace", "debug", "info", "warn", "error", "fatal"].map(k => [k, () => {}]));
  logger.child = () => logger;
  class NodeCache {
    constructor() { this.values = new Map(); }
    set(k, v) { this.values.set(k, v); return true; }
    get(k) { return this.values.get(k); }
  }
  const baileys = {
    default(options) {
      const owner = options.auth.creds.me.id.split(":")[0];
      const sock = { owner, user: options.auth.creds.me, authState: options.auth,
        ev: new Events(), ws: Object.assign(new Events(), { isOpen: true }), closed: false,
        groupMetadata: async () => ({ subject: "Synthetic group" }),
        async sendMessage(jid, content) {
          sends.push({ owner, jid, content: clone(content) });
          return message({ remote: jid, fromMe: true, content: plain(content.text || "") });
        },
        async logout() { this.closed = true; },
        end() { this.closed = true; },
      };
      sockets.push(sock);
      return sock;
    },
    async useMultiFileAuthState(folder) {
      return { state: { creds: JSON.parse(sandboxFs.readFileSync(path.join(folder, "creds.json"), "utf8")), keys: {} },
        saveCreds: async () => {} };
    },
    // `__isiUji` (base64) memungkinkan uji mengirim isi file tertentu, mis.
    // APK sintetis dari scripts/fixture_apk.py. Default: teks tidak berbahaya.
    downloadContentFromMessage: async function* (media) {
      // `__ukuranUji`: alirkan N byte nyata dalam potongan 1 MB (menguji batas
      // unduh terhadap ISI yang diterima, bukan fileLength yang bisa dipalsukan).
      // `__berkasUji`: isi dari berkas nyata (mis. APK sintetis 44 MB), dialirkan per 1 MB.
      if (media && media.__berkasUji) {
        const isi = fs.readFileSync(media.__berkasUji);
        for (let i = 0; i < isi.length; i += 1024 * 1024) yield isi.subarray(i, i + 1024 * 1024);
        return;
      }
      if (media && media.__ukuranUji) {
        for (let sisa = media.__ukuranUji; sisa > 0; sisa -= 1024 * 1024) {
          yield Buffer.alloc(Math.min(sisa, 1024 * 1024), 0x41);
        }
        return;
      }
      yield media && media.__isiUji ? Buffer.from(media.__isiUji, "base64")
        : Buffer.from("Harmless offline fixture");
    },
    jidNormalizedUser: jid => jid.replace(/:\d+(?=@)/, ""),
    Browsers: { ubuntu: name => ["Ubuntu", name, "1.0"] },
    fetchLatestWaWebVersion: async () => ({ version: [2, 3000, 1015901307], isLatest: true }),
    getCompanionWebClientType: () => 1,
  };
  const modules = { express, pino: () => logger, fs: sandboxFs, path,
    axios: { async post(url, payload, options) {
      assert(["http://127.0.0.1:8000/webhook/ingest", "http://127.0.0.1:8000/webhook/chat"].includes(url),
        `Unexpected HTTP destination: ${url}`);
      assert.equal(options.headers["X-API-Key"], "offline-test-key");
      posts.push({ url, payload: clone(payload) });
      if (failNextPost) { failNextPost = false; throw new Error("Synthetic Core unavailable"); }
      return { status: 200, data: { status: "ok" } };
    } },
    dotenv: { config: () => ({ parsed: {} }) },
    "qrcode-terminal": { generate() {} }, "node-cache": NodeCache,
  };
  const env = { SENTINEL_WEBHOOK_API_KEY: "offline-test-key", ...(envTambahan || {}) };
  if (quarantine) env.SENTINEL_QUARANTINE_DIR = quarantine;
  const context = vm.createContext({
    require(name) { assert(Object.hasOwn(modules, name), `Unmocked require: ${name}`); return modules[name]; },
    __dirname: gatewayDir, __filename: path.join(gatewayDir, "index.js"), Buffer,
    process: { env },
    console: Object.fromEntries(["log", "warn", "error"].map(k => [k, (...parts) => logs.push(parts.join(" "))])),
    setTimeout(fn, delay) { const id = ++timerId; timers.set(id, { fn, due: now + delay }); return id; },
    clearTimeout(id) { timers.delete(id); },
  });
  const synthetic = new vm.SyntheticModule(Object.keys(baileys), function () {
    for (const [key, value] of Object.entries(baileys)) this.setExport(key, value);
  }, { context });
  const socket = owner => {
    const found = sockets.findLast(s => s.owner === owner);
    assert(found, `No socket for ${owner}`);
    return found;
  };
  const h = {
    fixtureRoot, gatewayDir, posts, sends, sockets, logs, socket, context,
    ingest: () => posts.filter(p => p.url.endsWith("/webhook/ingest")),
    failPost() { failNextPost = true; },
    async emit(owner, ...messages) { await socket(owner).ev.emit("messages.upsert", { type: "notify", messages }); },
    async command(sender, text, fromMe = false) {
      await h.emit(BOT, message({ remote: sender, fromMe, content: plain(text) }));
    },
    async advance(ms) {
      const until = now + ms;
      for (;;) {
        const next = [...timers].filter(([, timer]) => timer.due <= until).sort((a, b) => a[1].due - b[1].due)[0];
        if (!next) break;
        timers.delete(next[0]); now = next[1].due;
        await next[1].fn(); await flush();
      }
      now = until;
    },
    async api(method, route, body = {}, key = "offline-test-key") {
      const handlers = routes.get(`${method} ${route}`);
      assert(handlers, `Missing route: ${method} ${route}`);
      const req = { body, headers: { "x-api-key": key } };
      const res = { statusCode: 200, body: undefined,
        status(code) { this.statusCode = code; return this; },
        send(data) { this.body = clone(data); return this; },
        json(data) { return this.send(data); },
      };
      async function dispatch(index) {
        if (!handlers[index]) return;
        let pending;
        await handlers[index](req, res, () => { pending = dispatch(index + 1); return pending; });
        await pending;
      }
      await dispatch(0);
      return res;
    },
    async deliver(payload, agentStatus = "MALICIOUS") {
      const candidates = [process.env.SENTINEL_TEST_PYTHON,
        path.join(ROOT, ".venv", process.platform === "win32" ? "Scripts/python.exe" : "bin/python")].filter(Boolean);
      const python = candidates.find(p => fs.existsSync(p)) || process.env.SENTINEL_TEST_PYTHON || "python";
      const child = spawnSync(python, [path.join(__dirname, "gateway_core_bridge.py")], {
        cwd: ROOT, encoding: "utf8", env: { ...process.env, PYTHONIOENCODING: "utf-8" }, timeout: 30000,
        input: JSON.stringify({ fixture_root: fixtureRoot, payload, agent_status: agentStatus }),
      });
      assert.ifError(child.error);
      assert.equal(child.status, 0, child.stderr || child.stdout);
      const result = JSON.parse(child.stdout);
      // Pipeline menelan exception-nya sendiri; tanpa ini crash terbaca sebagai
      // "0 alert" dan skenario SAFE lulus palsu (pernah terjadi di uji 12).
      assert.deepEqual(result.pipeline_errors, [], "Core pipeline crashed");
      for (const alert of result.alerts) {
        const reply = await h.api("POST", "/api/send-message", { number: alert.sender_id, message: alert.message });
        assert.equal(reply.statusCode, 200);
      }
      return result;
    },
    dispose() {
      timers.clear();
      // Only remove the exact temporary root created above, after containment validation.
      assert.equal(path.dirname(fixtureRoot), path.resolve(os.tmpdir()));
      assert(path.basename(fixtureRoot).startsWith("sentinel-gateway-test-"));
      fs.rmSync(within(fixtureRoot), { recursive: true, force: true });
    },
  };
  try {
    await synthetic.link(() => { throw new Error("Unexpected Baileys dependency"); });
    await synthetic.evaluate();
    const script = new vm.Script(source, { filename: "wa_gateway/index.js",
      importModuleDynamically(specifier) {
        assert.equal(specifier, "@whiskeysockets/baileys");
        return synthetic;
      },
    });
    await script.runInContext(context, { timeout: 5000 });
    await flush();
    assert(listening, "startServer must listen through the Express fake");
    await socket(BOT).ev.emit("connection.update", { connection: "open" });
    if (restoreOnly) {
      await h.advance(10000);
    } else {
      // Routing tests establish sessions through the public command on BOTH
      // revisions. The separate restart scenario tests unattended restoration.
      for (const owner of users) {
        await h.command(pn(BOT), `/startSentinel ${owner}`, true);
        await socket(owner).ev.emit("connection.update", { connection: "open" });
      }
    }
    posts.length = 0; sends.length = 0;
    return h;
  } catch (error) { h.dispose(); throw error; }
}

const tests = [];
function test(name, run, options) { tests.push({ name, run, options }); }
function onlyIngest(h, owner, msg) {
  assert.equal(h.posts.length, 1, "Expected exactly one Core request");
  assert.equal(h.ingest().length, 1, "Expected ingest, not consultation");
  const payload = h.ingest()[0].payload;
  assert.equal(payload.sender_id, owner, "Report must target the protected session owner");
  assert.equal(payload.platform, "whatsapp");
  assert.equal(payload.msg_id, msg.key.id, "Message ID must cross the gateway/Core boundary");
  assert.deepEqual(payload.urls, [URL]);
  return payload;
}

test("01 outsider link reaches owner A", async h => {
  const msg = message(); await h.emit(A, msg); onlyIngest(h, A, msg);
});
for (const participant of [pn(X), "900000000003@lid", pn(B), lid(B)]) {
  test(`02 group participant ${participant} reaches A via DM`, async h => {
    const msg = message({ remote: GROUP, participant });
    await h.emit(A, msg);
    const payload = onlyIngest(h, A, msg);
    assert(payload.original_sender.includes("Synthetic group"));
    const result = await h.deliver(payload);
    assert.equal(result.status_code, 200);
    assert.equal(result.alerts.length, 1);
    assert.deepEqual(h.sends.map(s => s.jid), [pn(A)]);
  });
}
test("03 shared group message reaches A and B once each", async h => {
  const msg = message({ remote: GROUP, participant: pn(B) });
  await Promise.all([h.emit(A, msg), h.emit(B, msg)]);
  await h.emit(A, msg); await h.emit(B, msg);
  assert.deepEqual(h.ingest().map(p => p.payload.sender_id).sort(), [A, B]);
});
test("04 group hello cannot suppress subsequent links", async h => {
  await h.emit(A, message({ remote: GROUP, participant: pn(B), content: plain("hello") }));
  assert.equal(h.posts.length, 0);
  await h.emit(A, message({ remote: GROUP, participant: pn(B) }));
  await h.emit(A, message({ remote: GROUP, participant: pn(B) }));
  assert.equal(h.ingest().length, 2);
});
for (const sender of [pn(BOT), lid(BOT)]) {
  test(`05 main bot alert ${sender} cannot loop`, async h => {
    await h.emit(A, message({ remote: sender }));
    await h.emit(A, message({ remote: GROUP, participant: sender }));
    assert.equal(h.posts.length, 0);
  });
}
test("06 outsider plain text stays out of Core and consultation", async h => {
  await h.emit(A, message({ content: plain("private ordinary text") }));
  assert.equal(h.posts.length, 0);
});
for (const sender of [pn(A), lid(A)]) {
  test(`07 client ${sender} can consult main bot`, async h => {
    const msg = message({ remote: sender, content: plain("Apakah pesan ini penipuan?") });
    await h.emit(BOT, msg);
    assert.equal(h.posts.length, 1);
    assert(h.posts[0].url.endsWith("/webhook/chat"));
    assert.equal(h.posts[0].payload.sender_id, A);
    assert.equal(h.posts[0].payload.msg_id, msg.key.id);
  });
}
const contents = {
  ephemeral: { ephemeralMessage: { message: plain(URL) } },
  image: { imageMessage: { caption: URL } },
  video: { videoMessage: { caption: URL } },
  viewOnce: { viewOnceMessage: { message: { imageMessage: { caption: URL } } } },
  viewOnceV2: { viewOnceMessageV2: { message: { videoMessage: { caption: URL } } } },
  viewOnceExtension: { viewOnceMessageV2Extension: { message: plain(URL) } },
};
for (const [kind, content] of Object.entries(contents)) {
  test(`08 wrapped or caption URL: ${kind}`, async h => {
    const msg = message({ remote: pn(B), content });
    await h.emit(A, msg); onlyIngest(h, A, msg);
  });
}
test("09 all messages in one event are scanned", async h => {
  const messages = [message({ remote: pn(B) }), message({ remote: pn(B) })];
  await h.emit(A, ...messages);
  assert.equal(h.ingest().length, 2);
  assert.deepEqual(h.ingest().map(p => p.payload.msg_id), messages.map(m => m.key.id));
});
test("10 startup restores gateway and both saved client sessions", async h => {
  assert.deepEqual(h.sockets.map(s => s.owner).sort(), [A, B, BOT].sort());
  for (const owner of [A, B]) await h.emit(owner, message());
  assert.deepEqual(h.ingest().map(p => p.payload.sender_id), [A, B]);
  const result = await h.api("GET", "/api/sessions");
  assert.equal(result.statusCode, 200);
  assert.equal(result.body.sesi.filter(s => s.socketAda).length, 3);
}, { restoreOnly: true });

async function assertStopped(h, sender, owner = A, fromMe = false) {
  const sock = h.socket(owner);
  const pendingHandler = sock.ev.listeners("messages.upsert")[0];
  await h.command(sender, `/stopSentinel ${owner}`, fromMe);
  assert(sock.closed, "Authorized stop must close client socket");
  for (const event of ["messages.upsert", "connection.update", "creds.update"])
    assert.equal(sock.ev.listeners(event).length, 0, `Stop must remove ${event}`);
  const active = JSON.parse(fs.readFileSync(path.join(h.gatewayDir, "wa_active_users.json")));
  assert(!active.includes(owner));
  h.posts.length = 0;
  await h.emit(owner, message());
  // Event already queued before listener removal must also check activeUsers.
  await pendingHandler({ type: "notify", messages: [message({ remote: pn(B) })] });
  assert.equal(h.posts.length, 0);
  await h.advance(10000);
  assert.equal(h.sockets.filter(s => s.owner === owner).length, 1, "Recovery must not revive a stopped client");
}
test("11 bot owner can stop A; socket and queued messages stop", h => assertStopped(h, pn(BOT), A, true));
test("12 document is quarantined, accepted and cleaned by real Core", async h => {
  const msg = message({ remote: pn(B), content: { documentMessage: { fileName: "fixture.txt", fileLength: 24 } } });
  await h.emit(A, msg);
  assert.equal(h.ingest().length, 1);
  const payload = h.ingest()[0].payload;
  assert.equal(path.dirname(payload.file_path), path.join(h.fixtureRoot, "quarantine"));
  assert(path.isAbsolute(payload.file_path) && fs.existsSync(payload.file_path));
  assert.equal(payload.sender_id, A); assert.equal(payload.msg_id, msg.key.id);
  const result = await h.deliver(payload, "SAFE");
  assert.equal(result.status_code, 200, JSON.stringify(result.body));
  assert.equal(result.agent_calls, 1);
  assert(result.file_deleted); assert.equal(result.alerts.length, 0);
});
test("13 Hermes MALICIOUS with SAFE scanners produces exactly one DM", async h => {
  const msg = message(); await h.emit(A, msg);
  const result = await h.deliver(onlyIngest(h, A, msg));
  assert.equal(result.status_code, 200);
  assert.deepEqual(result.scanner_risks, ["SAFE"]);
  assert.equal(result.agent_calls, 1); assert.equal(result.alerts.length, 1);
  assert.equal(result.alerts[0].msg_id, msg.key.id);
  assert.deepEqual(h.sends.map(s => s.jid), [pn(A)]);
});
test("14 API rejects group delivery and missing API key", async h => {
  assert.equal((await h.api("POST", "/api/send-message", { number: GROUP, message: "fixture" })).statusCode, 400);
  assert.equal((await h.api("POST", "/api/send-message", { number: A, message: "fixture" }, "wrong-key")).statusCode, 401);
  assert.equal(h.sends.length, 0);
});
for (const sender of [pn(X), pn(B), lid(B), "900000000003@lid"]) {
  for (const target of [` ${A}`, ""]) {
    test(`security ${sender} cannot stop ${target || "all clients"}`, async h => {
      await h.command(sender, `/stopSentinel${target}`);
      await h.advance(10000);
      assert(h.sockets.every(s => !s.closed), "Unauthorized stop closed a socket");
      assert.deepEqual(JSON.parse(fs.readFileSync(path.join(h.gatewayDir, "wa_active_users.json"))), [A, B]);
      await h.emit(A, message()); assert.equal(h.ingest().length, 1);
    });
  }
}
for (const sender of [pn(A), lid(A)]) {
  test(`security client ${sender} may stop only its own number`, async h => {
    await assertStopped(h, sender);
    assert(!h.socket(B).closed && !h.socket(BOT).closed);
    await h.emit(B, message()); assert.equal(h.ingest().length, 1);
  });
}
test("dedup releases failed Core submission and suppresses successful repeats", async h => {
  const msg = message({ remote: pn(B) });
  h.failPost(); await h.emit(A, msg); await h.emit(A, msg); await h.emit(A, msg);
  assert.equal(h.ingest().length, 2);
});
test("dedup suppresses concurrent repeats within one session", async h => {
  const msg = message(); await Promise.all([h.emit(A, msg), h.emit(A, msg)]);
  assert.equal(h.ingest().length, 1);
});
test("report target does not depend on activeUsers ordering", async h => {
  const msg = message({ remote: pn(B) }); await h.emit(A, msg); onlyIngest(h, A, msg);
}, { users: [B, A] });
test("document wrapper sanitizes traversal filename inside quarantine", async h => {
  const content = { documentWithCaptionMessage: { message: { documentMessage: {
    fileName: "../../escape.txt", caption: URL, fileLength: 24,
  } } } };
  const msg = message({ remote: pn(B), content }); await h.emit(A, msg);
  const payload = onlyIngest(h, A, msg);
  assert.equal(path.dirname(payload.file_path), path.join(h.fixtureRoot, "quarantine"));
  assert(fs.existsSync(payload.file_path));
  assert(!fs.existsSync(path.join(h.fixtureRoot, "escape.txt")));
});
test("relative quarantine config uses project root, not process cwd", async h => {
  await h.emit(A, message({ content: { documentMessage: { fileName: "fixture.txt" } } }));
  assert.equal(h.ingest().length, 1);
  assert.equal(path.dirname(h.ingest()[0].payload.file_path), path.join(h.fixtureRoot, "custom-quarantine"));
}, { quarantine: "./custom-quarantine" });
test("failed document submission removes temporary file", async h => {
  h.failPost(); await h.emit(A, message({ remote: pn(B), content: { documentMessage: { fileName: "fixture.txt" } } }));
  assert.equal(h.ingest().length, 1);
  assert(!fs.existsSync(h.ingest()[0].payload.file_path));
});
// B3 (docs/RENCANA_PEMINDAI_FILE.md): lampiran yang terlalu besar dulu tidak
// diunduh DAN tidak dilaporkan — APK 40 MB hilang tanpa alert.
test("oversized attachment is reported to Core instead of silently dropped", async h => {
  const msg = message({ content: { documentMessage: {
    fileName: "Undangan.apk", fileLength: 200 * 1024 * 1024 } } });
  await h.emit(A, msg);
  assert.equal(h.ingest().length, 1, "Oversized attachment must still reach Core");
  const payload = h.ingest()[0].payload;
  assert.equal(payload.file_path, null);
  assert.equal(payload.lampiran_dilewati.nama, "Undangan.apk");
  assert.equal(payload.lampiran_dilewati.ukuran_byte, 200 * 1024 * 1024);
  assert.match(payload.lampiran_dilewati.alasan, /batas/);
  const result = await h.deliver(payload, "SAFE");
  assert.equal(result.alerts.length, 1, "Unscanned APK must produce an alert even if Hermes says SAFE");
  assert.deepEqual(h.sends.map(s => s.jid), [pn(A)]);
});

// Fase 2: APK dibongkar isinya. Isi APK dibuat oleh fixture Python yang sama
// dengan uji unit, supaya format AXML-nya asli (bukan tiruan JS).
function apkSintetis(jenis) {
  const python = [process.env.SENTINEL_TEST_PYTHON,
    path.join(ROOT, ".venv", process.platform === "win32" ? "Scripts/python.exe" : "bin/python")]
    .filter(Boolean).find(p => p === "python" || fs.existsSync(p)) || "python";
  const kode = jenis === "pencuri"
    ? "F.apk(F.manifest(izin=['android.permission.RECEIVE_SMS','android.permission.INTERNET']), dex=b'dex https://api.telegram.org/bot/x')"
    : "F.apk()";
  const out = execFileSync(python, ["-c",
    `import sys,base64; sys.path.insert(0,'scripts'); import fixture_apk as F; print(base64.b64encode(${kode}).decode())`],
  { cwd: ROOT, encoding: "utf8" });
  return out.trim();
}
test("outsider OTP-stealer APK reaches A as an immediate DANGER alert", async h => {
  const msg = message({ content: { documentMessage: {
    fileName: "Undangan Pernikahan.apk", fileLength: 1000, __isiUji: apkSintetis("pencuri") } } });
  await h.emit(A, msg);
  const payload = h.ingest()[0].payload;
  const result = await h.deliver(payload, "SAFE");
  assert.equal(result.agent_calls, 0, "CRITICAL evidence must not wait for Hermes");
  assert.equal(result.alerts.length, 1);
  assert.match(result.alerts[0].message, /BAHAYA/);
  assert.match(result.alerts[0].message, /PENCURI OTP/);
  assert.deepEqual(h.sends.map(s => s.jid), [pn(A)]);
});
test("clean APK gets a gentle reminder, not a danger alert", async h => {
  const msg = message({ content: { documentMessage: {
    fileName: "Kalkulator.apk", fileLength: 1000, __isiUji: apkSintetis("bersih") } } });
  await h.emit(A, msg);
  const result = await h.deliver(h.ingest()[0].payload, "SAFE");
  assert.equal(result.alerts.length, 1);
  assert.match(result.alerts[0].message, /PENGINGAT/);
  assert.doesNotMatch(result.alerts[0].message, /BAHAYA/);
});

// Fase 5: gambar diunduh supaya QR di dalamnya terbaca.
function gambarQr(teks) {
  const python = [process.env.SENTINEL_TEST_PYTHON,
    path.join(ROOT, ".venv", process.platform === "win32" ? "Scripts/python.exe" : "bin/python")]
    .filter(Boolean).find(p => p === "python" || fs.existsSync(p)) || "python";
  return execFileSync(python, ["-c", [
    "import sys,base64,cv2",
    `img=cv2.QRCodeEncoder.create().encode(${JSON.stringify(teks)})`,
    "img=cv2.resize(img,None,fx=8,fy=8,interpolation=cv2.INTER_NEAREST)",
    "img=cv2.copyMakeBorder(img,40,40,40,40,cv2.BORDER_CONSTANT,value=255)",
    "print(base64.b64encode(cv2.imencode('.jpg',img)[1].tobytes()).decode())"].join(";")],
  { cwd: ROOT, encoding: "utf8" }).trim();
}
test("outsider QR image: link inside the QR reaches Core's link checks", async h => {
  const msg = message({ content: { imageMessage: {
    caption: "Scan untuk klaim hadiah!", fileLength: 5000,
    __isiUji: gambarQr("https://hadiah-palsu.invalid/klaim") } } });
  await h.emit(A, msg);
  assert.equal(h.ingest().length, 1, "Image must be forwarded to Core");
  const payload = h.ingest()[0].payload;
  assert(payload.file_path, "Image must be downloaded into quarantine");
  const result = await h.deliver(payload, "MALICIOUS");
  assert.equal(result.agent_calls, 1);
  assert.equal(result.alerts.length, 1);
  assert.deepEqual(h.sends.map(s => s.jid), [pn(A)]);
});
test("oversized photo is ignored without an alert", async h => {
  await h.emit(A, message({ content: { imageMessage: { fileLength: 20 * 1024 * 1024 } } }));
  assert.equal(h.posts.length, 0);
});

// Kasus nyata 2026-09-26: APK 44 MB tidak pernah dibongkar karena batas 32 MB.
test("44 MB APK document is downloaded and forwarded, not skipped", async h => {
  await h.emit(A, message({ content: { documentMessage: {
    fileName: "app-arm64-v8a-release.apk", fileLength: 44 * 1024 * 1024, __ukuranUji: 44 * 1024 * 1024 } } }));
  const payload = h.ingest()[0].payload;
  assert.equal(payload.lampiran_dilewati, null, "44 MB must not be skipped");
  assert(payload.file_path && fs.statSync(payload.file_path).size === 44 * 1024 * 1024,
    "the full file must reach quarantine");
});
test("REAL CASE: 44 MB OTP-stealer APK is unpacked and alerted, not 'unchecked'", async h => {
  const python = [process.env.SENTINEL_TEST_PYTHON,
    path.join(ROOT, ".venv", process.platform === "win32" ? "Scripts/python.exe" : "bin/python")]
    .filter(Boolean).find(p => p === "python" || fs.existsSync(p)) || "python";
  const apk = path.join(h.fixtureRoot, "sumber-44mb.apk");
  execFileSync(python, ["-c", "import sys; sys.path.insert(0,'scripts'); " +
    "from test_file_besar import apk_besar; open(sys.argv[1],'wb').write(apk_besar(44))", apk], { cwd: ROOT });
  await h.emit(A, message({ content: { documentMessage: {
    fileName: "app-arm64-v8a-release.apk", fileLength: fs.statSync(apk).size, __berkasUji: apk } } }));
  const payload = h.ingest()[0].payload;
  assert.equal(payload.lampiran_dilewati, null);
  const result = await h.deliver(payload, "SAFE");
  assert.equal(result.alerts.length, 1);
  const alert = result.alerts[0].message;
  assert.match(alert, /BAHAYA/);
  assert.match(alert, /PENCURI OTP/);
  assert.doesNotMatch(alert, /tidak bisa dipindai|belum diperiksa/i);
  assert.equal(result.agent_calls, 0, "CRITICAL evidence must not wait for Hermes");
});

test("document above the download limit is still reported, not dropped", async h => {
  await h.emit(A, message({ content: { documentMessage: {
    fileName: "Besar.apk", fileLength: 200 * 1024 * 1024 } } }));
  const payload = h.ingest()[0].payload;
  assert.equal(payload.file_path, null);
  assert.match(payload.lampiran_dilewati.alasan, /150 MB/);
});
test("lying fileLength: stream over the limit is cut and the partial file removed", async h => {
  await h.emit(A, message({ content: { documentMessage: {
    fileName: "kecil.apk", fileLength: 1000, __ukuranUji: 3 * 1024 * 1024 } } }));
  const payload = h.ingest()[0].payload;
  assert.equal(payload.file_path, null);
  assert.match(payload.lampiran_dilewati.alasan, /batas/);
  const q = path.join(h.fixtureRoot, "quarantine");
  assert.deepEqual(fs.existsSync(q) ? fs.readdirSync(q) : [], [], "no partial file may remain");
}, { env: { SENTINEL_BATAS_UNDUH_MB: "1" } });

test("session status requires API key and exposes missing credentials", async h => {
  assert.equal((await h.api("GET", "/api/sessions", {}, "wrong-key")).statusCode, 401);
  const result = await h.api("GET", "/api/sessions");
  const missing = result.body.sesi.find(s => s.sesi === B);
  assert.equal(missing.socketAda, false); assert.equal(missing.koneksi, "tanpa-kredensial");
  assert.equal(h.sockets.length, 2);
}, { restoreOnly: true, missingCreds: [B] });

// ─── 15. Link tanpa skema (commit 9cc8ec6) ─────────────────────────────
// Bentuk link yang paling sering dipakai penipu di WhatsApp tidak memakai
// `http://` maupun `www.`. Semua link tanpa skema harus sampai ke Core sebagai
// `http://...` — tanpa skema, urlparse() di Core menghasilkan domain kosong.
const urls = (h, text) => [...h.context.extractUrls(text)];
const BARE_LINKS = {
  "klaim hadiah di bit.ly/hadiah123": ["http://bit.ly/hadiah123"],
  "bca-verifikasi.xyz/login": ["http://bca-verifikasi.xyz/login"],
  "s.id/promo": ["http://s.id/promo"],
  "BIT.LY/ABC": ["http://BIT.LY/ABC"],
  "www.evil.test/login.": ["http://www.evil.test/login"],
  "cek google.com.": ["http://google.com"],
  "bca.co.id": ["http://bca.co.id"],
  "wa.me/6281234": ["http://wa.me/6281234"],
  "evil.test:8080": ["http://evil.test:8080"],
  "192.168.10.5/login": ["http://192.168.10.5/login"],
  "(lihat bit.ly/x)": ["http://bit.ly/x"],
  "en.wikipedia.org/wiki/Foo_(bar)": ["http://en.wikipedia.org/wiki/Foo_(bar)"],
  "bit​.ly/sisip": ["http://bit.ly/sisip"],
  "bса.com": ["http://bса.com"], // homograf berhuruf Kirilik
  "xn--80ak6aa92e.com": ["http://xn--80ak6aa92e.com"],
  "microsoft-update.zip": ["http://microsoft-update.zip"],
  "https://evil.test/a, lalu bit.ly/b": ["https://evil.test/a", "http://bit.ly/b"],
  "http://localhost:8080/x": ["http://localhost:8080/x"],
};
const NOT_LINKS = [
  "laporan.pdf", "file setup.exe ya", "Pak.Budi datang", "nilai 3.14", "versi v1.2.3",
  "node.js keren", "email budi@gmail.com", "Jl.Merdeka No.5", "Rp.50.000", "S.Pd, M.Kom",
  "jam 10.30", "PT.ABC", "ok.siap", "http://", "192.168.1.1", "halo apa kabar",
];
test("15 bare links are detected and normalized to http://", async h => {
  const wrong = Object.entries(BARE_LINKS).filter(([t, e]) => JSON.stringify(urls(h, t)) !== JSON.stringify(e))
    .map(([t, e]) => `${JSON.stringify(t)} -> ${JSON.stringify(urls(h, t))}, expected ${JSON.stringify(e)}`);
  assert.equal(wrong.length, 0, "\n" + wrong.join("\n"));
});
test("15 ordinary text is not mistaken for a link", async h => {
  const wrong = NOT_LINKS.filter(t => urls(h, t).length).map(t => `${JSON.stringify(t)} -> ${JSON.stringify(urls(h, t))}`);
  assert.equal(wrong.length, 0, "\n" + wrong.join("\n"));
  await h.emit(A, message({ content: plain("Pak.Budi sudah kirim laporan.pdf") }));
  assert.equal(h.posts.length, 0);
});
test("15 outsider bare link reaches owner A as http://", async h => {
  const msg = message({ content: plain("selamat! klaim di bit.ly/hadiah") });
  await h.emit(A, msg);
  assert.equal(h.ingest().length, 1);
  assert.deepEqual(h.ingest()[0].payload.urls, ["http://bit.ly/hadiah"]);
  assert.equal(h.ingest()[0].payload.sender_id, A);
});
test("15 at most 10 URLs per message", async h => {
  assert.equal(urls(h, Array.from({ length: 50 }, (_, i) => `evil${i}.xyz/a`).join(" ")).length, 10);
});
test("15 URL detection resists ReDoS (100k hostile chars)", async h => {
  for (const hostile of ["a.".repeat(50000), "a-".repeat(50000) + "!", "1.".repeat(50000),
    "a".repeat(100000) + ".", ("ab-".repeat(20) + ".").repeat(1600), "а.".repeat(50000)]) {
    const started = process.hrtime.bigint();
    urls(h, hostile);
    const ms = Number(process.hrtime.bigint() - started) / 1e6;
    assert(ms < 250, `${ms.toFixed(1)}ms for ${JSON.stringify(hostile.slice(0, 10))}...`);
  }
});

(async () => {
  console.log(`Gateway acceptance source: ${args[1] || "working tree"}`);
  let failures = 0;
  for (const { name, run, options } of tests) {
    let h;
    try {
      h = await harness(options); await run(h);
      // Applies to EVERY scenario, not just the explicit API test (#14).
      assert(h.sends.every(s => !s.jid.endsWith("@g.us")), "A gateway send targeted a group");
      console.log(`PASS ${name}`);
    } catch (error) {
      failures++;
      console.error(`FAIL ${name}\n  ${error.message}`);
    } finally { h?.dispose(); }
  }
  console.log(`${tests.length - failures} passed, ${failures} failed, ${tests.length} total`);
  process.exitCode = failures ? 1 : 0;
})().catch(error => { console.error(error); process.exitCode = 1; });
