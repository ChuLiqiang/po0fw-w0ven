import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

// Identical, dependency-free regression suite for the upstream and personal trees.
const source = readFileSync(new URL("../scripts/po0-firewall-whitelist.js", import.meta.url), "utf8");
const ip = "192.0.2.0/24";
const primary = "43.142.1.200", backup = "124.221.69.228";
const status = (whitelist = [{ ip, slot: null }], extra = {}) =>
  ({ enabled: true, currentIp: "192.0.2.42", whitelist, limit: 5, ...extra });
const json = (data, code = 200) => ({ status: code, body: JSON.stringify(data) });

async function run({ tokens = "pgnfw_test", replies = [json(status())], store = new Map(), env = false } = {}) {
  const calls = [], notices = [], delays = [];
  let doneCalls = 0;
  const result = await new Promise((resolve, reject) => {
    const watchdog = setTimeout(() => reject(Error("script did not finish")), 1000);
    const request = (method, opts, cb) => {
      calls.push({ ...opts, method });
      const r = replies[calls.length - 1] ?? { error: "unexpected request" };
      queueMicrotask(() => cb(r.error ?? null, r.status ? { status: r.status } : null, r.body));
    };
    const client = {
      get(opts, cb) { assert.equal(this, client); request("GET", opts, cb); },
      post(opts, cb) { assert.equal(this, client); request("POST", opts, cb); },
    };
    const sandbox = {
      ...(env ? { $environment: { "loon-version": "test" } } : { $loon: "test" }),
      $argument: { tokens }, $httpClient: client,
      $persistentStore: { read: k => store.get(k) ?? null, write: (v, k) => (store.set(k, v), true) },
      $notification: { post: (...args) => notices.push(args) },
      setTimeout: (fn, ms) => { delays.push(ms); queueMicrotask(fn); },
      $done: done => { doneCalls++; clearTimeout(watchdog); resolve(done); },
    };
    try { vm.runInNewContext(source, sandbox, { timeout: 1000 }); }
    catch (e) { clearTimeout(watchdog); reject(e); }
  });
  assert.equal(doneCalls, 1);
  for (const call of calls) {
    assert.equal(call.timeout, 7500);
    if (call.method === "GET") {
      assert.equal(Object.hasOwn(call, "body"), false, "GET must have no body");
      assert.match(call.url, /\/api\/firewall\/pgnfw_[\w-]+$/);
    }
  }
  return { calls, notices, result, delays, store };
}
const methods = r => r.calls.map(c => c.method);
const failed = r => {
  assert.equal(r.result.icon, "exclamationmark.shield");
  assert.equal(r.notices.length, 1, "errors must notify, including repeated failures");
  assert.doesNotMatch(r.result.content, /✅/);
};
const cases = [];
const test = (name, fn) => cases.push([name, fn]);

for (const suffix of ["abc", "2abc", "", "-1", "5", "99", "1.5", "0@1", "Infinity", "99999999999999999999999"]) {
  test("invalid slot @" + suffix, async () => {
    const r = await run({ tokens: "pgnfw_test@" + suffix });
    assert.equal(r.calls.length, 0, "invalid slot must fail before any request");
    failed(r);
    assert.match(r.result.content, /槽位/);
  });
}
for (const [name, whitelist, extra] of [
  ["network hit", [{ ip, slot: null }], {}],
  ["legacy string hit", [ip], {}],
  ["exact IP hit", ["192.0.2.42"], {}],
  ["current network hit", ["192.0.2.99"], { currentIp: ip }],
]) test(name, async () => {
  const r = await run({ replies: [json(status(whitelist, extra))] });
  assert.deepEqual(methods(r), ["GET"]);
  assert.equal(r.result.icon, "checkmark.shield");
  assert.equal(r.notices.length, 0, "first hit must be silent even with empty storage");
});
for (const slot of [0, 1, 2, 3, 4, "0", "04"]) {
  test("requested slot " + slot, async () => {
    const r = await run({ tokens: "pgnfw_test@" + slot,
      replies: [json(status([{ ip, slot: Number(slot) }]))] });
    assert.deepEqual(methods(r), ["GET"]);
    assert.equal(r.result.icon, "checkmark.shield");
    assert.equal(r.notices.length, 0);
  });
}
test("environment Loon detection", async () => {
  const r = await run({ env: true });
  assert.deepEqual(methods(r), ["GET"]);
  assert.equal(r.notices.length, 0);
});
for (const [name, first, token] of [
  ["empty miss", status([]), "pgnfw_test"],
  ["different network miss", status(["198.51.100.0/24"]), "pgnfw_test"],
  ["pin upgrade zero", status(), "pgnfw_test@0"],
  ["legacy pin upgrade", status([ip]), "pgnfw_test@0"],
  ["slot mismatch", status([{ ip, slot: 1 }]), "pgnfw_test@0"],
]) test(name, async () => {
  const store = new Map([["po0_fw_0", "192.0.2.42|1|0"]]);
  const opts = { tokens: token, store, replies: [json(first), json(status([{ ip, slot: 0 }]))] };
  for (let i = 0; i < 2; i++) {
    const r = await run(opts);
    assert.deepEqual(methods(r), ["GET", "POST"]);
    assert.match(r.calls[1].url, token.endsWith("@0") ? /\/add\?slot=0$/ : /\/add$/);
    assert.equal(r.notices.length, 1, "every write must notify even with unchanged cached state");
    assert.equal(r.result.icon, "checkmark.shield");
  }
});
const badShapes = [null, [], {}, status([], { enabled: undefined }),
  ...[false, null, 0, 1, "true", "false"].map(enabled => status([], { enabled })),
  status([], { currentIp: undefined }), status([], { currentIp: 42 }),
  status([], { currentIp: "999.0.2.42" }), status([], { currentIp: "192.0.2.42/16" }),
  status([], { whitelist: undefined }), status([], { whitelist: {} }),
  status([null]), status([{}]), status([42]), status(["invalid"]),
  status([{ ip, slot: 5 }]), status([{ ip, slot: false }]),
  status([{ ip, slot: [0] }]), status([{ ip, slot: ["0"] }]),
];
badShapes.forEach((data, i) => test("malformed/disabled status " + i, async () => {
  const opts = { replies: [json(data)] };
  const r = await run(opts);
  assert.deepEqual(methods(r), ["GET"], "invalid status must never trigger POST");
  failed(r);
  failed(await run({ ...opts, store: r.store }));
}));
for (const code of [400, "400", 403, "403", 500, "500"]) {
  for (const phase of ["GET", "GET miss", "POST"]) test(phase + " business error " + code, async () => {
    const response = json(status(phase === "GET miss" ? [] : [{ ip, slot: 0 }], { code, message: "business rejected" }));
    const r = await run({ tokens: "pgnfw_test@0", replies: phase !== "POST" ? [response] : [json(status([])), response] });
    assert.deepEqual(methods(r), phase !== "POST" ? ["GET"] : ["GET", "POST"]);
    failed(r);
  });
}
for (const response of [json({ message: "bad token" }, 400), json({}, 401), json({}, 403),
  { status: 200, body: "not json" }]) test("GET HTTP/body error " + JSON.stringify(response), async () => {
  const r = await run({ replies: [response] });
  assert.deepEqual(methods(r), ["GET"]);
  failed(r);
});
for (const post of [status(), status([{ ip, slot: 1 }]), status([]),
  status([{ ip, slot: 0 }], { enabled: false }), {}]) test("POST must confirm pin " + JSON.stringify(post), async () => {
  const r = await run({ tokens: "pgnfw_test@0", replies: [json(status([])), json(post)] });
  assert.deepEqual(methods(r), ["GET", "POST"]);
  failed(r);
});
for (const first of [{ error: "timeout" }, {}, { status: 502, body: "Error" }, { status: 400, body: "Error" }]) {
  test("GET fallback " + JSON.stringify(first), async () => {
    const r = await run({ replies: [first, json(status())] });
    assert.deepEqual(methods(r), ["GET", "GET"]);
    assert.deepEqual(r.calls.map(c => new URL(c.url).hostname), [primary, backup]);
    assert.equal(r.notices.length, 0);
  });
}
test("exhausted missing HTTP status cannot succeed", async () => {
  const r = await run({ replies: Array(3).fill({ body: JSON.stringify(status()) }) });
  assert.deepEqual(methods(r), ["GET", "GET", "GET"]);
  failed(r);
});
test("both phases retry within Loon 60s budget", async () => {
  const timeout = { error: "timeout" };
  const r = await run({ replies: [timeout, timeout, json(status([])), timeout, timeout, json(status())] });
  assert.deepEqual(methods(r), ["GET", "GET", "GET", "POST", "POST", "POST"]);
  assert.deepEqual(r.calls.map(c => new URL(c.url).hostname), [primary, backup, primary, primary, backup, primary]);
  assert.ok(r.calls.reduce((n, c) => n + c.timeout, 0) + r.delays.reduce((a, b) => a + b, 0) < 60000);
  assert.equal(r.result.icon, "checkmark.shield");
  assert.equal(r.notices.length, 1);
});
test("POST conflict after required pin upgrade", async () => {
  const r = await run({ tokens: "pgnfw_test@0", replies: [json(status()), json({}, 403)] });
  assert.deepEqual(methods(r), ["GET", "POST"]);
  failed(r);
  assert.match(r.result.content, /槽位冲突/);
});
let failures = 0;
for (const [name, fn] of cases) {
  try { await fn(); }
  catch (e) { failures++; console.error("FAIL:", name, "—", e.message); }
}
console.log(`${cases.length - failures}/${cases.length} Loon status-first regressions passed`);
if (failures) process.exitCode = 1;
