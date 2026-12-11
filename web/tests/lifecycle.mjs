import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createContext, runInContext } from "node:vm";

// Load the same browser controller and crypto engine that the site ships.
// No network, real data, external jobs or transactions are involved.
const load = (name) => readFileSync(new URL(name, import.meta.url), "utf8");
const html = load("../playground.html");
const nodes = new Map([...html.matchAll(/\bid="([^"]+)"/g)].map((m) => {
  const handlers = new Map();
  return [m[1], {
    value: "", textContent: "", innerHTML: "", validity: { badInput: false },
    addEventListener: (type, fn) => handlers.set(type, fn),
    send: (type) => { assert.ok(handlers.has(type), m[1] + ":" + type); handlers.get(type)(); },
  }];
}));
const el = (id) => nodes.get(id);
const data = "1.2,3,2.1\n1.8,3,2.8";
Object.entries({ csv: data, features: "3", scale: "1000", epochs: "3",
  budget: "10000", chainId: "31337", taskId: "1", seed: "42", lr: "0.05",
  l2: "0", minibatch: "8" }).forEach(([id, value]) => { el(id).value = value; });
const callbacks = new Map();
const artifacts = [];
const objects = new Map();
const context = createContext({
  document: {
    readyState: "complete", getElementById: el,
    addEventListener: (k, fn) => callbacks.set(k, fn),
    body: { appendChild() {} },
    createElement() { return { click() { artifacts.push([this.download, objects.get(this.href)]); }, remove() {} }; },
  },
  URL: {
    createObjectURL(v) { const id = "blob:lab"; objects.set(id, v); return id; },
    revokeObjectURL(id) { objects.delete(id); },
  },
  Blob, TextEncoder, setTimeout: (fn) => fn(),
});
context.window = context;
context.I18N = { t: (key) => key };
runInContext(load("../assets/crypto.js"), context);
runInContext(load("../assets/playground.js"), context);
const click = (id) => el(id).send("click");
async function report() {
  click("reportBtn");
  assert.equal(artifacts.at(-1)?.[0], "shroud-report.json", el("msg0").innerHTML + " " + el("msg6").innerHTML);
  return JSON.parse(await artifacts.at(-1)[1].text());
}

click("dlWeights"); click("reportBtn");
assert.equal(artifacts.length, 0, "initial weights/report must not export");
click("runAll");
const first = await report();
assert.equal(first.epochDone, 1);
assert.ok(first.cid && first.proofRef);
click("execBtn");
assert.equal(el("proofOut").textContent, "lab.proof0");
const oldCount = artifacts.length;
click("reportBtn");
assert.equal(artifacts.length, oldCount, "new weights must not export the old proof");
click("proofBtn"); click("settleBtn");
const next = await report();
assert.equal(next.epochDone, 2);
assert.notEqual(next.proofRef, first.proofRef);
assert.notEqual(next.weightsDigest, first.weightsDigest);
click("resetEpochs");
assert.equal(el("execOut").textContent, "lab.exec0");
assert.equal(el("proofOut").textContent, "lab.proof0");
assert.equal(el("settleOut").textContent, "lab.settle0");
assert.equal(el("simpleOut").textContent, "lab.simple0");
const afterReset = artifacts.length;
click("dlWeights"); click("reportBtn");
assert.equal(artifacts.length, afterReset);
callbacks.get("shroud:lang")();
assert.equal(el("rawOut").textContent, "—");

click("runAll");
el("csv").value = "2.2,4,3\n3.1,2,4";
el("csv").send("input");
click("parseBtn"); click("dlShard");
assert.equal(el("encOut").textContent, "lab.enc0");
assert.equal(artifacts.length, afterReset, "a changed dataset must not export the old shard");
click("encBtn"); click("taskBtn"); click("execBtn"); click("proofBtn"); click("settleBtn");
const fresh = await report();
assert.notEqual(fresh.cid, first.cid);
assert.equal(fresh.rows, 2);
el("taskId").value = "99"; el("taskId").send("input");
const beforeDraft = artifacts.length;
click("proofBtn"); click("reportBtn");
assert.equal(artifacts.length, beforeDraft, "a draft task cannot relabel a previous result");
el("lr").value = "0";
el("lr").send("input");
click("runAll");
const zeroRate = await report();
assert.deepEqual(zeroRate.lanes, [0, 0, 0], "explicit zero learning rate must not change the initial weights");
el("lr").value = "0.05abc";
el("lr").send("input");
click("runAll");
assert.match(el("msg0").innerHTML, /lab\.e\.lrrange/);
el("lr").value = "0.05";
el("minibatch").value = "";
el("minibatch").validity.badInput = true;
click("runAll");
assert.match(el("msg0").innerHTML, /lab\.e\.mbrange/);
console.log("Shroud lab lifecycle regression: OK");
