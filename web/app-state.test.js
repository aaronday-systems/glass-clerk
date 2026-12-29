"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const { test } = require("node:test");

const source = fs.readFileSync(`${__dirname}/app.js`, "utf8");
const pack = fs.readFileSync(`${__dirname}/../policy_packs/vendor_onboarding_b_global_v1.json`, "utf8");
const settle = () => new Promise((resolve) => setImmediate(resolve));

function fixture() {
  const requests = [];
  const elements = Object.fromEntries([
    "policy-mode", "form-id", "required", "allowed", "strict", "fields", "output", "result-status", "validate",
  ].map((id) => [id, {
    value: "", checked: false, disabled: false, textContent: "", dataset: {}, listeners: {},
    addEventListener(type, handler) { this.listeners[type] = handler; },
  }]));
  elements["policy-mode"].value = "canonical_pack";
  elements.fields.value = '{"name":"Alice"}';
  const context = vm.createContext({
    document: { getElementById: (id) => elements[id] },
    fetch: (url) => new Promise((resolve, reject) => requests.push({ url, resolve, reject })),
  });
  vm.runInContext(source, context);
  function edit(id, value, event = "input") {
    elements[id][id === "strict" ? "checked" : "value"] = value;
    elements[id].listeners[event]();
  }
  function manual() {
    edit("policy-mode", "manual", "change");
    edit("form-id", "my-manual-form");
    edit("required", "name");
    edit("allowed", "name");
  }
  return {
    context, elements, requests, edit, manual,
    finish: (index = 0) => requests[index].resolve({ ok: true, text: async () => pack }),
    result: () => JSON.parse(elements.output.textContent),
    state: () => elements["result-status"].dataset.state,
  };
}

test("the browser opens the global base pack on startup", async () => {
  const f = fixture();
  assert.equal(f.requests[0].url, "../policy_packs/vendor_onboarding_b_global_v1.json");
  f.finish();
  await settle();
});

test("the browser agrees with the global vendor cases on decisions and reasons", async () => {
  const { cases } = require("../demo/control_cases_vendor_onboarding_b_global_v1.json");
  const f = fixture();
  f.finish();
  await settle();

  for (const sample of cases) {
    f.edit("fields", JSON.stringify(sample.fields));
    await f.context.runValidation();
    assert.equal(f.state(), "current", sample.id);
    const { decision, reasons } = f.result().result;
    assert.equal(decision, sample.expected_decision, sample.id);
    assert.deepEqual(reasons.toSorted(), sample.expected_reasons.toSorted(), sample.id);
  }
});

test("late pack load cannot overwrite manual controls or newer manual result", async () => {
  const f = fixture();
  // A click while initial policy loading is pending must share the same fetch.
  const oldValidation = f.context.runValidation();
  assert.equal(f.requests.length, 1);
  f.manual();
  await f.context.runValidation();
  const expected = f.elements.output.textContent;
  assert.equal(f.result().result.decision, "allow");
  f.finish();
  await oldValidation;
  await settle();
  assert.equal(f.elements["form-id"].value, "my-manual-form");
  assert.equal(f.elements["form-id"].disabled, false);
  assert.equal(f.elements.output.textContent, expected);
  assert.equal(f.state(), "current");
});

test("late policy failure cannot replace a newer manual success", async () => {
  const f = fixture();
  const oldValidation = f.context.runValidation();
  f.manual();
  await f.context.runValidation();
  const expected = f.elements.output.textContent;
  f.requests[0].reject(new Error("offline"));
  await oldValidation;
  await settle();
  assert.equal(f.elements.output.textContent, expected);
  assert.equal(f.state(), "current");
});

test("each editable input invalidates the previous result without discarding it", async () => {
  const f = fixture();
  f.manual();
  await f.context.runValidation();
  f.finish();
  await settle();
  for (const [id, value, event] of [
    ["form-id", "other", "input"], ["required", "", "input"], ["allowed", "name,note", "input"],
    ["strict", true, "change"], ["fields", '{"name":"Bob"}', "input"],
  ]) {
    const previous = f.elements.output.textContent;
    f.edit(id, value, event);
    assert.equal(f.state(), "stale", id);
    assert.equal(f.elements.output.textContent, previous);
    await f.context.runValidation();
    assert.equal(f.state(), "current");
  }
  assert.equal(f.result().result.normalized_fields.name, "Bob");
  f.edit("fields", "{invalid");
  await f.context.runValidation();
  assert.equal(f.state(), "error");
  assert.equal(f.result().decision, "deny");
});

test("editing while validation is awaiting policy cannot publish a mixed snapshot", async () => {
  const f = fixture();
  // Finish bootstrap, then force a fresh pending policy request for the validation.
  f.finish();
  await settle();
  vm.runInContext("cachedPack = null", f.context);
  const previous = f.elements.output.textContent;
  const pending = f.context.runValidation();
  f.edit("fields", '{"different":"new input"}');
  f.finish(1);
  await pending;
  assert.equal(f.state(), "stale");
  assert.equal(f.elements.output.textContent, previous);
  await f.context.runValidation();
  assert.equal(f.result().result.normalized_fields.different, "new input");
  assert.equal(f.state(), "current");
});

test("policy load can recover after a failure and rapid mode changes", async () => {
  const f = fixture();
  f.requests[0].reject(new Error("offline"));
  await settle();
  assert.equal(f.state(), "error");
  f.manual();
  f.edit("policy-mode", "canonical_pack", "change");
  f.manual();
  f.edit("policy-mode", "canonical_pack", "change");
  assert.equal(f.requests.length, 2);
  f.finish(1);
  await settle();
  assert.equal(f.elements["form-id"].value, "vendor-onboarding-v1");
  assert.equal(f.elements["form-id"].disabled, true);
  assert.equal(f.result().metadata.policy_mode, "canonical_pack");
  assert.equal(f.state(), "current");
});
