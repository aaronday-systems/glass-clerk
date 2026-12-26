"use strict";

const assert = require("node:assert/strict");
const { canonicalJson, resolvePolicyInput, strictJsonParse, validateForm, validatePack } = require("./app.js");

const pack = {
  pack_id: "test-pack",
  form_id: "canonical-form",
  workflow: "test",
  stage: "B",
  description: "browser contract fixture",
  strict_mode: true,
  required_fields: ["name"],
  allowed_fields: ["name"],
  field_rules: {},
};

for (const raw of [
  '{"a":1,"a":2}',
  '{"a":1," a ":2}',
  '{"x":NaN}',
  '{"x":Infinity}',
  '{"x":1e400}',
  '{"x":9007199254740992}',
  '{"x":9007199254740992.0}',
  '{"x":"\\ud800"}',
]) {
  assert.throws(() => strictJsonParse(raw));
}
assert.deepEqual(strictJsonParse('{"a":1,"items":[true,null]}'), { a: 1, items: [true, null] });
for (const [raw, expected] of [
  ['{"value":1.0}', '{"value":1}'],
  ['{"value":1e-6}', '{"value":0.000001}'],
  ['{"value":1e-7}', '{"value":1e-7}'],
  ['{"value":-0.0}', '{"value":0}'],
  ['{"\\ue000":1,"\\ud800\\udc00":2}', '{"𐀀":2,"":1}'],
]) {
  assert.equal(canonicalJson(strictJsonParse(raw)), expected);
}
assert.equal(validatePack({ ...pack }).strict_mode, true);
assert.throws(() => validatePack({ ...pack, strict_mode: "true" }));
assert.deepEqual(
  validatePack({ ...pack, strict_mode: false, required_fields: [], allowed_fields: [] }).allowed_fields,
  [],
);
assert.throws(() => validatePack({ ...pack, field_rules: null }));
assert.throws(() => validatePack({ ...pack, field_rules: { name: { format: " email " } } }));
const unicodePack = validatePack({
  ...pack,
  required_fields: ["na\u0308me"],
  allowed_fields: ["na\u0308me"],
  field_rules: { "na\u0308me": { allowed_values: ["ok"] } },
});
assert.deepEqual(unicodePack.required_fields, ["n\u00e4me"]);
assert.deepEqual(unicodePack.allowed_fields, ["n\u00e4me"]);
assert.deepEqual(Object.keys(unicodePack.field_rules), ["n\u00e4me"]);
const typedAllowedValue = validateForm(
  "canonical-form",
  { name: true },
  ["name"],
  ["name"],
  true,
  { name: { allowed_values: ["true"] } },
);
assert.equal(typedAllowedValue.decision, "deny");
assert.deepEqual(typedAllowedValue.reasons, ["invalid_type:name:expected_string"]);

const canonical = resolvePolicyInput(
  "canonical_pack",
  { formId: "ignored", required: [], allowed: [], strictMode: false },
  { ...pack },
);
assert.deepEqual(canonical, {
  formId: "canonical-form",
  required: ["name"],
  allowed: ["name"],
  strictMode: true,
  fieldRules: {},
});

const manual = resolvePolicyInput(
  "manual",
  { formId: "manual-form", required: ["name"], allowed: ["name", "note"], strictMode: false },
  null,
);
assert.equal(validateForm(manual.formId, { name: "N", extra: "x" }, manual.required, manual.allowed, manual.strictMode).decision, "allow");
assert.equal(validateForm(manual.formId, { " name ": "N" }, ["name"], ["name"], true).decision, "allow");
assert.throws(() => resolvePolicyInput("manual", { formId: "manual", required: [], allowed: [], strictMode: "false" }, null));

process.stdout.write("web behavior tests passed\n");
