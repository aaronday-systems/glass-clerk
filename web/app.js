const DEFAULT_PACK_PATH = "../policy_packs/vendor_onboarding_b_global_v1.json";
let cachedPack = null;
let packRequest = null;
let policyRevision = 0;
let validationRevision = 0;

function strictJsonParse(text) {
  let index = 0;
  const whitespace = /\s/;

  function skipWhitespace() {
    while (index < text.length && whitespace.test(text[index])) index += 1;
  }

  function parseStringToken() {
    const start = index;
    if (text[index] !== '"') throw new Error(`expected JSON string at offset ${index}`);
    index += 1;
    while (index < text.length) {
      if (text[index] === "\\") {
        index += 2;
        continue;
      }
      if (text[index] === '"') {
        index += 1;
        return JSON.parse(text.slice(start, index));
      }
      index += 1;
    }
    throw new Error("unterminated JSON string");
  }

  function parseValue() {
    skipWhitespace();
    if (text[index] === "{") {
      index += 1;
      skipWhitespace();
      const keys = new Map();
      if (text[index] === "}") {
        index += 1;
        return;
      }
      while (index < text.length) {
        const key = parseStringToken();
        const normalized = key.normalize("NFC").trim();
        if (keys.has(normalized)) {
          throw new Error(`duplicate or normalized-key collision: ${keys.get(normalized)} / ${key}`);
        }
        keys.set(normalized, key);
        skipWhitespace();
        if (text[index] !== ":") throw new Error(`expected ':' at offset ${index}`);
        index += 1;
        parseValue();
        skipWhitespace();
        if (text[index] === "}") {
          index += 1;
          return;
        }
        if (text[index] !== ",") throw new Error(`expected ',' at offset ${index}`);
        index += 1;
        skipWhitespace();
      }
      throw new Error("unterminated JSON object");
    }
    if (text[index] === "[") {
      index += 1;
      skipWhitespace();
      if (text[index] === "]") {
        index += 1;
        return;
      }
      while (index < text.length) {
        parseValue();
        skipWhitespace();
        if (text[index] === "]") {
          index += 1;
          return;
        }
        if (text[index] !== ",") throw new Error(`expected ',' at offset ${index}`);
        index += 1;
      }
      throw new Error("unterminated JSON array");
    }
    if (text[index] === '"') {
      parseStringToken();
      return;
    }
    const rest = text.slice(index);
    const token = rest.match(/^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/);
    if (!token) throw new Error(`invalid JSON value at offset ${index}`);
    index += token[0].length;
  }

  parseValue();
  skipWhitespace();
  if (index !== text.length) throw new Error(`unexpected JSON content at offset ${index}`);
  const value = JSON.parse(text);
  validateJsonDomain(value);
  return value;
}

function validateJsonDomain(value, path = "$") {
  if (value === null || typeof value === "boolean") return;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error(`${path}: non-finite JSON number is not allowed`);
    if (Number.isInteger(value) && !Number.isSafeInteger(value)) {
      throw new Error(`${path}: integer exceeds the cross-language safe range`);
    }
    return;
  }
  if (typeof value === "string") {
    for (let index = 0; index < value.length; index += 1) {
      const code = value.charCodeAt(index);
      if (code >= 0xd800 && code <= 0xdbff) {
        const next = value.charCodeAt(index + 1);
        if (!(next >= 0xdc00 && next <= 0xdfff)) throw new Error(`${path}: unpaired Unicode surrogate is not allowed`);
        index += 1;
      } else if (code >= 0xdc00 && code <= 0xdfff) {
        throw new Error(`${path}: unpaired Unicode surrogate is not allowed`);
      }
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => validateJsonDomain(item, `${path}[${index}]`));
    return;
  }
  if (value && typeof value === "object") {
    Object.entries(value).forEach(([key, item]) => {
      validateJsonDomain(key, `${path}.<key>`);
      validateJsonDomain(item, `${path}.${key}`);
    });
    return;
  }
  throw new Error(`${path}: unsupported JSON value type`);
}

function canonicalJson(value) {
  validateJsonDomain(value);
  if (value === null || typeof value === "boolean" || typeof value === "number" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
}

function stringArray(value, field, allowEmpty = true) {
  if (!Array.isArray(value) || value.some((item) => typeof item !== "string" || !item.trim())) {
    throw new Error(`${field} must be an array of non-empty strings`);
  }
  if (!allowEmpty && value.length === 0) throw new Error(`${field} must not be empty`);
  const normalized = new Set();
  value.forEach((item) => {
    const key = item.normalize("NFC").trim();
    if (normalized.has(key)) throw new Error(`${field} contains a normalized-name collision`);
    normalized.add(key);
  });
  return value.map((item) => item.normalize("NFC").trim());
}

function validatePack(pack) {
  if (!pack || Array.isArray(pack) || typeof pack !== "object") throw new Error("pack JSON root must be object");
  const allowedPackFields = new Set([
    "pack_id", "form_id", "workflow", "stage", "description", "strict_mode",
    "required_fields", "allowed_fields", "field_rules",
  ]);
  Object.keys(pack).forEach((field) => {
    if (!allowedPackFields.has(field)) throw new Error(`pack contains unknown field: ${field}`);
  });
  ["pack_id", "form_id", "workflow", "stage", "description"].forEach((field) => {
    if (typeof pack[field] !== "string" || !pack[field].trim()) throw new Error(`pack.${field} must be a string`);
    pack[field] = pack[field].trim();
  });
  pack.stage = pack.stage.trim().toUpperCase();
  if (!["A", "B", "C", "D"].includes(pack.stage)) throw new Error("pack.stage must be one of A/B/C/D");
  if (typeof pack.strict_mode !== "boolean") throw new Error("pack.strict_mode must be boolean");
  pack.required_fields = stringArray(pack.required_fields, "pack.required_fields");
  pack.allowed_fields = stringArray(pack.allowed_fields, "pack.allowed_fields");
  if (pack.strict_mode && pack.allowed_fields.length === 0) {
    throw new Error("pack.allowed_fields is required when strict_mode=true");
  }
  pack.required_fields.forEach((field) => {
    if (!pack.allowed_fields.includes(field)) throw new Error(`pack required field is not allowed: ${field}`);
  });
  if (pack.field_rules !== undefined && (!pack.field_rules || Array.isArray(pack.field_rules) || typeof pack.field_rules !== "object")) {
    throw new Error("pack.field_rules must be an object");
  }
  const normalizedFieldRules = {};
  Object.entries(pack.field_rules || {}).forEach(([rawField, rule]) => {
    const field = rawField.normalize("NFC").trim();
    if (!field || Object.prototype.hasOwnProperty.call(normalizedFieldRules, field)) {
      throw new Error(`pack field rule has an empty or normalized collision: ${rawField}`);
    }
    if (!pack.allowed_fields.includes(field)) throw new Error(`pack field rule targets a field outside allowed_fields: ${field}`);
    if (!rule || Array.isArray(rule) || typeof rule !== "object") throw new Error(`pack.field_rules.${field} must be an object`);
    const keys = Object.keys(rule);
    if (keys.length === 0 || keys.some((key) => !["format", "allowed_values"].includes(key))) {
      throw new Error(`pack.field_rules.${field} has unsupported or empty constraints`);
    }
    if ("format" in rule) {
      if (typeof rule.format !== "string" || rule.format !== rule.format.trim()) {
        throw new Error(`pack.field_rules.${field}.format must be a canonical string`);
      }
      if (!["email", "iso2_country", "us_ein", "au_abn", "sha256_hex"].includes(rule.format)) {
        throw new Error(`pack.field_rules.${field}.format is unsupported`);
      }
    }
    if ("allowed_values" in rule && (!Array.isArray(rule.allowed_values) || rule.allowed_values.some((item) => typeof item !== "string"))) {
      throw new Error(`pack.field_rules.${field}.allowed_values must be an array of strings`);
    }
    normalizedFieldRules[field] = rule;
  });
  pack.field_rules = normalizedFieldRules;
  return pack;
}

function resolvePolicyInput(mode, manual, pack) {
  if (mode === "canonical_pack") {
    const canonical = validatePack(pack);
    return {
      formId: canonical.form_id,
      required: canonical.required_fields.slice(),
      allowed: canonical.allowed_fields.slice(),
      strictMode: canonical.strict_mode,
      fieldRules: canonical.field_rules || {},
    };
  }
  if (mode !== "manual") throw new Error(`unknown policy mode: ${mode}`);
  if (typeof manual.strictMode !== "boolean") throw new Error("manual.strictMode must be boolean");
  return {
    formId: String(manual.formId || "").trim(),
    required: stringArray(manual.required, "manual.required"),
    allowed: stringArray(manual.allowed, "manual.allowed"),
    strictMode: manual.strictMode === true,
    fieldRules: {},
  };
}

function normalizeText(value) {
  return value.trim().split(/\s+/).join(" ");
}

function normalizeValue(value) {
  if (typeof value === "string") {
    return normalizeText(value);
  }
  if (Array.isArray(value)) {
    return value.map(normalizeValue);
  }
  if (value && typeof value === "object") {
    const out = {};
    const normalizedKeys = new Set();
    Object.keys(value)
      .sort()
      .forEach((key) => {
        const normalizedKey = key.normalize("NFC").trim();
        if (!normalizedKey || normalizedKeys.has(normalizedKey)) {
          throw new Error(`empty or normalized-key collision: ${key}`);
        }
        normalizedKeys.add(normalizedKey);
        out[normalizedKey] = normalizeValue(value[key]);
      });
    return out;
  }
  return value;
}

function splitCsv(text) {
  if (!text) return [];
  const seen = new Set();
  const out = [];
  text
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean)
    .forEach((x) => {
      const normalized = x.normalize("NFC");
      if (seen.has(normalized)) throw new Error("manual field names contain a normalized-name collision");
      out.push(normalized);
      seen.add(normalized);
    });
  return out;
}

function isMissing(value) {
  if (value === null || value === undefined) return true;
  if (typeof value === "string") return value === "";
  if (Array.isArray(value)) return value.length === 0;
  if (typeof value === "object") return Object.keys(value).length === 0;
  return false;
}

function isValidEmail(value) {
  return /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(value);
}

function isIso2Country(value) {
  return /^[A-Z]{2}$/.test(value);
}

function isUsEin(value) {
  return /^\d{2}-\d{7}$/.test(value);
}

function isAuAbn(value) {
  const digits = String(value).replace(/\s+/g, "");
  if (!/^\d{11}$/.test(digits)) return false;
  const nums = digits.split("").map((x) => Number(x));
  nums[0] -= 1;
  const weights = [10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19];
  const total = nums.reduce((acc, n, i) => acc + n * weights[i], 0);
  return total % 89 === 0;
}

function checkFormat(value, fmt) {
  if (fmt === "email") return isValidEmail(value);
  if (fmt === "iso2_country") return isIso2Country(value);
  if (fmt === "us_ein") return isUsEin(value);
  if (fmt === "au_abn") return isAuAbn(value);
  if (fmt === "sha256_hex") return /^[0-9a-f]{64}$/.test(value);
  return false;
}

function ruleReasons(normalizedFields, fieldRules) {
  const reasons = [];
  Object.keys(fieldRules || {})
    .sort()
    .forEach((field) => {
      if (!(field in normalizedFields)) return;
      const value = normalizedFields[field];
      if (value === null || value === undefined) return;
      const rule = fieldRules[field] || {};
      if (rule.format && (typeof value !== "string" || !checkFormat(value, String(rule.format)))) {
        reasons.push(`invalid_format:${field}:${rule.format}`);
      }
      if (Array.isArray(rule.allowed_values)) {
        if (typeof value !== "string") {
          reasons.push(`invalid_type:${field}:expected_string`);
        } else {
          const allowedValues = new Set(rule.allowed_values);
          if (!allowedValues.has(value)) {
            reasons.push(`disallowed_value:${field}:${value}`);
          }
        }
      }
    });
  return reasons;
}

function validateForm(formId, fields, required, allowed, strictMode, fieldRules = {}) {
  if (typeof formId !== "string" || !formId) throw new Error("form_id is required");
  const normalized = normalizeValue(fields);
  const reasons = [];

  required.forEach((name) => {
    if (!(name in normalized) || isMissing(normalized[name])) {
      reasons.push(`missing_required:${name}`);
    }
  });

  if (strictMode && allowed.length > 0) {
    Object.keys(normalized)
      .sort()
      .forEach((name) => {
        if (!allowed.includes(name)) {
          reasons.push(`unknown_field:${name}`);
        }
      });
  }

  const formatReasons = ruleReasons(normalized, fieldRules);
  const combinedReasons = Array.from(new Set([...reasons, ...formatReasons]));

  return {
    spec: "glass_clerk_result_v1",
    form_id: formId,
    decision: combinedReasons.length ? "deny" : "allow",
    reasons: combinedReasons,
    strict_mode: strictMode,
    required_fields: required,
    allowed_fields: allowed,
    submitted_fields: Object.keys(normalized).sort(),
    normalized_fields: normalized,
  };
}

async function loadPack() {
  if (cachedPack !== null) return cachedPack;
  if (packRequest === null) {
    packRequest = (async () => {
      try {
        const response = await fetch(DEFAULT_PACK_PATH, { cache: "no-store" });
        if (!response.ok) throw new Error(`canonical policy pack unavailable: HTTP ${response.status}`);
        cachedPack = validatePack(strictJsonParse(await response.text()));
        return cachedPack;
      } finally {
        packRequest = null;
      }
    })();
  }
  return packRequest;
}

function setManualControlsDisabled(disabled) {
  ["form-id", "required", "allowed", "strict"].forEach((id) => {
    document.getElementById(id).disabled = disabled;
  });
}

function setResultStatus(state, message) {
  const status = document.getElementById("result-status");
  status.dataset.state = state;
  status.textContent = message;
}

function invalidateResult() {
  validationRevision += 1;
  if (document.getElementById("output").textContent) {
    setResultStatus("stale", "Inputs changed. Previous result is stale; validate again.");
  } else {
    setResultStatus("unvalidated", "Current inputs have not been validated.");
  }
}

async function syncPolicyMode() {
  const revision = ++policyRevision;
  invalidateResult();
  const mode = document.getElementById("policy-mode").value;
  setManualControlsDisabled(mode !== "manual");
  if (mode === "manual") {
    return runValidation();
  }
  try {
    const pack = await loadPack();
    if (revision !== policyRevision) return;
    document.getElementById("form-id").value = pack.form_id;
    document.getElementById("required").value = pack.required_fields.join(",");
    document.getElementById("allowed").value = pack.allowed_fields.join(",");
    document.getElementById("strict").checked = pack.strict_mode;
    return runValidation();
  } catch (error) {
    if (revision !== policyRevision) return;
    document.getElementById("output").textContent = JSON.stringify({ decision: "deny", reasons: ["policy_load_failed"], error: String(error) }, null, 2);
    setResultStatus("error", "Policy could not be loaded. No current validation result.");
  }
}

async function runValidation() {
  const revision = ++validationRevision;
  const output = document.getElementById("output");
  // Snapshot all inputs before awaiting the policy. Later edits invalidate this run.
  const policyMode = document.getElementById("policy-mode").value;
  const manual = {
    formId: document.getElementById("form-id").value,
    required: splitCsv(document.getElementById("required").value),
    allowed: splitCsv(document.getElementById("allowed").value),
    strictMode: document.getElementById("strict").checked,
  };
  const rawFields = document.getElementById("fields").value;
  setResultStatus("validating", "Validating current inputs; previous result is not current.");
  try {
    const pack = policyMode === "canonical_pack" ? await loadPack() : null;
    if (revision !== validationRevision) return;
    const policy = resolvePolicyInput(policyMode, manual, pack);
    const fields = strictJsonParse(rawFields);
    const metadata = {
      canonical_pack_loaded: pack !== null,
      policy_mode: policyMode,
      pack_id: pack ? pack.pack_id : null,
      pack_source: pack ? DEFAULT_PACK_PATH : null,
    };
    const result = validateForm(
      policy.formId,
      fields,
      policy.required,
      policy.allowed,
      policy.strictMode,
      policy.fieldRules,
    );
    output.textContent = JSON.stringify({ metadata, result }, null, 2);
    setResultStatus("current", "Result matches current inputs and policy.");
  } catch (error) {
    if (revision !== validationRevision) return;
    output.textContent = JSON.stringify(
      { decision: "deny", reasons: ["invalid_input"], error: String(error) }, null, 2,
    );
    setResultStatus("error", "Validation failed. No current validation result.");
  }
}

if (typeof document !== "undefined") {
  document.getElementById("validate").addEventListener("click", () => {
    void runValidation();
  });
  document.getElementById("policy-mode").addEventListener("change", () => {
    void syncPolicyMode();
  });
  ["form-id", "required", "allowed", "fields"].forEach((id) => {
    document.getElementById(id).addEventListener("input", invalidateResult);
  });
  document.getElementById("strict").addEventListener("change", invalidateResult);
  void syncPolicyMode();
}

if (typeof module !== "undefined") {
  module.exports = { canonicalJson, resolvePolicyInput, strictJsonParse, validateForm, validatePack };
}
