from __future__ import annotations

import hashlib
import os
import re
import shlex
import shutil
import signal
import subprocess
import threading
from importlib import metadata
from pathlib import Path
from typing import Any, Mapping, Sequence

from .control_proof import default_control_cases_path, run_control_proof
from .policy_packs import default_packs_dir, load_pack, policy_artifact_payload, policy_pack_paths, validate_with_pack
from .strict_json import canonical_dumps, clone, load_object, sha256_hex, write
from .verification import build_verification_result

MECH_TASK_ENVELOPE_SPEC = "glass_clerk_mech_task_envelope_v1"
MECH_PRE_ACTION_SPEC = "glass_clerk_mech_pre_action_result_v1"
MECH_ACTION_WRAPPER_SPEC = "glass_clerk_mech_action_wrapper_result_v1"
MECH_BOUND_BUNDLE_SPEC = "glass_clerk_mech_bound_bundle_v2"
MECH_DECISION_RECEIPT_SPEC = "glass_clerk_mech_decision_receipt_v2"
MECH_POLICY_PRECEDENCE_SPEC = "glass_clerk_mech_policy_precedence_result_v1"
MECH_COMMAND_POLICY_SPEC = "glass_clerk_mech_command_policy_v1"
ACTION_OUTPUT_CAPTURE_LIMIT = 64 * 1024
_TRUSTED_EXECUTABLE_PATH = os.pathsep.join(
    entry
    for entry in os.defpath.split(os.pathsep)
    if entry and Path(entry).is_absolute()
)
ACTION_ENVIRONMENT = {
    "LANG": "C",
    "LC_ALL": "C",
    "PATH": _TRUSTED_EXECUTABLE_PATH,
    "PYTHONIOENCODING": "utf-8",
    "PYTHONNOUSERSITE": "1",
    "PYTHONSAFEPATH": "1",
}
ACTION_ENVIRONMENT_KEYS = tuple(sorted(ACTION_ENVIRONMENT))
_TASK_ENVELOPE_FIELDS = frozenset(
    {
        "spec",
        "task_id",
        "form_id",
        "pack_id",
        "fields",
        "action",
        "execution_id",
        "brief_id",
        "policy_layers",
        "prompt",
        "adapter_metadata",
    }
)
_ACTION_FIELDS = frozenset({"intent", "requires_approval", "risk_level"})
_POLICY_LAYER_FIELDS = frozenset(
    {
        "policy_id",
        "policy_version",
        "policy_hash",
        "policy_artifact_hash",
        "policy_validation_hash",
        "decision",
        "reasons",
        "required_terms",
        "banned_terms",
        "priority",
    }
)


class ActionReportingError(RuntimeError):
    """Reporting failed after entering the execution boundary; never imply rollback."""

    def __init__(
        self, error: Exception, *, phase: str,
        action_wrapper_result: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(str(error))
        self.phase = phase
        self.action_wrapper_result = action_wrapper_result
        self.execution_started = (
            action_wrapper_result is None
            or action_wrapper_result["details"].get("executed") is True
        )


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _read_json_obj(path: Path) -> dict[str, Any]:
    return load_object(path)


def _clone_json(value: Any) -> Any:
    return clone(value)


def _stable_json(value: Any) -> str:
    return canonical_dumps(value)


def _payload_sha256(payload: Any) -> str:
    return sha256_hex(payload)


def _canonical_control_proof_payload(report: Mapping[str, Any]) -> dict[str, Any]:
    canonical = _clone_json(report)
    if isinstance(canonical, dict):
        summary = canonical.get("summary")
        if isinstance(summary, dict):
            summary.pop("evaluated_at_utc", None)
    if not isinstance(canonical, dict):
        raise ValueError("control proof report must canonicalize to an object")
    return canonical


def _normalize_decision(raw: str) -> str:
    if not isinstance(raw, str):
        raise ValueError("decision must be a string")
    token = raw.strip().lower()
    if token in {"allow", "ok", "pass"}:
        return "allow"
    if token in {"deny", "denied", "fail"}:
        return "deny"
    if token in {"rewrite"}:
        return "rewrite"
    if token in {"escalate", "require_approval", "requires_approval"}:
        return "escalate"
    raise ValueError(f"unsupported decision value: {raw!r}")


def _normalize_hash_list(values: Sequence[Any]) -> list[str]:
    if not isinstance(values, Sequence) or isinstance(values, (str, bytes)):
        raise ValueError("tool_call_hashes must be an array")
    if any(not isinstance(item, str) for item in values):
        raise ValueError("tool_call_hashes entries must be strings")
    if any(item != item.strip().lower() for item in values):
        raise ValueError("tool_call_hashes entries must be canonical lowercase sha256 strings")
    normalized = sorted({item for item in values if item})
    for item in normalized:
        if len(item) != 64 or any(ch not in "0123456789abcdef" for ch in item):
            raise ValueError(f"tool_call_hashes contains non-sha256 value: {item!r}")
    return normalized


def _validate_sha256_hex(name: str, value: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    token = value.strip().lower()
    if value != token:
        raise ValueError(f"{name} must be a canonical lowercase 64-char hex sha256")
    if len(token) != 64 or any(ch not in "0123456789abcdef" for ch in token):
        raise ValueError(f"{name} must be a lowercase 64-char hex sha256")
    return token


def _normalize_text(value: str) -> str:
    return " ".join(value.strip().split()).lower()


def _normalize_terms(value: Any, *, field: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"policy_layers.{field} must be a list")
    out: list[str] = []
    seen: set[str] = set()
    for raw in value:
        if not isinstance(raw, str):
            raise ValueError(f"policy_layers.{field} entries must be strings")
        token = _normalize_text(raw)
        if not token or token in seen:
            continue
        out.append(token)
        seen.add(token)
    return out


def _prompt_has_term(prompt_norm: str, term: str) -> bool:
    if " " in term:
        return term in prompt_norm
    return re.search(rf"\b{re.escape(term)}\b", prompt_norm) is not None


def _evaluate_prompt_terms(
    *,
    prompt: str,
    required_terms: Sequence[str],
    banned_terms: Sequence[str],
) -> tuple[str, list[str]]:
    prompt_norm = _normalize_text(prompt)
    reasons: list[str] = []
    for term in required_terms:
        if not _prompt_has_term(prompt_norm, str(term)):
            reasons.append(f"missing_required_term:{term}")
    for term in banned_terms:
        if _prompt_has_term(prompt_norm, str(term)):
            reasons.append(f"banned_term_present:{term}")
    return ("deny" if reasons else "allow", reasons)


def evaluate_policy_precedence(
    *,
    policy_layers: Sequence[Mapping[str, Any]],
    prompt: str | None = None,
) -> dict[str, Any]:
    normalized: list[dict[str, Any]] = []
    for idx, layer in enumerate(policy_layers):
        if not isinstance(layer, Mapping):
            raise ValueError("policy_layers entries must be objects")
        unknown_fields = sorted(str(key) for key in layer if key not in _POLICY_LAYER_FIELDS)
        if unknown_fields:
            raise ValueError(f"policy_layers contains unknown fields: {','.join(unknown_fields)}")
        policy_id_raw = layer.get("policy_id")
        policy_version_raw = layer.get("policy_version")
        if not isinstance(policy_id_raw, str) or not isinstance(policy_version_raw, str):
            raise ValueError("policy_layers policy_id and policy_version must be strings")
        policy_id = policy_id_raw.strip()
        policy_version = policy_version_raw.strip()
        policy_hash = _validate_sha256_hex("policy_hash", layer.get("policy_hash"))
        policy_artifact_hash = layer.get("policy_artifact_hash", policy_hash)
        policy_validation_hash = layer.get("policy_validation_hash", policy_hash)
        decision_value = layer.get("decision", "")
        if not isinstance(decision_value, str):
            raise ValueError("policy_layers.decision must be a string")
        decision_raw = decision_value.strip()
        reasons_raw = layer.get("reasons")
        reasons: list[str] = []
        if reasons_raw is not None:
            if not isinstance(reasons_raw, list) or any(not isinstance(item, str) for item in reasons_raw):
                raise ValueError("policy_layers.reasons must be an array of strings")
            reasons = sorted({item.strip() for item in reasons_raw if item.strip()})
        required_terms = _normalize_terms(layer.get("required_terms"), field="required_terms")
        banned_terms = _normalize_terms(layer.get("banned_terms"), field="banned_terms")
        priority_raw = layer.get("priority")
        if type(priority_raw) is not int:
            raise ValueError("policy_layers.priority must be an integer")
        if not policy_id:
            raise ValueError("policy_layers.policy_id is required")
        if not policy_version:
            raise ValueError("policy_layers.policy_version is required")
        if decision_raw:
            decision = _normalize_decision(decision_raw)
        elif prompt is not None:
            if not required_terms and not banned_terms:
                decision = "deny"
                reasons = ["policy_layer_invalid:decision_or_terms_required"]
            else:
                decision, reasons = _evaluate_prompt_terms(
                    prompt=str(prompt),
                    required_terms=required_terms,
                    banned_terms=banned_terms,
                )
        else:
            raise ValueError("policy_layers.decision is required when prompt is not provided")
        normalized.append(
            {
                "policy_artifact_hash": _validate_sha256_hex("policy_artifact_hash", policy_artifact_hash),
                "policy_hash": policy_hash,
                "policy_id": policy_id,
                "policy_validation_hash": _validate_sha256_hex("policy_validation_hash", policy_validation_hash),
                "policy_version": policy_version,
                "decision": decision,
                "reasons": reasons,
                "required_terms": required_terms,
                "banned_terms": banned_terms,
                "priority": int(priority_raw),
                "index": idx,
            }
        )
    if not normalized:
        raise ValueError("policy_layers must contain at least one layer")

    ordered = sorted(normalized, key=lambda x: (x["priority"], x["policy_id"], x["index"]))
    selected = ordered[0]
    for item in ordered:
        if item["decision"] != "allow":
            selected = item
            break
    selected_reasons = list(selected["reasons"])
    if not selected_reasons and selected["decision"] == "allow":
        selected_reasons = ["policy_allow"]
    return {
        "spec": MECH_POLICY_PRECEDENCE_SPEC,
        "decision": selected["decision"],
        "policy_artifact_hash": selected["policy_artifact_hash"],
        "policy_hash": selected["policy_hash"],
        "policy_id": selected["policy_id"],
        "policy_validation_hash": selected["policy_validation_hash"],
        "policy_version": selected["policy_version"],
        "priority": selected["priority"],
        "reasons": selected_reasons,
        "layers_evaluated": len(ordered),
        "layer_results": [
            {
                "policy_artifact_hash": item["policy_artifact_hash"],
                "policy_hash": item["policy_hash"],
                "policy_id": item["policy_id"],
                "policy_validation_hash": item["policy_validation_hash"],
                "policy_version": item["policy_version"],
                "priority": item["priority"],
                "decision": item["decision"],
                "reasons": list(item["reasons"]),
            }
            for item in ordered
        ],
    }


def _validate_task_envelope_object(raw: Mapping[str, Any]) -> dict[str, Any]:
    obj = _clone_json(raw)
    unknown_fields = sorted(str(key) for key in obj if key not in _TASK_ENVELOPE_FIELDS)
    if unknown_fields:
        raise ValueError(f"task envelope contains unknown fields: {','.join(unknown_fields)}")
    spec = obj.get("spec")
    if spec != MECH_TASK_ENVELOPE_SPEC:
        raise ValueError(f"spec must be {MECH_TASK_ENVELOPE_SPEC}")

    task_id = obj.get("task_id")
    form_id = obj.get("form_id")
    pack_id = obj.get("pack_id")
    fields = obj.get("fields")
    if not isinstance(task_id, str) or not task_id.strip():
        raise ValueError("task_id is required")
    if not isinstance(form_id, str) or not form_id.strip():
        raise ValueError("form_id is required")
    if not isinstance(pack_id, str) or not pack_id.strip():
        raise ValueError("pack_id is required")
    if not isinstance(fields, dict):
        raise ValueError("fields is required and must be an object")

    action = obj.get("action")
    if action is None:
        obj["action"] = {}
    elif not isinstance(action, dict):
        raise ValueError("action must be an object when present")
    action = obj["action"]
    unknown_action_fields = sorted(str(key) for key in action if key not in _ACTION_FIELDS)
    if unknown_action_fields:
        raise ValueError(f"action contains unknown fields: {','.join(unknown_action_fields)}")
    if "intent" in action and (not isinstance(action["intent"], str) or not action["intent"].strip()):
        raise ValueError("action.intent must be a non-empty string")
    if "risk_level" in action:
        risk_level = action["risk_level"]
        if not isinstance(risk_level, str) or risk_level.strip().lower() not in {"low", "medium", "high", "critical"}:
            raise ValueError("action.risk_level must be one of: low, medium, high, critical")
    if "requires_approval" in action and type(action["requires_approval"]) is not bool:
        raise ValueError("action.requires_approval must be a boolean")
    for field in ("execution_id", "brief_id", "prompt"):
        if field in obj and (not isinstance(obj[field], str) or not obj[field].strip()):
            raise ValueError(f"{field} must be a non-empty string")
    if "adapter_metadata" in obj and not isinstance(obj["adapter_metadata"], dict):
        raise ValueError("adapter_metadata must be an object")
    if "policy_layers" in obj and not isinstance(obj["policy_layers"], list):
        raise ValueError("policy_layers must be an array when present")
    return obj


def load_task_envelope(path: Path) -> dict[str, Any]:
    return _validate_task_envelope_object(_read_json_obj(path))


def _approval_reason_codes(action: Mapping[str, Any]) -> list[str]:
    reasons: list[str] = []
    requires_approval = action.get("requires_approval", False)
    if type(requires_approval) is not bool:
        raise ValueError("action.requires_approval must be a boolean")
    if requires_approval:
        reasons.append("require_approval:explicit")
    risk_raw = action.get("risk_level", "")
    if not isinstance(risk_raw, str):
        raise ValueError("action.risk_level must be a string")
    risk_level = risk_raw.strip().lower()
    if risk_level in {"high", "critical"}:
        reasons.append(f"require_approval:risk_level:{risk_level}")
    return reasons


def evaluate_pre_action(
    *,
    task_envelope: Mapping[str, Any],
    packs_dir: Path | None = None,
) -> dict[str, Any]:
    task_envelope = _validate_task_envelope_object(task_envelope)
    task_id = str(task_envelope["task_id"])
    form_id = str(task_envelope["form_id"])
    pack_id = str(task_envelope["pack_id"])
    fields = task_envelope["fields"]
    if not isinstance(fields, Mapping):
        raise ValueError("fields must be an object")
    action = task_envelope.get("action", {})
    if not isinstance(action, Mapping):
        raise ValueError("action must be an object")

    pack = load_pack(pack_id, packs_dir or default_packs_dir())
    out = validate_with_pack(form_id=form_id, fields=fields, pack=pack)
    policy_result = out["result"]
    policy_decision = str(policy_result["decision"])
    policy_reasons = [str(item) for item in policy_result["reasons"]]
    policy_layers_raw = task_envelope.get("policy_layers")

    derived_policy_artifact_hash = _payload_sha256(policy_artifact_payload(pack))
    derived_policy_validation_hash = out["result_hash"]
    approval_reasons = _approval_reason_codes(action)
    if policy_layers_raw is not None:
        if not isinstance(policy_layers_raw, list):
            raise ValueError("policy_layers must be an array")
        derived_layer = {
            "policy_artifact_hash": derived_policy_artifact_hash,
            "policy_hash": derived_policy_validation_hash,
            "policy_id": pack.pack_id,
            "policy_validation_hash": derived_policy_validation_hash,
            "policy_version": pack.pack_id,
            "decision": policy_decision,
            "reasons": policy_reasons,
            "priority": 1000,
        }
        precedence = evaluate_policy_precedence(policy_layers=[*list(policy_layers_raw), derived_layer])
        precedence_decision = str(precedence["decision"])
        precedence_reasons = [str(x) for x in precedence.get("reasons", []) if isinstance(x, str)]
        if precedence_decision == "deny":
            final_decision = "deny"
            reason_codes = precedence_reasons
        elif approval_reasons:
            final_decision = "escalate"
            reason_codes = approval_reasons
        else:
            final_decision = precedence_decision
            reason_codes = precedence_reasons
        selected_policy_id = str(precedence["policy_id"])
        selected_policy_version = str(precedence["policy_version"])
        selected_policy_artifact_hash = str(precedence["policy_artifact_hash"])
        selected_policy_validation_hash = str(precedence["policy_validation_hash"])
    else:
        precedence = None
        if policy_decision == "deny":
            final_decision = "deny"
            reason_codes = policy_reasons
        elif approval_reasons:
            final_decision = "escalate"
            reason_codes = approval_reasons
        else:
            final_decision = "allow"
            reason_codes = ["policy_allow"]
        selected_policy_id = pack.pack_id
        selected_policy_version = pack.pack_id
        selected_policy_artifact_hash = derived_policy_artifact_hash
        selected_policy_validation_hash = derived_policy_validation_hash

    if final_decision == "allow":
        mech_decision = "allow"
    elif final_decision == "deny":
        mech_decision = "deny"
    else:
        mech_decision = "require_approval"

    return {
        "decision": final_decision,
        "form_id": form_id,
        "mech_decision": mech_decision,
        "pack_id": selected_policy_id,
        "policy_artifact_hash": selected_policy_artifact_hash,
        "policy_decision": policy_decision,
        "policy_pack_version": selected_policy_version,
        "policy_precedence_result": precedence,
        "policy_reasons": policy_reasons,
        "policy_result_hash": selected_policy_validation_hash,
        "policy_validation_hash": selected_policy_validation_hash,
        "reason_codes": reason_codes,
        "spec": MECH_PRE_ACTION_SPEC,
        "task_id": task_id,
    }


def build_decision_receipt_v2(
    *,
    policy_id: str,
    policy_version: str,
    policy_artifact_hash: str,
    policy_validation_hash: str,
    brief_id: str,
    brief_payload: Mapping[str, Any],
    decision: str,
    reasons: Sequence[str],
    tool_call_hashes: Sequence[str],
    output_payload: Mapping[str, Any],
) -> dict[str, Any]:
    policy_id_s = str(policy_id).strip()
    policy_version_s = str(policy_version).strip()
    artifact_hash_s = _validate_sha256_hex("policy_artifact_hash", str(policy_artifact_hash or ""))
    validation_hash_s = _validate_sha256_hex("policy_validation_hash", str(policy_validation_hash or ""))
    brief_id_s = str(brief_id).strip()
    if not policy_id_s:
        raise ValueError("policy_id is required")
    if not policy_version_s:
        raise ValueError("policy_version is required")
    if not brief_id_s:
        raise ValueError("brief_id is required")

    normalized_decision = _normalize_decision(decision)
    normalized_reasons = sorted({str(item).strip() for item in reasons if str(item).strip()})
    normalized_tool_hashes = _normalize_hash_list(tool_call_hashes)
    brief_hash = _payload_sha256(brief_payload)
    output_hash = _payload_sha256(output_payload)
    return {
        "spec": MECH_DECISION_RECEIPT_SPEC,
        "policy_id": policy_id_s,
        "policy_version": policy_version_s,
        "policy_artifact_hash": artifact_hash_s,
        "policy_validation_hash": validation_hash_s,
        "brief_id": brief_id_s,
        "brief_hash": brief_hash,
        "decision": normalized_decision,
        "reasons": normalized_reasons,
        "tool_call_hashes": normalized_tool_hashes,
        "output_hash": output_hash,
    }


def _tool_version() -> str:
    try:
        return metadata.version("glass-clerk")
    except metadata.PackageNotFoundError:
        return "0+unknown"


def _run_git_metadata(*args: str) -> subprocess.CompletedProcess[str] | None:
    found = shutil.which("git", path=ACTION_ENVIRONMENT["PATH"])
    if found is None:
        return None
    trusted_git = str(Path(found).resolve())
    try:
        return subprocess.run(
            [trusted_git, *args],
            cwd=_repo_root(),
            env=dict(ACTION_ENVIRONMENT),
            text=True,
            capture_output=True,
            check=False,
            timeout=5,
        )
    except Exception:
        return None


def _git_commit() -> str | None:
    proc = _run_git_metadata("rev-parse", "HEAD")
    if proc is None or proc.returncode != 0:
        return None
    token = proc.stdout.strip()
    if len(token) == 40 and all(ch in "0123456789abcdef" for ch in token.lower()):
        return token
    return None


def _git_dirty() -> bool | None:
    proc = _run_git_metadata("status", "--porcelain")
    if proc is None or proc.returncode != 0:
        return None
    return bool(proc.stdout.strip())


def _hash_text_bytes(value: str) -> tuple[str, int]:
    payload = value.encode("utf-8")
    return hashlib.sha256(payload).hexdigest(), len(payload)


def _empty_output_details(
    *,
    command: Sequence[str],
    timeout_s: int,
    error_code: str,
    resolved_executable_path: str | None,
    execution_cwd: Path | None = None,
) -> dict[str, Any]:
    empty_hash, empty_bytes = _hash_text_bytes("")
    return {
        "command": list(command),
        "cwd": str(execution_cwd) if execution_cwd is not None else None,
        "environment_keys": list(ACTION_ENVIRONMENT_KEYS) if command else [],
        "error_code": error_code,
        "executed": False,
        "executed_command": [],
        "requested": bool(command),
        "succeeded": False,
        "exit_code": None,
        "resolved_executable_path": resolved_executable_path,
        "stderr_bytes": empty_bytes,
        "stderr_sha256": empty_hash,
        "stderr_truncated": False,
        "stdout_bytes": empty_bytes,
        "stdout_sha256": empty_hash,
        "stdout_truncated": False,
        "timed_out": False,
        "timeout_s": int(timeout_s),
    }


def _resolve_executable(command: Sequence[str], *, execution_cwd: Path) -> str | None:
    if not command:
        return None
    raw = str(command[0]).strip()
    if not raw:
        return None
    path = Path(raw)
    resolved: str | None
    if path.is_absolute():
        candidate = path.expanduser()
        resolved = str(candidate.resolve()) if candidate.exists() else None
    elif "/" in raw:
        candidate = (execution_cwd / path.expanduser()).resolve()
        resolved = str(candidate) if candidate.exists() else None
    else:
        found = shutil.which(raw, path=ACTION_ENVIRONMENT["PATH"])
        resolved = str(Path(found).resolve()) if found else None
    return resolved


def _run_command_with_timeout(
    *,
    command: Sequence[str],
    timeout_s: int,
    resolved_executable_path: str | None,
    unsafe_capture_output_text: bool,
    execution_cwd: Path,
) -> dict[str, Any]:
    if resolved_executable_path is None:
        return _empty_output_details(
            command=command,
            timeout_s=timeout_s,
            error_code="invoke_error",
            resolved_executable_path=None,
            execution_cwd=execution_cwd,
        )
    executed_command = [resolved_executable_path, *list(command)[1:]]
    environment = dict(ACTION_ENVIRONMENT)

    class _Capture:
        def __init__(self) -> None:
            self.hasher = hashlib.sha256()
            self.size = 0
            self.retained = bytearray()
            self.truncated = False

        def add(self, chunk: bytes) -> None:
            self.hasher.update(chunk)
            self.size += len(chunk)
            remaining = ACTION_OUTPUT_CAPTURE_LIMIT - len(self.retained)
            if remaining > 0:
                self.retained.extend(chunk[:remaining])
            if len(chunk) > remaining:
                self.truncated = True

    stdout_capture = _Capture()
    stderr_capture = _Capture()

    def _drain(stream: Any, capture: _Capture) -> None:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                return
            capture.add(chunk)

    proc: subprocess.Popen[bytes] | None = None
    try:
        proc = subprocess.Popen(
            executed_command,
            cwd=str(execution_cwd),
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        assert proc.stdout is not None and proc.stderr is not None
        stdout_thread = threading.Thread(target=_drain, args=(proc.stdout, stdout_capture), daemon=True)
        stderr_thread = threading.Thread(target=_drain, args=(proc.stderr, stderr_capture), daemon=True)
        stdout_thread.start()
        stderr_thread.start()
        timed_out = False
        try:
            return_code = proc.wait(timeout=max(1, int(timeout_s)))
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (AttributeError, OSError, ProcessLookupError):
                proc.kill()
            return_code = proc.wait()
        stdout_thread.join(timeout=2)
        stderr_thread.join(timeout=2)
        if stdout_thread.is_alive() or stderr_thread.is_alive():
            raise RuntimeError("action output capture did not terminate")
        details = {
            "command": list(command),
            "cwd": str(execution_cwd),
            "environment_keys": sorted(environment),
            "error_code": "timeout" if timed_out else None,
            "executed": True,
            "executed_command": executed_command,
            "exit_code": None if timed_out else int(return_code),
            "requested": True,
            "resolved_executable_path": resolved_executable_path,
            "stderr_bytes": stderr_capture.size,
            "stderr_sha256": stderr_capture.hasher.hexdigest(),
            "stderr_truncated": stderr_capture.truncated,
            "stdout_bytes": stdout_capture.size,
            "stdout_sha256": stdout_capture.hasher.hexdigest(),
            "stdout_truncated": stdout_capture.truncated,
            "succeeded": not timed_out and return_code == 0,
            "timed_out": timed_out,
            "timeout_s": int(timeout_s),
        }
        if unsafe_capture_output_text:
            details["stderr"] = stderr_capture.retained.decode("utf-8", errors="replace")
            details["stdout"] = stdout_capture.retained.decode("utf-8", errors="replace")
        return details
    except Exception as exc:
        if proc is not None:
            raise ActionReportingError(exc, phase="action_capture") from exc
        if not isinstance(exc, OSError):
            raise
        details = _empty_output_details(
            command=command,
            timeout_s=timeout_s,
            error_code="invoke_error",
            resolved_executable_path=resolved_executable_path,
            execution_cwd=execution_cwd,
        )
        details["executed_command"] = executed_command
        details["stderr_sha256"], details["stderr_bytes"] = _hash_text_bytes(str(exc))
        if unsafe_capture_output_text:
            details["stderr"] = str(exc)
            details["stdout"] = ""
        return details


def normalize_command_allowlist(
    *,
    allowed_commands: Sequence[Sequence[str]],
) -> list[list[str]]:
    normalized: list[list[str]] = []
    for raw_rule in allowed_commands:
        if isinstance(raw_rule, str):
            argv = [part for part in shlex.split(raw_rule) if part]
        elif isinstance(raw_rule, bytes):
            raise ValueError("allowlist rules must not be bytes")
        elif isinstance(raw_rule, Sequence):
            if any(not isinstance(part, str) or not part for part in raw_rule):
                raise ValueError("allowlist argv entries must be non-empty strings")
            argv = list(raw_rule)
        else:
            raise ValueError("allowlist rules must be argv arrays")
        if not argv:
            continue
        if "*" in argv:
            raise ValueError("wildcard allowlist rules are not supported")
        if argv not in normalized:
            normalized.append(argv)
    normalized.sort(key=_stable_json)
    return normalized


def build_command_policy(
    *,
    command_policy_id: str,
    allowed_commands: Sequence[Sequence[str]],
) -> dict[str, Any]:
    policy_id = str(command_policy_id or "").strip().lower()
    if policy_id not in {"explicit", "deny_all"}:
        raise ValueError("command_policy_id must be one of: explicit, deny_all")
    normalized = normalize_command_allowlist(allowed_commands=allowed_commands)
    rules = [] if policy_id == "deny_all" else [
        {"match_mode": "exact", "argv": argv} for argv in normalized
    ]
    payload = {
        "policy_id": policy_id,
        "rules": rules,
        "spec": MECH_COMMAND_POLICY_SPEC,
    }
    payload["policy_hash"] = _payload_sha256(payload)
    return payload


def _is_command_allowlisted(
    *,
    command: Sequence[str],
    command_policy_rules: Sequence[Mapping[str, Any]],
) -> bool:
    for rule in command_policy_rules:
        argv = rule.get("argv")
        if not isinstance(argv, Sequence) or isinstance(argv, (str, bytes)):
            continue
        expected = [str(part) for part in argv if str(part)]
        if list(command) == expected:
            return True
    return False


def run_action_wrapper(
    *,
    pre_action_result: Mapping[str, Any],
    action_command: str,
    timeout_s: int,
    enforce_blocking: bool,
    command_policy_id: str = "explicit",
    allowed_command_prefixes: Sequence[Sequence[str]] | None = None,
    unsafe_capture_output_text: bool = False,
    execution_cwd: Path | None = None,
) -> dict[str, Any]:
    if type(enforce_blocking) is not bool:
        raise ValueError("enforce_blocking must be a boolean")
    if type(timeout_s) is not int or timeout_s < 1:
        raise ValueError("timeout_s must be a positive integer")
    if type(unsafe_capture_output_text) is not bool:
        raise ValueError("unsafe_capture_output_text must be a boolean")
    mech_decision = str(pre_action_result.get("mech_decision", "deny"))
    command = shlex.split(action_command.strip()) if action_command.strip() else []
    if command and enforce_blocking is not True:
        raise ValueError("action_command requires enforce_blocking=true")
    normalized_allowed_commands = normalize_command_allowlist(
        allowed_commands=allowed_command_prefixes or [],
    )
    command_policy = build_command_policy(
        command_policy_id=command_policy_id,
        allowed_commands=normalized_allowed_commands,
    )
    command_policy_rules = command_policy["rules"] if isinstance(command_policy.get("rules"), list) else []
    resolved_execution_cwd = (execution_cwd or Path.cwd()).resolve()
    resolved_executable_path = _resolve_executable(command, execution_cwd=resolved_execution_cwd)

    if not command:
        details = _empty_output_details(
            command=[],
            timeout_s=timeout_s,
            error_code="no_command",
            resolved_executable_path=None,
            execution_cwd=None,
        )
        status = "not_requested"
    elif mech_decision != "allow":
        details = _empty_output_details(
            command=command,
            timeout_s=timeout_s,
            error_code="blocked_by_mech",
            resolved_executable_path=resolved_executable_path,
            execution_cwd=resolved_execution_cwd,
        )
        status = "blocked"
    elif str(command_policy.get("policy_id")) == "deny_all":
        details = _empty_output_details(
            command=command,
            timeout_s=timeout_s,
            error_code="blocked_by_policy",
            resolved_executable_path=resolved_executable_path,
            execution_cwd=resolved_execution_cwd,
        )
        status = "blocked"
    elif not normalized_allowed_commands:
        details = _empty_output_details(
            command=command,
            timeout_s=timeout_s,
            error_code="allowlist_required",
            resolved_executable_path=resolved_executable_path,
            execution_cwd=resolved_execution_cwd,
        )
        status = "blocked"
    elif not _is_command_allowlisted(
        command=command,
        command_policy_rules=command_policy_rules,
    ):
        details = _empty_output_details(
            command=command,
            timeout_s=timeout_s,
            error_code="disallowed_command",
            resolved_executable_path=resolved_executable_path,
            execution_cwd=resolved_execution_cwd,
        )
        status = "blocked"
    else:
        details = _run_command_with_timeout(
            command=command,
            timeout_s=timeout_s,
            resolved_executable_path=resolved_executable_path,
            unsafe_capture_output_text=unsafe_capture_output_text,
            execution_cwd=resolved_execution_cwd,
        )
        if details["timed_out"]:
            status = "timed_out"
        elif details["error_code"] == "invoke_error":
            status = "invoke_error"
        elif details["succeeded"]:
            status = "succeeded"
        elif details["executed"]:
            status = "failed"
        else:
            status = "unknown"

    return {
        "allowed_commands": normalized_allowed_commands,
        "blocking_enforced": bool(enforce_blocking),
        "command_policy": command_policy,
        "details": details,
        "mech_decision_at_execution": mech_decision,
        "spec": MECH_ACTION_WRAPPER_SPEC,
        "status": status,
    }


def build_verification_result_bridge(
    *,
    task_envelope: Mapping[str, Any],
    pre_action_result: Mapping[str, Any],
    action_wrapper_result: Mapping[str, Any],
    decision_receipt: Mapping[str, Any],
    control_proof_report: Mapping[str, Any],
    control_cases_payload: Mapping[str, Any],
    execution_id: str | None = None,
) -> dict[str, Any]:
    summary = control_proof_report.get("summary")
    if not isinstance(summary, Mapping):
        raise ValueError("control_proof_report.summary must be an object")

    observed_false_allow = summary.get("false_allow")
    observed_control_status = summary.get("control_status")
    observed_pack_id = str(summary.get("pack_id") or "").strip()
    if type(observed_false_allow) is not int:
        raise ValueError("control_proof_report.summary.false_allow must be an integer")
    if not isinstance(observed_control_status, str):
        raise ValueError("control_proof_report.summary.control_status must be a string")
    if not observed_pack_id:
        raise ValueError("control_proof_report.summary.pack_id is required")

    envelope_pack_id = str(task_envelope.get("pack_id") or "")
    envelope_form_id = str(task_envelope.get("form_id") or "")
    control_cases_pack_id = str(control_cases_payload.get("pack_id") or "")
    control_cases_form_id = str(control_cases_payload.get("form_id") or "")

    details = action_wrapper_result.get("details")
    if not isinstance(details, Mapping):
        raise ValueError("action_wrapper_result.details must be an object")
    command = details.get("command")
    action_requested = isinstance(command, list) and bool(command)
    action_status = str(action_wrapper_result.get("status") or "")
    action_exit_code = details.get("exit_code")
    receipt_policy_match = (
        str(decision_receipt.get("policy_id") or "") == str(pre_action_result.get("pack_id") or "")
        and str(decision_receipt.get("policy_artifact_hash") or "") == str(pre_action_result.get("policy_artifact_hash") or "")
        and str(decision_receipt.get("policy_validation_hash") or "") == str(pre_action_result.get("policy_validation_hash") or "")
    )
    receipt_decision_match = str(decision_receipt.get("decision") or "") == str(
        pre_action_result.get("decision") or ""
    )
    resolved_executable_ok = bool(str(details.get("resolved_executable_path") or "").strip()) if action_requested else True

    checks = [
        {
            "detail": f"observed false_allow={observed_false_allow}",
            "id": "glass_clerk.false_allow_zero",
            "ok": observed_false_allow == 0,
        },
        {
            "detail": f"observed control_status={observed_control_status}",
            "id": "glass_clerk.control_status_pass",
            "ok": observed_control_status == "PASS",
        },
        {
            "detail": f"control proof pack_id={observed_pack_id} envelope pack_id={envelope_pack_id}",
            "id": "glass_clerk.control_proof_pack_match",
            "ok": observed_pack_id == envelope_pack_id,
        },
        {
            "detail": f"control cases pack_id={control_cases_pack_id} envelope pack_id={envelope_pack_id}",
            "id": "glass_clerk.control_cases_pack_match",
            "ok": control_cases_pack_id == envelope_pack_id,
        },
        {
            "detail": f"control cases form_id={control_cases_form_id} envelope form_id={envelope_form_id}",
            "id": "glass_clerk.control_cases_form_match",
            "ok": control_cases_form_id == envelope_form_id,
        },
        {
            "detail": "decision receipt policy identity matches pre-action selection",
            "id": "glass_clerk.receipt_policy_match",
            "ok": receipt_policy_match,
        },
        {
            "detail": "decision receipt decision matches gate-derived pre-action decision",
            "id": "glass_clerk.receipt_decision_match",
            "ok": receipt_decision_match,
        },
        {
            "detail": f"action requested={action_requested} status={action_status}",
            "id": "glass_clerk.action_completed",
            "ok": (not action_requested) or action_status == "succeeded",
        },
        {
            "detail": f"action requested={action_requested} exit_code={action_exit_code}",
            "id": "glass_clerk.action_exit_zero",
            "ok": (not action_requested) or action_exit_code == 0,
        },
        {
            "detail": f"resolved_executable_path={details.get('resolved_executable_path')!r}",
            "id": "glass_clerk.resolved_executable_present",
            "ok": resolved_executable_ok,
        },
    ]

    error_map = [
        ("glass_clerk.false_allow_zero", "false_allow_nonzero", "/summary/false_allow", f"false_allow must be 0; observed {observed_false_allow}"),
        (
            "glass_clerk.control_status_pass",
            "control_status_not_pass",
            "/summary/control_status",
            f"control_status must be PASS; observed {observed_control_status}",
        ),
        (
            "glass_clerk.control_proof_pack_match",
            "control_proof_pack_mismatch",
            "/summary/pack_id",
            f"control proof pack_id must match envelope pack_id; observed {observed_pack_id} vs {envelope_pack_id}",
        ),
        (
            "glass_clerk.control_cases_pack_match",
            "control_cases_pack_mismatch",
            "/control_cases/pack_id",
            f"control cases pack_id must match envelope pack_id; observed {control_cases_pack_id} vs {envelope_pack_id}",
        ),
        (
            "glass_clerk.control_cases_form_match",
            "control_cases_form_mismatch",
            "/control_cases/form_id",
            f"control cases form_id must match envelope form_id; observed {control_cases_form_id} vs {envelope_form_id}",
        ),
        (
            "glass_clerk.receipt_policy_match",
            "receipt_policy_mismatch",
            "/decision_receipt",
            "decision receipt policy identity must match the pre-action selection",
        ),
        (
            "glass_clerk.action_completed",
            "action_not_completed",
            "/action_wrapper_result/status",
            f"action status must be succeeded when action is requested; observed {action_status}",
        ),
        (
            "glass_clerk.receipt_decision_match",
            "receipt_decision_mismatch",
            "/decision_receipt/decision",
            "decision receipt must equal the gate-derived pre-action decision",
        ),
        (
            "glass_clerk.action_exit_zero",
            "action_exit_nonzero",
            "/action_wrapper_result/details/exit_code",
            f"action exit_code must be 0 when action is requested; observed {action_exit_code}",
        ),
        (
            "glass_clerk.resolved_executable_present",
            "resolved_executable_missing",
            "/action_wrapper_result/details/resolved_executable_path",
            "resolved executable path is required when action is requested",
        ),
    ]
    ok_lookup = {item["id"]: bool(item["ok"]) for item in checks}
    errors = [
        {"code": code, "message": message, "path": path}
        for check_id, code, path, message in error_map
        if not ok_lookup.get(check_id, False)
    ]
    verified = not errors
    evidence_root_sha256 = _payload_sha256(
        {
            "control_cases": control_cases_payload,
            "control_proof": _canonical_control_proof_payload(control_proof_report),
            "decision_receipt": decision_receipt,
            "pre_action_result": pre_action_result,
        }
    )
    return build_verification_result(
        verified=verified,
        checks=checks,
        errors=sorted(errors, key=lambda item: (item["path"], item["code"], item["message"])),
        execution_id=execution_id,
        evidence_root_sha256=evidence_root_sha256,
        bundle_sha256=None,
        payment_leaf_sha256=(),
    )


def _bound_bundle_hash(bundle: Mapping[str, Any]) -> str:
    canonical = _clone_json(bundle)
    if isinstance(canonical, dict):
        canonical.pop("bundle_sha256", None)
    if not isinstance(canonical, dict):
        raise ValueError("bound bundle must be an object")
    return _payload_sha256(canonical)


def build_bound_bundle(
    *,
    envelope_path: Path,
    task_envelope: Mapping[str, Any],
    pre_action_result: Mapping[str, Any],
    action_wrapper_result: Mapping[str, Any],
    decision_receipt: Mapping[str, Any],
    verification_result: Mapping[str, Any],
    control_proof_report_path: Path | None,
    control_proof_report: Mapping[str, Any],
    control_cases_path: Path,
    control_cases_payload: Mapping[str, Any],
    control_source_mode: str,
    policy_payload: Mapping[str, Any],
) -> dict[str, Any]:
    envelope_payload = _clone_json(task_envelope)
    control_proof_payload = _canonical_control_proof_payload(control_proof_report)
    control_cases_canonical = _clone_json(control_cases_payload)
    receipt_payload = _clone_json(decision_receipt)
    pre_action_payload = _clone_json(pre_action_result)
    action_wrapper_payload = _clone_json(action_wrapper_result)
    verification_payload = _clone_json(verification_result)
    policy_canonical = _clone_json(policy_payload)
    details = action_wrapper_result.get("details", {})
    if not isinstance(details, Mapping):
        raise ValueError("action_wrapper_result.details must be an object")
    command = details.get("command")
    action_requested = isinstance(command, list) and bool(command)

    bundle = {
        "spec": MECH_BOUND_BUNDLE_SPEC,
        "bundle_sha256": None,
        "envelope": {
            "form_id": str(task_envelope.get("form_id") or ""),
            "pack_id": str(task_envelope.get("pack_id") or ""),
            "payload": envelope_payload,
            "sha256": _payload_sha256(envelope_payload),
            "source_name": envelope_path.name,
            "task_id": str(task_envelope.get("task_id") or ""),
        },
        "policy": {
            "pack_id": str(task_envelope.get("pack_id") or ""),
            "policy_artifact_hash": str(pre_action_result.get("policy_artifact_hash") or ""),
            "policy_id": str(pre_action_result.get("pack_id") or ""),
            "policy_source": "policy_layers" if pre_action_result.get("policy_precedence_result") else "pack",
            "policy_validation_hash": str(pre_action_result.get("policy_validation_hash") or ""),
            "policy_version": str(pre_action_result.get("policy_pack_version") or ""),
            "payload": policy_canonical,
            "sha256": _payload_sha256(policy_canonical),
        },
        "control_proof": {
            "cases_payload": control_cases_canonical,
            "cases_sha256": _payload_sha256(control_cases_canonical),
            "control_status": str(control_proof_payload.get("summary", {}).get("control_status") or ""),
            "false_allow": control_proof_payload.get("summary", {}).get("false_allow"),
            "payload": control_proof_payload,
            "sha256": _payload_sha256(control_proof_payload),
            "source_name": control_proof_report_path.name if control_proof_report_path is not None else None,
            "cases_source_name": control_cases_path.name,
            "source_mode": control_source_mode,
        },
        "pre_action": {
            "payload": pre_action_payload,
            "sha256": _payload_sha256(pre_action_payload),
        },
        "action_wrapper": {
            "payload": action_wrapper_payload,
            "sha256": _payload_sha256(action_wrapper_payload),
        },
        "execution": {
            "action_requested": action_requested,
            "command_argv": list(command) if isinstance(command, list) else [],
            "exit_code": details.get("exit_code"),
            "resolved_executable_path": details.get("resolved_executable_path"),
            "status": str(action_wrapper_result.get("status") or ""),
            "stderr_bytes": details.get("stderr_bytes"),
            "stderr_sha256": details.get("stderr_sha256"),
            "stdout_bytes": details.get("stdout_bytes"),
            "stdout_sha256": details.get("stdout_sha256"),
            "cwd": details.get("cwd"),
            "command_policy": _clone_json(action_wrapper_result.get("command_policy", {})),
            "requested_command_argv": list(command) if isinstance(command, list) else [],
            "executed_command_argv": _clone_json(details.get("executed_command", [])),
        },
        "receipt": {
            "payload": receipt_payload,
            "sha256": _payload_sha256(receipt_payload),
        },
        "verification": {
            "payload": verification_payload,
            "sha256": _payload_sha256(verification_payload),
        },
        "metadata": {
            "git_commit": _git_commit(),
            "source_dirty": _git_dirty(),
            "tool_version": _tool_version(),
        },
    }
    bundle["bundle_sha256"] = _bound_bundle_hash(bundle)
    return bundle


def _infer_control_cases_path(pack_id: str) -> Path:
    return default_control_cases_path(pack_id)


def shadow_resource_paths(
    *, pack_id: str, packs_dir: Path | None, control_cases_path: Path | None, action_command: str,
) -> list[Path]:
    # load_pack reads every JSON file, not just a file named after the pack.
    paths = policy_pack_paths(packs_dir)
    paths.append(control_cases_path or _infer_control_cases_path(pack_id))
    if action_command.strip():
        # Execution also recomputes against gate-owned inputs despite overrides.
        paths.extend(policy_pack_paths())
        paths.append(default_control_cases_path(pack_id))
        executable = _resolve_executable(shlex.split(action_command), execution_cwd=Path.cwd())
        if executable:
            paths.append(Path(executable))
    return paths


def _load_control_cases_payload(path: Path) -> dict[str, Any]:
    payload = _read_json_obj(path)
    if not isinstance(payload.get("cases"), list):
        raise ValueError("control cases file must define a cases array")
    return payload


def _assert_control_proof_sufficient(report: Mapping[str, Any]) -> None:
    summary = report.get("summary")
    rows = report.get("cases")
    if not isinstance(summary, Mapping) or not isinstance(rows, list) or not rows:
        raise ValueError("control proof must contain a summary and non-empty case rows")
    integer_fields = ("cases_total", "cases_passed", "cases_failed", "expected_allow", "expected_deny", "false_allow", "false_deny")
    for field in integer_fields:
        if type(summary.get(field)) is not int:
            raise ValueError(f"control proof summary.{field} must be an integer")
    if summary["cases_total"] != len(rows):
        raise ValueError("control proof cases_total must equal the number of case rows")
    if summary["expected_deny"] < 1:
        raise ValueError("control proof must include at least one expected deny case")
    case_ids: set[str] = set()
    for index, row in enumerate(rows):
        if not isinstance(row, Mapping):
            raise ValueError(f"control proof cases[{index}] must be an object")
        case_id = row.get("id")
        if not isinstance(case_id, str) or not case_id:
            raise ValueError(f"control proof cases[{index}].id must be a non-empty string")
        if case_id in case_ids:
            raise ValueError(f"duplicate control proof case id: {case_id}")
        case_ids.add(case_id)
        if type(row.get("passed")) is not bool:
            raise ValueError(f"control proof cases[{index}].passed must be a boolean")


def _assert_same_canonical(label: str, observed: Mapping[str, Any], expected: Mapping[str, Any]) -> None:
    if _stable_json(observed) != _stable_json(expected):
        raise ValueError(f"{label} does not match gate-owned recomputation")


def run_shadow_mech_flow(
    *,
    envelope_path: Path,
    packs_dir: Path | None = None,
    action_command: str = "",
    action_timeout_s: int = 15,
    enforce_blocking: bool = False,
    command_policy_id: str = "explicit",
    allowed_command_prefixes: Sequence[Sequence[str]] | None = None,
    require_control_proof_artifact: bool = False,
    control_proof_report_path: Path | None = None,
    control_cases_path: Path | None = None,
    unsafe_capture_output_text: bool = False,
    execution_cwd: Path | None = None,
) -> dict[str, Any]:
    envelope = load_task_envelope(envelope_path)
    pre_action = evaluate_pre_action(task_envelope=envelope, packs_dir=packs_dir)
    selected_pack = load_pack(str(envelope["pack_id"]), packs_dir or default_packs_dir())
    selected_policy_payload = policy_artifact_payload(selected_pack)
    action_requested = bool(action_command.strip())
    if type(enforce_blocking) is not bool:
        raise ValueError("enforce_blocking must be a boolean")
    if action_requested and enforce_blocking is not True:
        raise ValueError("action_command requires enforce_blocking=true")
    if action_requested and control_proof_report_path is None:
        raise ValueError("control_proof_report_path is required when action_command is provided")

    cases_file = control_cases_path if control_cases_path is not None else _infer_control_cases_path(str(envelope["pack_id"]))
    if not cases_file.exists():
        raise ValueError(f"control_cases_path not found: {cases_file}")
    control_cases_payload = _load_control_cases_payload(cases_file)
    if str(control_cases_payload.get("pack_id") or "") != str(envelope["pack_id"]):
        raise ValueError("control cases pack_id must match envelope pack_id")
    if str(control_cases_payload.get("form_id") or "") != str(envelope["form_id"]):
        raise ValueError("control cases form_id must match envelope form_id")

    recomputed_report = run_control_proof(
        cases_file=cases_file,
        packs_dir=packs_dir,
        output_json=None,
        output_md=None,
        output_kpi_json=None,
    )
    _assert_control_proof_sufficient(recomputed_report)

    if control_proof_report_path is not None:
        if not control_proof_report_path.exists():
            raise ValueError(f"control_proof_report_path not found: {control_proof_report_path}")
        supplied_report = _read_json_obj(control_proof_report_path)
        _assert_same_canonical("control proof artifact", supplied_report, recomputed_report)
        control_report = recomputed_report
        control_source_mode = "artifact_verified_by_recomputation"
    else:
        if require_control_proof_artifact:
            raise ValueError("control_proof_report_path is required when require_control_proof_artifact=true")
        control_report = recomputed_report
        control_source_mode = "gate_recomputed"

    if action_requested:
        pinned_pack = load_pack(str(envelope["pack_id"]), default_packs_dir())
        _assert_same_canonical(
            "policy pack",
            selected_policy_payload,
            policy_artifact_payload(pinned_pack),
        )
        pinned_cases_file = default_control_cases_path(str(envelope["pack_id"]))
        if not pinned_cases_file.exists():
            raise ValueError("no gate-owned control cases are installed for the selected policy pack")
        pinned_cases_payload = _load_control_cases_payload(pinned_cases_file)
        _assert_same_canonical("control cases", control_cases_payload, pinned_cases_payload)
        pinned_report = run_control_proof(
            cases_file=pinned_cases_file,
            packs_dir=default_packs_dir(),
            output_json=None,
            output_md=None,
            output_kpi_json=None,
        )
        _assert_same_canonical("control proof", control_report, pinned_report)

    control_summary = control_report.get("summary")
    if not isinstance(control_summary, Mapping):
        raise ValueError("control proof report must contain a summary object")
    if action_requested:
        observed_pack_id = control_summary.get("pack_id")
        if not isinstance(observed_pack_id, str) or not observed_pack_id.strip():
            raise ValueError("control_proof_report.summary.pack_id must be a non-empty string")
        if observed_pack_id != str(envelope["pack_id"]):
            raise ValueError("control proof pack_id must match envelope pack_id")
        observed_false_allow = control_summary.get("false_allow")
        observed_control_status = control_summary.get("control_status")
        if type(observed_false_allow) is not int:
            raise ValueError("control_proof_report.summary.false_allow must be an integer")
        if not isinstance(observed_control_status, str):
            raise ValueError("control_proof_report.summary.control_status must be a string")
        if observed_false_allow != 0:
            raise ValueError("control proof false_allow must be 0 before action execution")
        if observed_control_status != "PASS":
            raise ValueError("control proof control_status must be PASS before action execution")
    elif str(control_summary.get("pack_id") or "") != str(envelope["pack_id"]):
        raise ValueError("control proof pack_id must match envelope pack_id")

    action_wrapper = run_action_wrapper(
        pre_action_result=pre_action,
        action_command=action_command,
        timeout_s=action_timeout_s,
        enforce_blocking=enforce_blocking,
        command_policy_id=command_policy_id,
        allowed_command_prefixes=allowed_command_prefixes,
        unsafe_capture_output_text=unsafe_capture_output_text,
        execution_cwd=execution_cwd or Path.cwd(),
    )
    try:
        command = action_wrapper.get("details", {}).get("command") if isinstance(action_wrapper, Mapping) else None
        tool_call_hashes: list[str] = []
        if isinstance(command, list) and command:
            tool_call_hashes = [_payload_sha256(command)]

        decision_receipt = build_decision_receipt_v2(
            policy_id=str(pre_action.get("pack_id", "")),
            policy_version=str(pre_action.get("policy_pack_version", "")),
            policy_artifact_hash=str(pre_action.get("policy_artifact_hash", "")),
            policy_validation_hash=str(pre_action.get("policy_validation_hash", "")).lower(),
            brief_id=str(envelope.get("brief_id") or envelope.get("task_id") or ""),
            brief_payload=envelope,
            decision=str(pre_action.get("decision") or pre_action.get("mech_decision") or "deny"),
            reasons=[str(x) for x in pre_action.get("reason_codes", []) if isinstance(x, str)],
            tool_call_hashes=tool_call_hashes,
            output_payload=action_wrapper,
        )
        verification = build_verification_result_bridge(
            task_envelope=envelope,
            pre_action_result=pre_action,
            action_wrapper_result=action_wrapper,
            decision_receipt=decision_receipt,
            control_proof_report=control_report,
            control_cases_payload=control_cases_payload,
            execution_id=str(envelope.get("execution_id")) if envelope.get("execution_id") is not None else None,
        )
        bound_bundle = build_bound_bundle(
            envelope_path=envelope_path,
            task_envelope=envelope,
            pre_action_result=pre_action,
            action_wrapper_result=action_wrapper,
            decision_receipt=decision_receipt,
            verification_result=verification,
            control_proof_report_path=control_proof_report_path,
            control_proof_report=control_report,
            control_cases_path=cases_file,
            control_cases_payload=control_cases_payload,
            control_source_mode=control_source_mode,
            policy_payload=selected_policy_payload,
        )

        return {
            "action_wrapper_result": action_wrapper,
            "bound_bundle": bound_bundle,
            "decision_receipt": decision_receipt,
            "pre_action_result": pre_action,
            "verification_result": verification,
        }
    except Exception as exc:
        raise ActionReportingError(
            exc, phase="evidence_build", action_wrapper_result=action_wrapper,
        ) from exc


def write_json(path: Path, payload: Mapping[str, Any]) -> None:
    write(path, payload)
