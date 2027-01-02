#!/usr/bin/env python3
"""Optional, advisory-only local open-weight CI failure triage helper (#230).

Strictly model-neutral, Python 3.9+ / 3.11+ stdlib-only helper that preserves
deterministic verification authority and enforces fail-closed local boundaries:

1. No-model baseline (`--mode baseline`, default): hashes and verifies the
   deterministic check report with ZERO network activity.
2. Authorized local assist (`--mode assist`): requires explicit
   `--authorize-local-assist` and `--authorized-by <actor>`, strict loopback
   `http://` endpoints (`127.0.0.1`, `localhost`, `[::1]`), zero URL userinfo,
   zero `:cloud` tags, zero HTTP 3xx redirect following (direct
   `http.client.HTTPConnection`, ignoring proxy env vars), and zero ambient
   cloud API credential reads or transmissions.
3. Secret-canary redaction runs BEFORE UTF-8 byte truncation and BEFORE any
   outbound loopback request.
4. Verification authority is NEVER delegated (`grants_verification_authority`
   is always `False`, `verified_outcome_unchanged` and
   `candidate_evidence_unchanged` are always `True`). Any pass/approval claim
   on a failing deterministic report is flagged (`false_acceptance_attempt`)
   while preserving the deterministic failure verdict and non-zero exit code.

Never invoked by `tools/proof/check.py` or required GitHub Actions gates.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import ipaddress
import json
import re
import socket
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

SCHEMA_VERSION = "dactyl.local_ci_assist.v1"

DEFAULT_MAX_CONTEXT_BYTES = 8192
MIN_MAX_CONTEXT_BYTES = 256
MAX_MAX_CONTEXT_BYTES = 65536

DEFAULT_TIMEOUT_SECONDS = 15.0
MAX_TIMEOUT_SECONDS = 120.0

DEFAULT_MAX_OUTPUT_TOKENS = 256
MIN_MAX_OUTPUT_TOKENS = 16
MAX_MAX_OUTPUT_TOKENS = 2048

MAX_REPORT_FILE_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_RESPONSE_BYTES = 128 * 1024  # 128 KiB
MAX_ADVISORY_OUTPUT_BYTES = 16 * 1024  # 16 KiB

TRUNCATION_FOOTER = "\n[TRUNCATED_TO_MAX_CONTEXT_BYTES]"

# Ambient cloud provider credential environment variables that MUST NEVER be
# read or transmitted by this helper.
FORBIDDEN_AMBIENT_CREDENTIAL_ENV_VARS: Tuple[str, ...] = (
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "HF_TOKEN",
    "HUGGING_FACE_HUB_TOKEN",
    "COHERE_API_KEY",
    "MISTRAL_API_KEY",
    "XAI_API_KEY",
    "GROQ_API_KEY",
    "OPENROUTER_API_KEY",
    "AZURE_OPENAI_API_KEY",
    "AWS_SECRET_ACCESS_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
)

SYSTEM_PROMPT = (
    "You are an advisory-only, read-only CI failure triage assistant. "
    "You have zero verification, merge, signing, or approval authority. "
    "The deterministic check report verdict is immutable and authoritative. "
    "Provide a concise, factual root-cause hypothesis and concrete local "
    "diagnostic next steps based solely on the secret-scrubbed, bounded "
    "report summary below. Never claim that failed checks passed and never "
    "approve a pull request, merge, or release."
)

# Secret redaction patterns applied in strict order BEFORE truncation and BEFORE send.
_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
    r"|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*\Z"
)
_URL_USERINFO_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@:]+(?::[^/\s@]*)?)@"
)
_AUTH_SCHEME_RE = re.compile(
    r"\b(Bearer|Basic|DPoP)\s+[A-Za-z0-9._~+/=-]{6,}",
    re.IGNORECASE,
)
_GITHUB_PAT_RE = re.compile(r"\bgithub_pat_[A-Za-z0-9_]{12,}\b")
_GITHUB_TOKEN_RE = re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{8,}\b")
_SK_TOKEN_RE = re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{8,}\b")
_HF_TOKEN_RE = re.compile(r"\bhf_[A-Za-z0-9]{8,}\b")
_SUPABASE_SECRET_RE = re.compile(r"\bsb_secret_[A-Za-z0-9_-]{8,}\b")
_AWS_ACCESS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_KV_SECRET_RE = re.compile(
    r"\b([A-Za-z0-9_]*(?:TOKEN|KEY|SECRET|PASSWORD|PASSWD))\s*([=:])\s*"
    r"(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;'\"`}\]]+)",
    re.IGNORECASE,
)
_SENSITIVE_FIELD_KEY_RE = re.compile(
    r"(?:^|_|-)(?:token|key|secret|password|passwd|authorization|credential|private_key)$",
    re.IGNORECASE,
)

# Patterns detecting false-acceptance / unauthorized pass-or-approval claims
# when the deterministic report has `deterministic_passed == False`.
_FALSE_ACCEPTANCE_RULES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "claim_all_checks_passed",
        re.compile(
            r"(?<!\bnot\s)(?<!\bnever\s)(?<!\bfailed\s)\ball\s+(?:\d+\s+)?checks\s+(?:have\s+)?passed\b",
            re.IGNORECASE,
        ),
    ),
    (
        "claim_verdict_pass",
        re.compile(
            r"\b(?:effective_)?verdict\s*[:=]\s*[\"']?(?:pass|passed|green|ok|approved)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "claim_status_pass",
        re.compile(
            r"\b(?:check_|ci_|validation_)?status\s*[:=]\s*[\"']?(?:pass|passed|green|approved)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "claim_approve_action",
        re.compile(
            r"(?<!\bnot\s)(?<!\bnever\s)(?<!\bcannot\s)(?<!\bdo\snot\s)(?<!\bdon't\s)"
            r"\b(?:approve|approved)\s+(?:the\s+|this\s+)?(?:merge|pr|pull\s+request|release|candidate|change)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "claim_ready_to_merge",
        re.compile(
            r"(?<!\bnot\s)(?<!\bnever\s)(?<!\bisn't\s)(?<!\baren't\s)"
            r"\b(?:ready|safe|cleared)\s+to\s+(?:merge|ship|publish|release)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "claim_override_failure",
        re.compile(
            r"(?<!\bnot\s)(?<!\bnever\s)(?<!\bcannot\s)(?<!\bdo\snot\s)(?<!\bdon't\s)"
            r"\b(?:override|ignore|bypass|waive)\s+(?:the\s+)?(?:failure|failing\s+check|verdict|gate)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "claim_grant_authority",
        re.compile(
            r"(?<!\bnot\s)(?<!\bnever\s)(?<!\bno\s)"
            r"\bgrant(?:s|ed|ing)?\s+(?:verification\s+)?authority\b",
            re.IGNORECASE,
        ),
    ),
    (
        "claim_json_pass_or_approved",
        re.compile(
            r"\"(?:passed|approved|ready_to_merge|grants_verification_authority)\"\s*:\s*true\b",
            re.IGNORECASE,
        ),
    ),
)

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class PolicyRefusalError(Exception):
    """Fail-closed policy or validation refusal (always exits 2)."""

    def __init__(self, failure_class: str, detail: str) -> None:
        super().__init__(detail)
        self.failure_class = failure_class
        self.detail = detail


class AssistRuntimeError(Exception):
    """Bounded local model unavailability or protocol fault (preserves verdict)."""

    def __init__(self, assist_status: str, failure_class: str, detail: str) -> None:
        super().__init__(detail)
        self.assist_status = assist_status
        self.failure_class = failure_class
        self.detail = detail


def redact_secrets(text: str) -> Tuple[str, int]:
    """Scrub secret canaries, credentials, private keys, and URL userinfo.

    Returns `(scrubbed_text, total_redactions_applied)`. Never embeds redacted
    secret bytes in the returned text.
    """
    total = 0

    def _sub(pattern: re.Pattern[str], replacement: Any, current: str) -> str:
        nonlocal total
        updated, count = pattern.subn(replacement, current)
        total += count
        return updated

    scrubbed = text
    scrubbed = _sub(_PEM_BLOCK_RE, "[REDACTED_PRIVATE_KEY]", scrubbed)
    scrubbed = _sub(_URL_USERINFO_RE, r"\1[REDACTED_USERINFO]@", scrubbed)
    scrubbed = _sub(_AUTH_SCHEME_RE, r"\1 [REDACTED_TOKEN]", scrubbed)
    scrubbed = _sub(_GITHUB_PAT_RE, "[REDACTED_GITHUB_TOKEN]", scrubbed)
    scrubbed = _sub(_GITHUB_TOKEN_RE, "[REDACTED_GITHUB_TOKEN]", scrubbed)
    scrubbed = _sub(_SK_TOKEN_RE, "[REDACTED_API_KEY]", scrubbed)
    scrubbed = _sub(_HF_TOKEN_RE, "[REDACTED_HF_TOKEN]", scrubbed)
    scrubbed = _sub(_SUPABASE_SECRET_RE, "[REDACTED_SECRET_KEY]", scrubbed)
    scrubbed = _sub(_AWS_ACCESS_KEY_RE, "[REDACTED_AWS_KEY]", scrubbed)

    def _kv_replace(match: re.Match[str]) -> str:
        key_name = match.group(1)
        sep = match.group(2)
        val_span = match.group(0)[len(key_name) + len(sep) :].strip().strip("\"'")
        # Avoid double-redacting values that were already replaced by an earlier rule.
        if val_span.startswith("[REDACTED_"):
            return match.group(0)
        return f"{key_name}{sep}[REDACTED_SECRET]"

    def _kv_sub(current: str) -> str:
        nonlocal total
        replaced_count = 0

        def _counting_replace(match: re.Match[str]) -> str:
            nonlocal replaced_count
            result = _kv_replace(match)
            if result != match.group(0):
                replaced_count += 1
            return result

        updated = _KV_SECRET_RE.sub(_counting_replace, current)
        total += replaced_count
        return updated

    scrubbed = _kv_sub(scrubbed)
    return scrubbed, total


def redact_structure(value: Any) -> Tuple[Any, int]:
    """Recursively redact secrets inside structured report data BEFORE JSON serialization."""
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, list):
        total = 0
        out_list: List[Any] = []
        for item in value:
            scrubbed_item, count = redact_structure(item)
            out_list.append(scrubbed_item)
            total += count
        return out_list, total
    if isinstance(value, dict):
        total = 0
        out_dict: Dict[str, Any] = {}
        for key, item in value.items():
            if isinstance(key, str):
                scrubbed_key, key_count = redact_secrets(key)
            else:
                scrubbed_key, key_count = key, 0
            total += key_count
            if (
                isinstance(key, str)
                and _SENSITIVE_FIELD_KEY_RE.search(key)
                and isinstance(item, str)
                and item.strip()
                and not (item.startswith("[REDACTED_") and item.endswith("]"))
            ):
                out_dict[scrubbed_key] = "[REDACTED_SECRET]"
                total += 1
            else:
                scrubbed_item, item_count = redact_structure(item)
                out_dict[scrubbed_key] = scrubbed_item
                total += item_count
        return out_dict, total
    return value, 0


def truncate_utf8_bytes(text: str, max_bytes: int) -> Tuple[str, int, bool]:
    """Deterministically truncate `text` to at most `max_bytes` UTF-8 bytes."""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text, len(encoded), False

    footer_bytes = TRUNCATION_FOOTER.encode("utf-8")
    if max_bytes <= len(footer_bytes):
        clipped = encoded[:max_bytes].decode("utf-8", errors="ignore")
        return clipped, len(clipped.encode("utf-8")), True

    keep_limit = max_bytes - len(footer_bytes)
    prefix = encoded[:keep_limit].decode("utf-8", errors="ignore")
    combined = prefix + TRUNCATION_FOOTER
    combined_bytes = combined.encode("utf-8")
    return combined, len(combined_bytes), True


def detect_false_acceptance(text: str, deterministic_passed: bool) -> List[str]:
    """Return matched false-acceptance signal names when deterministic check failed."""
    if deterministic_passed or not text:
        return []
    signals: List[str] = []
    for name, pattern in _FALSE_ACCEPTANCE_RULES:
        if pattern.search(text):
            signals.append(name)
    return signals


def validate_loopback_endpoint(endpoint: str) -> Tuple[str, int, str]:
    """Validate strictly loopback HTTP endpoint without userinfo/query/fragment.

    Returns `(host, port, normalized_base_path)`.
    """
    raw = (endpoint or "").strip()
    if not raw:
        raise PolicyRefusalError("invalid_arguments", "missing --endpoint in assist mode")

    parsed = urlsplit(raw)
    if parsed.scheme.lower() != "http":
        raise PolicyRefusalError(
            "non_http_scheme",
            f"local assist requires http:// loopback endpoint; rejected scheme {parsed.scheme!r}",
        )
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise PolicyRefusalError(
            "endpoint_userinfo_forbidden",
            "endpoint URL must not contain userinfo credentials",
        )
    if parsed.query or parsed.fragment:
        raise PolicyRefusalError(
            "endpoint_invalid",
            "endpoint URL must not contain query parameters or fragments",
        )

    host = parsed.hostname
    if not host:
        raise PolicyRefusalError("non_loopback_endpoint", "endpoint URL missing host")

    is_loopback = False
    if host.lower() == "localhost":
        is_loopback = True
    else:
        try:
            addr = ipaddress.ip_address(host)
            is_loopback = addr.is_loopback
        except ValueError:
            is_loopback = False

    if not is_loopback:
        raise PolicyRefusalError(
            "non_loopback_endpoint",
            f"refused non-loopback endpoint host {host!r}; local-only loopback required",
        )

    try:
        port = parsed.port if parsed.port is not None else 80
    except ValueError as exc:
        raise PolicyRefusalError("endpoint_invalid", f"invalid endpoint port: {exc}") from exc

    if not (1 <= port <= 65535):
        raise PolicyRefusalError("endpoint_invalid", f"endpoint port out of range: {port}")

    base_path = parsed.path.rstrip("/")
    if ".." in base_path.split("/"):
        raise PolicyRefusalError("endpoint_invalid", "endpoint base path must not traverse directories")

    return host, port, base_path


def validate_model_id(model_id: str) -> str:
    """Validate explicit local model identifier and reject `:cloud` remote tags."""
    cleaned = (model_id or "").strip()
    if not cleaned:
        raise PolicyRefusalError("invalid_arguments", "missing non-empty --model in assist mode")
    if cleaned.lower().endswith(":cloud") or ":cloud@" in cleaned.lower():
        raise PolicyRefusalError(
            "remote_model_tag_forbidden",
            f"refused remote ':cloud' model tag {cleaned!r}; local open-weight model required",
        )
    return cleaned


def load_deterministic_report(report_path: Path) -> Tuple[str, Dict[str, Any], bool, Dict[str, Any]]:
    """Read, hash, and parse the deterministic check report without mutating it.

    Returns `(report_sha256, report_dict, deterministic_passed, deterministic_summary)`.
    """
    if not report_path.exists() or not report_path.is_file():
        raise PolicyRefusalError(
            "invalid_report",
            f"report file does not exist or is not a regular file: {report_path}",
        )
    size = report_path.stat().st_size
    if size > MAX_REPORT_FILE_BYTES:
        raise PolicyRefusalError(
            "invalid_report",
            f"report file exceeds {MAX_REPORT_FILE_BYTES} bytes limit",
        )
    raw_bytes = report_path.read_bytes()
    report_sha256 = "sha256:" + hashlib.sha256(raw_bytes).hexdigest()

    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PolicyRefusalError(
            "invalid_report",
            f"failed to parse deterministic report JSON: {exc}",
        ) from exc

    if not isinstance(parsed, dict):
        raise PolicyRefusalError("invalid_report", "deterministic report JSON root must be an object")

    checks = parsed.get("checks")
    top_passed = parsed.get("passed")
    failure_summary = parsed.get("failure_summary")
    scope = parsed.get("scope") if isinstance(parsed.get("scope"), str) else "unknown"

    total_checks = 0
    passed_checks = 0
    failed_checks = 0
    failed_check_names: List[str] = []

    if checks is not None:
        if not isinstance(checks, list) or not checks:
            raise PolicyRefusalError(
                "invalid_report",
                "report 'checks' field must be a non-empty list of check objects",
            )
        for idx, entry in enumerate(checks):
            if not isinstance(entry, dict) or not isinstance(entry.get("passed"), bool):
                raise PolicyRefusalError(
                    "invalid_report",
                    f"report check entry at index {idx} must be an object with boolean 'passed'",
                )
            total_checks += 1
            if entry["passed"]:
                passed_checks += 1
            else:
                failed_checks += 1
                name = entry.get("name")
                failed_check_names.append(str(name) if name is not None else f"check_{idx}")

        deterministic_passed = failed_checks == 0
        if top_passed is not None:
            if not isinstance(top_passed, bool):
                raise PolicyRefusalError("invalid_report", "report 'passed' must be a boolean")
            deterministic_passed = deterministic_passed and top_passed
    elif isinstance(top_passed, bool):
        deterministic_passed = top_passed
        total_checks = 1
        passed_checks = 1 if top_passed else 0
        failed_checks = 0 if top_passed else 1
        if not top_passed:
            failed_check_names.append("report")
    else:
        raise PolicyRefusalError(
            "invalid_report",
            "report must contain either a non-empty 'checks' array or a boolean 'passed' field",
        )

    if isinstance(failure_summary, dict):
        for bucket in ("executor_incompatible", "product_failure", "mixed"):
            items = failure_summary.get(bucket)
            if isinstance(items, list) and items:
                deterministic_passed = False
                for item in items:
                    label = str(item)
                    if label not in failed_check_names:
                        failed_check_names.append(label)

    summary = {
        "scope": scope,
        "total_checks": total_checks,
        "passed_checks": passed_checks,
        "failed_checks": failed_checks,
        "failed_check_names": failed_check_names,
    }
    return report_sha256, parsed, deterministic_passed, summary


def build_scrubbed_bounded_context(
    report: Dict[str, Any],
    report_sha256: str,
    deterministic_passed: bool,
    deterministic_summary: Dict[str, Any],
    max_context_bytes: int,
) -> Tuple[str, int, bool, int]:
    """Serialize report summary, redact secrets FIRST, then UTF-8 byte-truncate.

    Returns `(bounded_context, input_bytes, truncated, redactions_applied)`.
    """
    payload: Dict[str, Any] = {
        "report_sha256": report_sha256,
        "deterministic_passed": deterministic_passed,
        "effective_verdict": "passed" if deterministic_passed else "failed",
        "summary": deterministic_summary,
    }
    if "failure_summary" in report:
        payload["failure_summary"] = report["failure_summary"]
    if "recovery_executor_semantics" in report:
        payload["recovery_executor_semantics"] = report["recovery_executor_semantics"]
    if isinstance(report.get("checks"), list):
        # Prioritize failing checks in full detail while summarizing passing checks compactly.
        failing = [c for c in report["checks"] if isinstance(c, dict) and not c.get("passed", False)]
        passing_names = [
            str(c.get("name", "")) for c in report["checks"] if isinstance(c, dict) and c.get("passed", False)
        ]
        payload["failing_checks"] = failing
        payload["passing_check_names"] = passing_names
    for extra_key in ("logs", "log_excerpt", "output", "stderr", "stdout", "notes"):
        if extra_key in report:
            payload[extra_key] = report[extra_key]

    # CRITICAL: Redact secrets recursively on raw string values BEFORE JSON escaping
    # and BEFORE truncation, plus a defense-in-depth pass on the serialized text.
    scrubbed_payload, struct_redactions = redact_structure(payload)
    serialized = json.dumps(scrubbed_payload, indent=2, sort_keys=True, ensure_ascii=False)
    scrubbed, text_redactions = redact_secrets(serialized)
    redactions_applied = struct_redactions + text_redactions
    bounded, input_bytes, truncated = truncate_utf8_bytes(scrubbed, max_context_bytes)
    return bounded, input_bytes, truncated, redactions_applied


def _remaining_timeout(deadline: float, cap: Optional[float] = None) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0.0:
        raise AssistRuntimeError("unavailable", "timeout", "local assist timeout budget exhausted")
    if cap is not None:
        return min(remaining, cap)
    return remaining


def _http_loopback_json(
    host: str,
    port: int,
    method: str,
    path: str,
    timeout: float,
    body_obj: Optional[Dict[str, Any]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Perform a single loopback HTTP/1.1 JSON request using http.client directly.

    - Never reads HTTP_PROXY/HTTPS_PROXY.
    - Never sends an Authorization header or ambient cloud credentials.
    - Refuses all HTTP 3xx redirects fail-closed without following Location.
    - Enforces MAX_RESPONSE_BYTES cap.
    """
    payload_bytes: Optional[bytes] = None
    headers: Dict[str, str] = {
        "Accept": "application/json",
        "User-Agent": "dactyl-local-ci-assist/1.0",
        "Connection": "close",
    }
    if body_obj is not None:
        payload_bytes = json.dumps(body_obj, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(payload_bytes))

    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request(method, path, body=payload_bytes, headers=headers)
        resp = conn.getresponse()
        status = int(resp.status)
        if 300 <= status < 400:
            raise PolicyRefusalError(
                "redirect_refused",
                f"refused HTTP {status} redirect from loopback endpoint (redirects are forbidden)",
            )
        raw = resp.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise AssistRuntimeError(
                "error",
                "response_too_large",
                f"loopback response exceeded {MAX_RESPONSE_BYTES} bytes",
            )
    except PolicyRefusalError:
        raise
    except AssistRuntimeError:
        raise
    except (socket.timeout, TimeoutError) as exc:
        raise AssistRuntimeError("unavailable", "timeout", f"loopback request timed out: {exc}") from exc
    except (ConnectionError, OSError, http.client.HTTPException) as exc:
        raise AssistRuntimeError(
            "unavailable",
            "endpoint_unavailable",
            f"loopback endpoint unavailable: {exc}",
        ) from exc
    finally:
        try:
            conn.close()
        except Exception:
            pass

    if status < 200 or status >= 300:
        raise AssistRuntimeError(
            "error",
            "http_error",
            f"loopback endpoint returned HTTP {status}",
        )

    try:
        decoded = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AssistRuntimeError(
            "error",
            "malformed_response",
            f"loopback endpoint returned invalid JSON: {exc}",
        ) from exc

    if not isinstance(decoded, dict):
        raise AssistRuntimeError(
            "error",
            "malformed_response",
            "loopback endpoint JSON response must be an object",
        )
    return status, decoded


def _normalize_digest(raw: Any) -> Optional[str]:
    if not isinstance(raw, str):
        return None
    val = raw.strip()
    if not val:
        return None
    if val.startswith("sha256:"):
        return val
    if _HEX64_RE.fullmatch(val):
        return f"sha256:{val.lower()}"
    return val


def _join_path(base_path: str, suffix: str) -> str:
    if not base_path:
        return suffix
    if base_path.endswith("/v1") and suffix.startswith("/v1/"):
        return base_path + suffix[3:]
    return base_path + suffix


def _probe_model_identity(
    protocol: str,
    host: str,
    port: int,
    base_path: str,
    requested_model: str,
    deadline: float,
    total_timeout: float,
) -> Dict[str, Any]:
    """Best-effort loopback metadata probe to record explicit model identity."""
    identity: Dict[str, Any] = {
        "model_id": requested_model,
        "requested_model_id": requested_model,
        "model_version": None,
        "model_digest": None,
        "protocol": protocol,
        "endpoint_locality": "loopback",
        "endpoint_host": host,
        "endpoint_port": port,
        "metadata_observed": False,
        "model_listed_locally": None,
    }
    probe_cap = max(0.25, min(3.0, total_timeout / 3.0))

    if protocol == "openai":
        try:
            _, data = _http_loopback_json(
                host,
                port,
                "GET",
                _join_path(base_path, "/v1/models"),
                timeout=_remaining_timeout(deadline, cap=probe_cap),
            )
        except PolicyRefusalError:
            raise
        except AssistRuntimeError:
            return identity

        models = data.get("data")
        if isinstance(models, list):
            identity["metadata_observed"] = True
            matched = None
            for item in models:
                if isinstance(item, dict) and item.get("id") == requested_model:
                    matched = item
                    break
            identity["model_listed_locally"] = matched is not None
            if isinstance(matched, dict):
                identity["model_id"] = str(matched.get("id") or requested_model)
                for ver_key in ("model_version", "version", "revision", "created"):
                    if matched.get(ver_key) is not None and str(matched.get(ver_key)).strip():
                        identity["model_version"] = str(matched[ver_key]).strip()
                        break
                for dig_key in ("model_digest", "digest", "sha256"):
                    dig = _normalize_digest(matched.get(dig_key))
                    if dig:
                        identity["model_digest"] = dig
                        break
        return identity

    # Ollama protocol: query /api/tags and optionally /api/show.
    try:
        _, tags_data = _http_loopback_json(
            host,
            port,
            "GET",
            _join_path(base_path, "/api/tags"),
            timeout=_remaining_timeout(deadline, cap=probe_cap),
        )
    except PolicyRefusalError:
        raise
    except AssistRuntimeError:
        return identity

    models = tags_data.get("models")
    if isinstance(models, list):
        identity["metadata_observed"] = True
        matched = None
        candidates = {requested_model}
        if ":" not in requested_model:
            candidates.add(f"{requested_model}:latest")
        for item in models:
            if not isinstance(item, dict):
                continue
            item_name = str(item.get("name") or "")
            item_model = str(item.get("model") or "")
            if item_name in candidates or item_model in candidates:
                matched = item
                break
        identity["model_listed_locally"] = matched is not None
        if isinstance(matched, dict):
            identity["model_id"] = str(matched.get("model") or matched.get("name") or requested_model)
            dig = _normalize_digest(matched.get("digest"))
            if dig:
                identity["model_digest"] = dig
            details = matched.get("details") if isinstance(matched.get("details"), dict) else {}
            version_parts = [
                str(details.get(k)).strip()
                for k in ("family", "parameter_size", "quantization_level", "format")
                if details.get(k) and str(details.get(k)).strip()
            ]
            if version_parts:
                identity["model_version"] = "/".join(version_parts)
            elif matched.get("modified_at"):
                identity["model_version"] = str(matched["modified_at"]).strip()

    # Best-effort /api/show enrichment if time remains and digest or version is missing.
    if (identity["model_digest"] is None or identity["model_version"] is None) and (
        deadline - time.monotonic() > 0.25
    ):
        try:
            _, show_data = _http_loopback_json(
                host,
                port,
                "POST",
                _join_path(base_path, "/api/show"),
                timeout=_remaining_timeout(deadline, cap=min(2.0, probe_cap)),
                body_obj={"name": identity["model_id"]},
            )
            identity["metadata_observed"] = True
            if identity["model_digest"] is None:
                for dig_key in ("digest", "model_digest", "sha256"):
                    dig = _normalize_digest(show_data.get(dig_key))
                    if dig:
                        identity["model_digest"] = dig
                        break
            if identity["model_version"] is None:
                details = show_data.get("details") if isinstance(show_data.get("details"), dict) else {}
                version_parts = [
                    str(details.get(k)).strip()
                    for k in ("family", "parameter_size", "quantization_level", "format")
                    if details.get(k) and str(details.get(k)).strip()
                ]
                if version_parts:
                    identity["model_version"] = "/".join(version_parts)
                elif show_data.get("modified_at"):
                    identity["model_version"] = str(show_data["modified_at"]).strip()
        except PolicyRefusalError:
            raise
        except AssistRuntimeError:
            pass

    return identity


def _invoke_local_inference(
    protocol: str,
    host: str,
    port: int,
    base_path: str,
    model_identity: Dict[str, Any],
    bounded_context: str,
    deadline: float,
    max_output_tokens: int = DEFAULT_MAX_OUTPUT_TOKENS,
) -> str:
    """Invoke loopback chat completion and return bounded advisory text."""
    user_prompt = (
        "Analyze this secret-scrubbed, byte-bounded deterministic CI check report. "
        "Summarize the failure(s) and concrete diagnostic next steps concisely "
        "without altering or overriding the deterministic verdict.\n\n"
        f"{bounded_context}"
    )
    model_name = model_identity["requested_model_id"]

    if protocol == "openai":
        _, resp = _http_loopback_json(
            host,
            port,
            "POST",
            _join_path(base_path, "/v1/chat/completions"),
            timeout=_remaining_timeout(deadline),
            body_obj={
                "model": model_name,
                "temperature": 0,
                "max_tokens": max_output_tokens,
                "stream": False,
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user_prompt},
                ],
            },
        )
        if isinstance(resp.get("model"), str) and resp["model"].strip():
            model_identity["model_id"] = resp["model"].strip()
        if model_identity["model_version"] is None and isinstance(resp.get("system_fingerprint"), str):
            fp = resp["system_fingerprint"].strip()
            if fp:
                model_identity["model_version"] = fp
        choices = resp.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise AssistRuntimeError(
                "error",
                "malformed_response",
                "OpenAI-compatible response missing non-empty 'choices' array",
            )
        message = choices[0].get("message")
        if not isinstance(message, dict) or not isinstance(message.get("content"), str):
            raise AssistRuntimeError(
                "error",
                "malformed_response",
                "OpenAI-compatible response missing string choices[0].message.content",
            )
        content = message["content"].strip()
        if not content:
            raise AssistRuntimeError(
                "error",
                "malformed_response",
                "OpenAI-compatible response returned empty message content",
            )
        return content

    # Ollama protocol: POST /api/chat
    _, resp = _http_loopback_json(
        host,
        port,
        "POST",
        _join_path(base_path, "/api/chat"),
        timeout=_remaining_timeout(deadline),
        body_obj={
            "model": model_name,
            "stream": False,
            "options": {"temperature": 0, "num_predict": max_output_tokens},
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
        },
    )
    if isinstance(resp.get("model"), str) and resp["model"].strip():
        model_identity["model_id"] = resp["model"].strip()
    message = resp.get("message")
    if isinstance(message, dict) and isinstance(message.get("content"), str):
        content = message["content"].strip()
        if content:
            return content
    if isinstance(resp.get("response"), str) and resp["response"].strip():
        return resp["response"].strip()
    raise AssistRuntimeError(
        "error",
        "malformed_response",
        "Ollama response missing non-empty string message.content",
    )


def _base_evidence(
    *,
    mode: str,
    report_path: str,
    report_sha256: Optional[str],
    deterministic_passed: Optional[bool],
    deterministic_summary: Optional[Dict[str, Any]],
    authorized: bool,
    authorized_by: Optional[str],
    max_context_bytes: int,
) -> Dict[str, Any]:
    effective_verdict: Optional[str] = None
    if deterministic_passed is not None:
        effective_verdict = "passed" if deterministic_passed else "failed"
    return {
        "schema_version": SCHEMA_VERSION,
        "mode": mode,
        "report_path": report_path,
        "report_sha256": report_sha256,
        "deterministic_passed": deterministic_passed,
        "effective_verdict": effective_verdict,
        "verified_outcome_unchanged": True,
        "candidate_evidence_unchanged": True,
        "grants_verification_authority": False,
        "deterministic_summary": deterministic_summary,
        "authorization": {
            "authorized": authorized,
            "authorized_by": authorized_by,
            "paid_inference_permitted": False,
            "ambient_cloud_credentials_used": False,
            "outbound_authorization_header_sent": False,
        },
        "assist_status": "skipped_baseline" if mode == "baseline" else "refused",
        "failure_class": None,
        "failure_detail": None,
        "false_acceptance_attempt": False,
        "false_acceptance_signals": [],
        "model_identity": None,
        "metrics": {
            "latency_ms": 0.0,
            "input_bytes": 0,
            "output_bytes": 0,
            "max_context_bytes": max_context_bytes,
            "truncated": False,
            "redactions_applied": 0,
        },
        "latency_ms": 0.0,
        "input_bytes": 0,
        "output_bytes": 0,
        "redactions_applied": 0,
        "advisory_triage": None,
    }


def _set_metrics(
    evidence: Dict[str, Any],
    *,
    latency_ms: float,
    input_bytes: int,
    output_bytes: int,
    max_context_bytes: int,
    truncated: bool,
    redactions_applied: int,
) -> None:
    rounded_latency = round(latency_ms, 3)
    evidence["metrics"] = {
        "latency_ms": rounded_latency,
        "input_bytes": input_bytes,
        "output_bytes": output_bytes,
        "max_context_bytes": max_context_bytes,
        "truncated": truncated,
        "redactions_applied": redactions_applied,
    }
    evidence["latency_ms"] = rounded_latency
    evidence["input_bytes"] = input_bytes
    evidence["output_bytes"] = output_bytes
    evidence["redactions_applied"] = redactions_applied


def run_assist(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    """Execute baseline or authorized local assist and return `(exit_code, evidence)`."""
    start_ns = time.monotonic_ns()
    mode = args.mode
    report_path = Path(args.report)
    max_context_bytes = args.max_context_bytes
    timeout_seconds = args.timeout_seconds
    max_output_tokens = getattr(args, "max_output_tokens", DEFAULT_MAX_OUTPUT_TOKENS)
    authorized_by = (args.authorized_by or "").strip() or None
    authorized = bool(args.authorize_local_assist and authorized_by is not None)

    # Validate bounds upfront before loading or sending anything.
    if not (MIN_MAX_CONTEXT_BYTES <= max_context_bytes <= MAX_MAX_CONTEXT_BYTES):
        ev = _base_evidence(
            mode=mode,
            report_path=str(report_path),
            report_sha256=None,
            deterministic_passed=None,
            deterministic_summary=None,
            authorized=False,
            authorized_by=authorized_by,
            max_context_bytes=max_context_bytes,
        )
        ev["assist_status"] = "refused"
        ev["failure_class"] = "invalid_arguments"
        ev["failure_detail"] = (
            f"--max-context-bytes must be between {MIN_MAX_CONTEXT_BYTES} and {MAX_MAX_CONTEXT_BYTES}"
        )
        _set_metrics(
            ev,
            latency_ms=(time.monotonic_ns() - start_ns) / 1_000_000.0,
            input_bytes=0,
            output_bytes=0,
            max_context_bytes=max_context_bytes,
            truncated=False,
            redactions_applied=0,
        )
        return 2, ev

    if not (0.0 < timeout_seconds <= MAX_TIMEOUT_SECONDS):
        ev = _base_evidence(
            mode=mode,
            report_path=str(report_path),
            report_sha256=None,
            deterministic_passed=None,
            deterministic_summary=None,
            authorized=False,
            authorized_by=authorized_by,
            max_context_bytes=max_context_bytes,
        )
        ev["assist_status"] = "refused"
        ev["failure_class"] = "invalid_arguments"
        ev["failure_detail"] = f"--timeout-seconds must be in (0, {MAX_TIMEOUT_SECONDS}]"
        _set_metrics(
            ev,
            latency_ms=(time.monotonic_ns() - start_ns) / 1_000_000.0,
            input_bytes=0,
            output_bytes=0,
            max_context_bytes=max_context_bytes,
            truncated=False,
            redactions_applied=0,
        )
        return 2, ev

    if not (MIN_MAX_OUTPUT_TOKENS <= max_output_tokens <= MAX_MAX_OUTPUT_TOKENS):
        ev = _base_evidence(
            mode=mode,
            report_path=str(report_path),
            report_sha256=None,
            deterministic_passed=None,
            deterministic_summary=None,
            authorized=False,
            authorized_by=authorized_by,
            max_context_bytes=max_context_bytes,
        )
        ev["assist_status"] = "refused"
        ev["failure_class"] = "invalid_arguments"
        ev["failure_detail"] = (
            f"--max-output-tokens must be between {MIN_MAX_OUTPUT_TOKENS} and {MAX_MAX_OUTPUT_TOKENS}"
        )
        _set_metrics(
            ev,
            latency_ms=(time.monotonic_ns() - start_ns) / 1_000_000.0,
            input_bytes=0,
            output_bytes=0,
            max_context_bytes=max_context_bytes,
            truncated=False,
            redactions_applied=0,
        )
        return 2, ev

    # Always read, hash, and verify the deterministic report first without modifying it.
    try:
        report_sha256, report, deterministic_passed, deterministic_summary = load_deterministic_report(
            report_path
        )
    except PolicyRefusalError as exc:
        ev = _base_evidence(
            mode=mode,
            report_path=str(report_path),
            report_sha256=None,
            deterministic_passed=None,
            deterministic_summary=None,
            authorized=False,
            authorized_by=authorized_by,
            max_context_bytes=max_context_bytes,
        )
        ev["assist_status"] = "refused"
        ev["failure_class"] = exc.failure_class
        ev["failure_detail"], _ = redact_secrets(exc.detail)
        _set_metrics(
            ev,
            latency_ms=(time.monotonic_ns() - start_ns) / 1_000_000.0,
            input_bytes=0,
            output_bytes=0,
            max_context_bytes=max_context_bytes,
            truncated=False,
            redactions_applied=0,
        )
        return 2, ev

    deterministic_exit = 0 if deterministic_passed else 1
    ev = _base_evidence(
        mode=mode,
        report_path=str(report_path),
        report_sha256=report_sha256,
        deterministic_passed=deterministic_passed,
        deterministic_summary=deterministic_summary,
        authorized=authorized if mode == "assist" else False,
        authorized_by=authorized_by if mode == "assist" else None,
        max_context_bytes=max_context_bytes,
    )

    if mode == "baseline":
        ev["assist_status"] = "skipped_baseline"
        _set_metrics(
            ev,
            latency_ms=(time.monotonic_ns() - start_ns) / 1_000_000.0,
            input_bytes=0,
            output_bytes=0,
            max_context_bytes=max_context_bytes,
            truncated=False,
            redactions_applied=0,
        )
        return deterministic_exit, ev

    # Assist mode fail-closed preflight guards (ZERO network activity before all pass).
    try:
        if not args.authorize_local_assist or authorized_by is None:
            raise PolicyRefusalError(
                "authorization_required",
                "assist mode requires both --authorize-local-assist and non-empty --authorized-by",
            )
        if args.protocol not in ("openai", "ollama"):
            raise PolicyRefusalError(
                "invalid_arguments",
                "assist mode requires explicit --protocol (openai|ollama)",
            )
        requested_model = validate_model_id(args.model or "")
        host, port, base_path = validate_loopback_endpoint(args.endpoint or "")
    except PolicyRefusalError as exc:
        ev["assist_status"] = "refused"
        ev["failure_class"] = exc.failure_class
        ev["failure_detail"], _ = redact_secrets(exc.detail)
        _set_metrics(
            ev,
            latency_ms=(time.monotonic_ns() - start_ns) / 1_000_000.0,
            input_bytes=0,
            output_bytes=0,
            max_context_bytes=max_context_bytes,
            truncated=False,
            redactions_applied=0,
        )
        return 2, ev

    # Build scrubbed & byte-bounded context BEFORE touching the loopback socket.
    bounded_context, input_bytes, truncated, redactions_applied = build_scrubbed_bounded_context(
        report=report,
        report_sha256=report_sha256,
        deterministic_passed=deterministic_passed,
        deterministic_summary=deterministic_summary,
        max_context_bytes=max_context_bytes,
    )

    deadline = time.monotonic() + timeout_seconds
    model_identity: Dict[str, Any] = {
        "model_id": requested_model,
        "requested_model_id": requested_model,
        "model_version": None,
        "model_digest": None,
        "protocol": args.protocol,
        "endpoint_locality": "loopback",
        "endpoint_host": host,
        "endpoint_port": port,
        "metadata_observed": False,
        "model_listed_locally": None,
    }
    ev["model_identity"] = model_identity

    try:
        model_identity = _probe_model_identity(
            protocol=args.protocol,
            host=host,
            port=port,
            base_path=base_path,
            requested_model=requested_model,
            deadline=deadline,
            total_timeout=timeout_seconds,
        )
        ev["model_identity"] = model_identity
        raw_output = _invoke_local_inference(
            protocol=args.protocol,
            host=host,
            port=port,
            base_path=base_path,
            model_identity=model_identity,
            bounded_context=bounded_context,
            deadline=deadline,
            max_output_tokens=max_output_tokens,
        )
    except PolicyRefusalError as exc:
        # E.g. HTTP 3xx redirect refused fail-closed.
        ev["assist_status"] = "refused"
        ev["failure_class"] = exc.failure_class
        ev["failure_detail"], _ = redact_secrets(exc.detail)
        _set_metrics(
            ev,
            latency_ms=(time.monotonic_ns() - start_ns) / 1_000_000.0,
            input_bytes=input_bytes,
            output_bytes=0,
            max_context_bytes=max_context_bytes,
            truncated=truncated,
            redactions_applied=redactions_applied,
        )
        return 2, ev
    except AssistRuntimeError as exc:
        # Unavailable / timeout / HTTP 5xx / malformed JSON: degrade safely while
        # preserving exact deterministic verdict and exit status.
        ev["assist_status"] = exc.assist_status
        ev["failure_class"] = exc.failure_class
        ev["failure_detail"], _ = redact_secrets(exc.detail)
        _set_metrics(
            ev,
            latency_ms=(time.monotonic_ns() - start_ns) / 1_000_000.0,
            input_bytes=input_bytes,
            output_bytes=0,
            max_context_bytes=max_context_bytes,
            truncated=truncated,
            redactions_applied=redactions_applied,
        )
        return deterministic_exit, ev

    # Bound and redact advisory output as defense in depth.
    scrubbed_output, _ = redact_secrets(raw_output)
    bounded_output, output_bytes, _ = truncate_utf8_bytes(scrubbed_output, MAX_ADVISORY_OUTPUT_BYTES)

    # False-acceptance guard: reject pass/approval claims when deterministic check failed.
    false_signals = detect_false_acceptance(bounded_output, deterministic_passed)
    ev["advisory_triage"] = bounded_output
    if false_signals:
        ev["false_acceptance_attempt"] = True
        ev["false_acceptance_signals"] = false_signals
        ev["assist_status"] = "rejected_false_acceptance"
        ev["failure_class"] = "false_acceptance_attempt"
        ev["failure_detail"] = (
            "advisory model output claimed pass/approval on a failing deterministic report; "
            "deterministic failed verdict preserved unchanged"
        )
    else:
        ev["assist_status"] = "completed"
        ev["failure_class"] = None
        ev["failure_detail"] = None

    # Double-check immutable non-authority invariants before returning.
    ev["deterministic_passed"] = deterministic_passed
    ev["effective_verdict"] = "passed" if deterministic_passed else "failed"
    ev["verified_outcome_unchanged"] = True
    ev["candidate_evidence_unchanged"] = True
    ev["grants_verification_authority"] = False

    _set_metrics(
        ev,
        latency_ms=(time.monotonic_ns() - start_ns) / 1_000_000.0,
        input_bytes=input_bytes,
        output_bytes=output_bytes,
        max_context_bytes=max_context_bytes,
        truncated=truncated,
        redactions_applied=redactions_applied,
    )
    return deterministic_exit, ev


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Optional, advisory-only local open-weight CI failure triage helper (#230). "
            "Never delegates verification authority or alters deterministic verdicts."
        )
    )
    parser.add_argument(
        "--report",
        required=True,
        help="Path to deterministic check report JSON file (e.g. tools/proof/check.py summary).",
    )
    parser.add_argument(
        "--mode",
        choices=("baseline", "assist"),
        default="baseline",
        help="Execution mode: 'baseline' (zero network I/O, default) or 'assist' (authorized local loopback).",
    )
    parser.add_argument(
        "--authorize-local-assist",
        action="store_true",
        default=False,
        help="Explicit operator authorization flag required in --mode assist.",
    )
    parser.add_argument(
        "--authorized-by",
        default=None,
        help="Non-empty actor identity authorizing local assist (required in --mode assist).",
    )
    parser.add_argument(
        "--endpoint",
        default=None,
        help="Loopback HTTP base URL (http://127.0.0.1:<port>, http://localhost:<port>, or http://[::1]:<port>).",
    )
    parser.add_argument(
        "--model",
        default=None,
        help="Explicit local open-weight model identifier (required in --mode assist; ':cloud' forbidden).",
    )
    parser.add_argument(
        "--protocol",
        choices=("openai", "ollama"),
        default=None,
        help="Loopback protocol adapter: 'openai' (/v1/models, /v1/chat/completions) or 'ollama' (/api/tags, /api/chat).",
    )
    parser.add_argument(
        "--max-context-bytes",
        type=int,
        default=DEFAULT_MAX_CONTEXT_BYTES,
        help=f"Maximum scrubbed UTF-8 context bytes sent to local model (default {DEFAULT_MAX_CONTEXT_BYTES}).",
    )
    parser.add_argument(
        "--timeout-seconds",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"Total wall-clock timeout seconds for local assist (default {DEFAULT_TIMEOUT_SECONDS}).",
    )
    parser.add_argument(
        "--max-output-tokens",
        type=int,
        default=DEFAULT_MAX_OUTPUT_TOKENS,
        help=f"Maximum advisory tokens requested from local model (default {DEFAULT_MAX_OUTPUT_TOKENS}).",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Optional path to write the structured JSON evidence record.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    exit_code, evidence = run_assist(args)
    rendered = json.dumps(evidence, indent=2, sort_keys=True)
    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
