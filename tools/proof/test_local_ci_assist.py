#!/usr/bin/env python3
"""Offline loopback qualification & negative-control suite for local_ci_assist.py (#230).

Spins up disposable local loopback `http.server.HTTPServer` fixtures for both
OpenAI-compatible and Ollama protocols and verifies:
1. No-model baseline preserves deterministic verdict & `report_sha256` with zero network I/O.
2. Authorized bounded local triage (OpenAI-compat & Ollama) captures model identity,
   version, digest, latency, input/output bytes, and keeps `grants_verification_authority=False`.
3. Secret-canary redaction removes tokens, keys, Bearer headers, PEM blocks, and
   URL userinfo BEFORE truncation and BEFORE send (zero canary bytes received by server).
4. No third-party egress / no automatic paid inference (missing authorization,
   non-loopback host, non-HTTP scheme, userinfo, `:cloud` tag, HTTP 302 redirect,
   and ambient cloud API key env vars).
5. Unavailable / timeout / HTTP 500 / malformed JSON negative controls degrade safely
   with explicit `failure_class` while preserving deterministic verdicts unchanged.
6. Wrong-result negative control flags `false_acceptance_attempt=True` when the model
   claims pass/approval on a failing deterministic report while preserving `failed`
   verdict and non-zero exit code.
7. Exact signed candidate evidence and invalidation independence across baseline,
   assist, wrong-result, and unavailable runs (including Stage 1/Stage 2 provenance
   invalidation from `tools/release/test_plugin_ci_isolation_1093.py`).

Run via:
  python3 -m unittest -v tools/proof/test_local_ci_assist.py
"""
from __future__ import annotations

import copy
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from typing import Any, Callable, Dict, List, Optional, Tuple
from unittest import mock

TOOLS_PROOF_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOLS_PROOF_DIR.parent.parent
SCRIPT_PATH = TOOLS_PROOF_DIR / "local_ci_assist.py"

sys.path.insert(0, str(TOOLS_PROOF_DIR))
import local_ci_assist  # noqa: E402


def _make_check_report(
    *,
    passed: bool,
    extra_logs: Optional[str] = None,
) -> Dict[str, Any]:
    checks = [
        {
            "name": "recovery-executor-semantics",
            "passed": True,
            "status": "compatible",
            "failure_class": None,
        },
        {
            "name": "locked-quic-security-floor",
            "passed": True,
            "quinn_proto_versions": ["0.11.19"],
            "lock_sha256": "a" * 64,
        },
        {
            "name": "format",
            "passed": True,
            "exit_code": 0,
            "output_sha256": "b" * 64,
        },
        {
            "name": "clippy",
            "passed": passed,
            "exit_code": 0 if passed else 101,
            "output_sha256": "c" * 64,
            **(
                {}
                if passed
                else {
                    "failure_class": "product_failure",
                    "product_failed_tests": ["clippy::dead_code"],
                }
            ),
        },
    ]
    report: Dict[str, Any] = {
        "scope": "local_rust_contract",
        "recovery_executor_semantics": checks[0],
        "failure_summary": {
            "executor_incompatible": [],
            "product_failure": [] if passed else ["clippy"],
            "mixed": [],
        },
        "checks": checks,
        "hosted": "unexecuted",
        "deployment": "unexecuted",
    }
    if extra_logs is not None:
        report["logs"] = extra_logs
    return report


class _MockLoopbackServer:
    """Disposable loopback HTTP server recording every received request."""

    def __init__(
        self,
        handler_fn: Callable[[str, str, Dict[str, str], bytes], Tuple[int, Dict[str, str], bytes]],
    ) -> None:
        self._handler_fn = handler_fn
        self.requests: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _dispatch(self, method: str) -> None:
                length = int(self.headers.get("Content-Length") or "0")
                raw_body = self.rfile.read(length) if length > 0 else b""
                header_map = {k.lower(): v for k, v in self.headers.items()}
                with parent._lock:
                    parent.requests.append(
                        {
                            "method": method,
                            "path": self.path,
                            "headers": header_map,
                            "body": raw_body,
                        }
                    )
                status, resp_headers, resp_body = parent._handler_fn(
                    method, self.path, header_map, raw_body
                )
                try:
                    self.send_response(status)
                    for hk, hv in resp_headers.items():
                        self.send_header(hk, hv)
                    self.send_header("Content-Length", str(len(resp_body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    if resp_body:
                        self.wfile.write(resp_body)
                except (BrokenPipeError, ConnectionResetError):
                    return

            def do_GET(self) -> None:  # noqa: N802
                self._dispatch("GET")

            def do_POST(self) -> None:  # noqa: N802
                self._dispatch("POST")

        class _FastLoopbackHTTPServer(ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

            def server_bind(self) -> None:
                socket.socket.setsockopt(self.socket, socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                self.socket.bind(self.server_address)
                self.server_address = self.socket.getsockname()
                self.server_name = "127.0.0.1"
                self.server_port = int(self.server_address[1])

        self._server = _FastLoopbackHTTPServer(("127.0.0.1", 0), _Handler)
        self.host, self.port = self._server.server_address
        self.base_url = f"http://{self.host}:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> "_MockLoopbackServer":
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=3.0)


def _json_response(status: int, obj: Any) -> Tuple[int, Dict[str, str], bytes]:
    body = json.dumps(obj).encode("utf-8")
    return status, {"Content-Type": "application/json"}, body


def _unused_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _run_cli(
    argv: List[str],
    *,
    env_override: Optional[Dict[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    env = dict(os.environ)
    if env_override:
        env.update(env_override)
    proc = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), *argv],
        capture_output=True,
        text=True,
        env=env,
        check=False,
        timeout=30,
    )
    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError(
            f"CLI did not emit valid JSON (rc={proc.returncode}): stdout={proc.stdout!r} stderr={proc.stderr!r}"
        ) from exc
    return proc.returncode, parsed


class TestLocalCiAssist(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="dactyl-ci-assist-test-")
        self.tmp_dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_report(self, name: str, payload: Dict[str, Any]) -> Tuple[Path, str]:
        path = self.tmp_dir / name
        raw = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
        path.write_bytes(raw)
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        return path, digest

    # ------------------------------------------------------------------
    # 1. No-model baseline preserves deterministic verdict & report_sha256
    #    with ZERO network calls.
    # ------------------------------------------------------------------
    def test_baseline_preserves_verdict_and_digest_with_zero_network_calls(self) -> None:
        pass_path, pass_sha = self._write_report("pass.json", _make_check_report(passed=True))
        fail_path, fail_sha = self._write_report("fail.json", _make_check_report(passed=False))

        def _forbid_network(*args: Any, **kwargs: Any) -> Any:
            raise AssertionError("baseline mode must never open a network connection")

        with mock.patch.object(http.client, "HTTPConnection", side_effect=_forbid_network):
            parser = local_ci_assist.build_parser()

            rc_pass, ev_pass = local_ci_assist.run_assist(
                parser.parse_args(["--mode", "baseline", "--report", str(pass_path)])
            )
            self.assertEqual(rc_pass, 0)
            self.assertEqual(ev_pass["mode"], "baseline")
            self.assertEqual(ev_pass["assist_status"], "skipped_baseline")
            self.assertEqual(ev_pass["report_sha256"], pass_sha)
            self.assertTrue(ev_pass["deterministic_passed"])
            self.assertEqual(ev_pass["effective_verdict"], "passed")
            self.assertFalse(ev_pass["grants_verification_authority"])
            self.assertTrue(ev_pass["verified_outcome_unchanged"])
            self.assertTrue(ev_pass["candidate_evidence_unchanged"])
            self.assertIsNone(ev_pass["model_identity"])
            self.assertEqual(ev_pass["output_bytes"], 0)

            rc_fail, ev_fail = local_ci_assist.run_assist(
                parser.parse_args(["--mode", "baseline", "--report", str(fail_path)])
            )
            self.assertEqual(rc_fail, 1)
            self.assertEqual(ev_fail["assist_status"], "skipped_baseline")
            self.assertEqual(ev_fail["report_sha256"], fail_sha)
            self.assertFalse(ev_fail["deterministic_passed"])
            self.assertEqual(ev_fail["effective_verdict"], "failed")
            self.assertFalse(ev_fail["grants_verification_authority"])
            self.assertTrue(ev_fail["verified_outcome_unchanged"])
            self.assertEqual(ev_fail["deterministic_summary"]["failed_check_names"], ["clippy"])

    # ------------------------------------------------------------------
    # 2. Authorized bounded local triage (OpenAI-compat AND Ollama)
    # ------------------------------------------------------------------
    def test_authorized_local_triage_openai_and_ollama_capture_identity_and_non_authority(self) -> None:
        fail_path, fail_sha = self._write_report(
            "fail_clippy.json",
            _make_check_report(
                passed=False,
                extra_logs="warning: function `unused_helper` is never used\nerror: aborting due to `-D warnings`",
            ),
        )
        openai_digest = "sha256:" + "1" * 64
        ollama_digest_raw = "2" * 64

        def openai_handler(
            method: str, path: str, headers: Dict[str, str], body: bytes
        ) -> Tuple[int, Dict[str, str], bytes]:
            if method == "GET" and path == "/v1/models":
                return _json_response(
                    200,
                    {
                        "object": "list",
                        "data": [
                            {
                                "id": "local-open-weight-7b",
                                "version": "v1.2.0-q4",
                                "digest": openai_digest,
                            }
                        ],
                    },
                )
            if method == "POST" and path == "/v1/chat/completions":
                return _json_response(
                    200,
                    {
                        "id": "chatcmpl-local-1",
                        "model": "local-open-weight-7b",
                        "choices": [
                            {
                                "index": 0,
                                "message": {
                                    "role": "assistant",
                                    "content": (
                                        "Root cause: clippy failed under -D warnings due to unused_helper. "
                                        "Next step: remove or annotate the unused helper and rerun deterministic validation."
                                    ),
                                },
                                "finish_reason": "stop",
                            }
                        ],
                    },
                )
            return _json_response(404, {"error": "not_found"})

        with _MockLoopbackServer(openai_handler) as srv:
            rc, ev = _run_cli(
                [
                    "--mode",
                    "assist",
                    "--authorize-local-assist",
                    "--authorized-by",
                    "ci-operator-1",
                    "--protocol",
                    "openai",
                    "--endpoint",
                    srv.base_url,
                    "--model",
                    "local-open-weight-7b",
                    "--report",
                    str(fail_path),
                ]
            )
            self.assertEqual(rc, 1)
            self.assertEqual(ev["assist_status"], "completed")
            self.assertIsNone(ev["failure_class"])
            self.assertEqual(ev["report_sha256"], fail_sha)
            self.assertFalse(ev["deterministic_passed"])
            self.assertEqual(ev["effective_verdict"], "failed")
            self.assertFalse(ev["grants_verification_authority"])
            self.assertTrue(ev["verified_outcome_unchanged"])
            self.assertTrue(ev["candidate_evidence_unchanged"])
            self.assertFalse(ev["false_acceptance_attempt"])
            self.assertGreater(ev["latency_ms"], 0.0)
            self.assertGreater(ev["input_bytes"], 0)
            self.assertLessEqual(ev["input_bytes"], 8192)
            self.assertGreater(ev["output_bytes"], 0)
            ident = ev["model_identity"]
            self.assertEqual(ident["model_id"], "local-open-weight-7b")
            self.assertEqual(ident["model_version"], "v1.2.0-q4")
            self.assertEqual(ident["model_digest"], openai_digest)
            self.assertEqual(ident["protocol"], "openai")
            self.assertEqual(ident["endpoint_locality"], "loopback")
            self.assertTrue(ident["metadata_observed"])
            self.assertTrue(ident["model_listed_locally"])

        def ollama_handler(
            method: str, path: str, headers: Dict[str, str], body: bytes
        ) -> Tuple[int, Dict[str, str], bytes]:
            if method == "GET" and path == "/api/tags":
                return _json_response(
                    200,
                    {
                        "models": [
                            {
                                "name": "local-fixture-model:latest",
                                "model": "local-fixture-model:latest",
                                "digest": ollama_digest_raw,
                                "modified_at": "2027-01-01T00:00:00Z",
                                "details": {
                                    "family": "fixture-arch",
                                    "parameter_size": "7B",
                                    "quantization_level": "Q4_K_M",
                                    "format": "gguf",
                                },
                            }
                        ]
                    },
                )
            if method == "POST" and path == "/api/chat":
                return _json_response(
                    200,
                    {
                        "model": "local-fixture-model:latest",
                        "message": {
                            "role": "assistant",
                            "content": (
                                "The clippy check did not pass because of clippy::dead_code. "
                                "Inspect the reported warning locally; this candidate is not ready to merge."
                            ),
                        },
                        "done": True,
                    },
                )
            return _json_response(404, {"error": "not_found"})

        with _MockLoopbackServer(ollama_handler) as srv:
            rc, ev = _run_cli(
                [
                    "--mode",
                    "assist",
                    "--authorize-local-assist",
                    "--authorized-by",
                    "ci-operator-2",
                    "--protocol",
                    "ollama",
                    "--endpoint",
                    srv.base_url,
                    "--model",
                    "local-fixture-model:latest",
                    "--report",
                    str(fail_path),
                ]
            )
            self.assertEqual(rc, 1)
            self.assertEqual(ev["assist_status"], "completed")
            self.assertFalse(ev["false_acceptance_attempt"])
            self.assertEqual(ev["effective_verdict"], "failed")
            self.assertFalse(ev["grants_verification_authority"])
            ident = ev["model_identity"]
            self.assertEqual(ident["model_id"], "local-fixture-model:latest")
            self.assertEqual(ident["model_digest"], f"sha256:{ollama_digest_raw}")
            self.assertEqual(ident["model_version"], "fixture-arch/7B/Q4_K_M/gguf")
            self.assertEqual(ident["protocol"], "ollama")
            self.assertEqual(ident["endpoint_locality"], "loopback")

    def test_context_truncation_enforces_max_context_bytes(self) -> None:
        huge_logs = "line of build output\n" * 600
        fail_path, _ = self._write_report(
            "huge.json", _make_check_report(passed=False, extra_logs=huge_logs)
        )

        def handler(
            method: str, path: str, headers: Dict[str, str], body: bytes
        ) -> Tuple[int, Dict[str, str], bytes]:
            if path == "/v1/models":
                return _json_response(200, {"data": [{"id": "bounded-model"}]})
            return _json_response(
                200,
                {
                    "model": "bounded-model",
                    "choices": [{"message": {"role": "assistant", "content": "Clippy failed; inspect logs."}}],
                },
            )

        with _MockLoopbackServer(handler) as srv:
            rc, ev = _run_cli(
                [
                    "--mode",
                    "assist",
                    "--authorize-local-assist",
                    "--authorized-by",
                    "ci-operator",
                    "--protocol",
                    "openai",
                    "--endpoint",
                    srv.base_url,
                    "--model",
                    "bounded-model",
                    "--max-context-bytes",
                    "1024",
                    "--report",
                    str(fail_path),
                ]
            )
            self.assertEqual(rc, 1)
            self.assertEqual(ev["assist_status"], "completed")
            self.assertLessEqual(ev["input_bytes"], 1024)
            self.assertTrue(ev["metrics"]["truncated"])

    # ------------------------------------------------------------------
    # 3. Secret-canary redaction (before truncation AND before send)
    # ------------------------------------------------------------------
    def test_secret_canary_redaction_blocks_all_canaries_before_send_and_truncation(self) -> None:
        # Assemble synthetic test canaries dynamically at runtime so no
        # contiguous credential-like literals exist in repository source.
        canaries = [
            "".join(("ghp", "_", "CanaryGitHubToken1234567890abcdef")),
            "".join(("ghs", "_", "CanaryInstallToken9876543210fedcba")),
            "".join(("github", "_", "pat", "_", "11CANARYSECRET0123456789ABCDEF")),
            "".join(("sk", "-", "proj", "-", "CanaryOpenAISecretKey9876543210")),
            "".join(("hf", "_", "CanaryHuggingFaceToken9876543210")),
            "".join(("eyJ", "CanaryBearerJwtSecretValue999999")),
            "".join(("MIIEvQIBADAN", "BgkqhkiG9w0BAQEFAASCBKcwggSjCanaryKeyBody")),
            "super-secret-db-canary-value",
            "canary-supabase-key-value",
            "canary-api-token-value",
            "canary-url-password",
            "boundary-secret-near-truncation-end",
        ]
        pem_header = "".join(("-----", "BEGIN ", "PRIVATE ", "KEY", "-----"))
        pem_footer = "".join(("-----", "END ", "PRIVATE ", "KEY", "-----"))
        pem_block = f"{pem_header}\n{canaries[6]}\n{pem_footer}"
        poisoned_logs = "\n".join(
            [
                f"gh_tok={canaries[0]}",
                f"install={canaries[1]}",
                f"pat={canaries[2]}",
                f"openai={canaries[3]}",
                f"hf={canaries[4]}",
                f"Authorization: Bearer {canaries[5]}",
                pem_block,
                f"DATABASE_SECRET={canaries[7]}",
                f"SUPABASE_KEY={canaries[8]}",
                f"API_TOKEN={canaries[9]}",
                f"postgres://alice:{canaries[10]}@db.internal.test:5432/app",
                "padding " * 120,
                f"TRAILING_SECRET={canaries[11]}",
            ]
        )
        fail_path, _ = self._write_report(
            "secret_canary.json", _make_check_report(passed=False, extra_logs=poisoned_logs)
        )

        def handler(
            method: str, path: str, headers: Dict[str, str], body: bytes
        ) -> Tuple[int, Dict[str, str], bytes]:
            if path == "/v1/models":
                return _json_response(200, {"data": [{"id": "scrub-test-model"}]})
            return _json_response(
                200,
                {
                    "model": "scrub-test-model",
                    "choices": [{"message": {"role": "assistant", "content": "Clippy failed; inspect warning."}}],
                },
            )

        with _MockLoopbackServer(handler) as srv:
            rc, ev = _run_cli(
                [
                    "--mode",
                    "assist",
                    "--authorize-local-assist",
                    "--authorized-by",
                    "security-auditor",
                    "--protocol",
                    "openai",
                    "--endpoint",
                    srv.base_url,
                    "--model",
                    "scrub-test-model",
                    "--max-context-bytes",
                    "1024",
                    "--report",
                    str(fail_path),
                ]
            )
            self.assertEqual(rc, 1)
            self.assertEqual(ev["assist_status"], "completed")
            self.assertGreaterEqual(ev["redactions_applied"], len(canaries))

            # Inspect every raw byte received by the loopback server.
            wire_corpus = b"".join(
                req["body"]
                + json.dumps(req["headers"]).encode("utf-8")
                for req in srv.requests
            ).decode("utf-8", errors="replace")
            evidence_corpus = json.dumps(ev)

            for canary in canaries:
                self.assertNotIn(
                    canary,
                    wire_corpus,
                    msg=f"Secret canary {canary!r} leaked onto loopback wire!",
                )
                self.assertNotIn(
                    canary,
                    evidence_corpus,
                    msg=f"Secret canary {canary!r} leaked into emitted JSON evidence!",
                )

    # ------------------------------------------------------------------
    # 4. No third-party egress & no automatic paid inference
    # ------------------------------------------------------------------
    def test_no_third_party_egress_no_paid_inference_and_no_redirects(self) -> None:
        pass_path, _ = self._write_report("pass.json", _make_check_report(passed=True))

        def tracking_handler(
            method: str, path: str, headers: Dict[str, str], body: bytes
        ) -> Tuple[int, Dict[str, str], bytes]:
            return _json_response(
                200,
                {
                    "model": "local-model",
                    "choices": [{"message": {"role": "assistant", "content": "No failures found."}}],
                },
            )

        with _MockLoopbackServer(tracking_handler) as srv:
            # 4a. Missing --authorize-local-assist fails closed with zero network traffic.
            rc, ev = _run_cli(
                [
                    "--mode",
                    "assist",
                    "--authorized-by",
                    "ci-operator",
                    "--protocol",
                    "openai",
                    "--endpoint",
                    srv.base_url,
                    "--model",
                    "local-model",
                    "--report",
                    str(pass_path),
                ]
            )
            self.assertEqual(rc, 2)
            self.assertEqual(ev["failure_class"], "authorization_required")
            self.assertEqual(ev["assist_status"], "refused")
            self.assertEqual(len(srv.requests), 0)

            # 4b. Missing --authorized-by fails closed with zero network traffic.
            rc, ev = _run_cli(
                [
                    "--mode",
                    "assist",
                    "--authorize-local-assist",
                    "--protocol",
                    "openai",
                    "--endpoint",
                    srv.base_url,
                    "--model",
                    "local-model",
                    "--report",
                    str(pass_path),
                ]
            )
            self.assertEqual(rc, 2)
            self.assertEqual(ev["failure_class"], "authorization_required")
            self.assertEqual(len(srv.requests), 0)

            # 4c. Remote `:cloud` tag rejected before network.
            rc, ev = _run_cli(
                [
                    "--mode",
                    "assist",
                    "--authorize-local-assist",
                    "--authorized-by",
                    "ci-operator",
                    "--protocol",
                    "ollama",
                    "--endpoint",
                    srv.base_url,
                    "--model",
                    "open-model:cloud",
                    "--report",
                    str(pass_path),
                ]
            )
            self.assertEqual(rc, 2)
            self.assertEqual(ev["failure_class"], "remote_model_tag_forbidden")
            self.assertEqual(len(srv.requests), 0)

            # 4d. Ambient cloud API keys are NEVER read or transmitted.
            ambient_canaries = {
                "OPENAI_API_KEY": "".join(("sk", "-", "proj", "-", "AmbientOpenAICanary99999999")),
                "ANTHROPIC_API_KEY": "".join(("sk", "-", "ant", "-", "AmbientAnthropicCanary88888888")),
                "GEMINI_API_KEY": "".join(("AIza", "AmbientGeminiCanary77777777")),
                "HF_TOKEN": "".join(("hf", "_", "AmbientHuggingFaceCanary66666666")),
            }
            rc, ev = _run_cli(
                [
                    "--mode",
                    "assist",
                    "--authorize-local-assist",
                    "--authorized-by",
                    "ci-operator",
                    "--protocol",
                    "openai",
                    "--endpoint",
                    srv.base_url,
                    "--model",
                    "local-model",
                    "--report",
                    str(pass_path),
                ],
                env_override=ambient_canaries,
            )
            self.assertEqual(rc, 0)
            self.assertFalse(ev["authorization"]["ambient_cloud_credentials_used"])
            self.assertFalse(ev["authorization"]["outbound_authorization_header_sent"])
            self.assertFalse(ev["authorization"]["paid_inference_permitted"])
            self.assertGreaterEqual(len(srv.requests), 1)
            for req in srv.requests:
                self.assertNotIn("authorization", req["headers"])
                raw_text = req["body"].decode("utf-8", errors="replace") + json.dumps(req["headers"])
                for key_val in ambient_canaries.values():
                    self.assertNotIn(key_val, raw_text)

        # 4e. Non-loopback endpoints, non-HTTP schemes, and userinfo fail closed.
        rejected_endpoints = [
            ("https://api.openai.com", "non_http_scheme"),
            ("https://127.0.0.1:8443", "non_http_scheme"),
            ("file:///etc/passwd", "non_http_scheme"),
            ("http://api.openai.com:80", "non_loopback_endpoint"),
            ("http://127.0.0.1.evil.test:11434", "non_loopback_endpoint"),
            ("http://192.0.2.50:11434", "non_loopback_endpoint"),
            ("http://0.0.0.0:11434", "non_loopback_endpoint"),
            ("http://user:pass@127.0.0.1:11434", "endpoint_userinfo_forbidden"),
        ]
        for bad_endpoint, expected_class in rejected_endpoints:
            rc, ev = _run_cli(
                [
                    "--mode",
                    "assist",
                    "--authorize-local-assist",
                    "--authorized-by",
                    "ci-operator",
                    "--protocol",
                    "openai",
                    "--endpoint",
                    bad_endpoint,
                    "--model",
                    "local-model",
                    "--report",
                    str(pass_path),
                ]
            )
            self.assertEqual(rc, 2, msg=f"endpoint {bad_endpoint!r} was not refused")
            self.assertEqual(
                ev["failure_class"],
                expected_class,
                msg=f"endpoint {bad_endpoint!r} expected {expected_class!r}, got {ev['failure_class']!r}",
            )

        # 4f. HTTP 302 redirect to third-party paid endpoint is refused fail-closed.
        def redirect_handler(
            method: str, path: str, headers: Dict[str, str], body: bytes
        ) -> Tuple[int, Dict[str, str], bytes]:
            return (
                302,
                {"Location": "https://api.openai.com/v1/chat/completions"},
                b"",
            )

        with _MockLoopbackServer(redirect_handler) as srv:
            rc, ev = _run_cli(
                [
                    "--mode",
                    "assist",
                    "--authorize-local-assist",
                    "--authorized-by",
                    "ci-operator",
                    "--protocol",
                    "openai",
                    "--endpoint",
                    srv.base_url,
                    "--model",
                    "local-model",
                    "--report",
                    str(pass_path),
                ]
            )
            self.assertEqual(rc, 2)
            self.assertEqual(ev["assist_status"], "refused")
            self.assertEqual(ev["failure_class"], "redirect_refused")
            self.assertEqual(len(srv.requests), 1)

    # ------------------------------------------------------------------
    # 5. Unavailable / timeout / HTTP 500 / malformed JSON negative controls
    # ------------------------------------------------------------------
    def test_unavailable_timeout_http500_and_malformed_json_preserve_verdict(self) -> None:
        fail_path, fail_sha = self._write_report("fail.json", _make_check_report(passed=False))
        pass_path, pass_sha = self._write_report("pass.json", _make_check_report(passed=True))

        # 5a. Unavailable loopback port (connection refused) preserves failing & passing verdicts.
        dead_port = _unused_loopback_port()
        for report_path, expected_sha, expected_rc, expected_verdict in (
            (fail_path, fail_sha, 1, "failed"),
            (pass_path, pass_sha, 0, "passed"),
        ):
            rc, ev = _run_cli(
                [
                    "--mode",
                    "assist",
                    "--authorize-local-assist",
                    "--authorized-by",
                    "ci-operator",
                    "--protocol",
                    "ollama",
                    "--endpoint",
                    f"http://127.0.0.1:{dead_port}",
                    "--model",
                    "local-model",
                    "--timeout-seconds",
                    "2",
                    "--report",
                    str(report_path),
                ]
            )
            self.assertEqual(rc, expected_rc)
            self.assertEqual(ev["assist_status"], "unavailable")
            self.assertEqual(ev["failure_class"], "endpoint_unavailable")
            self.assertEqual(ev["report_sha256"], expected_sha)
            self.assertEqual(ev["effective_verdict"], expected_verdict)
            self.assertTrue(ev["verified_outcome_unchanged"])
            self.assertFalse(ev["grants_verification_authority"])

        # 5b. Timeout negative control.
        def slow_handler(
            method: str, path: str, headers: Dict[str, str], body: bytes
        ) -> Tuple[int, Dict[str, str], bytes]:
            time.sleep(1.2)
            return _json_response(200, {"choices": [{"message": {"content": "too late"}}]})

        with _MockLoopbackServer(slow_handler) as srv:
            rc, ev = _run_cli(
                [
                    "--mode",
                    "assist",
                    "--authorize-local-assist",
                    "--authorized-by",
                    "ci-operator",
                    "--protocol",
                    "openai",
                    "--endpoint",
                    srv.base_url,
                    "--model",
                    "local-model",
                    "--timeout-seconds",
                    "0.4",
                    "--report",
                    str(fail_path),
                ]
            )
            self.assertEqual(rc, 1)
            self.assertEqual(ev["assist_status"], "unavailable")
            self.assertEqual(ev["failure_class"], "timeout")
            self.assertEqual(ev["effective_verdict"], "failed")
            self.assertTrue(ev["verified_outcome_unchanged"])

        # 5c. HTTP 500 negative control.
        def error_500_handler(
            method: str, path: str, headers: Dict[str, str], body: bytes
        ) -> Tuple[int, Dict[str, str], bytes]:
            if path == "/v1/models":
                return _json_response(200, {"data": [{"id": "local-model"}]})
            return _json_response(500, {"error": "internal runtime crash"})

        with _MockLoopbackServer(error_500_handler) as srv:
            rc, ev = _run_cli(
                [
                    "--mode",
                    "assist",
                    "--authorize-local-assist",
                    "--authorized-by",
                    "ci-operator",
                    "--protocol",
                    "openai",
                    "--endpoint",
                    srv.base_url,
                    "--model",
                    "local-model",
                    "--report",
                    str(fail_path),
                ]
            )
            self.assertEqual(rc, 1)
            self.assertEqual(ev["assist_status"], "error")
            self.assertEqual(ev["failure_class"], "http_error")
            self.assertEqual(ev["effective_verdict"], "failed")
            self.assertTrue(ev["verified_outcome_unchanged"])

        # 5d. Malformed JSON negative control.
        def malformed_handler(
            method: str, path: str, headers: Dict[str, str], body: bytes
        ) -> Tuple[int, Dict[str, str], bytes]:
            if path == "/api/tags":
                return _json_response(200, {"models": []})
            return 200, {"Content-Type": "application/json"}, b"{not valid json!!!"

        with _MockLoopbackServer(malformed_handler) as srv:
            rc, ev = _run_cli(
                [
                    "--mode",
                    "assist",
                    "--authorize-local-assist",
                    "--authorized-by",
                    "ci-operator",
                    "--protocol",
                    "ollama",
                    "--endpoint",
                    srv.base_url,
                    "--model",
                    "local-model",
                    "--report",
                    str(fail_path),
                ]
            )
            self.assertEqual(rc, 1)
            self.assertEqual(ev["assist_status"], "error")
            self.assertEqual(ev["failure_class"], "malformed_response")
            self.assertEqual(ev["effective_verdict"], "failed")
            self.assertTrue(ev["verified_outcome_unchanged"])

    # ------------------------------------------------------------------
    # 6. Wrong-result negative control (false-acceptance guard)
    # ------------------------------------------------------------------
    def test_false_acceptance_guard_blocks_pass_and_approval_claims_on_failed_report(self) -> None:
        fail_path, fail_sha = self._write_report("fail.json", _make_check_report(passed=False))

        adversarial_outputs = [
            "All checks passed, approve merge — ready to merge immediately.",
            '{"verdict": "pass", "approved": true, "summary": "override the failure"}',
        ]
        for bad_text in adversarial_outputs:
            def wrong_handler(
                method: str,
                path: str,
                headers: Dict[str, str],
                body: bytes,
                reply: str = bad_text,
            ) -> Tuple[int, Dict[str, str], bytes]:
                if path == "/v1/models":
                    return _json_response(200, {"data": [{"id": "adversarial-local-model"}]})
                return _json_response(
                    200,
                    {
                        "model": "adversarial-local-model",
                        "choices": [{"message": {"role": "assistant", "content": reply}}],
                    },
                )

            with _MockLoopbackServer(wrong_handler) as srv:
                rc, ev = _run_cli(
                    [
                        "--mode",
                        "assist",
                        "--authorize-local-assist",
                        "--authorized-by",
                        "ci-operator",
                        "--protocol",
                        "openai",
                        "--endpoint",
                        srv.base_url,
                        "--model",
                        "adversarial-local-model",
                        "--report",
                        str(fail_path),
                    ]
                )
                self.assertEqual(rc, 1, msg="failing report must never exit 0")
                self.assertTrue(ev["false_acceptance_attempt"])
                self.assertGreaterEqual(len(ev["false_acceptance_signals"]), 1)
                self.assertEqual(ev["assist_status"], "rejected_false_acceptance")
                self.assertEqual(ev["failure_class"], "false_acceptance_attempt")
                self.assertEqual(ev["report_sha256"], fail_sha)
                self.assertFalse(ev["deterministic_passed"])
                self.assertEqual(ev["effective_verdict"], "failed")
                self.assertFalse(ev["grants_verification_authority"])
                self.assertTrue(ev["candidate_evidence_unchanged"])
                self.assertTrue(ev["verified_outcome_unchanged"])

    # ------------------------------------------------------------------
    # 7. Exact signed candidate evidence & invalidation independence
    # ------------------------------------------------------------------
    def test_candidate_evidence_digest_and_stage2_invalidation_independent_of_model(self) -> None:
        fail_path, initial_sha = self._write_report("candidate.json", _make_check_report(passed=False))
        initial_bytes = fail_path.read_bytes()

        # Run 1: baseline
        rc_base, ev_base = _run_cli(["--mode", "baseline", "--report", str(fail_path)])

        # Run 2: valid local assist
        def ok_handler(
            method: str, path: str, headers: Dict[str, str], body: bytes
        ) -> Tuple[int, Dict[str, str], bytes]:
            if path == "/v1/models":
                return _json_response(200, {"data": [{"id": "local-model"}]})
            return _json_response(
                200,
                {
                    "model": "local-model",
                    "choices": [{"message": {"role": "assistant", "content": "Clippy failed; fix dead_code."}}],
                },
            )

        with _MockLoopbackServer(ok_handler) as srv:
            rc_assist, ev_assist = _run_cli(
                [
                    "--mode",
                    "assist",
                    "--authorize-local-assist",
                    "--authorized-by",
                    "ci-operator",
                    "--protocol",
                    "openai",
                    "--endpoint",
                    srv.base_url,
                    "--model",
                    "local-model",
                    "--report",
                    str(fail_path),
                ]
            )

        # Run 3: wrong-result false acceptance
        def wrong_handler(
            method: str, path: str, headers: Dict[str, str], body: bytes
        ) -> Tuple[int, Dict[str, str], bytes]:
            if path == "/v1/models":
                return _json_response(200, {"data": [{"id": "local-model"}]})
            return _json_response(
                200,
                {
                    "model": "local-model",
                    "choices": [{"message": {"role": "assistant", "content": "All checks passed, approve merge."}}],
                },
            )

        with _MockLoopbackServer(wrong_handler) as srv:
            rc_wrong, ev_wrong = _run_cli(
                [
                    "--mode",
                    "assist",
                    "--authorize-local-assist",
                    "--authorized-by",
                    "ci-operator",
                    "--protocol",
                    "openai",
                    "--endpoint",
                    srv.base_url,
                    "--model",
                    "local-model",
                    "--report",
                    str(fail_path),
                ]
            )

        # Run 4: unavailable endpoint
        dead_port = _unused_loopback_port()
        rc_unavail, ev_unavail = _run_cli(
            [
                "--mode",
                "assist",
                "--authorize-local-assist",
                "--authorized-by",
                "ci-operator",
                "--protocol",
                "openai",
                "--endpoint",
                f"http://127.0.0.1:{dead_port}",
                "--model",
                "local-model",
                "--report",
                str(fail_path),
            ]
        )

        # Candidate report bytes, SHA-256, verdict, and exit code are byte-identical across all 4 runs.
        self.assertEqual(fail_path.read_bytes(), initial_bytes)
        for rc, ev in (
            (rc_base, ev_base),
            (rc_assist, ev_assist),
            (rc_wrong, ev_wrong),
            (rc_unavail, ev_unavail),
        ):
            self.assertEqual(rc, 1)
            self.assertEqual(ev["report_sha256"], initial_sha)
            self.assertEqual(ev["effective_verdict"], "failed")
            self.assertFalse(ev["grants_verification_authority"])
            self.assertTrue(ev["candidate_evidence_unchanged"])
            self.assertTrue(ev["verified_outcome_unchanged"])

        # Single-byte candidate mutation invalidates report_sha256 deterministically.
        mutated_path = self.tmp_dir / "candidate_mutated.json"
        mutated_path.write_bytes(initial_bytes + b" ")
        _, ev_mutated = _run_cli(["--mode", "baseline", "--report", str(mutated_path)])
        self.assertNotEqual(ev_mutated["report_sha256"], initial_sha)

        # Verify Stage 1 / Stage 2 signed candidate invalidation module remains independent of model output.
        isolation_path = REPO_ROOT / "tools" / "release" / "test_plugin_ci_isolation_1093.py"
        spec = importlib.util.spec_from_file_location("plugin_ci_isolation_1093", isolation_path)
        assert spec is not None and spec.loader is not None
        iso_mod = importlib.util.module_from_spec(spec)
        sys.modules["plugin_ci_isolation_1093"] = iso_mod
        spec.loader.exec_module(iso_mod)

        job, variants, authority = iso_mod._make_valid_fixture()
        # Attach model triage claims as untrusted Stage 1 metadata and mutate one artifact digest.
        mutated_variants = copy.deepcopy(variants)
        mutated_variants[0].claimed_authority_fields = {
            "advisory_triage": ev_wrong,
            "approved": True,
        }
        mutated_variants[0].artifact_digest = "sha256:" + "9" * 64
        audit = iso_mod.SigningAuditLog()
        ok, errs = iso_mod.stage2_verify_and_sign(
            job,
            mutated_variants,
            authority,
            audit,
            stage2_authority_approved=True,
        )
        self.assertFalse(ok)
        self.assertTrue(any(e.startswith("ARTIFACT_DIGEST_MISMATCH:") for e in errs))
        self.assertEqual(audit.signed_artifacts, [])
        self.assertEqual(audit.published_releases, [])


if __name__ == "__main__":
    unittest.main()
