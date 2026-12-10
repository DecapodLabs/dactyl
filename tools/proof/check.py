"""Reviewed local Rust proof, run only by decapod validate.

No hosted service, package publication, or infrastructure deployment is performed.
Dependency preparation is separate; every proof command runs offline.
"""
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import tempfile
import tomllib

from registry_consumer import registry_control_consumer

ROOT = Path.cwd()
STABLE = Path(os.environ["DACTYL_STABLE_TOOLS"])
MSRV = Path(os.environ["DACTYL_MSRV_TOOLS"])
checks = []


def _is_unsupported_xattr(name, directory):
    return (
        name.startswith("security.")
        or name.startswith("trusted.")
        or (name.startswith("system.") and not (directory and name == "system.posix_acl_access"))
    )


def _list_unsupported_xattrs(path, directory):
    try:
        names = os.listxattr(path, follow_symlinks=False)
    except OSError as exc:
        if exc.errno in (errno.EOPNOTSUPP, errno.ENOTSUP):
            return []
        if exc.errno == errno.ERANGE:
            return ["<xattr-list-exceeds-buffer>"]
        return [f"<listxattr-error:{exc.errno}>"]
    return sorted({name for name in names if _is_unsupported_xattr(name, directory)})


def _probe_rename_noreplace(probe_dir):
    at_fdcwd = -100
    rename_noreplace = 1
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        renameat2 = libc.renameat2
        renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        renameat2.restype = ctypes.c_int
    except AttributeError:
        return False
    src = os.fsencode(str(probe_dir / "rename-src"))
    dst = os.fsencode(str(probe_dir / "rename-dst"))
    clash = os.fsencode(str(probe_dir / "rename-clash"))
    try:
        (probe_dir / "rename-src").write_bytes(b"a")
        (probe_dir / "rename-clash").write_bytes(b"b")
    except OSError:
        return False
    ctypes.set_errno(0)
    if renameat2(at_fdcwd, src, at_fdcwd, dst, rename_noreplace) != 0:
        return False
    ctypes.set_errno(0)
    if renameat2(at_fdcwd, clash, at_fdcwd, dst, rename_noreplace) == 0:
        return False
    return ctypes.get_errno() == errno.EEXIST


def _build_posix_acl_xattr(uid):
    entries = [(1, 6, 0xFFFFFFFF), (2, 4, uid), (4, 4, 0xFFFFFFFF), (16, 4, 0xFFFFFFFF), (32, 0, 0xFFFFFFFF)]
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", tag, perms, aid) for tag, perms, aid in entries)


def probe_recovery_executor_semantics():
    with tempfile.TemporaryDirectory(prefix="dactyl-recovery-probe-") as tmp:
        probe_dir = Path(tmp) / "dir"
        probe_dir.mkdir()
        probe_file = probe_dir / "probe.db"
        probe_file.write_bytes(b"")

        dir_xattrs = _list_unsupported_xattrs(probe_dir, True)
        file_xattrs = _list_unsupported_xattrs(probe_file, False)
        plain_directory_metadata = len(dir_xattrs) == 0
        plain_file_metadata = len(file_xattrs) == 0

        try:
            os.chmod(probe_dir, 0o2770)
            directory_setgid = stat.S_IMODE(os.lstat(probe_dir).st_mode) == 0o2770
        except OSError:
            directory_setgid = False

        regular_file_modes = True
        for target_mode in (0o600, 0o640, 0o660):
            try:
                os.chmod(probe_file, target_mode)
                if stat.S_IMODE(os.lstat(probe_file).st_mode) != target_mode:
                    regular_file_modes = False
                    break
            except OSError:
                regular_file_modes = False
                break

        try:
            fd = os.open(probe_file, os.O_RDWR)
            try:
                st = os.fstat(fd)
                os.fchown(fd, st.st_uid, st.st_gid)
                after = os.fstat(fd)
                file_ownership = (after.st_uid, after.st_gid) == (st.st_uid, st.st_gid)
            finally:
                os.close(fd)
        except OSError:
            file_ownership = False

        rename_noreplace = _probe_rename_noreplace(probe_dir)

        try:
            os.setxattr(probe_file, "user.dactyl-probe", b"ok")
            user_xattr = os.getxattr(probe_file, "user.dactyl-probe") == b"ok"
        except OSError:
            user_xattr = False

        uid = os.lstat(probe_file).st_uid
        acl = _build_posix_acl_xattr(uid)
        acl_file = probe_dir / "acl.db"
        acl_file.write_bytes(b"")
        try:
            os.setxattr(acl_file, "system.posix_acl_access", acl)
            posix_acl_access = True
        except OSError:
            posix_acl_access = False

        acl_dir = probe_dir / "acl-dir"
        acl_dir.mkdir()
        try:
            os.setxattr(acl_dir, "system.posix_acl_default", acl)
            posix_acl_default = True
        except OSError:
            posix_acl_default = False

    reasons = []
    all_xattrs = dir_xattrs + file_xattrs
    if any(name.startswith("security.") for name in all_xattrs):
        reasons.append("executor_kernel_security_label")
    if any(not name.startswith("security.") for name in all_xattrs):
        reasons.append("executor_unsupported_extended_metadata")
    if not directory_setgid:
        reasons.append("executor_setgid_unsupported")
    if not regular_file_modes:
        reasons.append("executor_regular_file_modes_unsupported")
    if not file_ownership:
        reasons.append("executor_ownership_unsupported")
    if not rename_noreplace:
        reasons.append("executor_rename_noreplace_unsupported")
    if not user_xattr:
        reasons.append("executor_user_xattr_unsupported")
    if not posix_acl_access:
        reasons.append("executor_posix_acl_access_unsupported")
    if not posix_acl_default:
        reasons.append("executor_posix_acl_default_unsupported")

    compatible = len(reasons) == 0
    return dict(
        name="recovery-executor-semantics",
        passed=compatible,
        status="compatible" if compatible else "executor_incompatible",
        failure_class=None if compatible else "executor_incompatible",
        incompatibility_reasons=reasons,
        temp_dir=tempfile.gettempdir(),
        directory_unsupported_xattrs=dir_xattrs,
        file_unsupported_xattrs=file_xattrs,
        exercised_semantics=dict(
            plain_directory_metadata=plain_directory_metadata,
            plain_file_metadata=plain_file_metadata,
            directory_setgid=directory_setgid,
            regular_file_modes=regular_file_modes,
            file_ownership=file_ownership,
            rename_noreplace=rename_noreplace,
            user_xattr=user_xattr,
            posix_acl_access=posix_acl_access,
            posix_acl_default=posix_acl_default,
        ),
    )


def classify_check_failure(stdout, recovery_probe):
    section_re = re.compile(r"^---- (\S+) stdout ----$", re.MULTILINE)
    matches = list(section_re.finditer(stdout))
    if not matches:
        return "product_failure", [], []
    executor_tests = []
    product_tests = []
    for index, match in enumerate(matches):
        test_name = match.group(1)
        start = match.end()
        end = matches[index + 1].start() if index + 1 < len(matches) else len(stdout)
        body = stdout[start:end]
        if "EXECUTOR_INCOMPATIBLE[" in body and recovery_probe["status"] == "executor_incompatible":
            executor_tests.append(test_name)
        else:
            product_tests.append(test_name)
    if executor_tests and not product_tests:
        return "executor_incompatible", executor_tests, product_tests
    if executor_tests and product_tests:
        return "mixed_executor_and_product_failure", executor_tests, product_tests
    return "product_failure", executor_tests, product_tests


def check_quic_lock(name, path):
    packages = tomllib.loads(path.read_text()).get("package", [])
    versions = [package["version"] for package in packages
                if package["name"] == "quinn-proto"]
    def patched(version):
        parts = version.split(".")
        return len(parts) == 3 and all(part.isdecimal() for part in parts) and \
            tuple(map(int, parts)) >= (0, 11, 19)
    record = dict(name=name, passed=bool(packages) and all(map(patched, versions)),
                  quinn_proto_versions=versions,
                  lock_sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    if not record["passed"]:
        record["failure_class"] = "product_failure"
    checks.append(record)
    print(json.dumps(record), flush=True)


def rust_environment(tools):
    env = dict(os.environ, RUSTC=str(tools / "rustc"), RUSTDOC=str(tools / "rustdoc"),
               RUSTUP_TOOLCHAIN=tools.parent.name, CARGO_NET_OFFLINE="true")
    env["PATH"] = str(tools) + ":" + os.environ["DACTYL_PROOF_TOOLS"]
    for key in ("DACTYL_SUPABASE_FIXTURE", "DACTYL_SUPABASE_HOSTED_PROOF", "DACTYL_NATIVE_FIXTURE"):
        env.pop(key, None)
    return env


recovery_probe = probe_recovery_executor_semantics()
checks.append(recovery_probe)
print(json.dumps(recovery_probe), flush=True)


def run(name, args, tools=STABLE, expected_missing=False):
    env = rust_environment(tools)
    result = subprocess.run([str(tools / "cargo"), *args], env=env, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=900)
    passed = result.returncode == 0
    if expected_missing:
        passed = result.returncode != 0 and "unavailable is not a pass" in result.stdout
    record = dict(name=name, passed=passed, exit_code=result.returncode,
                  output_sha256=hashlib.sha256(result.stdout.encode()).hexdigest())
    if not passed:
        failure_class, executor_tests, product_tests = classify_check_failure(
            result.stdout, recovery_probe
        )
        record["failure_class"] = failure_class
        if executor_tests:
            record["executor_incompatible_tests"] = executor_tests
        if product_tests:
            record["product_failed_tests"] = product_tests
    checks.append(record)
    print(json.dumps(record), flush=True)
    if not passed:
        print(result.stdout[-18000:], flush=True)


check_quic_lock("locked-quic-security-floor", ROOT / "Cargo.lock")
run("format", ["fmt", "--all", "--", "--check"])
run("all-features", ["test", "--locked", "--all-features"])
for feature in ["", "sqlite", "neon", "supabase", "sqlite,neon", "sqlite,supabase", "neon,supabase"]:
    run("features-" + (feature or "none"), ["test", "--locked", "--no-default-features"] +
        (["--features", feature] if feature else []))
run("clippy", ["clippy", "--locked", "--all-targets", "--all-features", "--", "-D", "warnings"])
run("missing-real-fixture", ["test", "--locked", "--features", "supabase", "--test", "supabase_service",
                            "local_postgres_service_contract", "--", "--ignored", "--exact"], expected_missing=True)
run("msrv", ["test", "--locked", "--all-features"], tools=MSRV)
run("missing-native-fixture", ["test", "--locked", "--features", "supabase", "--test", "native_service",
                              "local_native_read_only_contract", "--", "--ignored", "--exact"], expected_missing=True)
with tempfile.TemporaryDirectory(prefix="dactyl-consumer-") as directory:
    root = Path(directory)
    (root / "src").mkdir()
    (root / "src/main.rs").write_text('''use dactyl_db::{DactylError, LogicalConnector, OperationKind, ResourceBudget, UserSession};
fn control(c: &LogicalConnector, s: &UserSession) -> Result<serde_json::Value, DactylError> {
    c.control_request("propodus_repository_access_v1", &serde_json::json!({"version":1}),
        Some(&s.access_token), OperationKind::Write, ResourceBudget::v1())
}
fn main() { let _ = dactyl_db::Backend::Cloud; let _ = control; }
''')
    (root / "Cargo.toml").write_text('[package]\nname="clean-consumer"\nversion="0.0.0"\nedition="2021"\nrust-version="1.85"\n'
                                   '[dependencies]\nserde_json="1"\ndactyl-db={path=' + json.dumps(str(ROOT)) +
                                   ',features=["sqlite","neon","supabase"]}\n')
    run("msrv-clean-consumer", ["check", "--manifest-path", str(root / "Cargo.toml")], tools=MSRV)
    check_quic_lock("clean-consumer-quic-security-floor", root / "Cargo.lock")
with registry_control_consumer(MSRV, rust_environment(MSRV)) as (root, identity):
    print(json.dumps(dict(name="registry-control-artifact", **identity)), flush=True)
    run("registry-control-0.17.0", ["test", "--locked", "--manifest-path",
                                str(root / "Cargo.toml"), "--test", "control_rpc"], tools=MSRV)
run("package", ["package", "--locked", "--allow-dirty"])
failure_summary = dict(
    executor_incompatible=[c["name"] for c in checks if not c["passed"] and c.get("failure_class") == "executor_incompatible"],
    product_failure=[c["name"] for c in checks if not c["passed"] and c.get("failure_class") == "product_failure"],
    mixed=[c["name"] for c in checks if not c["passed"] and c.get("failure_class") == "mixed_executor_and_product_failure"],
)
print(json.dumps(dict(
    scope="local_rust_contract",
    recovery_executor_semantics=recovery_probe,
    failure_summary=failure_summary,
    checks=checks,
    hosted="unexecuted",
    deployment="unexecuted",
)), flush=True)
raise SystemExit(0 if all(check["passed"] for check in checks) else 1)
