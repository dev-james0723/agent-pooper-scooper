#!/usr/bin/env python3
"""Canonical offline Local CI runner for Agent Pooper Scooper.

Executes the full repository verification pipeline locally without relying on
hosted GitHub Actions:
  1. Publication safety gate (`tools/publication_gate.py`)
  2. Full Python unit & safety suite (`unittest discover`)
  3. Optional macOS Case-sensitive APFS volume verification for case-sensitive planner invariants
  4. Bytecode compilation check (`compileall`)
  5. Offline sdist -> wheel build + isolated venv install + `pip check`
  6. Installed CLI & preview smoke tests + `accept_autopilot.py`
  7. macOS Swift `APSMenuBar` test suite (on Darwin when `swift` is available)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time


def _run_step(name: str, cmd: list[str], *, cwd: Path, env: dict[str, str] | None = None, timeout: int = 900) -> dict:
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed = round(time.monotonic() - t0, 3)
        sys.stderr.write(f"[LOCAL-CI TIMEOUT] {name} (limit={timeout}s, elapsed={elapsed}s)\n")
        for output in (exc.stdout, exc.stderr):
            if output:
                if isinstance(output, bytes):
                    output = output.decode("utf-8", errors="replace")
                sys.stderr.write(output[-4000:] + "\n")
        raise RuntimeError(f"step_timed_out:{name}:limit_{timeout}") from exc
    elapsed = round(time.monotonic() - t0, 3)
    if proc.returncode != 0:
        sys.stderr.write(f"[LOCAL-CI FAIL] {name} (exit={proc.returncode}, {elapsed}s)\n")
        if proc.stdout:
            sys.stderr.write(proc.stdout[-4000:] + "\n")
        if proc.stderr:
            # Preserve complete summaries for several concurrent failures.
            sys.stderr.write(proc.stderr[-20000:] + "\n")
        raise RuntimeError(f"step_failed:{name}:exit_{proc.returncode}")
    return {
        "name": name,
        "exit_code": 0,
        "seconds": elapsed,
        "timeout_seconds": timeout,
        "stdout_tail": (proc.stdout or "")[-600:].strip(),
        "stderr_tail": (proc.stderr or "")[-600:].strip(),
    }


def _find_wheel_builder_python(preferred: str) -> str:
    candidates = [preferred, "/usr/bin/python3", shutil.which("python3") or ""]
    for cand in candidates:
        if not cand or not os.path.isfile(cand) or not os.access(cand, os.X_OK):
            continue
        probe = subprocess.run(
            [cand, "-I", "-c", "import setuptools.build_meta, wheel"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
        if probe.returncode == 0:
            return cand
    raise RuntimeError("no_local_python_with_setuptools_and_wheel")


def _run_case_sensitive_apfs_planner_tests(repo: Path, python_exe: str, work_dir: Path) -> dict:
    if sys.platform != "darwin" or not shutil.which("hdiutil"):
        return {"name": "case_sensitive_apfs_planner_tests", "skipped": True, "reason": "non_darwin_or_no_hdiutil"}
    dmg = work_dir / "cs-apfs-test.sparseimage"
    mnt = work_dir / "cs-mnt"
    mnt.mkdir(mode=0o700, exist_ok=True)
    t0 = time.monotonic()
    subprocess.run(
        [
            "hdiutil",
            "create",
            "-size",
            "64m",
            "-fs",
            "Case-sensitive APFS",
            "-volname",
            "APSLocalCICaseSensitive",
            "-type",
            "SPARSE",
            str(dmg),
        ],
        check=True,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
    )
    attached_dev = None
    inner_exc = False
    try:
        att = subprocess.run(
            ["hdiutil", "attach", "-nobrowse", "-mountpoint", str(mnt), "-plist", str(dmg)],
            check=True,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=60,
        )
        plist_data = plistlib.loads(att.stdout)
        for ent in plist_data.get("system-entities", []):
            if ent.get("mount-point") == str(mnt):
                attached_dev = ent.get("dev-entry") or attached_dev
            elif attached_dev is None and str(ent.get("dev-entry", "")).startswith("/dev/disk"):
                attached_dev = ent["dev-entry"]
        cs_tmp = mnt / "tmp"
        cs_tmp.mkdir(mode=0o700, exist_ok=True)
        env = dict(os.environ, PYTHONPATH=f"{repo / 'src'}{os.pathsep}{repo / 'tests'}", TMPDIR=str(cs_tmp))
        res = _run_step(
            "case_sensitive_apfs_planner_tests",
            [
                python_exe,
                "-B",
                "-m",
                "unittest",
                "test_planner.PlannerTests.test_distinct_case_sensitive_home_is_not_broad_root",
                "test_planner.PlannerTests.test_distinct_case_sensitive_names_are_not_conflated",
                "-v",
            ],
            cwd=repo,
            env=env,
            timeout=120,
        )
        if "skipped" in res["stderr_tail"].lower():
            raise RuntimeError("case_sensitive_apfs_tests_unexpectedly_skipped")
        res["seconds"] = round(time.monotonic() - t0, 3)
        return res
    except BaseException:
        inner_exc = True
        raise
    finally:
        detach_targets = [t for t in (attached_dev, str(mnt)) if t]
        for target in detach_targets:
            det = subprocess.run(
                ["hdiutil", "detach", target, "-force"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=30,
                check=False,
            )
            if det.returncode == 0 and not os.path.ismount(mnt):
                break
        if os.path.ismount(mnt) and not inner_exc:
            raise RuntimeError(f"case_sensitive_apfs_detach_failed:{mnt}")


def _safe_extract_tar(archive: Path, dest: Path) -> Path:
    dest_resolved = dest.resolve()
    dest_resolved.mkdir(parents=True, mode=0o700, exist_ok=True)
    with tarfile.open(archive, "r:gz") as tf:
        members = tf.getmembers()
        for member in members:
            if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                raise RuntimeError(f"unsafe_sdist_member_type:{member.name}")
            if not member.name or member.name.startswith("/") or ".." in Path(member.name).parts:
                raise RuntimeError(f"unsafe_sdist_member_path:{member.name}")
            target = (dest_resolved / member.name).resolve()
            try:
                target.relative_to(dest_resolved)
            except ValueError:
                raise RuntimeError(f"unsafe_sdist_escape:{member.name}") from None
        for member in members:
            if member.isdir():
                (dest_resolved / member.name).mkdir(parents=True, exist_ok=True)
            elif member.isreg():
                out_path = dest_resolved / member.name
                out_path.parent.mkdir(parents=True, exist_ok=True)
                src_stream = tf.extractfile(member)
                if src_stream is None:
                    raise RuntimeError(f"unreadable_sdist_member:{member.name}")
                with src_stream:
                    out_path.write_bytes(src_stream.read())
    roots = [p for p in dest_resolved.iterdir() if p.is_dir()]
    if len(roots) != 1:
        raise RuntimeError("expected_single_sdist_root")
    return roots[0]


def build_sdist_and_wheel_offline(
    src_copy: Path,
    dist_dir: Path,
    builder_py: str,
    work_dir: Path,
) -> tuple[Path, Path, list[dict]]:
    pack_steps: list[dict] = []
    # Run sdist and wheel in separate subprocesses because older setuptools (e.g. 58.x)
    # mutates sys.argv[1] in-place inside setuptools.build_meta.
    pack_steps.append(
        _run_step(
            "build_sdist_offline",
            [
                builder_py,
                "-I",
                "-B",
                "-c",
                "import setuptools.build_meta as bm, sys; print(bm.build_sdist(sys.argv[1]))",
                str(dist_dir),
            ],
            cwd=src_copy,
            timeout=120,
        )
    )
    sdists = sorted(dist_dir.glob("*.tar.gz"))
    if len(sdists) != 1:
        raise RuntimeError("expected_single_built_sdist")
    built_sdist = sdists[0]
    sdist_src = _safe_extract_tar(built_sdist, work_dir / "sdist-unpack")
    pack_steps.append(
        _run_step(
            "build_wheel_from_sdist_offline",
            [
                builder_py,
                "-I",
                "-B",
                "-c",
                "import setuptools.build_meta as bm, sys; print(bm.build_wheel(sys.argv[1]))",
                str(dist_dir),
            ],
            cwd=sdist_src,
            timeout=120,
        )
    )
    wheels = sorted(dist_dir.glob("*.whl"))
    if len(wheels) != 1:
        raise RuntimeError("expected_single_built_wheel")
    return built_sdist, wheels[0], pack_steps


def run_local_ci(
    repo: Path,
    *,
    python_exe: str | None = None,
    include_case_sensitive_apfs: bool = True,
    wheel_out: Path | None = None,
    receipt_out: Path | None = None,
    unit_timeout_seconds: int = 900,
) -> dict:
    if type(unit_timeout_seconds) is not int or not 900 <= unit_timeout_seconds <= 3600:
        raise ValueError("unit_timeout_seconds_must_be_between_900_and_3600")
    repo = repo.resolve()
    py = os.path.abspath(python_exe or sys.executable)
    head_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(repo), text=True).strip()
    dirty = subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=all"], cwd=str(repo), text=True).strip()
    if dirty:
        raise RuntimeError("dirty_worktree_refused_for_local_ci")

    started = time.monotonic()
    steps: list[dict] = []
    base_env = dict(os.environ, PYTHONPATH=str(repo / "src"), PYTHONDONTWRITEBYTECODE="1")

    steps.append(
        _run_step(
            "publication_gate",
            [py, "-B", "tools/publication_gate.py", "--repo", "."],
            cwd=repo,
            env=base_env,
            timeout=120,
        )
    )
    steps.append(
        _run_step(
            "python_unit_and_safety_tests",
            [py, "-B", "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py"],
            cwd=repo,
            env=base_env,
            timeout=unit_timeout_seconds,
        )
    )
    steps.append(
        _run_step(
            "python_compileall",
            [py, "-B", "-m", "compileall", "-q", "src", "tools", "tests"],
            cwd=repo,
            env=base_env,
            timeout=120,
        )
    )

    tmp_root = Path(tempfile.mkdtemp(prefix="aps-local-ci-")).resolve()
    try:
        if include_case_sensitive_apfs:
            steps.append(_run_case_sensitive_apfs_planner_tests(repo, py, tmp_root))

        builder_py = _find_wheel_builder_python(py)
        dist_dir = tmp_root / "dist"
        dist_dir.mkdir(mode=0o700, exist_ok=True)
        src_copy = tmp_root / "src-tree"
        shutil.copytree(
            repo,
            src_copy,
            ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc", ".build"),
        )
        _built_sdist, built_wheel, pack_steps = build_sdist_and_wheel_offline(
            src_copy, dist_dir, builder_py, tmp_root
        )
        steps.extend(pack_steps)
        wheel_sha256 = hashlib.sha256(built_wheel.read_bytes()).hexdigest()

        rt_dir = tmp_root / "aps-runtime"
        steps.append(_run_step("create_isolated_venv", [py, "-I", "-m", "venv", str(rt_dir)], cwd=tmp_root, timeout=120))
        rt_py = rt_dir / "bin" / "python"
        rt_aps = rt_dir / "bin" / "aps"
        steps.append(
            _run_step(
                "install_wheel_offline",
                [
                    str(rt_py),
                    "-I",
                    "-m",
                    "pip",
                    "--isolated",
                    "install",
                    "--no-index",
                    "--no-deps",
                    "--no-cache-dir",
                    "--disable-pip-version-check",
                    str(built_wheel),
                ],
                cwd=tmp_root,
                timeout=120,
            )
        )
        steps.append(
            _run_step(
                "pip_check",
                [str(rt_py), "-I", "-m", "pip", "--isolated", "check", "--disable-pip-version-check"],
                cwd=tmp_root,
                timeout=60,
            )
        )
        steps.append(
            _run_step(
                "installed_cli_smoke",
                [str(rt_py), "-B", str(repo / "tests" / "installed_cli_smoke.py"), str(rt_aps)],
                cwd=tmp_root,
                timeout=180,
            )
        )
        steps.append(
            _run_step(
                "installed_preview_smoke",
                [str(rt_py), "-B", str(repo / "tests" / "installed_preview_smoke.py"), str(rt_aps)],
                cwd=tmp_root,
                timeout=180,
            )
        )
        fixtures_dir = (tmp_root / "autopilot-fixtures").resolve()
        fixtures_dir.mkdir(mode=0o700, exist_ok=True)
        steps.append(
            _run_step(
                "accept_autopilot",
                [
                    str(rt_py),
                    "-B",
                    str(repo / "tools" / "accept_autopilot.py"),
                    "--aps",
                    str(rt_aps),
                    "--fixture-parent",
                    str(fixtures_dir),
                ],
                cwd=tmp_root,
                timeout=180,
            )
        )

        if wheel_out is not None:
            wheel_out = wheel_out.resolve()
            wheel_out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(built_wheel, wheel_out)
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    if sys.platform == "darwin" and shutil.which("swift"):
        steps.append(
            _run_step(
                "swift_menubar_tests",
                ["swift", "test", "-j", "2"],
                cwd=repo / "macos" / "APSMenuBar",
                timeout=300,
            )
        )

    post_dirty = subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=all"], cwd=str(repo), text=True).strip()
    if post_dirty:
        raise RuntimeError("local_ci_polluted_worktree")

    receipt = {
        "schema": "aps.local-ci-receipt.v1",
        "status": "PASS",
        "commit": head_sha,
        "wheel_sha256": wheel_sha256,
        "python": py,
        "platform": sys.platform,
        "unit_timeout_seconds": unit_timeout_seconds,
        "total_seconds": round(time.monotonic() - started, 3),
        "steps": steps,
    }
    if receipt_out is not None:
        receipt_out = receipt_out.resolve()
        receipt_out.parent.mkdir(parents=True, exist_ok=True)
        receipt_out.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    return receipt


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--repo", type=Path, default=Path("."))
    parser.add_argument("--python", help="Explicit Python interpreter to run tests with")
    parser.add_argument("--skip-case-sensitive-apfs", action="store_true")
    parser.add_argument("--wheel-out", type=Path, help="Optional destination path to save built wheel")
    parser.add_argument("--receipt-out", type=Path, help="Optional destination path to save JSON CI receipt")
    parser.add_argument("--unit-timeout-seconds", type=int, default=900,
                        help="Aggregate unit-suite deadline, 900–3600 seconds (default: 900)")
    args = parser.parse_args(argv)
    receipt = run_local_ci(
        args.repo,
        python_exe=args.python,
        include_case_sensitive_apfs=not args.skip_case_sensitive_apfs,
        wheel_out=args.wheel_out,
        receipt_out=args.receipt_out,
        unit_timeout_seconds=args.unit_timeout_seconds,
    )
    print(json.dumps(receipt, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
