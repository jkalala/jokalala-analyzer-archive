#!/usr/bin/env python3
"""Run Semgrep, CodeQL, and Jokalala on one corpus target.

Missing tools are recorded and skipped. A non-zero scanner exit still keeps
the SARIF file when the tool wrote one. This script does not adjudicate
findings and does not invent precision or recall.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parent
REPO_ROOT = ROOT.parents[1]


SUITES = {
    ("javascript", "pr"): "codeql/javascript-queries:codeql-suites/javascript-security-extended.qls",
    ("javascript", "deep"): "codeql/javascript-queries:codeql-suites/javascript-security-and-quality.qls",
    ("java", "pr"): "codeql/java-queries:codeql-suites/java-security-extended.qls",
    ("java", "deep"): "codeql/java-queries:codeql-suites/java-security-and-quality.qls",
}


def which(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    # Windows CodeQL ships as codeql.cmd / codeql.bat
    if os.name == "nt" and not name.lower().endswith((".cmd", ".bat", ".exe")):
        for suffix in (".cmd", ".bat", ".exe"):
            found = shutil.which(name + suffix)
            if found:
                return found
    return None


def resolve_codeql() -> str | None:
    env = os.environ.get("CODEQL")
    if env and Path(env).is_file():
        return env
    found = which("codeql")
    if found:
        return found
    for candidate in (
        Path.home() / "codeql-tools" / "codeql" / "codeql.cmd",
        Path.home() / "codeql-tools" / "codeql" / "codeql.exe",
        Path("C:/Users/joaqu/codeql-tools/codeql/codeql.cmd"),
    ):
        if candidate.is_file():
            return str(candidate)
    return None


def default_jokalala() -> str:
    env = os.environ.get("JOKALALA")
    if env:
        return env
    found = which("jokalala")
    if found:
        return found
    for candidate in (
        REPO_ROOT / "cli-rust" / "target" / "release" / "jokalala.exe",
        REPO_ROOT / "cli-rust" / "target" / "release" / "jokalala",
        REPO_ROOT / "cli-rust" / "target" / "debug" / "jokalala.exe",
        REPO_ROOT / "cli-rust" / "target" / "debug" / "jokalala",
    ):
        if candidate.is_file():
            return str(candidate)
    return "jokalala"


def host_summary() -> dict:
    summary: dict = {
        "os": sys.platform,
        "python": sys.version.split()[0],
        "machine": platform.machine(),
        "processor": platform.processor() or None,
        "cpuCount": os.cpu_count(),
        "ramGb": None,
    }
    try:
        if os.name == "nt":
            proc = subprocess.run(
                ["wmic", "ComputerSystem", "get", "TotalPhysicalMemory", "/value"],
                text=True,
                capture_output=True,
                check=False,
            )
            for line in (proc.stdout or "").splitlines():
                if line.startswith("TotalPhysicalMemory="):
                    bytes_ram = int(line.split("=", 1)[1].strip() or "0")
                    if bytes_ram:
                        summary["ramGb"] = round(bytes_ram / (1024**3), 2)
        else:
            page = os.sysconf("SC_PAGE_SIZE")
            pages = os.sysconf("SC_PHYS_PAGES")
            summary["ramGb"] = round((page * pages) / (1024**3), 2)
    except Exception:
        pass
    return summary


def run_timed(name: str, argv: list[str], cwd: Path, out_dir: Path) -> dict:
    # Semgrep opens --output with the process default encoding. On Windows
    # that is cp1252, so a finding that contains an emoji truncates the SARIF.
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    start = time.perf_counter()
    proc = subprocess.run(
        argv,
        cwd=cwd,
        text=True,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )
    elapsed = round(time.perf_counter() - start, 2)
    log = out_dir / f"{name}.log"
    log.write_text(
        "$ "
        + " ".join(argv)
        + "\n\n"
        + (proc.stdout or "")
        + "\n"
        + (proc.stderr or ""),
        encoding="utf-8",
    )
    return {
        "engine": name,
        "seconds": elapsed,
        "exitCode": proc.returncode,
        "argv": argv,
    }


def git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        text=True,
        capture_output=True,
        check=False,
    )
    return proc.stdout.strip()


def ensure_checkout(target: dict, dest: Path) -> Path:
    if not (dest.exists() and (dest / ".git").exists()):
        dest.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["git", "clone", "--branch", target["ref"], "--single-branch", target["url"], str(dest)],
            check=True,
        )
    pin = target.get("commit")
    if not pin:
        return dest
    head = git(dest, "rev-parse", "HEAD")
    if head == pin:
        return dest
    dirty = git(dest, "status", "--porcelain")
    if dirty:
        print(
            f"{dest} is at {head}, not {pin}, and the worktree is dirty. Refusing to move it.",
            file=sys.stderr,
        )
        raise SystemExit(2)
    subprocess.run(["git", "-C", str(dest), "fetch", "origin", pin], check=True)
    subprocess.run(["git", "-C", str(dest), "checkout", "--detach", pin], check=True)
    return dest


def verify_pin(repo: Path, target: dict) -> None:
    pin = target.get("commit")
    if not pin:
        return
    head = git(repo, "rev-parse", "HEAD")
    if head != pin:
        print(
            f"{repo} HEAD is {head}, expected pin {pin}. Refusing to run.",
            file=sys.stderr,
        )
        raise SystemExit(2)


def semgrep_commands(profile: str, out_dir: Path, diff_base: str | None) -> list[list[str]]:
    sarif = out_dir / ("semgrep-pr.sarif" if profile == "pr" else "semgrep-deep.sarif")
    argv = [
        "semgrep",
        "scan",
        "--config",
        "p/default",
        "--metrics=off",
        "--sarif",
        "--output",
        str(sarif),
        ".",
    ]
    if profile == "pr" and diff_base:
        argv[2:2] = ["--baseline-commit", diff_base]
    if profile == "deep":
        if not os.environ.get("SEMGREP_APP_TOKEN"):
            return []
        argv[2:2] = ["--pro"]
    return [argv]


def codeql_commands(
    target: dict,
    profile: str,
    out_dir: Path,
    codeql_bin: str,
    java_mode: str,
) -> list[list[str]]:
    db = out_dir / f"codeql-db-{profile}"
    sarif = out_dir / ("codeql-pr.sarif" if profile == "pr" else "codeql-deep.sarif")
    create = [
        codeql_bin,
        "database",
        "create",
        str(db),
        f"--language={target['language']}",
        "--overwrite",
        "--source-root",
        ".",
    ]
    if target["language"] == "java":
        if java_mode == "none":
            create.extend(["--build-mode", "none"])
        elif java_mode == "command":
            build = target.get("buildCommand")
            if build and os.name == "nt":
                build = build.replace("./mvnw", "mvnw.cmd")
            if build:
                create.extend(["--command", build])
        else:
            raise SystemExit(f"unknown --codeql-java-mode {java_mode}")
    else:
        # JavaScript/TypeScript: no Maven command; leave autodetect (no --build-mode).
        pass
    suite = SUITES[(target["language"], profile)]
    analyze = [
        codeql_bin,
        "database",
        "analyze",
        str(db),
        suite,
        "--format=sarif-latest",
        f"--output={sarif}",
    ]
    return [create, analyze]


def jokalala_commands(
    profile: str,
    binary: str,
    out_dir: Path,
    diff_base: str | None,
    backend: str,
) -> list[list[str]]:
    # Explicit --backend avoids silent offline fallback (R41 P0-01).
    if profile == "pr":
        argv = [
            binary,
            "scan",
            ".",
            "--backend",
            backend,
            "--precision",
            "high",
            "--no-llm",
            "--output",
            "sarif",
            "--output-file",
            str(out_dir / "jokalala-pr.sarif"),
        ]
        if diff_base:
            argv[3:3] = ["--diff-base", diff_base]
        return [argv]
    return [[
        binary,
        "scan",
        ".",
        "--backend",
        backend,
        "--pro",
        "--output",
        "sarif",
        "--output-file",
        str(out_dir / "jokalala-pro.sarif"),
    ]]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument("--repo", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--profiles", default="pr,deep")
    parser.add_argument("--engines", default="semgrep,codeql,jokalala")
    parser.add_argument("--diff-base")
    parser.add_argument("--clone", action="store_true")
    parser.add_argument("--jokalala", default=default_jokalala())
    parser.add_argument(
        "--jokalala-backend",
        default="local",
        choices=("local", "cloud", "offline"),
        help="Pinned Jokalala backend (fail-closed; R41 P0-01)",
    )
    parser.add_argument(
        "--codeql-java-mode",
        default="none",
        choices=("none", "command"),
        help="Java CodeQL database create mode (R41 P0-11). Default none.",
    )
    parser.add_argument(
        "--cache-state",
        default="cold",
        choices=("cold", "warm"),
        help="Recorded in run-meta provenance (operator-declared).",
    )
    args = parser.parse_args()

    corpus = json.loads((ROOT / "corpus.json").read_text(encoding="utf-8"))
    target = next((row for row in corpus["targets"] if row["id"] == args.target), None)
    if target is None:
        print(f"unknown target {args.target}", file=sys.stderr)
        return 2

    if args.repo:
        repo = args.repo.resolve()
    elif args.clone:
        repo = ensure_checkout(target, ROOT / "checkouts" / target["id"])
    else:
        print("pass --repo PATH or --clone", file=sys.stderr)
        return 2
    if not repo.is_dir():
        print(f"repo not found: {repo}", file=sys.stderr)
        return 2
    verify_pin(repo, target)

    out_dir = (args.out or (ROOT / "results" / target["id"])).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    profiles = [p.strip() for p in args.profiles.split(",") if p.strip()]
    engines = {e.strip() for e in args.engines.split(",") if e.strip()}
    rows = []
    notes = []

    # Only look up the engines this invocation will run. shutil.which on a
    # long Windows PATH can stall before any scanner starts.
    codeql_bin = resolve_codeql() if "codeql" in engines else None
    semgrep_bin = which("semgrep") if "semgrep" in engines else None
    jokalala_bin = args.jokalala
    if not Path(jokalala_bin).is_file():
        jokalala_bin = which(jokalala_bin) if "jokalala" in engines else None
    tools = {
        "semgrep": semgrep_bin,
        "codeql": codeql_bin,
        "jokalala": jokalala_bin if jokalala_bin and Path(jokalala_bin).is_file() else None,
    }

    for profile in profiles:
        if "semgrep" in engines:
            if not tools["semgrep"]:
                notes.append(f"semgrep {profile}: not on PATH")
            else:
                commands = semgrep_commands(profile, out_dir, args.diff_base)
                if not commands:
                    notes.append("semgrep deep: skipped, SEMGREP_APP_TOKEN is unset")
                for argv in commands:
                    name = "semgrep-pr" if profile == "pr" else "semgrep-deep"
                    rows.append(run_timed(name, argv, repo, out_dir))
        if "codeql" in engines:
            if not tools["codeql"]:
                notes.append(f"codeql {profile}: not on PATH (set CODEQL or install toolchain)")
            else:
                create, analyze = codeql_commands(
                    target, profile, out_dir, tools["codeql"], args.codeql_java_mode
                )
                created = run_timed(f"codeql-db-{profile}", create, repo, out_dir)
                rows.append(created)
                if created["exitCode"] == 0:
                    name = "codeql-pr" if profile == "pr" else "codeql-deep"
                    rows.append(run_timed(name, analyze, repo, out_dir))
                else:
                    notes.append(
                        f"codeql {profile}: database create exit {created['exitCode']}; analyze skipped"
                    )
        if "jokalala" in engines:
            if not tools["jokalala"]:
                notes.append(f"jokalala {profile}: binary not found")
            else:
                for argv in jokalala_commands(
                    profile, args.jokalala, out_dir, args.diff_base, args.jokalala_backend
                ):
                    name = "jokalala-pr" if profile == "pr" else "jokalala-pro"
                    rows.append(run_timed(name, argv, repo, out_dir))

    with (out_dir / "timings.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["engine", "seconds", "exitCode"])
        writer.writeheader()
        for row in rows:
            writer.writerow(
                {"engine": row["engine"], "seconds": row["seconds"], "exitCode": row["exitCode"]}
            )

    harness_commit = git(REPO_ROOT, "rev-parse", "HEAD")
    harness_dirty = bool(git(REPO_ROOT, "status", "--porcelain"))
    binary_sha = None
    jokalala_path = Path(args.jokalala)
    if jokalala_path.is_file():
        binary_sha = hashlib.sha256(jokalala_path.read_bytes()).hexdigest()

    meta = {
        "target": target["id"],
        "role": target["role"],
        "language": target["language"],
        "commit": git(repo, "rev-parse", "HEAD"),
        "diffBase": args.diff_base,
        "notes": notes,
        "runs": rows,
        "provenance": {
            "schemaVersion": "jokalala-provenance-1",
            "harnessCommit": harness_commit or None,
            "harnessDirty": harness_dirty,
            "corpusCommit": git(repo, "rev-parse", "HEAD") or None,
            "jokalalaBinary": str(args.jokalala),
            "jokalalaBinarySha256": binary_sha,
            "jokalalaBackend": args.jokalala_backend,
            "backendFallback": False,
            "codeqlBinary": tools["codeql"],
            "codeqlJavaMode": args.codeql_java_mode,
            "cacheState": args.cache_state,
            "host": host_summary(),
        },
    }
    (out_dir / "run-meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"out": str(out_dir), "runs": len(rows), "notes": notes}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
