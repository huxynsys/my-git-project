#!/usr/bin/env python3
"""Run repository health checks and write a transparent daily report."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import TypedDict
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
PKT = ZoneInfo("Asia/Karachi")
COMMAND_TIMEOUT_SECONDS = 1200
MAX_OUTPUT_CHARS = 4000
FINGERPRINT_PATTERN = re.compile(
    r"<!-- github-365-fingerprint: ([0-9a-f]{64}) -->"
)


class CheckResult(TypedDict):
    name: str
    status: str
    output: str


results: list[CheckResult] = []


def add_result(name: str, status: str, output: str = "") -> None:
    results.append({"name": name, "status": status, "output": output})
    print(f"{name}: {status}")


def redact_sensitive_values(output: str) -> str:
    """Remove common credentials and secret environment values from output."""
    redacted = re.sub(r"https?://[^\s/@:]+:[^\s/@]+@", "https://[REDACTED]@", output)
    redacted = re.sub(r"\bgh[oprsu]_[A-Za-z0-9_]{20,}\b", "[REDACTED]", redacted)
    redacted = re.sub(r"\bAKIA[0-9A-Z]{16}\b", "[REDACTED]", redacted)
    redacted = re.sub(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
        "[REDACTED PRIVATE KEY]",
        redacted,
        flags=re.DOTALL,
    )

    sensitive_markers = ("TOKEN", "SECRET", "PASSWORD", "PASSWD", "API_KEY")
    for key, value in os.environ.items():
        if value and len(value) >= 4 and any(marker in key.upper() for marker in sensitive_markers):
            redacted = redacted.replace(value, "[REDACTED]")

    # Remove terminal color and control sequences from Markdown reports.
    return re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", redacted)


def run_check(name: str, command: list[str], cwd: Path = ROOT) -> str:
    """Run one bounded check and record its real outcome."""
    print(f"Running: {name}")
    environment = os.environ.copy()
    environment.setdefault("CI", "true")

    try:
        completed = subprocess.run(
            command,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
            env=environment,
        )
        status = "PASS" if completed.returncode == 0 else "REVIEW"
        output = ""
        if completed.returncode != 0:
            combined = "\n".join(
                part.strip() for part in (completed.stdout, completed.stderr) if part.strip()
            )
            output = redact_sensitive_values(combined)[-MAX_OUTPUT_CHARS:]
    except subprocess.TimeoutExpired:
        status = "REVIEW"
        output = f"Command timed out after {COMMAND_TIMEOUT_SECONDS} seconds."
    except FileNotFoundError:
        status = "SKIPPED"
        output = f"Required executable not found: {command[0]}"
    except OSError as error:
        status = "REVIEW"
        output = str(error)

    add_result(name, status, output)
    return status


def repository_files() -> list[Path]:
    """Return tracked and non-ignored untracked files for local and CI runs."""
    try:
        completed = subprocess.run(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
            cwd=ROOT,
            capture_output=True,
            check=True,
        )
    except (FileNotFoundError, subprocess.CalledProcessError) as error:
        add_result("Repository discovery", "REVIEW", str(error))
        return []

    return sorted(
        Path(raw.decode("utf-8", errors="surrogateescape"))
        for raw in completed.stdout.split(b"\0")
        if raw
    )


def display_path(path: Path) -> str:
    value = path.as_posix()
    return "." if value in ("", ".") else value


def nearest_npm_root(folder: Path) -> Path | None:
    """Find the closest package-lock.json at or above a package directory."""
    current = folder
    while True:
        if (ROOT / current / "package-lock.json").is_file():
            return current
        if current == Path(".") or current.parent == current:
            return None
        current = current.parent


def check_node_projects(files: list[Path]) -> None:
    package_files = sorted(path for path in files if path.name == "package.json")
    if not package_files:
        add_result("Node.js projects", "SKIPPED", "No package.json files found.")
        return

    packages: list[tuple[Path, Path, dict[str, object]]] = []
    install_roots: set[Path] = set()

    for package in package_files:
        try:
            manifest = json.loads((ROOT / package).read_text(encoding="utf-8"))
            if not isinstance(manifest, dict):
                raise ValueError("The package manifest root must be a JSON object.")
        except (json.JSONDecodeError, OSError, ValueError) as error:
            add_result(f"Package manifest ({display_path(package.parent)})", "REVIEW", str(error))
            continue

        install_root = nearest_npm_root(package.parent)
        if install_root is None:
            other_locks = [
                name
                for name in ("pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb")
                if (ROOT / package.parent / name).exists()
            ]
            detail = (
                f"Unsupported lockfile detected: {', '.join(other_locks)}."
                if other_locks
                else "No package-lock.json found."
            )
            add_result(f"Dependencies ({display_path(package.parent)})", "SKIPPED", detail)
        else:
            install_roots.add(install_root)

        packages.append((package, install_root or Path("__missing_lock__"), manifest))

    install_status: dict[Path, str] = {}
    for install_root in sorted(install_roots):
        label = display_path(install_root)
        status = run_check(f"npm ci ({label})", ["npm", "ci"], ROOT / install_root)
        install_status[install_root] = status
        if status == "PASS":
            run_check(
                f"Dependency audit ({label})",
                ["npm", "audit", "--omit=dev", "--audit-level=high"],
                ROOT / install_root,
            )
            run_check(
                f"Outdated dependencies ({label})",
                ["npm", "outdated", "--omit=dev", "--long"],
                ROOT / install_root,
            )
        else:
            reason = "Dependency checks were not run because npm ci did not pass."
            add_result(f"Dependency audit ({label})", "SKIPPED", reason)
            add_result(f"Outdated dependencies ({label})", "SKIPPED", reason)

    for package, install_root, manifest in packages:
        folder = package.parent
        label = display_path(folder)
        scripts = manifest.get("scripts", {})
        if not isinstance(scripts, dict):
            add_result(f"Package scripts ({label})", "REVIEW", "The scripts field is not an object.")
            continue

        if install_root == Path("__missing_lock__"):
            reason = "Dependencies were not installed because no supported npm lockfile was found."
            add_result(f"Tests ({label})", "SKIPPED", reason)
            add_result(f"Lint ({label})", "SKIPPED", reason)
            add_result(f"Dependency audit ({label})", "SKIPPED", reason)
            add_result(f"Outdated dependencies ({label})", "SKIPPED", reason)
            continue

        if install_status.get(install_root) != "PASS":
            reason = "Dependencies did not install successfully."
            add_result(f"Tests ({label})", "SKIPPED", reason)
            add_result(f"Lint ({label})", "SKIPPED", reason)
            continue

        if "test" in scripts:
            run_check(f"Tests ({label})", ["npm", "test"], ROOT / folder)
        else:
            add_result(f"Tests ({label})", "SKIPPED", "No test script defined.")

        if "lint" in scripts:
            run_check(f"Lint ({label})", ["npm", "run", "lint"], ROOT / folder)
        else:
            add_result(f"Lint ({label})", "SKIPPED", "No lint script defined.")


def load_pyproject(files: list[Path]) -> tuple[Path, dict[str, object]] | None:
    pyprojects = sorted(path for path in files if path.name == "pyproject.toml")
    if not pyprojects:
        return None

    try:
        import tomllib

        path = pyprojects[0]
        return path, tomllib.loads((ROOT / path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        add_result("Python project configuration", "REVIEW", str(error))
        return None


def check_python(files: list[Path]) -> None:
    python_files = sorted(path for path in files if path.suffix == ".py")
    if not python_files:
        add_result("Python syntax", "SKIPPED", "No Python files found.")
    else:
        errors: list[str] = []
        for file in python_files:
            try:
                source = (ROOT / file).read_text(encoding="utf-8")
                compile(source, str(file), "exec")
            except (SyntaxError, UnicodeDecodeError, OSError) as error:
                errors.append(f"{file}: {error}")

        if errors:
            add_result("Python syntax", "REVIEW", "\n".join(errors)[-MAX_OUTPUT_CHARS:])
        else:
            add_result("Python syntax", "PASS", f"Validated {len(python_files)} files.")

    dependency_names = {
        "requirements.txt",
        "requirements-dev.txt",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "Pipfile",
        "Pipfile.lock",
        "poetry.lock",
        "uv.lock",
    }
    manifests = sorted(path for path in files if path.name in dependency_names)
    if manifests:
        add_result(
            "Python dependency manifests",
            "PASS",
            "Detected: " + ", ".join(path.as_posix() for path in manifests),
        )
    else:
        add_result(
            "Python dependency manifests",
            "SKIPPED",
            "No Python dependency manifest found; no dependencies were installed.",
        )

    pyproject = load_pyproject(files)
    tools: dict[str, object] = {}
    if pyproject:
        raw_tools = pyproject[1].get("tool", {})
        if isinstance(raw_tools, dict):
            tools = raw_tools

    has_tests = any(
        path.parts and (path.parts[0] in {"test", "tests"} or path.name.startswith("test_"))
        for path in python_files
    ) or "pytest" in tools

    if has_tests:
        if importlib.util.find_spec("pytest"):
            run_check("Python tests", [sys.executable, "-m", "pytest"], ROOT)
        else:
            add_result("Python tests", "SKIPPED", "pytest is configured but not installed.")
    else:
        add_result("Python tests", "SKIPPED", "No Python tests or pytest configuration found.")

    ruff_configs = {"ruff.toml", ".ruff.toml"}
    has_ruff = "ruff" in tools or any(path.name in ruff_configs for path in files)
    if has_ruff:
        if shutil.which("ruff"):
            run_check("Python lint", ["ruff", "check", "."], ROOT)
        else:
            add_result("Python lint", "SKIPPED", "Ruff is configured but not installed.")
    else:
        add_result("Python lint", "SKIPPED", "No supported Python lint configuration found.")


def check_workflow_yaml(files: list[Path]) -> None:
    workflows = sorted(
        path
        for path in files
        if len(path.parts) >= 3
        and path.parts[:2] == (".github", "workflows")
        and path.suffix in {".yml", ".yaml"}
    )
    if not workflows:
        add_result("GitHub Actions workflows", "SKIPPED", "No workflow YAML files found.")
        return

    if importlib.util.find_spec("yaml"):
        try:
            import yaml

            for path in workflows:
                yaml.safe_load((ROOT / path).read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as error:
            add_result("GitHub Actions workflow syntax", "REVIEW", str(error))
        else:
            add_result(
                "GitHub Actions workflow syntax",
                "PASS",
                f"Parsed {len(workflows)} workflow file(s).",
            )
        return

    if shutil.which("ruby"):
        parser = "require 'yaml'; ARGV.each { |path| Psych.parse_file(path) }"
        run_check(
            "GitHub Actions workflow syntax",
            ["ruby", "-e", parser, *[path.as_posix() for path in workflows]],
            ROOT,
        )
        return

    add_result(
        "GitHub Actions workflow syntax",
        "SKIPPED",
        "No YAML parser is available; Dependabot still monitors action versions.",
    )


def markdown_cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ")


def set_action_outputs(report_path: Path, changed: bool) -> None:
    output_file = os.environ.get("GITHUB_OUTPUT")
    if not output_file:
        return
    with Path(output_file).open("a", encoding="utf-8") as stream:
        stream.write(f"report_path={report_path.relative_to(ROOT).as_posix()}\n")
        stream.write(f"report_changed={'true' if changed else 'false'}\n")


def generate_report() -> tuple[Path, bool]:
    now = datetime.now(PKT)
    date = now.strftime("%Y-%m-%d")
    report_dir = ROOT / "maintenance-reports"
    report_dir.mkdir(exist_ok=True)
    report_file = report_dir / f"{date}.md"

    passed = sum(item["status"] == "PASS" for item in results)
    review = sum(item["status"] == "REVIEW" for item in results)
    skipped = sum(item["status"] == "SKIPPED" for item in results)
    executor = "GitHub Actions" if os.environ.get("GITHUB_ACTIONS") == "true" else "Local execution"

    semantic_lines = [
        f"- Timezone: Asia/Karachi",
        f"- Executor: {executor}",
        "- Attribution: Automated maintenance",
        "",
        "## Results",
        "",
        "| Check | Status |",
        "|---|---|",
    ]
    for item in results:
        semantic_lines.append(
            f"| {markdown_cell(item['name'])} | {item['status']} |"
        )

    semantic_lines += [
        "",
        "## Summary",
        "",
        f"- Passed: {passed}",
        f"- Needs review: {review}",
        f"- Skipped: {skipped}",
        "",
        "## Details",
    ]
    for item in results:
        if item["output"] and item["status"] != "PASS":
            semantic_lines += [
                "",
                f"### {item['name']}",
                "",
                "```text",
                item["output"].replace("```", "'''"),
                "```",
            ]

    semantic_lines += [
        "",
        "---",
        "This report records actual automated maintenance checks.",
        "It does not claim that a human performed these tasks.",
        "",
    ]

    fingerprint = hashlib.sha256("\n".join(semantic_lines).encode("utf-8")).hexdigest()
    if report_file.exists():
        match = FINGERPRINT_PATTERN.search(report_file.read_text(encoding="utf-8"))
        if match and match.group(1) == fingerprint:
            print(f"Report unchanged: {report_file.relative_to(ROOT)}")
            set_action_outputs(report_file, False)
            return report_file, False

    lines = [
        f"# Daily Project Maintenance — {date}",
        "",
        f"- Generated: {now.strftime('%Y-%m-%d %H:%M:%S %Z')}",
        *semantic_lines,
        f"<!-- github-365-fingerprint: {fingerprint} -->",
        "",
    ]
    report_file.write_text("\n".join(lines), encoding="utf-8")
    print(f"Report generated: {report_file.relative_to(ROOT)}")
    set_action_outputs(report_file, True)
    return report_file, True


def main() -> int:
    files = repository_files()
    check_node_projects(files)
    check_python(files)
    check_workflow_yaml(files)
    generate_report()
    return 1 if any(item["status"] == "REVIEW" for item in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
