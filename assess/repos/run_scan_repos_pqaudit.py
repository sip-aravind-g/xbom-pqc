
#!/usr/bin/env python3

"""
Production-oriented repository CBOM automation.

Workflow:
    1. Read repository URL and branch from repos.log
    2. Clone each repository into an isolated temporary directory
    3. Checkout requested branch and capture commit SHA
    4. Run PQAudit directly against the checked-out repository
    5. Validate the raw CycloneDX CBOM
    6. Normalize crypto-asset to cryptographic-asset using jq
    7. Validate and atomically publish raw and normalized CBOMs
    8. Record detailed execution results and clean temporary repositories

Python: 3.9+
Dependencies: Python standard library
External requirements: Git, PQAudit CLI, jq

Configuration:
    Environment variables can override defaults.
"""

from __future__ import annotations

import argparse
import copy
import json
import logging 
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


# Configuration # ============================================================

DEFAULT_REPO_FILE = "repos.log"

DEFAULT_OUTPUT_DIR = "/Users/<file-path>/cbom-output/pqaudit"

DEFAULT_PQAUDIT_EXECUTABLE = "pqaudit"

DEFAULT_JQ_EXECUTABLE = "jq"

DEFAULT_SCAN_TIMEOUT = 7200

DEFAULT_GIT_TIMEOUT = 1800

DEFAULT_MAX_RETRIES = 2

DEFAULT_RETRY_DELAY = 5

DEFAULT_LOG_LEVEL = "INFO"


# Logging # ============================================================

def configure_logging(output_dir: Path) -> None:

    output_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    log_file = output_dir / "cbom_pipeline.log"

    logging.basicConfig(
        level=os.getenv(
            "LOG_LEVEL",
            DEFAULT_LOG_LEVEL,
        ).upper(),
        format=(
            "%(asctime)s "
            "%(levelname)s "
            "%(message)s"
        ),
        handlers=[
            logging.StreamHandler(sys.stdout),
            logging.FileHandler(
                log_file,
                encoding="utf-8",
            ),
        ],
        force=True,
    )


logger = logging.getLogger("cbom_pipeline")


# Data models # ============================================================

@dataclass
class Repository:

    url: str

    branch: str

    name: str

    line_number: int


@dataclass
class ScanResult:

    repository: str

    repository_url: str

    branch: str

    status: str

    started_at: str

    completed_at: str

    duration_seconds: float

    cbom_file: Optional[str]

    cbom_sha256: Optional[str]

    component_count: int

    error: Optional[str]

    log_file: Optional[str]

    commit_sha: Optional[str]


# Helpers # ============================================================

def utc_now() -> str:

    return datetime.now(
        timezone.utc
    ).isoformat()


def normalize_branch(branch: str) -> str:

    """
    Convert branch names into filesystem-safe names.

    Example:
        release/v2026.11
        ->
        release-v2026.11
    """

    normalized = re.sub(
        r"[^A-Za-z0-9._-]+",
        "-",
        branch.strip(),
    )

    normalized = normalized.strip("-.")

    if not normalized:

        raise ValueError(
            "Branch name becomes empty after normalization"
        )

    return normalized


def normalize_repo_name(
    url: str,
    supplied_name: Optional[str] = None,
) -> str:

    if supplied_name:

        name = supplied_name.strip()

    else:

        name = url.rstrip("/").split("/")[-1]

        if name.endswith(".git"):

            name = name[:-4]

    name = re.sub(
        r"[^A-Za-z0-9._-]+",
        "-",
        name,
    )

    name = name.strip("-.")

    if not name:

        raise ValueError(
            f"Cannot determine repository name from URL: {url}"
        )

    return name


def sha256_file(path: Path) -> str:

    import hashlib

    digest = hashlib.sha256()

    with path.open("rb") as file:

        for chunk in iter(
            lambda: file.read(1024 * 1024),
            b"",
        ):

            digest.update(chunk)

    return digest.hexdigest()


def run_command(
    command: List[str],
    timeout: int,
    cwd: Optional[Path] = None,
    env: Optional[Dict[str, str]] = None,
) -> subprocess.CompletedProcess:

    """
    Execute a command without shell interpolation.

    stdout/stderr are captured for diagnostics.
    """

    logger.debug(
        "Executing command: %s",
        " ".join(command),
    )

    result = subprocess.run(
        command,
        cwd=str(cwd) if cwd else None,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        check=False,
    )

    return result


def retry_command(
    command: List[str],
    timeout: int,
    retries: int,
    cwd: Optional[Path] = None,
) -> subprocess.CompletedProcess:

    last_error = None

    for attempt in range(
        1,
        retries + 2,
    ):

        try:

            result = run_command(
                command=command,
                timeout=timeout,
                cwd=cwd,
            )

            if result.returncode == 0:

                return result

            last_error = RuntimeError(
                f"Command failed with exit code "
                f"{result.returncode}\n"
                f"STDOUT:\n{result.stdout}\n"
                f"STDERR:\n{result.stderr}"
            )

        except subprocess.TimeoutExpired as exc:

            last_error = exc

        if attempt <= retries:

            logger.warning(
                "Command failed. Retry %s/%s",
                attempt,
                retries,
            )

            time.sleep(
                DEFAULT_RETRY_DELAY
            )

    raise RuntimeError(
        f"Command failed after retries: {last_error}"
    )


# Parse repository configuration # ============================================================

def parse_repositories(
    config_file: Path,
) -> List[Repository]:

    if not config_file.is_file():

        raise FileNotFoundError(
            f"Repository configuration not found: "
            f"{config_file}"
        )

    repositories = []

    # Default branch for all repositories.
    default_branch = "release/v2026.11"

    seen = set()

    with config_file.open(
        "r",
        encoding="utf-8-sig",
    ) as file:

        for line_number, raw_line in enumerate(
            file,
            start=1,
        ):

            line = raw_line.strip()

            # Skip empty lines.
            if not line:
                continue

            # Skip comments.
            if line.startswith("#"):
                continue

            # Repository URL only.
            url = line

            # Extract repository name.
            name = normalize_repo_name(
                url,
            )

            # Automatically assign branch.
            branch = default_branch

            # Validate URL.
            if not (
                url.startswith("https://")
                or url.startswith("ssh://")
                or url.startswith("git@")
            ):

                raise ValueError(
                    f"Invalid repository URL "
                    f"at line {line_number}: "
                    f"{url}"
                )

            # Validate branch.
            if not branch:

                raise ValueError(
                    f"Branch missing "
                    f"at line {line_number}"
                )

            identity = (
                name,
                branch,
            )

            # Detect duplicate repositories.
            if identity in seen:

                raise ValueError(
                    f"Duplicate repository "
                    f"at line {line_number}: "
                    f"{url}"
                )

            seen.add(identity)

            repositories.append(
                Repository(
                    url=url,
                    branch=branch,
                    name=name,
                    line_number=line_number,
                )
            )

    if not repositories:

        raise ValueError(
            f"No repositories found in "
            f"{config_file}"
        )

    logger.info(
        "Repositories discovered: %s",
        len(repositories),
    )

    logger.info(
        "Default branch: %s",
        default_branch,
    )

    return repositories

# Environment validation # ============================================================

def validate_environment(
    pqaudit_executable: str,
    jq_executable: str,
) -> None:
    """Validate local scanner and repository tooling; Docker is not used."""
    for executable in ("git", pqaudit_executable, jq_executable):
        if not shutil.which(executable):
            raise RuntimeError(
                f"Required executable not found in PATH: {executable}"
            )

    logger.info("Git executable: %s", shutil.which("git"))
    logger.info("PQAudit executable: %s", shutil.which(pqaudit_executable))
    logger.info("jq executable: %s", shutil.which(jq_executable))
    logger.info("Environment validation completed; Docker is not required")


# Git operations # ============================================================

def clone_repository(
    repository: Repository,
    destination: Path,
) -> None:

    logger.info(
        "Cloning repository: %s",
        repository.name,
    )

    result = retry_command(
        [
            "git",
            "clone",
            "--no-tags",
            "--single-branch",
            "--branch",
            repository.branch,
            repository.url,
            str(destination),
        ],
        timeout=DEFAULT_GIT_TIMEOUT,
        retries=DEFAULT_MAX_RETRIES,
    )

    logger.info(
        "Clone completed: %s",
        result.stdout.strip(),
    )


def checkout_branch(
    repository: Repository,
    checkout_path: Path,
) -> None:

    result = run_command(
        [
            "git",
            "checkout",
            "--force",
            repository.branch,
        ],
        timeout=DEFAULT_GIT_TIMEOUT,
        cwd=checkout_path,
    )

    if result.returncode != 0:

        raise RuntimeError(
            "Git checkout failed.\n"
            + result.stderr
        )

    verify_branch(
        repository,
        checkout_path,
    )


def verify_branch(
    repository: Repository,
    checkout_path: Path,
) -> None:

    result = run_command(
        [
            "git",
            "rev-parse",
            "--abbrev-ref",
            "HEAD",
        ],
        timeout=60,
        cwd=checkout_path,
    )

    if result.returncode != 0:

        raise RuntimeError(
            "Unable to determine checked-out branch"
        )

    actual_branch = result.stdout.strip()

    if actual_branch != repository.branch:

        raise RuntimeError(
            f"Branch mismatch. Expected "
            f"{repository.branch}, got "
            f"{actual_branch}"
        )


def get_commit_sha(
    checkout_path: Path,
) -> str:

    result = run_command(
        [
            "git",
            "rev-parse",
            "HEAD",
        ],
        timeout=60,
        cwd=checkout_path,
    )

    if result.returncode != 0:

        raise RuntimeError(
            "Unable to determine Git commit SHA"
        )

    return result.stdout.strip()


def verify_worktree(
    checkout_path: Path,
) -> None:

    if not checkout_path.is_dir():

        raise RuntimeError(
            "Repository directory does not exist"
        )

    result = run_command(
        [
            "git",
            "rev-parse",
            "--is-inside-work-tree",
        ],
        timeout=60,
        cwd=checkout_path,
    )

    if result.returncode != 0:

        raise RuntimeError(
            "Repository is not a valid Git worktree"
        )


# CBOM validation # ============================================================

def validate_cbom(
    cbom_path: Path,
) -> Tuple[Dict[str, Any], int]:

    if not cbom_path.is_file():

        raise RuntimeError(
            f"CBOM file not found: {cbom_path}"
        )

    if cbom_path.stat().st_size == 0:

        raise RuntimeError(
            "CBOM file is empty"
        )

    raw_content = cbom_path.read_text(
        encoding="utf-8-sig",
        errors="replace",
    )

    if not raw_content.strip():

        raise RuntimeError(
            "CBOM file contains no content"
        )

    try:

        document = json.loads(
            raw_content,
        )

    except json.JSONDecodeError as exc:

        lines = raw_content.splitlines()

        start = max(
            0,
            exc.lineno - 3,
        )

        end = min(
            len(lines),
            exc.lineno + 2,
        )

        diagnostic = "\n".join(
            f"{index + 1}: {lines[index]}"
            for index in range(
                start,
                end,
            )
        )

        raise RuntimeError(
            "CBOM JSON validation failed.\n"
            f"Error: {exc.msg}\n"
            f"Line: {exc.lineno}\n"
            f"Column: {exc.colno}\n"
            f"Output preview:\n{diagnostic}"
        ) from exc

    if not isinstance(
        document,
        dict,
    ):

        raise RuntimeError(
            "CBOM root must be a JSON object"
        )

    components = document.get("components")

    if not isinstance(components, list):

        raise RuntimeError(
            "CBOM components must be a JSON array"
        )

    bom_format = document.get("bomFormat")

    if bom_format != "CycloneDX":
        raise RuntimeError(
            f"Invalid or missing CycloneDX bomFormat: {bom_format!r}"
        )

    spec_version = document.get("specVersion")
    if not isinstance(spec_version, str) or not spec_version.strip():
        raise RuntimeError(
            "CBOM is missing a valid CycloneDX specVersion."
        )

    for index, component in enumerate(components):
        if not isinstance(component, dict):
            raise RuntimeError(
                f"CBOM component at index {index} must be a JSON object."
            )

    logger.info(
        "CBOM JSON validation successful"
    )

    logger.info(
        "Detected components: %s",
        len(components),
    )

    return (
        document,
        len(components),
    )


def run_pqaudit_scan(
    repository: Repository,
    checkout_path: Path,
    output_dir: Path,
    pqaudit_executable: str,
    jq_executable: str,
    timeout: int,
) -> Tuple[Path, Dict[str, Any], int]:
    """
    Run PQAudit against the cloned repository, then apply the requested
    jq compatibility transformation. The raw PQAudit CBOM is retained
    alongside the normalized CBOM for traceability.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    safe_repo = normalize_repo_name(repository.url, repository.name)
    safe_branch = normalize_branch(repository.branch)
    logs_dir = output_dir / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)

    raw_final = output_dir / f"{safe_repo}-{safe_branch}-pqaudit-raw.json"
    final_output = output_dir / f"{safe_repo}-{safe_branch}-cbom.json"
    scan_log = logs_dir / f"{safe_repo}-{safe_branch}-pqaudit-stdout.log"
    stderr_log = logs_dir / f"{safe_repo}-{safe_branch}-pqaudit-stderr.log"
    jq_log = logs_dir / f"{safe_repo}-{safe_branch}-jq-stderr.log"

    if not checkout_path.is_dir():
        raise RuntimeError(
            f"Repository checkout directory does not exist: {checkout_path}"
        )

    # Temporary files are created in output_dir so os.replace() remains atomic.
    fd, raw_name = tempfile.mkstemp(
        prefix=f".{safe_repo}-{safe_branch}-pqaudit-",
        suffix=".raw.tmp.json",
        dir=str(output_dir),
    )
    os.close(fd)
    temporary_raw = Path(raw_name)

    fd, normalized_name = tempfile.mkstemp(
        prefix=f".{safe_repo}-{safe_branch}-jq-",
        suffix=".normalized.tmp.json",
        dir=str(output_dir),
    )
    os.close(fd)
    temporary_normalized = Path(normalized_name)

    pqaudit_command = [
        pqaudit_executable,
        str(checkout_path.resolve()),
        "--format", "cbom",
        "--output", str(temporary_raw),
    ]

    jq_filter = (
        '.components |= map(\n'
        '  if .type == "crypto-asset"\n'
        '  then .type = "cryptographic-asset"\n'
        '  else .\n'
        '  end\n'
        ')'
    )
    jq_command = [jq_executable, jq_filter, str(temporary_raw)]

    started = time.monotonic()
    try:
        logger.info(
            "Starting PQAudit CBOM scan: repository=%s branch=%s",
            repository.name, repository.branch,
        )
        logger.info("PQAudit command: %s", " ".join(pqaudit_command))

        try:
            with scan_log.open("w", encoding="utf-8") as stdout_file, \
                 stderr_log.open("w", encoding="utf-8") as stderr_file:
                result = subprocess.run(
                    pqaudit_command,
                    cwd=str(checkout_path),
                    stdout=stdout_file,
                    stderr=stderr_file,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout,
                    check=False,
                )
        except subprocess.TimeoutExpired as exc:
            stderr_tail = stderr_log.read_text(encoding="utf-8", errors="replace")[-4000:] if stderr_log.exists() else ""
            raise RuntimeError(
                f"PQAudit timed out after {timeout} seconds.\n"
                f"Repository: {repository.name}\n"
                f"STDOUT log: {scan_log}\nSTDERR log: {stderr_log}\n"
                f"STDERR tail:\n{stderr_tail}"
            ) from exc

        if result.returncode != 0:
            stderr_tail = stderr_log.read_text(encoding="utf-8", errors="replace")[-4000:] if stderr_log.exists() else ""
            raise RuntimeError(
                f"PQAudit failed with exit code {result.returncode}.\n"
                f"STDOUT log: {scan_log}\nSTDERR log: {stderr_log}\n"
                f"STDERR tail:\n{stderr_tail}"
            )

        if not temporary_raw.is_file() or temporary_raw.stat().st_size == 0:
            stdout_tail = scan_log.read_text(encoding="utf-8", errors="replace")[-2000:] if scan_log.exists() else ""
            raise RuntimeError(
                "PQAudit completed without creating a non-empty CBOM output file.\n"
                f"Expected output: {temporary_raw}\nSTDOUT tail:\n{stdout_tail}"
            )

        raw_document, raw_component_count = validate_cbom(temporary_raw)
        raw_types = [
            component.get("type")
            for component in raw_document.get("components", [])
            if isinstance(component, dict)
        ]
        crypto_asset_count = sum(1 for value in raw_types if value == "crypto-asset")

        logger.info("Applying jq CBOM compatibility normalization")
        logger.info("jq command: %s", " ".join(jq_command))
        try:
            with temporary_normalized.open("w", encoding="utf-8") as normalized_file, \
                 jq_log.open("w", encoding="utf-8") as jq_stderr:
                jq_result = subprocess.run(
                    jq_command,
                    stdout=normalized_file,
                    stderr=jq_stderr,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=min(timeout, 300),
                    check=False,
                )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"jq normalization timed out; see {jq_log}") from exc

        if jq_result.returncode != 0:
            jq_tail = jq_log.read_text(encoding="utf-8", errors="replace")[-4000:] if jq_log.exists() else ""
            raise RuntimeError(
                f"jq CBOM normalization failed with exit code {jq_result.returncode}.\n"
                f"jq stderr: {jq_tail}"
            )

        normalized_document, component_count = validate_cbom(temporary_normalized)

        # Independently verify that jq changed only the requested component
        # type value and preserved every other field, including cryptoProperties,
        # evidence, metadata, dependencies, and PQAudit-specific properties.
        expected_document = copy.deepcopy(raw_document)
        for expected_component in expected_document.get("components", []):
            if expected_component.get("type") == "crypto-asset":
                expected_component["type"] = "cryptographic-asset"

        if normalized_document != expected_document:
            raise RuntimeError(
                "Normalized CBOM differs from the raw PQAudit CBOM beyond the "
                "approved crypto-asset type normalization. Review the raw CBOM "
                "and jq output before publishing."
            )

        if component_count != raw_component_count:
            raise RuntimeError(
                "Component count changed during jq normalization: "
                f"raw={raw_component_count}, normalized={component_count}"
            )

        normalized_types = [
            component.get("type")
            for component in normalized_document.get("components", [])
            if isinstance(component, dict)
        ]
        remaining_legacy_types = sum(1 for value in normalized_types if value == "crypto-asset")
        if remaining_legacy_types:
            raise RuntimeError(
                f"jq normalization left {remaining_legacy_types} crypto-asset component(s) unchanged"
            )
        normalized_asset_count = sum(
            1 for value in normalized_types if value == "cryptographic-asset"
        )
        if normalized_asset_count < crypto_asset_count:
            raise RuntimeError(
                "Normalized cryptographic-asset count is lower than the raw crypto-asset count"
            )

        # Publish raw and normalized CBOMs only after both validate successfully.
        os.replace(temporary_raw, raw_final)
        os.replace(temporary_normalized, final_output)

        duration = time.monotonic() - started
        logger.info("Raw PQAudit CBOM: %s", raw_final)
        logger.info("Normalized CBOM: %s", final_output)
        logger.info("Components: %s", component_count)
        logger.info("Normalized cryptographic assets: %s", normalized_asset_count)
        logger.info("Scan and normalization duration: %.2f seconds", duration)
        logger.info("PQAudit stdout log: %s", scan_log)
        logger.info("PQAudit stderr log: %s", stderr_log)
        return final_output, normalized_document, component_count

    finally:
        temporary_raw.unlink(missing_ok=True)
        temporary_normalized.unlink(missing_ok=True)


# Repository processing # ============================================================


def process_repository(
    repository: Repository,
    output_dir: Path,
    pqaudit_executable: str,
    jq_executable: str,
    scan_timeout: int,
    keep_repositories: bool,
) -> ScanResult:

    started_at = utc_now()

    start_time = time.monotonic()

    cbom_file = None

    cbom_hash = None

    component_count = 0

    commit_sha = None

    error = None

    status = "FAILED"

    safe_branch = normalize_branch(
        repository.branch,
    )

    repo_log = (
        output_dir
        / "logs"
        / f"{repository.name}-{safe_branch}-pqaudit-stdout.log"
    )
    repo_log.parent.mkdir(parents=True, exist_ok=True)

    logger.info(
        "=" * 80,
    )

    logger.info(
        "Processing repository: %s",
        repository.name,
    )

    logger.info(
        "Repository URL: %s",
        repository.url,
    )

    logger.info(
        "Branch: %s",
        repository.branch,
    )

    try:

        with tempfile.TemporaryDirectory(
            prefix="cbom-scan-",
        ) as temporary_directory:

            workspace = Path(
                temporary_directory,
            )

            checkout_path = (
                workspace
                / repository.name
            )

            # Clone.
            clone_repository(
                repository,
                checkout_path,
            )

            # Verify.
            verify_worktree(
                checkout_path,
            )

            # Checkout.
            checkout_branch(
                repository,
                checkout_path,
            )

            # Capture immutable commit.
            commit_sha = get_commit_sha(
                checkout_path,
            )

            logger.info(
                "Repository commit: %s",
                commit_sha,
            )

            # Scan.
            (
                generated_cbom,
                document,
                component_count,
            ) = run_pqaudit_scan(
                repository=repository,
                checkout_path=checkout_path,
                output_dir=output_dir,
                pqaudit_executable=pqaudit_executable,
                jq_executable=jq_executable,
                timeout=scan_timeout,
            )

            cbom_file = str(
                generated_cbom,
            )

            cbom_hash = sha256_file(
                generated_cbom,
            )

            status = "SUCCESS"

            logger.info(
                "Repository completed successfully: %s",
                repository.name,
            )

            logger.info(
                "CBOM SHA256: %s",
                cbom_hash,
            )

            if keep_repositories:

                permanent_workspace = (
                    output_dir
                    / "repositories"
                    / repository.name
                )

                permanent_workspace.parent.mkdir(
                    parents=True,
                    exist_ok=True,
                )

                if permanent_workspace.exists():

                    shutil.rmtree(
                        permanent_workspace,
                    )

                shutil.copytree(
                    checkout_path,
                    permanent_workspace,
                )

                logger.info(
                    "Repository retained: %s",
                    permanent_workspace,
                )

    except Exception as exc:

        error = str(exc)

        status = "FAILED"

        logger.exception(
            "Repository scan failed: %s",
            repository.name,
        )

    completed_at = utc_now()

    duration = (
        time.monotonic() - start_time
    )

    return ScanResult(
        repository=repository.name,
        repository_url=repository.url,
        branch=repository.branch,
        status=status,
        started_at=started_at,
        completed_at=completed_at,
        duration_seconds=round(
            duration,
            2,
        ),
        cbom_file=cbom_file,
        cbom_sha256=cbom_hash,
        component_count=component_count,
        error=error,
        log_file=str(repo_log),
        commit_sha=commit_sha,
    )


# Report generation
# ============================================================

def write_report(
    results: List[ScanResult],
    output_dir: Path,
) -> Path:

    report_path = (
        output_dir
        / "cbom_scan_report.json"
    )

    success_count = sum(
        1
        for item in results
        if item.status == "SUCCESS"
    )

    failed_count = (
        len(results)
        - success_count
    )

    report = {
        "report_generated_at": utc_now(),
        "scanner": "pqaudit",
        "scanner_mode": "local CLI source-code/repository scan",
        "normalizer": "jq",
        "normalization": (
            'components[].type: crypto-asset -> cryptographic-asset'
        ),
        "total_repositories": len(results),
        "successful_repositories": success_count,
        "failed_repositories": failed_count,
        "overall_status": (
            "SUCCESS"
            if failed_count == 0
            else "FAILED"
        ),
        "results": [
            asdict(item)
            for item in results
        ],
    }

    temporary_report = (
        output_dir
        / ".cbom_scan_report.tmp"
    )

    with temporary_report.open(
        "w",
        encoding="utf-8",
    ) as file:

        json.dump(
            report,
            file,
            indent=2,
            ensure_ascii=False,
        )

        file.write("\n")

    os.replace(
        temporary_report,
        report_path,
    )

    logger.info(
        "Report generated: %s",
        report_path,
    )

    logger.info(
        "Successful repositories: %s",
        success_count,
    )

    logger.info(
        "Failed repositories: %s",
        failed_count,
    )

    return report_path


# Main # ============================================================

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Automated repository CBOM scanner using PQAudit and jq",
    )
    parser.add_argument(
        "--repos", default=DEFAULT_REPO_FILE,
        help="Repository configuration file",
    )
    parser.add_argument(
        "--output", default=DEFAULT_OUTPUT_DIR,
        help="CBOM output directory",
    )
    parser.add_argument(
        "--pqaudit", default=os.getenv("PQAUDIT_EXECUTABLE", DEFAULT_PQAUDIT_EXECUTABLE),
        help="PQAudit executable name or absolute path",
    )
    parser.add_argument(
        "--jq", default=os.getenv("JQ_EXECUTABLE", DEFAULT_JQ_EXECUTABLE),
        help="jq executable name or absolute path",
    )
    parser.add_argument(
        "--timeout", type=int, default=DEFAULT_SCAN_TIMEOUT,
        help="Per-repository PQAudit scan timeout in seconds",
    )
    parser.add_argument(
        "--keep-repositories", action="store_true",
        help="Retain cloned repositories in output",
    )
    args = parser.parse_args()

    if args.timeout <= 0:
        parser.error("--timeout must be greater than zero")

    output_dir = Path(args.output).expanduser().resolve()
    configure_logging(output_dir)
    config_file = Path(args.repos).expanduser().resolve()

    try:
        repositories = parse_repositories(config_file)
        logger.info("Repositories discovered: %s", len(repositories))
        validate_environment(args.pqaudit, args.jq)
    except Exception:
        logger.exception("Preflight validation failed")
        return 2

    results = []
    for repository in repositories:
        result = process_repository(
            repository=repository,
            output_dir=output_dir,
            pqaudit_executable=args.pqaudit,
            jq_executable=args.jq,
            scan_timeout=args.timeout,
            keep_repositories=args.keep_repositories,
        )
        results.append(result)

    try:
        report_path = write_report(results, output_dir)
        logger.info("Final report: %s", report_path)
    except Exception:
        logger.exception("Unable to generate final report")
        return 3

    successful = sum(1 for item in results if item.status == "SUCCESS")
    failed = len(results) - successful
    logger.info(
        "PQAudit CBOM pipeline completed: %s successful, %s failed",
        successful, failed,
    )
    return 1 if failed > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
