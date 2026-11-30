# @Author: Aravind G
# @Date: 11-Nov-2026
# @Description: CBOM Cryptographic Asset Inventory for Repository CBOM Automation
# @email: aravindg@hpe.com 


# Repository CBOM Automation

Automated, local repository scanning pipeline that produces CycloneDX
Cryptography Bills of Materials (CBOMs) using PQAudit and `jq`.

The pipeline:

1. Reads repository URLs from `repos.log`.
2. Clones each repository into an isolated temporary workspace.
3. Checks out the configured branch and records its commit SHA.
4. Runs PQAudit directly against the checked-out source tree.
5. Validates the raw CycloneDX CBOM.
6. Normalizes legacy `crypto-asset` component types to
   `cryptographic-asset`.
7. Validates the normalized CBOM and compares it against the expected
   transformation.
8. Atomically publishes both the raw and normalized CBOMs.
9. Writes a detailed execution report and removes temporary repositories.

CycloneDX represents cryptographic assets as components with the type
`cryptographic-asset`; these may describe algorithms, protocols,
certificates, keys, tokens, secrets, and related cryptographic material.

## Requirements

- Python 3.9 or later
- Git
- PQAudit CLI
- `jq`
- Read access to the repositories listed in `repos.log`
- Write access to the configured output directory

No Docker container is required. The scanner runs directly against a
local Git checkout.

## Installation

Ensure the required executables are available in `PATH`:

```bash
git --version
jq --version
pqaudit --help
```

No third-party Python packages are required.

## Repository input

Create `repos.log` with one Git repository URL per line:

```text
[https://git.example.com/org/service-a.git](https://git.example.com/org/service-a.git)
[https://git.example.com/org/service-b.git](https://git.example.com/org/service-b.git)
git@git.example.com:org/service-c.git
```

Blank lines and lines beginning with `#` are ignored.

Example:

```text
# Production services
[https://git.example.com/org/payments-api.git](https://git.example.com/org/payments-api.git)
[https://git.example.com/org/identity-service.git](https://git.example.com/org/identity-service.git)

# Legacy platform
[https://git.example.com/org/billing-worker.git](https://git.example.com/org/billing-worker.git)
```

All repositories are scanned from the hard-coded default branch:

```text
release/v2026.11
```

## Usage

```bash
python3 run_scan_repos_pqaudit.py \
  --repos ./repos.log \
  --output ./cbom-output/pqaudit \
  --pqaudit pqaudit \
  --jq jq \
  --timeout 7200
```

### Common invocations

Use custom input and output paths:

```bash
python3 run_scan_repos_pqaudit.py \
  --repos /path/to/repos.log \
  --output /path/to/cbom-output
```

Use absolute executable paths:

```bash
python3 run_scan_repos_pqaudit.py \
  --pqaudit /opt/pqaudit/bin/pqaudit \
  --jq /usr/local/bin/jq
```

Set a per-repository scan timeout:

```bash
python3 run_scan_repos_pqaudit.py --timeout 3600
```

Retain cloned repositories after scanning:

```bash
python3 run_scan_repos_pqaudit.py --keep-repositories
```

> **Security note:** `--keep-repositories` copies the full working tree.
> Do not use it in shared or long-lived storage unless the retained
> repositories have been reviewed for credentials, secrets, private keys,
> and other sensitive material.

## Configuration

### Command-line options

| Option | Default | Description |
|---|---|---|
| `--repos` | `/repos.log` | Repository URL input file |
| `--output` | `/Users/<file-path>/cbom-output/pqaudit` | CBOM and report output directory |
| `--pqaudit` | `pqaudit` | PQAudit executable name or absolute path |
| `--jq` | `jq` | `jq` executable name or absolute path |
| `--timeout` | `7200` | Per-repository PQAudit timeout, in seconds |
| `--keep-repositories` | Disabled | Retain the cloned repository after scanning |

### Environment variables

| Variable | Default | Description |
|---|---|---|
| `PQAUDIT_EXECUTABLE` | `pqaudit` | PQAudit executable name or path |
| `JQ_EXECUTABLE` | `jq` | `jq` executable name or path |
| `LOG_LEVEL` | `INFO` | Log level: `DEBUG`, `INFO`, `WARNING`, `ERROR`, or `CRITICAL` |

## Output artifacts

For a repository named `payments-api` on branch `release/v2026.11`, the
pipeline produces:

```text
cbom-output/pqaudit/
├── run_scan_repos_pqaudit.log
├── cbom_scan_report.json
├── payments-api-release-v2026.11-pqaudit-raw.json
├── payments-api-release-v2026.11-cbom.json
└── logs/
    ├── payments-api-release-v2026.11-pqaudit-stdout.log
    ├── payments-api-release-v2026.11-pqaudit-stderr.log
    └── payments-api-release-v2026.11-jq-stderr.log
```

| Artifact | Purpose |
|---|---|
| `*-pqaudit-raw.json` | Unmodified CBOM produced by PQAudit |
| `*-cbom.json` | Normalized CBOM with `crypto-asset` converted to `cryptographic-asset` |
| `cbom_scan_report.json` | Aggregate execution report |
| `logs/*-pqaudit-stdout.log` | PQAudit standard output |
| `logs/*-pqaudit-stderr.log` | PQAudit standard error |
| `logs/*-jq-stderr.log` | `jq` normalization errors |
| `run_scan_repos_pqaudit.log` | Pipeline execution log |

## Normalization

The pipeline applies this `jq` transformation:

```jq
.components |= map(
  if .type == "crypto-asset"
  then .type = "cryptographic-asset"
  else .
  end
)
```

It changes only the component `type` field. All other CBOM fields,
including `cryptoProperties`, evidence, metadata, dependencies, and
PQAudit-specific properties, must remain unchanged.

The pipeline rejects publication if:

- The raw CBOM is missing, empty, or invalid JSON.
- The normalized CBOM differs from the expected transformation.
- The component count changes.
- Any `crypto-asset` component remains after normalization.
- The number of `cryptographic-asset` components is lower than the
  original number of `crypto-asset` components.

## Validation

Before publication, the pipeline validates that each CBOM:

- Is valid JSON.
- Has a JSON object as its root.
- Contains a `components` array.
- Uses `bomFormat` value `CycloneDX`.
- Contains a nonempty `specVersion`.
- Contains only JSON-object entries in `components`.

The raw and normalized CBOMs are published only after both pass
validation.

## Report format

`cbom_scan_report.json` contains:

```json
{
  "report_generated_at": "2026-11-26T15:30:00+00:00",
  "scanner": "pqaudit",
  "scanner_mode": "local CLI source-code/repository scan",
  "normalizer": "jq",
  "normalization": "components[].type: crypto-asset -> cryptographic-asset",
  "total_repositories": 3,
  "successful_repositories": 3,
  "failed_repositories": 0,
  "overall_status": "SUCCESS",
  "results": []
}
```

Each result includes:

- Repository name and URL
- Branch
- Status
- Start and completion timestamps
- Duration
- Commit SHA
- Normalized CBOM path
- CBOM SHA-256
- Component count
- Error message, when applicable
- Scanner log path

## Exit codes

| Code | Meaning |
|---:|---|
| `0` | All repositories scanned successfully |
| `1` | One or more repository scans failed |
| `2` | Preflight validation failed |
| `3` | Final report generation failed |

## Operational guidance

- Run the pipeline from a controlled CI/CD runner or dedicated
  workstation.
- Provide Git credentials through a credential helper or deploy key;
  avoid embedding credentials in repository URLs.
- Use a dedicated service account with read-only repository access.
- Retain raw CBOMs, normalized CBOMs, logs, commit SHAs, and SHA-256
  hashes for auditability.
- Pin and verify the PQAudit version in production.
- Treat generated CBOMs as security-sensitive artifacts; restrict write
  access to the output directory.
- Consider signing CBOMs and reports before long-term retention.

## Known limitations

- The default branch is currently hard-coded to `release/v2026.11`.
- The pipeline scans only the checked-out working tree; it does not
  scan Git history, container images, built binaries, or dependencies
  resolved outside the repository.
- PQAudit must support the exact CLI arguments used by this script:

  ```bash
  pqaudit <repository-path> --format cbom --output <file>
  ```

- The `jq` equivalence check validates semantic JSON equality, not
  byte-for-byte formatting equality.
- The pipeline does not perform full CycloneDX schema validation.
- Duplicate repository names can collide if distinct URLs normalize to
  the same name.
- Sequential execution is intentional for simplicity and deterministic
  logging; large portfolios may require bounded parallelism.