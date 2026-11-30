# @Author: Aravind G
# @Date: 11-Nov-2026
# @Description: CBOM Cryptographic Asset Inventory for Containers/Docker Image
# @email: aravindg@hpe.com 


# Docker Image CBOM Pipeline
A Python 3.9+ pipeline that produces validated CycloneDX CBOMs from the
filesystems of Docker images, without executing the image’s entrypoint or
command.

For each image listed in an input file, the pipeline:

1. Pulls the image if it is not already present.
2. Creates—but never starts—a stopped container.
3. Exports the image’s flattened root filesystem with `docker export`.
4. Safely extracts the resulting TAR archive into a temporary directory.
5. Scans the extracted root filesystem with CBOMkit-theia.
6. Validates the emitted CycloneDX JSON.
7. Adds image provenance metadata.
8. Atomically publishes the final CBOM and scan report.
9. Removes the temporary container and workspace.

## Security posture

The pipeline is designed to reduce common risks when processing untrusted
container images:

- The target image is created, not run; its entrypoint and command are never
  executed.
- `docker export` is used rather than `docker save`, so the pipeline scans a
  flattened root filesystem rather than an OCI image archive.
- The scanner container runs with:
  - No network access.
  - Read-only root filesystem.
  - All Linux capabilities dropped.
  - `no-new-privileges`.
  - CPU, memory, PID, and temporary-storage limits.
  - The image root mounted read-only.
- TAR extraction rejects absolute paths, `..` traversal, null bytes, and
  non-normalized paths.
- Device nodes and FIFOs are never created on the host.
- Symlinks are created only after all regular-file extraction is complete.
- Duplicate files are accepted only when byte-for-byte identical.
- Conflicting duplicate entries, path conflicts, and filesystem-name
  collisions are detected rather than silently overwritten.
- CBOM output is JSON-validated and published through an atomic
  `os.replace()` operation.
- Temporary files are removed on failure.

## Requirements

- Python 3.9 or newer.
- Docker CLI and a reachable Docker daemon.
- A CBOMkit-theia scanner image, default `cbomkit-theia:latest`.
- Sufficient local disk space for the exported TAR and extracted root
  filesystem.
- Read access to the Docker socket or equivalent Docker permissions.

The default output path is macOS-specific:

```text
/Users/<file-path>/cbom-image-output/images
```

Change it explicitly with `--output` when running on Linux, CI, or another
host.

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

No third-party Python packages are required by the supplied script; the
requirements file is optional unless your deployment adds dependencies.

## Usage

Create an image list, with one fully qualified image reference per line:

```text
# images.log
registry.example.com/team/service@sha256:...
ghcr.io/example/app:1.4.2
docker.io/library/nginx:1.27-alpine
```

Run the pipeline:

```bash
python3 run_scan_images.py \
  --images images.log \
  --output ./cbom-image-output/images \
  --scanner-image cbomkit-theia:latest \
  --timeout 7200 \
  --memory 4g \
  --cpus 4
```

### Options

| Option | Default | Description |
|---|---:|---|
| `--images` | `images.log` | Input file containing one Docker image reference per line. |
| `--output` | `/Users/<file-path>/cbom-image-output/images` | Directory for CBOMs, scanner logs, and the final report. |
| `--scanner-image` | `cbomkit-theia:latest` | Scanner container image. |
| `--timeout` | `7200` | Timeout, in seconds, for image export and scanner execution. |
| `--memory` | `4g` | Docker memory limit for the scanner container. |
| `--cpus` | `4` | Docker CPU limit for the scanner container. |

Set `LOG_LEVEL=DEBUG` for command-level diagnostics:

```bash
LOG_LEVEL=DEBUG python3 cbom_image_pipeline.py --images images.log --output ./out
```

## Input rules

The image list parser is intentionally strict.

- One image reference per line.
- Blank lines are ignored.
- Lines beginning with `#` are comments.
- Leading and trailing whitespace is stripped.
- Inline whitespace is rejected.
- Duplicate references are rejected.
- References beginning with `-` or `/`, or containing backslashes, are
  rejected.
- At least one image reference is required.

Examples:

```text
# Approved production images
registry.example.com/payments/api@sha256:abcdef...
ghcr.io/acme/worker:2.3.1
```

## Outputs

For an image reference such as:

```text
ghcr.io/example/app:1.4.2
```

the pipeline creates files similar to:

```text
cbom-image-output/images/
├── cbom_image_pipeline.log
├── cbom_image_scan_report.json
├── ghcr.io-example-app-1.4.2-<hash>-cbom.json
└── logs/
    ├── ghcr.io-example-app-1.4.2-<hash>-stdout.log
    └── ghcr.io-example-app-1.4.2-<hash>-stderr.log
```

The CBOM filename includes a short SHA-256 prefix derived from the full image
reference, reducing collision risk when image names overlap.

### CBOM validation

A published CBOM must:

- Be non-empty, parseable JSON.
- Have a JSON object as its root.
- Declare `"bomFormat": "CycloneDX"`.
- Include a non-empty `specVersion`.
- Contain a `components` array, if present.
- Contain only JSON-object entries in `components`.

The pipeline then adds these provenance properties under
`metadata.properties`:

```json
{
  "name": "image.reference",
  "value": "ghcr.io/example/app:1.4.2"
}
```

```json
{
  "name": "image.id",
  "value": "sha256:..."
}
```

```json
{
  "name": "image.repoDigests",
  "value": "ghcr.io/example/app@sha256:..."
}
```

## Scan report

`cbom_image_scan_report.json` contains:

```json
{
  "generated_at": "2026-11-26T15:37:00.000000+00:00",
  "scanner": "cbomkit-theia:latest",
  "total_images": 2,
  "successful_images": 2,
  "failed_images": 0,
  "overall_status": "SUCCESS",
  "results": []
}
```

Each result includes the image reference, image ID, repository digests,
status, timing, CBOM path, CBOM SHA-256, component count, error message, and
scanner log paths.

## Safe TAR extraction

The extractor is intended for `docker export` output: a flattened container
root filesystem. It does **not** process `docker save` archives, OCI image
layouts, or Docker/OCI layer whiteout semantics.

### Supported entries

- Regular files.
- Directories.
- Symbolic links.
- Hard links.
- Character devices, block devices, and FIFOs—registered for conflict
  detection but never materialized on the host.

### Extraction limits

| Control | Limit |
|---|---:|
| Maximum exported TAR size | 30 GiB |
| Maximum extracted total size | 40 GiB |
| Maximum individual file size | 5 GiB |
| Maximum TAR members | 10,000,000 |
| Copy chunk size | 10 MiB |

### Filesystem-collision behavior

On case-insensitive or Unicode-normalizing filesystems, especially macOS
APFS/HFS+, two distinct image paths can map to the same host path. Examples
include:

```text
usr/lib/Config
usr/lib/config
```

or names differing only by Unicode normalization.

The extractor detects these collisions, skips the later colliding entry, and
marks the extraction as `PARTIAL`. A partial extraction is still scanned, but
the resulting CBOM may under-report components because part of the image
filesystem was not available to the scanner.

For highest-fidelity results, run the pipeline on a case-sensitive filesystem,
such as a Linux ext4/XFS volume or a dedicated case-sensitive macOS volume.

## Operational recommendations

- Run from a dedicated CI runner or hardened analysis host.
- Pin the scanner image by immutable digest, not `latest`.
- Pin target images by digest whenever provenance matters.
- Store CBOMs, logs, and reports in an append-only artifact repository.
- Treat scanner output as untrusted data until validated.
- Allocate enough disk space for both the exported TAR and extracted root.
- Use a filesystem with enough inode capacity for images containing millions
  of small files.
- Do not place the output directory inside a symlinked or shared network path.
- Review `PARTIAL` extraction results before relying on the CBOM for release
  decisions.

## Exit codes

| Code | Meaning |
|---:|---|
| `0` | Every image produced a valid CBOM. |
| `1` | At least one image scan failed. |
| `2` | Preflight validation failed, such as a missing image list, invalid input, absent Docker CLI, or unavailable Docker daemon. |
| `3` | Final report generation failed. |

## Known limitations

- The pipeline scans only the exported root filesystem; it does not perform
  image-layer history analysis, OCI config analysis, SBOM generation from
  package-manager metadata, or vulnerability correlation.
- `docker export` produces a flattened filesystem and can lose layer-level
  provenance.
- Symlinks are preserved, but the scanner may follow them inside the mounted
  root filesystem according to its own behavior.
- A partial extraction can produce an incomplete CBOM.
- The default output location must be overridden outside the original macOS
  user environment.
- The script assumes the CBOMkit-theia CLI accepts:
  `cbomkit-theia dir /scan/image-root`
  and emits a CycloneDX JSON object on stdout.

## License

Add your organization’s preferred license before distribution.