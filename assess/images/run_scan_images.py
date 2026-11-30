#!/usr/bin/env python3
"""
Image-filesystem CBOM pipeline using CBOMkit-theia.

Input: one Docker image reference per line in dev-images.log
Workflow: inspect/pull image -> create (never start) -> docker export ->
safe tar extraction -> hardened CBOMkit-theia directory scan -> validate
CycloneDX JSON -> atomic publication -> cleanup.

Python 3.9+. Requires Docker CLI/daemon and the CBOMkit-theia scanner image.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_IMAGE_LIST = "images.log"
DEFAULT_OUTPUT = "/Users/<file-path>/cbom-image-output/images"
DEFAULT_SCANNER = "cbomkit-theia:latest"
DEFAULT_TIMEOUT = 7200
DEFAULT_MEMORY = "4g"
DEFAULT_CPUS = "4"
DEFAULT_RETRIES = 2
DEFAULT_RETRY_DELAY = 5
DEFAULT_LOG_LEVEL = "INFO"
MAX_EXPORT_BYTES = 30 * 1024 * 1024 * 1024  # 30 GiB safety ceiling
MAX_EXTRACTED_FILES = 1_000_000

logger = logging.getLogger("cbom_image_pipeline")


@dataclass
class ImageSpec:
    reference: str
    name: str
    line_number: int


@dataclass
class ScanResult:
    image: str
    image_id: Optional[str]
    repo_digests: List[str]
    status: str
    started_at: str
    completed_at: str
    duration_seconds: float
    cbom_file: Optional[str]
    cbom_sha256: Optional[str]
    component_count: int
    error: Optional[str]
    stdout_log: Optional[str]
    stderr_log: Optional[str]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def safe_name(value: str) -> str:
    value = re.sub(r"[^A-Za-z0-9._-]+", "-", value.strip())
    value = value.strip("-.")
    return value[:180] or "image"


def image_name(reference: str) -> str:
    # Strip digest/tag from last path component for a readable base name.
    tail = reference.rsplit("/", 1)[-1]
    tail = tail.split("@", 1)[0]
    if ":" in tail:
        tail = tail.rsplit(":", 1)[0]
    return safe_name(tail)


def digest_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run(command: List[str], timeout: int, *,
        stdout=None, stderr=None) -> subprocess.CompletedProcess:
    logger.debug("Command: %s", " ".join(command))
    return subprocess.run(
        command, stdout=stdout if stdout is not None else subprocess.PIPE,
        stderr=stderr if stderr is not None else subprocess.PIPE,
        text=stdout is None and stderr is None,
        timeout=timeout, check=False,
    )


def retry(command: List[str], timeout: int, retries: int) -> subprocess.CompletedProcess:
    last = None
    for attempt in range(retries + 1):
        try:
            result = run(command, timeout)
            if result.returncode == 0:
                return result
            last = RuntimeError(
                f"exit={result.returncode}; stdout={result.stdout}; stderr={result.stderr}"
            )
        except subprocess.TimeoutExpired as exc:
            last = exc
        if attempt < retries:
            logger.warning("Command failed; retry %d/%d", attempt + 1, retries)
            time.sleep(DEFAULT_RETRY_DELAY)
    raise RuntimeError(f"Command failed after retries: {last}")


def parse_images(path: Path) -> List[ImageSpec]:
    if not path.is_file():
        raise FileNotFoundError(f"Image list not found: {path}")
    items, seen = [], set()
    with path.open("r", encoding="utf-8-sig") as f:
        for line_no, raw in enumerate(f, 1):
            ref = raw.strip()
            if not ref or ref.startswith("#"):
                continue
            if any(c.isspace() for c in ref):
                raise ValueError(f"Whitespace inside image reference at line {line_no}: {ref!r}")
            # Require registry/name or name; reject options/control strings.
            if ref.startswith("-") or ref.startswith("/") or "\\" in ref:
                raise ValueError(f"Invalid image reference at line {line_no}: {ref!r}")
            if ref in seen:
                raise ValueError(f"Duplicate image reference at line {line_no}: {ref}")
            seen.add(ref)
            items.append(ImageSpec(ref, image_name(ref), line_no))
    if not items:
        raise ValueError(f"No image references found in {path}")
    return items


def configure_logging(output: Path) -> None:
    output.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", DEFAULT_LOG_LEVEL).upper(),
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=[
            logging.StreamHandler(sys.stdout),
            logging.FileHandler(output / "cbom_image_pipeline.log", encoding="utf-8"),
        ],
        force=True,
    )


def validate_environment(scanner: str) -> None:
    if not shutil.which("docker"):
        raise RuntimeError("Docker CLI not found")
    result = run(["docker", "version", "--format", "{{.Server.Version}}"], 30)
    if result.returncode:
        raise RuntimeError(f"Docker daemon unavailable: {result.stderr}")
    logger.info("Docker server version: %s", result.stdout.strip())
    inspect = run(["docker", "image", "inspect", scanner], 60)
    if inspect.returncode:
        logger.info("Pulling scanner image: %s", scanner)
        retry(["docker", "pull", scanner], 1800, DEFAULT_RETRIES)


def inspect_image(reference: str) -> Tuple[str, List[str]]:
    result = run(["docker", "image", "inspect", reference], 60)
    if result.returncode:
        raise RuntimeError(f"Image inspect failed for {reference}: {result.stderr}")
    try:
        payload = json.loads(result.stdout)
        item = payload[0]
        image_id = item.get("Id")
        digests = item.get("RepoDigests") or []
        return image_id or "", list(digests)
    except (ValueError, IndexError, TypeError) as exc:
        raise RuntimeError(f"Unexpected docker image inspect response: {exc}") from exc


import os
import stat
import tarfile

from pathlib import Path, PurePosixPath



import tarfile
import unicodedata
from collections import defaultdict
from pathlib import PurePosixPath


def inspect_tar_collisions(tar_path):
    exact_names = defaultdict(list)
    normalized_names = defaultdict(list)
    path_entries = {}

    with tarfile.open(tar_path, "r:*") as archive:
        for index, member in enumerate(archive):
            name = member.name.replace("\\", "/").lstrip("./")
            name = str(PurePosixPath(name))

            if name in ("", "."):
                continue

            exact_names[name].append((index, member))

            # Detect case and Unicode-normalization collisions
            normalized = unicodedata.normalize("NFC", name).casefold()
            normalized_names[normalized].append((index, member))

            path_entries[name] = (index, member)

        print("\n========== EXACT DUPLICATE TAR ENTRIES ==========")
        found = False

        for name, entries in exact_names.items():
            if len(entries) > 1:
                found = True
                print(f"\nDUPLICATE: {name}")
                for index, member in entries:
                    print(
                        f"  TAR index={index}, "
                        f"type={member.type!r}, "
                        f"size={member.size}, "
                        f"link={member.linkname!r}"
                    )

        if not found:
            print("No exact duplicate entries found.")

        print("\n========== CASE / UNICODE COLLISIONS ==========")
        found = False

        for normalized, entries in normalized_names.items():
            names = {member.name for _, member in entries}
            if len(names) > 1:
                found = True
                print(f"\nCOLLISION GROUP: {normalized}")
                for index, member in entries:
                    print(
                        f"  TAR index={index}, "
                        f"name={member.name!r}, "
                        f"type={member.type!r}"
                    )

        if not found:
            print("No case/Unicode collisions found.")

        print("\n========== FILE / DIRECTORY PATH CONFLICTS ==========")
        found = False

        for name, (index, member) in path_entries.items():
            parts = PurePosixPath(name).parts

            for position in range(1, len(parts)):
                parent = "/".join(parts[:position])
                parent_entry = path_entries.get(parent)

                if parent_entry:
                    parent_index, parent_member = parent_entry

                    if not parent_member.isdir():
                        found = True
                        print(
                            f"\nPATH CONFLICT:\n"
                            f"  Parent: {parent!r} "
                            f"(index={parent_index}, "
                            f"type={parent_member.type!r})\n"
                            f"  Child:  {name!r} "
                            f"(index={index}, "
                            f"type={member.type!r})"
                        )

        if not found:
            print("No explicit file/directory path conflicts found.")

        print("\n========== TARGET ENTRY ==========")
        target = "usr/lib64/xtables/libip6t_hl.so"

        for index, member in enumerate(archive):
            name = str(PurePosixPath(member.name.replace("\\", "/").lstrip("./")))
            if name == target:
                print(
                    f"TARGET FOUND: index={index}, "
                    f"type={member.type!r}, "
                    f"size={member.size}, "
                    f"link={member.linkname!r}"
                )

        print("\n========== INSPECTION COMPLETE ==========\n")

import os
import shutil
import stat
import tarfile
import unicodedata
from pathlib import Path, PurePosixPath


def safe_extract_image_tar(
    tar_path: Path,
    destination: Path,
) -> None:
    """
    Safely extract a flattened Docker filesystem TAR into a fresh directory.

    Supports regular files, directories, symbolic links and hardlinks.
    Safely skips device nodes and FIFOs because they are metadata in an image
    filesystem and must never be created on the host. Rejects path traversal,
    unsupported TAR entry types, duplicate/conflicting entries, and names that
    collide on the case-insensitive/normalizing macOS filesystem.

    This expects `docker export`-style flattened filesystem TAR data.
    It does NOT unpack `docker image save` / OCI archives or apply layer
    whiteout semantics.
    """

    MAX_FILE_SIZE = 5 * 1024 * 1024 * 1024       # 5 GiB
    MAX_TOTAL_SIZE = 40 * 1024 * 1024 * 1024     # 40 GiB
    MAX_MEMBERS = 10_000_000                     # 10 million members/entries
    COPY_CHUNK_SIZE = 10 * 1024 * 1024           # 10 MiB

    tar_path = Path(tar_path)
    destination = Path(destination)

    if not tar_path.is_file():
        raise FileNotFoundError(f"TAR archive not found: {tar_path}")

    # Do not resolve a caller-supplied symlink destination.
    if destination.is_symlink():
        raise ValueError(f"Extraction destination must not be a symlink: {destination}")

    destination.mkdir(parents=True, exist_ok=True)
    root = destination.resolve(strict=True)

    if not root.is_dir():
        raise NotADirectoryError(f"Extraction destination is not a directory: {root}")

    if any(root.iterdir()):
        raise FileExistsError(f"Extraction destination is not empty: {root}")

    # Exact image paths and their entry kinds. Implicit parent directories
    # are recorded too, so a later file cannot replace a directory.
    seen_paths = {}
    # macOS commonly uses case-insensitive and Unicode-normalizing filesystems.
    # Map each normalized path prefix to its original spelling.
    host_path_spellings = {}

    pending_symlinks = []
    pending_hardlinks = []
    total_size = 0
    member_count = 0
    skipped_special_count = 0
    skipped_identical_duplicate_files = 0
    skipped_collision_count = 0
    skipped_hardlink_count = 0
    extraction_warnings = []

    def parse_member_path(name: str) -> tuple[str, ...]:
        if not name or "\x00" in name:
            raise ValueError(f"Invalid TAR member path: {name!r}")

        if name.startswith("/"):
            raise ValueError(f"Absolute TAR member path rejected: {name!r}")

        # Docker exports may use a leading "./". Remove only that prefix;
        # do not use lstrip("./"), which can corrupt legitimate names.
        while name.startswith("./"):
            name = name[2:]

        if name in ("", "."):
            return ()

        parts = tuple(name.split("/"))

        if any(part in ("", ".", "..") for part in parts):
            raise ValueError(f"Non-normalized or traversing TAR path: {name!r}")

        return parts

    def path_for_parts(parts: tuple[str, ...]) -> Path:
        return root.joinpath(*parts)

    def host_key(parts: tuple[str, ...]) -> str:
        return "/".join(
            unicodedata.normalize("NFC", part).casefold()
            for part in parts
        )

    def register_path(parts: tuple[str, ...], kind: str, raw_name: str) -> str:
        """
        Register all parent prefixes and the entry itself before touching disk.
        Repeated directory entries are allowed. On a case-insensitive or
        Unicode-normalizing host, colliding paths are skipped and return None.
        """
        if not parts:
            if kind == "directory":
                return ""
            raise ValueError(f"Invalid non-directory TAR root entry: {raw_name!r}")

        for depth in range(1, len(parts) + 1):
            prefix = parts[:depth]
            original = "/".join(prefix)
            key = host_key(prefix)

            previous_spelling = host_path_spellings.get(key)
            if previous_spelling is not None and previous_spelling != original:
                warning = (
                    "Skipping TAR entry that collides on this "
                    "case-insensitive/normalizing filesystem: "
                    f"{original!r}; first spelling is {previous_spelling!r}; "
                    f"entry={raw_name!r}"
                )
                print(f"[!] WARNING: {warning}")
                extraction_warnings.append(warning)
                return None
            host_path_spellings[key] = original

            is_final = depth == len(parts)
            expected_kind = kind if is_final else "directory"
            previous_kind = seen_paths.get(original)

            if previous_kind is None:
                seen_paths[original] = expected_kind
                continue

            if previous_kind == "implicit-directory" and expected_kind == "directory":
                if is_final:
                    seen_paths[original] = "directory"
                continue

            if previous_kind == "directory" and expected_kind == "directory":
                continue

            # TAR permits repeated names. For regular files, allow the entry
            # through registration so the extraction stage can prove that the
            # payload is byte-for-byte identical. Differing duplicates remain
            # a hard error; they are never allowed to overwrite earlier data.
            if previous_kind == "file" and expected_kind == "file":
                continue

            raise ValueError(
                f"Conflicting or duplicate TAR entry: {original!r}; "
                f"previous={previous_kind}, new={expected_kind}, "
                f"archive_entry={raw_name!r}"
            )

        # Ensure every parent is represented as a directory.
        for depth in range(1, len(parts)):
            prefix_name = "/".join(parts[:depth])
            if seen_paths.get(prefix_name) is None:
                seen_paths[prefix_name] = "implicit-directory"

        return "/".join(parts)

    def ensure_safe_parents(target: Path) -> None:
        try:
            relative = target.relative_to(root)
        except ValueError as exc:
            raise ValueError(f"Path outside extraction root: {target}") from exc

        current = root
        for part in relative.parts[:-1]:
            current = current / part
            try:
                info = current.lstat()
            except FileNotFoundError:
                current.mkdir(mode=0o755)
                continue

            if not stat.S_ISDIR(info.st_mode):
                raise ValueError(f"Parent is not a real directory: {current}")

    def validate_hardlink_target(linkname: str, link_path: Path) -> Path:
        parts = parse_member_path(linkname)
        if not parts:
            raise ValueError(f"Invalid hardlink target: {link_path} -> {linkname!r}")
        return path_for_parts(parts)

    def validate_symlink_target(link_path: Path, linkname: str) -> None:
        if not linkname or "\x00" in linkname:
            raise ValueError(f"Invalid symbolic link target: {link_path} -> {linkname!r}")

        link = PurePosixPath(linkname)

        # Absolute targets are paths in the image namespace. Preserve them
        # literally; never resolve them against the host filesystem.
        if link.is_absolute():
            return

        try:
            parent_parts = link_path.relative_to(root).parent.parts
        except ValueError as exc:
            raise ValueError(f"Symlink path outside extraction root: {link_path}") from exc

        stack = list(parent_parts)
        for part in link.parts:
            if part in ("", "."):
                continue
            if part == "..":
                if not stack:
                    raise ValueError(
                        f"Symbolic link escapes rootfs: {link_path} -> {linkname}"
                    )
                stack.pop()
            else:
                stack.append(part)

    def duplicate_file_matches(target: Path, member: tarfile.TarInfo, archive: tarfile.TarFile) -> bool:
        """Return True only when an existing regular file exactly matches a TAR entry."""
        try:
            info = target.lstat()
        except FileNotFoundError:
            return False

        if not stat.S_ISREG(info.st_mode):
            raise ValueError(
                f"Duplicate TAR file path is not an existing regular file: "
                f"{member.name!r} -> {target}"
            )

        if info.st_size != member.size:
            return False

        source = archive.extractfile(member)
        if source is None:
            raise ValueError(f"Unable to read duplicate TAR member: {member.name!r}")

        with source, target.open("rb") as existing:
            remaining = member.size
            while remaining:
                amount = min(COPY_CHUNK_SIZE, remaining)
                incoming = source.read(amount)
                current = existing.read(amount)
                if len(incoming) != amount or len(current) != amount:
                    raise ValueError(
                        f"Truncated data while comparing duplicate TAR entry: {member.name!r}"
                    )
                if incoming != current:
                    return False
                remaining -= amount

            # Both streams must be at EOF for the declared size.
            if source.read(1) or existing.read(1):
                return False

        return True

    def assert_destination_absent(target: Path, raw_name: str) -> None:
        try:
            info = target.lstat()
        except FileNotFoundError:
            return

        raise FileExistsError(
            f"Extraction destination collision for TAR entry {raw_name!r}: "
            f"{target} already exists (mode={stat.filemode(info.st_mode)}, "
            f"directory={stat.S_ISDIR(info.st_mode)}, "
            f"symlink={stat.S_ISLNK(info.st_mode)}, "
            f"regular_file={stat.S_ISREG(info.st_mode)})"
        )

    try:
        with tarfile.open(tar_path, mode="r:*") as archive:
            for member in archive:
                member_count += 1
                if member_count > MAX_MEMBERS:
                    raise ValueError("TAR member count limit exceeded")

                parts = parse_member_path(member.name)

                if not parts:
                    if member.isdir():
                        continue
                    raise ValueError(f"Invalid root TAR entry: {member.name!r}")

                if member.isdir():
                    relative_name = register_path(parts, "directory", member.name)
                    if relative_name is None:
                        skipped_collision_count += 1
                        continue
                    target = path_for_parts(parts)
                    ensure_safe_parents(target)

                    try:
                        info = target.lstat()
                    except FileNotFoundError:
                        target.mkdir(mode=0o755)
                    else:
                        if not stat.S_ISDIR(info.st_mode):
                            raise ValueError(
                                f"Directory entry conflicts with existing non-directory: "
                                f"{member.name!r} -> {target}"
                            )
                    continue

                if member.issym():
                    relative_name = register_path(parts, "symlink", member.name)
                    if relative_name is None:
                        skipped_collision_count += 1
                        continue
                    target = path_for_parts(parts)
                    validate_symlink_target(target, member.linkname)
                    pending_symlinks.append((target, member.linkname, member.name))
                    continue

                if member.islnk():
                    relative_name = register_path(parts, "hardlink", member.name)
                    if relative_name is None:
                        skipped_collision_count += 1
                        continue
                    target = path_for_parts(parts)
                    source = validate_hardlink_target(member.linkname, target)
                    pending_hardlinks.append((target, source, member.name))
                    continue

                # Docker root filesystems commonly contain /dev/null,
                # /dev/zero, /dev/random, /dev/urandom and FIFOs. These are
                # special filesystem objects, not regular file payloads.
                # Never call mknod()/mkfifo() or otherwise create them on the
                # host. Register their names to retain duplicate/path-conflict
                # detection, then safely omit them from the extracted rootfs.
                if member.ischr() or member.isblk() or member.isfifo():
                    relative_name = register_path(parts, "special", member.name)
                    if relative_name is None:
                        skipped_collision_count += 1
                        continue
                    skipped_special_count += 1
                    continue

                if member.isfile():
                    relative_name = register_path(parts, "file", member.name)
                    if relative_name is None:
                        skipped_collision_count += 1
                        continue

                    if member.size < 0 or member.size > MAX_FILE_SIZE:
                        raise ValueError(
                            f"Invalid or oversized TAR member: "
                            f"{member.name!r} ({member.size} bytes)"
                        )

                    target = path_for_parts(parts)
                    ensure_safe_parents(target)

                    # Repeated TAR paths are accepted only when the existing
                    # regular file has exactly the same bytes. This avoids
                    # unsafe last-entry-wins overwrites and handles harmless
                    # duplicate metadata/payload records deterministically.
                    try:
                        target_info = target.lstat()
                    except FileNotFoundError:
                        target_info = None

                    if target_info is not None:
                        if duplicate_file_matches(target, member, archive):
                            skipped_identical_duplicate_files += 1
                            continue
                        raise ValueError(
                            f"Conflicting duplicate TAR file payload: {member.name!r}; "
                            f"existing file differs from archive entry (size={member.size})"
                        )

                    total_size += member.size
                    if total_size > MAX_TOTAL_SIZE:
                        raise ValueError("Total extraction size limit exceeded")

                    assert_destination_absent(target, member.name)

                    source = archive.extractfile(member)
                    if source is None:
                        raise ValueError(f"Unable to read TAR member: {member.name!r}")

                    with source, target.open("xb") as output:
                        remaining = member.size
                        while remaining:
                            chunk = source.read(min(COPY_CHUNK_SIZE, remaining))
                            if not chunk:
                                raise ValueError(f"Truncated TAR member: {member.name!r}")
                            output.write(chunk)
                            remaining -= len(chunk)

                    os.chmod(target, (member.mode & 0o777) & 0o755)
                    continue

                raise ValueError(
                    f"Unsupported TAR entry type: {member.name!r} | "
                    f"type={member.type!r} | mode={oct(member.mode)}"
                )

        # Resolve hardlinks only after all regular files have been extracted.
        unresolved = list(pending_hardlinks)
        while unresolved:
            remaining_links = []
            progress = False

            for target, source, raw_name in unresolved:
                ensure_safe_parents(target)

                try:
                    source_info = source.lstat()
                except FileNotFoundError:
                    remaining_links.append((target, source, raw_name))
                    continue

                if not stat.S_ISREG(source_info.st_mode):
                    raise ValueError(
                        f"Hardlink source is not a regular file: "
                        f"{raw_name!r} -> {source}"
                    )

                assert_destination_absent(target, raw_name)
                os.link(source, target, follow_symlinks=False)
                progress = True

            if not remaining_links:
                break

            if not progress:
                # A hardlink can legitimately point to a file omitted because
                # its path collided on the host filesystem. Do not abort the
                # entire image scan; omit the unresolved link and mark this
                # extraction as partial in the returned summary.
                for _, source, raw_name in remaining_links:
                    warning = (
                        f"Skipping unresolved TAR hardlink {raw_name!r}: "
                        f"target {source} is unavailable (often due to a "
                        "case-insensitive filesystem name collision)"
                    )
                    print(f"[!] WARNING: {warning}")
                    extraction_warnings.append(warning)
                    skipped_hardlink_count += 1
                break

            unresolved = remaining_links

        # Create symlinks last so no archive entry can cause extraction to
        # traverse a symlink while writing another entry.
        for target, linkname, raw_name in pending_symlinks:
            ensure_safe_parents(target)
            assert_destination_absent(target, raw_name)
            os.symlink(linkname, target)

        print(f"[+] TAR extraction completed: {tar_path}")
        print(f"[+] Extracted TAR members: {member_count}")
        print(f"[+] Extracted regular-file bytes: {total_size}")
        print(f"[+] Symbolic links: {len(pending_symlinks)}")
        print(f"[+] Hardlinks: {len(pending_hardlinks)}")
        print(f"[+] Skipped device/FIFO entries (not created on host): {skipped_special_count}")
        print(f"[+] Skipped identical duplicate file entries: {skipped_identical_duplicate_files}")
        print(f"[+] Skipped case/Unicode collision entries: {skipped_collision_count}")
        print(f"[+] Skipped unresolved hardlinks: {skipped_hardlink_count}")

        partial = bool(skipped_collision_count or skipped_hardlink_count)
        if partial:
            print(
                "[!] WARNING: Extraction completed PARTIALLY. "
                "The resulting filesystem is not a complete representation "
                "of the original image."
            )

        return {
            "status": "PARTIAL" if partial else "SUCCESS",
            "partial": partial,
            "members_seen": member_count,
            "regular_file_bytes": total_size,
            "skipped_special": skipped_special_count,
            "skipped_identical_duplicates": skipped_identical_duplicate_files,
            "skipped_collisions": skipped_collision_count,
            "skipped_hardlinks": skipped_hardlink_count,
            "warnings": extraction_warnings,
        }

    except Exception:
        # The destination was required to be empty at entry, so remove the
        # partial extraction rather than allowing an incomplete CBOM scan.
        shutil.rmtree(root, ignore_errors=True)
        raise


def validate_cbom(path: Path) -> Tuple[Dict[str, Any], int]:
    if not path.is_file() or path.stat().st_size == 0:
        raise RuntimeError(f"CBOM missing or empty: {path}")
    try:
        document = json.loads(path.read_text(encoding="utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"CBOM JSON validation failed: {exc}") from exc
    if not isinstance(document, dict):
        raise RuntimeError("CBOM root must be a JSON object")
    if document.get("bomFormat") != "CycloneDX":
        raise RuntimeError(f"Invalid bomFormat: {document.get('bomFormat')!r}")
    version = document.get("specVersion")
    if not isinstance(version, str) or not version.strip():
        raise RuntimeError("CBOM missing CycloneDX specVersion")
    components = document.get("components", [])
    if components is None:
        components = []
    if not isinstance(components, list):
        raise RuntimeError("CBOM components must be an array")
    for idx, component in enumerate(components):
        if not isinstance(component, dict):
            raise RuntimeError(f"Component {idx} must be an object")
    return document, len(components)


def extract_cyclonedx(stdout: str) -> str:
    decoder = json.JSONDecoder()
    offset = 0
    while True:
        start = stdout.find("{", offset)
        if start < 0:
            break
        try:
            obj, end = decoder.raw_decode(stdout[start:])
        except json.JSONDecodeError:
            offset = start + 1
            continue
        if isinstance(obj, dict) and obj.get("bomFormat") == "CycloneDX":
            return stdout[start:start + end]
        offset = start + 1
    raise RuntimeError("No CycloneDX JSON object found in scanner stdout; check scanner logs/output mode")


def scan_exported_root(spec: ImageSpec, image_id: str, digests: List[str],
                       exported_root: Path, output: Path, scanner: str,
                       timeout: int, memory: str, cpus: str) -> Tuple[Path, Dict[str, Any], int, Path, Path]:
    logs = output / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    key = safe_name(spec.name + "-" + hashlib.sha256(spec.reference.encode()).hexdigest()[:10])
    stdout_log, stderr_log = logs / f"{key}-stdout.log", logs / f"{key}-stderr.log"
    final = output / f"{key}-cbom.json"
    fd, temp_name = tempfile.mkstemp(prefix=f".{key}-", suffix=".tmp", dir=output)
    os.close(fd)
    temporary = Path(temp_name)
    command = [
        "docker", "run", "--rm",
        "--network", "none",
        "--memory", memory,
        "--cpus", cpus,
        "--read-only",
        "--security-opt", "no-new-privileges",
        "--cap-drop", "ALL",
        "--pids-limit", "512",
        "--env", "HOME=/tmp",
        "--env", "XDG_CONFIG_HOME=/tmp/.config",
        "--env", "XDG_CACHE_HOME=/tmp/.cache",
        "--tmpfs", "/tmp:rw,nosuid,size=1g",
        "--tmpfs", "/root/.cbomkit-theia:rw,nosuid,size=256m",
        "-v", f"{exported_root.resolve()}:/scan/image-root:ro",
        scanner, "dir", "/scan/image-root",
    ]
    try:
        logger.info("Scanning image filesystem: %s (ID=%s)", spec.reference, image_id)
        start = time.monotonic()
        with stdout_log.open("w", encoding="utf-8") as out, stderr_log.open("w", encoding="utf-8") as err:
            try:
                result = subprocess.run(
                    command, stdout=out, stderr=err, text=True,
                    encoding="utf-8", errors="replace", timeout=timeout, check=False,
                )
            except subprocess.TimeoutExpired as exc:
                raise RuntimeError(f"Scanner timed out after {timeout}s; logs: {stdout_log}, {stderr_log}") from exc
        elapsed = time.monotonic() - start
        if result.returncode:
            tail = stderr_log.read_text(encoding="utf-8", errors="replace")[-4000:]
            raise RuntimeError(f"Scanner exited {result.returncode}; stderr tail:\n{tail}")
        stdout = stdout_log.read_text(encoding="utf-8", errors="replace")
        cbom = extract_cyclonedx(stdout)
        temporary.write_text(cbom, encoding="utf-8")
        doc, count = validate_cbom(temporary)
        # Embed image provenance without altering scanner component records.
        metadata = doc.setdefault("metadata", {})
        properties = metadata.setdefault("properties", [])
        if not isinstance(properties, list):
            raise RuntimeError("CycloneDX metadata.properties must be an array")
        properties.extend([
            {"name": "image.reference", "value": spec.reference},
            {"name": "image.id", "value": image_id},
            {"name": "image.repoDigests", "value": ",".join(digests)},
        ])
        temporary.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        validate_cbom(temporary)
        os.replace(temporary, final)
        logger.info("Published CBOM: %s; components=%d; duration=%.1fs", final, count, elapsed)
        return final, doc, count, stdout_log, stderr_log
    finally:
        temporary.unlink(missing_ok=True)


def process_image(spec: ImageSpec, output: Path, scanner: str, timeout: int,
                 memory: str, cpus: str) -> ScanResult:
    started = utc_now()
    clock = time.monotonic()
    image_id, digests, cbom, cbom_hash, count = None, [], None, None, 0
    status, error, stdout_log, stderr_log = "FAILED", None, None, None
    container_id = None
    try:
        logger.info("=" * 72)
        logger.info("Image: %s", spec.reference)
        inspect = run(["docker", "image", "inspect", spec.reference], 60)
        if inspect.returncode:
            logger.info("Pulling image: %s", spec.reference)
            retry(["docker", "pull", spec.reference], 1800, DEFAULT_RETRIES)
        image_id, digests = inspect_image(spec.reference)

        # Create only: target image entrypoint/command is never executed.
        created = run(["docker", "create", "--network", "none", spec.reference], 120)
        if created.returncode:
            raise RuntimeError(f"docker create failed: {created.stderr}")
        container_id = created.stdout.strip()
        if not container_id:
            raise RuntimeError("docker create returned empty container ID")

        with tempfile.TemporaryDirectory(prefix="cbom-image-") as temp:
            workspace = Path(temp)
            export_tar = workspace / "image-rootfs.tar"
            rootfs = workspace / "rootfs"
            with export_tar.open("wb") as tar_file:
                try:
                    export = subprocess.run(
                        ["docker", "export", container_id],
                        stdout=tar_file, stderr=subprocess.PIPE,
                        timeout=timeout, check=False,
                    )
                except subprocess.TimeoutExpired as exc:
                    raise RuntimeError(f"docker export timed out after {timeout}s") from exc
            if export.returncode:
                stderr = export.stderr.decode("utf-8", errors="replace") if isinstance(export.stderr, bytes) else str(export.stderr)
                raise RuntimeError(f"docker export failed: {stderr[-4000:]}")
            if export_tar.stat().st_size > MAX_EXPORT_BYTES:
                raise RuntimeError("Docker export tar exceeds 30 GiB safety limit")
            safe_extract_image_tar(export_tar, rootfs)
            final, _, count, stdout_log, stderr_log = scan_exported_root(
                spec, image_id, digests, rootfs, output, scanner, timeout, memory, cpus
            )
            cbom, cbom_hash, status = str(final), digest_file(final), "SUCCESS"
    except Exception as exc:
        error = str(exc)
        logger.exception("Image scan failed: %s", spec.reference)
    finally:
        if container_id:
            cleanup = run(["docker", "rm", "-f", container_id], 120)
            if cleanup.returncode:
                logger.warning("Container cleanup failed (%s): %s", container_id, cleanup.stderr)
    return ScanResult(
        image=spec.reference, image_id=image_id, repo_digests=digests,
        status=status, started_at=started, completed_at=utc_now(),
        duration_seconds=round(time.monotonic() - clock, 2),
        cbom_file=cbom, cbom_sha256=cbom_hash, component_count=count,
        error=error, stdout_log=str(stdout_log) if stdout_log else None,
        stderr_log=str(stderr_log) if stderr_log else None,
    )


def write_report(results: List[ScanResult], output: Path, scanner: str) -> Path:
    successes = sum(r.status == "SUCCESS" for r in results)
    report = {
        "generated_at": utc_now(), "scanner": scanner,
        "total_images": len(results), "successful_images": successes,
        "failed_images": len(results) - successes,
        "overall_status": "SUCCESS" if successes == len(results) else "FAILED",
        "results": [asdict(r) for r in results],
    }
    temp = output / ".image-report.tmp"
    final = output / "cbom_image_scan_report.json"
    temp.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(temp, final)
    return final


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan Docker image filesystems and generate validated CycloneDX CBOMs")
    parser.add_argument("--images", default=DEFAULT_IMAGE_LIST, help="Image list (one image reference per line)")
    parser.add_argument("--output", default=DEFAULT_OUTPUT, help="Output directory")
    parser.add_argument("--scanner-image", default=DEFAULT_SCANNER, help="CBOMkit-theia scanner image")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="Scanner/export timeout seconds")
    parser.add_argument("--memory", default=DEFAULT_MEMORY, help="Scanner container memory limit")
    parser.add_argument("--cpus", default=DEFAULT_CPUS, help="Scanner container CPU limit")
    args = parser.parse_args()
    output = Path(args.output).expanduser().resolve()
    configure_logging(output)
    try:
        specs = parse_images(Path(args.images).expanduser().resolve())
        validate_environment(args.scanner_image)
        logger.info("Images discovered: %d", len(specs))
    except Exception:
        logger.exception("Preflight validation failed")
        return 2
    results = [process_image(s, output, args.scanner_image, args.timeout, args.memory, args.cpus) for s in specs]
    try:
        report = write_report(results, output, args.scanner_image)
        logger.info("Final report: %s", report)
    except Exception:
        logger.exception("Report generation failed")
        return 3
    succeeded = sum(r.status == "SUCCESS" for r in results)
    logger.info("Pipeline completed: %d successful, %d failed", succeeded, len(results) - succeeded)
    return 0 if succeeded == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
