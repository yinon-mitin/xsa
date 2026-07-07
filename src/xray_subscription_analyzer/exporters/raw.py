"""Sensitive raw source-artifact exports with secure defaults."""

from __future__ import annotations

import os
import shutil
import stat
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

import orjson

from xray_subscription_analyzer.artifacts import SourceArtifacts, SourceItemArtifact
from xray_subscription_analyzer.config import AppConfig
from xray_subscription_analyzer.errors import SensitiveExportError, StorageError
from xray_subscription_analyzer.models import ExportFidelity


class RawExportMode(StrEnum):
    """Raw export mode selected by the CLI."""

    RESPONSE = "response"
    SOURCE_ITEMS = "source-items"
    ORIGINAL_OUTBOUNDS = "original-outbounds"
    RECONSTRUCTED_OUTBOUNDS = "reconstructed-outbounds"
    ALL = "all"


@dataclass(frozen=True)
class RawExportResult:
    """Result metadata for one raw export."""

    output_dir: Path
    manifest_path: Path
    files: list[Path]
    warnings: list[str]


def export_source_artifacts(
    artifacts: SourceArtifacts,
    *,
    mode: RawExportMode,
    output_dir: Path,
    include_sensitive: bool,
    yes: bool,
    force: bool = False,
    config: AppConfig,
) -> RawExportResult:
    """Write sensitive source artifacts to secure local files."""

    if not include_sensitive:
        raise SensitiveExportError(
            "Raw exports contain credentials and require --include-sensitive."
        )
    if config.raw_exports.require_confirmation and not yes:
        raise SensitiveExportError("Raw exports require explicit acknowledgement; pass --yes.")

    root = _prepare_export_dir(output_dir, force=force)
    warnings = _git_warnings(root, enabled=config.raw_exports.warn_inside_git_repository)
    files: list[Path] = []
    run_id = str(uuid.uuid4())
    manifest: dict[str, Any] = {
        "run_id": run_id,
        "created_at": datetime.now(UTC).isoformat(),
        "input_type": artifacts.source.kind,
        "source": artifacts.source.display,
        "response_format": artifacts.response_format,
        "decoded_format": artifacts.final_format,
        "decoding_stages": [stage.model_dump(mode="json") for stage in artifacts.decoding_stages],
        "credentials_included": True,
        "warnings": warnings,
        "configurations": [],
    }

    if mode in {RawExportMode.RESPONSE, RawExportMode.ALL}:
        path = root / "raw-response" / "subscription-response.bin"
        _write_bytes(path, artifacts.payload, root=root, force=force)
        files.append(path)
        manifest["raw_response_file"] = "raw-response/subscription-response.bin"
        manifest["raw_response_fidelity"] = (
            ExportFidelity.BYTE_EXACT_ORIGINAL.value
            if artifacts.source.kind != "url"
            else ExportFidelity.SEMANTIC_ORIGINAL.value
        )

    if artifacts.original_client_config is not None and mode == RawExportMode.ALL:
        path = root / "client-response" / "full-client-config.json"
        _write_json(path, artifacts.original_client_config, root=root, force=force)
        files.append(path)
        manifest["original_client_config_file"] = "client-response/full-client-config.json"

    if artifacts.globals and mode == RawExportMode.ALL:
        for key, value in artifacts.globals.items():
            filename = _global_filename(key)
            path = root / "global" / filename
            _write_json(path, value, root=root, force=force)
            files.append(path)

    for item in artifacts.source_items:
        record = _manifest_record(item)
        if mode in {RawExportMode.SOURCE_ITEMS, RawExportMode.ALL}:
            source_file = _write_source_item(root, item, force=force)
            if source_file:
                files.append(source_file)
                record["source_item_file"] = _relative(source_file, root)
        if mode in {RawExportMode.ORIGINAL_OUTBOUNDS, RawExportMode.ALL} and item.original_outbound:
            outbound_file = root / "original-outbounds" / _json_filename(item.index)
            _write_json(outbound_file, item.original_outbound, root=root, force=force)
            files.append(outbound_file)
            record["original_outbound_file"] = _relative(outbound_file, root)
            record["fidelity"] = ExportFidelity.SEMANTIC_ORIGINAL.value
        if (
            mode in {RawExportMode.RECONSTRUCTED_OUTBOUNDS, RawExportMode.ALL}
            and item.reconstructed_outbound
        ):
            reconstructed_file = root / "reconstructed-outbounds" / _json_filename(item.index)
            _write_json(
                reconstructed_file,
                item.reconstructed_outbound,
                root=root,
                force=force,
            )
            files.append(reconstructed_file)
            record["reconstructed_outbound_file"] = _relative(reconstructed_file, root)
            if not item.original_outbound:
                record["fidelity"] = ExportFidelity.RECONSTRUCTED.value
        manifest["configurations"].append(record)

    manifest_path = root / "manifest.json"
    _write_json(manifest_path, manifest, root=root, force=force)
    files.append(manifest_path)
    return RawExportResult(
        output_dir=root, manifest_path=manifest_path, files=files, warnings=warnings
    )


def inspect_permissions(path: Path) -> dict[str, Any]:
    """Return secure-permission diagnostics for a raw export path."""

    target = path.resolve()
    entries: list[dict[str, Any]] = []
    for item in [target, *target.rglob("*")] if target.is_dir() else [target]:
        mode = stat.S_IMODE(item.lstat().st_mode)
        expected = 0o700 if item.is_dir() else 0o600
        entries.append(
            {
                "path": str(item),
                "mode": oct(mode),
                "expected": oct(expected),
                "ok": mode == expected,
            }
        )
    return {"path": str(target), "ok": all(entry["ok"] for entry in entries), "entries": entries}


def _prepare_export_dir(output_dir: Path, *, force: bool) -> Path:
    root = output_dir.expanduser()
    if root.exists() and root.is_symlink():
        raise StorageError("Refusing to write raw export through a symlinked output directory.")
    if root.exists() and any(root.iterdir()) and not force:
        raise StorageError("Raw export output directory is not empty; pass --force to overwrite.")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    resolved = root.resolve()
    if force:
        _clear_known_export_paths(resolved)
    return resolved


def _clear_known_export_paths(root: Path) -> None:
    for relative in [
        "manifest.json",
        "raw-response",
        "source-items",
        "original-outbounds",
        "reconstructed-outbounds",
        "client-response",
        "global",
    ]:
        target = root / relative
        if not target.exists() and not target.is_symlink():
            continue
        if target.is_symlink():
            raise StorageError("Refusing to clear a symlinked raw export path.")
        if target.is_dir():
            shutil.rmtree(target)
        else:
            target.unlink()


def _write_source_item(root: Path, item: SourceItemArtifact, *, force: bool) -> Path | None:
    if item.text is not None:
        path = root / "source-items" / f"{item.index:03d}-source-item.txt"
        _write_bytes(path, item.text.encode("utf-8"), root=root, force=force)
        return path
    if item.json_value is not None:
        path = root / "source-items" / f"{item.index:03d}-source-item.json"
        _write_json(path, item.json_value, root=root, force=force)
        return path
    return None


def _write_json(path: Path, value: Any, *, root: Path, force: bool) -> None:
    _write_bytes(
        path,
        orjson.dumps(value, option=orjson.OPT_INDENT_2 | orjson.OPT_APPEND_NEWLINE),
        root=root,
        force=force,
    )


def _write_bytes(path: Path, data: bytes, *, root: Path, force: bool) -> None:
    resolved_parent = _safe_parent(path, root)
    resolved_parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(resolved_parent, 0o700)
    if path.exists() and not force:
        raise StorageError(f"Refusing to overwrite existing raw export file: {path.name}")
    if path.exists() and path.is_symlink():
        raise StorageError("Refusing to overwrite a symlinked raw export file.")
    temporary = resolved_parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    descriptor = os.open(temporary, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        os.chmod(path, 0o600)
    except Exception:
        if temporary.exists():
            temporary.unlink()
        raise


def _safe_parent(path: Path, root: Path) -> Path:
    root_resolved = root.resolve()
    parent = path.parent
    if parent.exists() and parent.is_symlink():
        raise StorageError("Refusing to write raw export through a symlinked directory.")
    resolved_parent = parent.resolve() if parent.exists() else parent
    if not resolved_parent.is_absolute():
        resolved_parent = (Path.cwd() / resolved_parent).resolve()
    if not resolved_parent.is_relative_to(root_resolved):
        raise StorageError("Raw export path escaped the selected output directory.")
    return resolved_parent


def _manifest_record(item: SourceItemArtifact) -> dict[str, Any]:
    return {
        "index": item.index,
        "display_name": item.display_name,
        "source_format": item.source_format,
        "source_pointer": item.source_pointer,
        "source_item_file": None,
        "original_outbound_file": None,
        "reconstructed_outbound_file": None,
        "fidelity": item.fidelity.value,
        "credentials_included": True,
    }


def _json_filename(index: int) -> str:
    return f"{index:03d}-configuration.json"


def _global_filename(key: str) -> str:
    mapping = {
        "burstObservatory": "burst-observatory.json",
    }
    return mapping.get(key, f"{key}.json")


def _relative(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


def _git_warnings(root: Path, *, enabled: bool) -> list[str]:
    if not enabled:
        return []
    current = root
    for parent in [current, *current.parents]:
        if (parent / ".git").exists():
            return ["Output directory is inside a Git repository; do not commit raw exports."]
    return []
