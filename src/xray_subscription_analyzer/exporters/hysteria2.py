"""Sensitive Hysteria 2 reconstructed client configuration exports."""

from __future__ import annotations

import os
import shutil
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import orjson
import yaml

from xray_subscription_analyzer.artifacts import SourceArtifacts
from xray_subscription_analyzer.config import AppConfig
from xray_subscription_analyzer.errors import SensitiveExportError, StorageError
from xray_subscription_analyzer.models import ExportFidelity


@dataclass(frozen=True)
class Hysteria2ExportResult:
    """Result metadata for Hysteria 2 config export."""

    output_dir: Path
    manifest_path: Path
    files: list[Path]


def export_hysteria2_configs(
    artifacts: SourceArtifacts,
    *,
    output_dir: Path,
    output_format: str,
    include_sensitive: bool,
    yes: bool,
    force: bool,
    config: AppConfig,
) -> Hysteria2ExportResult:
    """Export reconstructed Hysteria 2 client configs from protected source artifacts."""

    if output_format != "yaml":
        raise StorageError("Only YAML Hysteria 2 exports are implemented.")
    if not include_sensitive:
        raise SensitiveExportError(
            "Hysteria 2 config exports contain credentials and require --include-sensitive."
        )
    if config.raw_exports.require_confirmation and not yes:
        raise SensitiveExportError("Hysteria 2 config export requires acknowledgement; pass --yes.")
    root = output_dir.expanduser()
    if root.exists() and root.is_symlink():
        raise StorageError("Refusing to write through a symlinked output directory.")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    root = root.resolve()
    if force:
        _clear_known_paths(root)
    elif any(root.iterdir()):
        raise StorageError("Hysteria 2 export output directory is not empty; pass --force.")

    files: list[Path] = []
    manifest: dict[str, Any] = {
        "run_id": str(uuid.uuid4()),
        "created_at": datetime.now(UTC).isoformat(),
        "source": artifacts.source.display,
        "artifact_kind": "reconstructed_hysteria2_client_config",
        "fidelity": ExportFidelity.RECONSTRUCTED.value,
        "credentials_included": True,
        "configurations": [],
    }
    for item in artifacts.source_items:
        payload = item.reconstructed_outbound
        if not _is_hysteria2_payload(payload):
            continue
        if payload is None:
            continue
        path = root / f"{item.index:03d}-hysteria2-client.yaml"
        _write_yaml(path, payload, force=force)
        files.append(path)
        manifest["configurations"].append(
            {
                "index": item.index,
                "display_name": item.display_name,
                "source_format": item.source_format,
                "file": path.relative_to(root).as_posix(),
                "label": "reconstructed Hysteria 2 client config",
                "fidelity": ExportFidelity.RECONSTRUCTED.value,
            }
        )
    manifest_path = root / "manifest.json"
    _write_json(manifest_path, manifest, force=force)
    files.append(manifest_path)
    return Hysteria2ExportResult(output_dir=root, manifest_path=manifest_path, files=files)


def _is_hysteria2_payload(value: dict[str, Any] | None) -> bool:
    if not isinstance(value, dict):
        return False
    metadata = value.get("_xsa_export_metadata")
    return (
        isinstance(metadata, dict)
        and metadata.get("artifact_kind") == "reconstructed_hysteria2_client_config"
    )


def _write_yaml(path: Path, value: dict[str, Any], *, force: bool) -> None:
    payload = dict(value)
    _write_bytes(
        path,
        yaml.safe_dump(payload, sort_keys=False, allow_unicode=True).encode("utf-8"),
        force=force,
    )


def _write_json(path: Path, value: Any, *, force: bool) -> None:
    _write_bytes(
        path,
        orjson.dumps(value, option=orjson.OPT_INDENT_2 | orjson.OPT_APPEND_NEWLINE),
        force=force,
    )


def _write_bytes(path: Path, data: bytes, *, force: bool) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    if path.exists() and path.is_symlink():
        raise StorageError("Refusing to overwrite a symlinked Hysteria 2 export file.")
    if path.exists() and not force:
        raise StorageError(f"Refusing to overwrite existing file: {path.name}")
    temporary = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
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


def _clear_known_paths(root: Path) -> None:
    for target in [root / "manifest.json", *root.glob("*-hysteria2-client.yaml")]:
        if not target.exists() and not target.is_symlink():
            continue
        if target.is_symlink():
            raise StorageError("Refusing to clear a symlinked Hysteria 2 export path.")
        if target.is_dir():
            shutil.rmtree(target)
        else:
            target.unlink()
