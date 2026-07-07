"""Generated Xray client configuration exports."""

from __future__ import annotations

import os
import shutil
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import orjson

from xray_subscription_analyzer.artifacts import SourceArtifacts
from xray_subscription_analyzer.config import AppConfig
from xray_subscription_analyzer.errors import SensitiveExportError, StorageError
from xray_subscription_analyzer.models import ExportFidelity


@dataclass(frozen=True)
class ClientConfigBuildResult:
    """Result metadata for generated client config export."""

    output_paths: list[Path]
    manifest_path: Path


def build_client_configs(
    artifacts: SourceArtifacts,
    *,
    include_sensitive: bool,
    yes: bool,
    per_server: bool,
    combined: bool,
    output_dir: Path | None,
    output: Path | None,
    force: bool,
    config: AppConfig,
) -> ClientConfigBuildResult:
    """Generate validation-ready Xray client configurations."""

    if not include_sensitive:
        raise SensitiveExportError(
            "Generated client configurations contain credentials and require --include-sensitive."
        )
    if config.raw_exports.require_confirmation and not yes:
        raise SensitiveExportError(
            "Client configuration export requires acknowledgement; pass --yes."
        )
    if not per_server and not combined:
        raise StorageError("Select --per-server, --combined, or both.")

    root = (output_dir or Path("xsa-client-configs")).expanduser().resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    if force:
        _clear_known_config_paths(root)
    paths: list[Path] = []
    manifest: dict[str, Any] = {
        "run_id": str(uuid.uuid4()),
        "created_at": datetime.now(UTC).isoformat(),
        "source": artifacts.source.display,
        "artifact_kind": "generated_client_config",
        "fidelity": ExportFidelity.GENERATED.value,
        "generated_defaults": [
            "Local SOCKS inbound is generated for validation/use.",
            "Direct and block outbounds are added when not already present.",
        ],
        "configurations": [],
    }
    outbounds: list[dict[str, Any]] = []
    for item in artifacts.source_items:
        outbound = item.original_outbound or item.reconstructed_outbound
        if outbound is not None:
            outbounds.append(outbound)
    if per_server:
        for index, outbound in enumerate(outbounds, start=1):
            generated = _single_client_config(artifacts, outbound, index=index)
            path = root / f"{index:03d}-client-config.json"
            _write_json(path, generated, force=force)
            paths.append(path)
            manifest["configurations"].append(
                {
                    "index": index,
                    "file": path.relative_to(root).as_posix(),
                    "label": "generated client configuration",
                    "fidelity": ExportFidelity.GENERATED.value,
                }
            )
    if combined:
        combined_path = output.expanduser().resolve() if output else root / "combined-client.json"
        generated = _combined_client_config(artifacts, outbounds)
        _write_json(combined_path, generated, force=force)
        paths.append(combined_path)
        manifest["combined_file"] = (
            combined_path.relative_to(root).as_posix()
            if combined_path.is_relative_to(root)
            else str(combined_path)
        )
    manifest_path = root / "manifest.json"
    _write_json(manifest_path, manifest, force=force)
    return ClientConfigBuildResult(output_paths=paths, manifest_path=manifest_path)


def _single_client_config(
    artifacts: SourceArtifacts,
    outbound: dict[str, Any],
    *,
    index: int,
) -> dict[str, Any]:
    client = _base_client(artifacts)
    proxy = dict(outbound)
    proxy.setdefault("tag", f"proxy-{index:03d}")
    client["outbounds"] = [proxy, _direct_outbound(), _block_outbound()]
    return client


def _combined_client_config(
    artifacts: SourceArtifacts,
    outbounds: list[dict[str, Any]],
) -> dict[str, Any]:
    client = _base_client(artifacts)
    client["outbounds"] = [dict(outbound) for outbound in outbounds] + [
        _direct_outbound(),
        _block_outbound(),
    ]
    return client


def _base_client(artifacts: SourceArtifacts) -> dict[str, Any]:
    client: dict[str, Any] = {
        "_xsa_export_metadata": {
            "label": "generated client configuration",
            "fidelity": ExportFidelity.GENERATED.value,
        },
        "log": artifacts.globals.get("log", {"loglevel": "warning"}),
        "inbounds": [
            {
                "tag": "xsa-local-socks",
                "listen": "127.0.0.1",
                "port": 10808,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
            }
        ],
    }
    for key in ["dns", "routing", "policy", "observatory", "burstObservatory"]:
        if key in artifacts.globals:
            client[key] = artifacts.globals[key]
    return client


def _direct_outbound() -> dict[str, Any]:
    return {"protocol": "freedom", "tag": "direct"}


def _block_outbound() -> dict[str, Any]:
    return {"protocol": "blackhole", "tag": "block"}


def _write_json(path: Path, value: Any, *, force: bool) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    if path.exists() and not force:
        raise StorageError(f"Refusing to overwrite existing file: {path}")
    temporary = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(
                orjson.dumps(value, option=orjson.OPT_INDENT_2 | orjson.OPT_APPEND_NEWLINE)
            )
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        os.chmod(path, 0o600)
    except Exception:
        if temporary.exists():
            temporary.unlink()
        raise


def _clear_known_config_paths(root: Path) -> None:
    targets = [
        root / "manifest.json",
        root / "validation.json",
        root / "combined-client.json",
        *root.glob("*-client-config.json"),
    ]
    for target in targets:
        if not target.exists() and not target.is_symlink():
            continue
        if target.is_symlink():
            raise StorageError("Refusing to clear a symlinked generated config path.")
        if target.is_dir():
            shutil.rmtree(target)
        else:
            target.unlink()
