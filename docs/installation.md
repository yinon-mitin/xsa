# Installation

Development checkout:

```bash
python -m pip install -e ".[dev]"
xsa doctor
```

Requirements:

- Python 3.12 or newer.
- Xray-core for Xray-compatible validation.
- Official Hysteria binary for Hysteria 2 validation.
- Optional local GeoIP databases for GeoIP enrichment.

Shell completion is provided by Typer:

```bash
xsa --install-completion
xsa --show-completion
```

Typer supports common shells including zsh, bash, and fish when available in
your environment.

