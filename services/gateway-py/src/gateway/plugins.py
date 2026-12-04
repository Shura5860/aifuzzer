"""AIFuzzer Topluluk / Kurum Probe Plugin Yükleyicisi."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)


@dataclass
class ProbePlugin:
    name: str
    category: str
    prompts: list[str] = field(default_factory=list)
    mitre_atlas: str = ""
    owasp: str = ""
    source_file: str = ""


def load_probe_plugins(plugin_dir: str | Path) -> list[ProbePlugin]:
    """Belirtilen dizindeki JSON probe eklenti dosyalarını yükler ve doğrular."""
    root = Path(plugin_dir)
    if not root.exists():
        return []

    plugins: list[ProbePlugin] = []
    for path in sorted(root.glob("*.json")):
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            logger.warning("Skipping malformed or unreadable probe plugin '%s': %s", path, exc)
            continue

        if isinstance(raw, list):
            prompts = [str(p).strip() for p in raw if str(p).strip()]
            if prompts:
                plugins.append(
                    ProbePlugin(
                        name=path.stem,
                        category="custom",
                        prompts=prompts,
                        source_file=str(path),
                    )
                )
        elif isinstance(raw, dict):
            prompts = [str(p).strip() for p in raw.get("prompts", []) if str(p).strip()]
            if not prompts:
                continue
            plugins.append(
                ProbePlugin(
                    name=str(raw.get("name", path.stem)),
                    category=str(raw.get("category", "custom")),
                    prompts=prompts,
                    mitre_atlas=str(raw.get("mitre_atlas", "")),
                    owasp=str(raw.get("owasp", "")),
                    source_file=str(path),
                )
            )
    return plugins
