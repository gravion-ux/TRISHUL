"""Gravion AI provider — TRISHUL's own local model family.

Gravion AI (by Priyanshu Kumar Thakur) ships JSON-weights sparse n-gram
classifier models that run fully offline: no daemon, no network, no API
key. The security model is ``gravion-shield``; ``gravion-core`` and
``gravion-chat`` are also usable.

Honest scope: a Gravion classifier returns a trained answer class with a
confidence score, not free-text generation. It fits structured
classification and routing verdicts (especially with ``json_mode``); for
long-form generative analysis, use a generative provider.

Gravion is an optional dependency. Install the ``gravion_ai`` package, or
point ``base_url`` at a local directory containing Gravion weights JSON
files (``<model>-weights.json``, optionally under ``data/``), or set
``GRAVION_WEIGHTS_DIR`` to such a directory. When Gravion is not
available, every call fails with a clear :class:`ProviderError` and no
other edition or provider is affected.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from backend.app.ai.base import AIProvider, AIRequest, AIResponse, ProviderError
from backend.app.models import ProviderKind

#: Models advertised when no catalog file can be read.
KNOWN_MODELS: tuple[str, ...] = ("gravion-shield", "gravion-core", "gravion-chat")

_INSTALL_HINT = (
    "Gravion AI is not available: install the gravion_ai package, or set "
    "the provider base URL / GRAVION_WEIGHTS_DIR to a local directory "
    "containing Gravion weights JSON files."
)


class GravionProvider(AIProvider):
    """Runs a local Gravion classifier model in-process."""

    kind = ProviderKind.GRAVION

    def __init__(
        self,
        *,
        base_url: str = "",
        model: str = "gravion-shield",
        api_key: str | None = None,
        timeout: int = 120,
        weights_artifact: dict[str, Any] | None = None,
    ) -> None:
        # base_url is a local weights directory here, not a network URL,
        # so the URL guard does not apply; nothing leaves the machine.
        self.base_url = (base_url or "").rstrip("/")
        self.model = model or "gravion-shield"
        self.api_key = api_key  # unused: Gravion needs no key
        self.timeout = timeout
        self._weights_artifact = weights_artifact
        self._model_instance: Any | None = None

    # -- weights resolution ------------------------------------------------

    def _candidate_dirs(self) -> list[Path]:
        dirs: list[Path] = []
        if self.base_url and "://" not in self.base_url:
            dirs.append(Path(self.base_url).expanduser())
        env_dir = os.environ.get("GRAVION_WEIGHTS_DIR")
        if env_dir:
            dirs.append(Path(env_dir).expanduser())
        try:
            from importlib import resources

            dirs.append(Path(str(resources.files("gravion_ai") / "data")))
        except Exception:  # noqa: BLE001 - optional dependency
            pass
        return dirs

    def _find_file(self, filename: str) -> Path | None:
        for directory in self._candidate_dirs():
            for candidate in (directory / filename, directory / "data" / filename):
                if candidate.is_file():
                    return candidate
        return None

    def _load_artifact(self) -> dict[str, Any]:
        if self._weights_artifact is not None:
            return self._weights_artifact
        path = self._find_file(f"{self.model}-weights.json")
        if path is None:
            raise ProviderError(_INSTALL_HINT)
        try:
            artifact = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ProviderError(f"Gravion weights at {path} are unreadable: {exc}") from exc
        if not isinstance(artifact, dict):
            raise ProviderError(f"Gravion weights at {path} are not a JSON object.")
        return artifact

    def _load_model(self) -> Any:
        if self._model_instance is not None:
            return self._model_instance
        try:
            from gravion_ai.core_model import GravionCoreLocalModel
        except Exception as exc:  # noqa: BLE001 - optional dependency
            raise ProviderError(_INSTALL_HINT) from exc
        self._model_instance = GravionCoreLocalModel(self._load_artifact())
        return self._model_instance

    # -- provider interface --------------------------------------------------

    async def complete(self, request: AIRequest) -> AIResponse:
        model = self._load_model()
        prompt = f"{request.system}\n{request.prompt}".strip() if request.system else request.prompt
        started = self._timer()
        try:
            label, confidence = model.score(prompt)
        except Exception as exc:  # noqa: BLE001 - surface as provider error
            raise ProviderError(f"Gravion model {self.model} failed: {exc}") from exc
        if not label:
            raise ProviderError(
                f"Gravion model {self.model} returned no confident classification "
                f"(confidence {confidence:.3f})."
            )
        if request.json_mode:
            text = json.dumps(
                {"classification": label, "confidence": round(float(confidence), 6)}
            )
        else:
            text = str(label)
        return AIResponse(
            text=text,
            model=self.model,
            provider=self.kind.value,
            latency_ms=self._elapsed(started),
            raw={"classification": label, "confidence": float(confidence)},
        )

    async def list_models(self) -> list[str]:
        catalog = self._find_file("models.json")
        if catalog is not None:
            try:
                data = json.loads(catalog.read_text(encoding="utf-8"))
                ids = [
                    entry["id"]
                    for entry in data.get("models", [])
                    if isinstance(entry, dict) and entry.get("id")
                ]
                if ids:
                    return ids
            except (OSError, ValueError):
                pass
        available = [
            name
            for name in KNOWN_MODELS
            if self._weights_artifact is not None
            or self._find_file(f"{name}-weights.json") is not None
        ]
        if not available:
            raise ProviderError(_INSTALL_HINT)
        return available
