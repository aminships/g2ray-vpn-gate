"""Shared provider-slot discovery for Psiphon and Riseup egress nodes."""

from __future__ import annotations

from pathlib import Path

from . import psiphon, riseup
from .config import DEFAULT_STATE_ROOT


def discover_provider_slots(
    state_root: Path | str = DEFAULT_STATE_ROOT,
    *,
    slot_options: dict | None = None,
    riseup_catalog: riseup.RiseupCatalog | None = None,
    allow_psiphon_download: bool = True,
    log=None,
) -> list:
    root = Path(state_root)
    options = dict(slot_options or {})
    options.pop("state_root", None)
    options.pop("workspace", None)
    workspace = (slot_options or {}).get("workspace")
    slots = []
    try:
        slots.extend(psiphon.discover_psiphon_slots(
            root,
            workspace=workspace,
            allow_download=allow_psiphon_download,
            log=log,
            **options,
        ))
    except Exception as exc:  # noqa: BLE001 - one provider must not stop others
        if log is not None:
            log(f"[providers] Psiphon discovery failed: {exc}")
    try:
        slots.extend(riseup.discover_riseup_slots(
            root,
            workspace=workspace,
            catalog=riseup_catalog,
            **options,
        ))
    except Exception as exc:  # noqa: BLE001
        if log is not None:
            log(f"[providers] Riseup discovery failed: {exc}")
    return slots
