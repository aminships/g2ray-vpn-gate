"""Unified long-running supervisor.

One process owns the direct node, dynamic country discovery, the slot
ingress/tunnels, per-slot state-machine threads, the pure handoff link files,
the clean-IP scanner and the public tunnel health monitor.  The shell guardian
and supervisor restart this process if it ever exits.
"""

from __future__ import annotations

import signal
import threading
import time
from pathlib import Path

from . import direct, enhanced, gateway, ipscan, links, public_health
from .catalog import CatalogClient, country_name
from .config import DEFAULT_STATE_ROOT, DEFAULT_WORKSPACE, SlotConfig, make_slot
from .engine import SlotEngine
from .slots import allocate_index

DEFAULT_CATALOG_INTERVAL = 30.0


def _log(message: str) -> None:
    print(message, flush=True)


def _ensure_once(
    workspace: Path,
    slots: list[SlotConfig],
    root: Path,
    *,
    scan_ips: bool = True,
) -> None:
    try:
        direct.ensure_direct(workspace)
    except Exception as exc:  # noqa: BLE001 - keep supervising other components
        _log(f"[supervisor] direct ensure failed: {exc}")
    try:
        gateway.ensure_ready(slots, root)
    except Exception as exc:  # noqa: BLE001
        _log(f"[supervisor] slot ingress ensure failed: {exc}")
    try:
        links.write_all_links(workspace, slots)
    except Exception as exc:  # noqa: BLE001
        _log(f"[supervisor] link file update failed: {exc}")
    try:
        enhanced.ensure_enhanced(
            workspace, slots, root, start=True, scan_ips=scan_ips, log=_log,
        )
    except Exception as exc:  # noqa: BLE001 - enhanced is isolated
        _log(f"[supervisor] enhanced stack ensure failed: {exc}")


class DynamicSlots:
    """Reconcile the persisted slot allocations with the live catalog."""

    def __init__(
        self,
        state_root: Path,
        workspace: Path,
        *,
        client: CatalogClient | None = None,
        slot_options: dict | None = None,
    ):
        self.state_root = Path(state_root)
        self.workspace = Path(workspace)
        self.client = client or CatalogClient(state_root=self.state_root)
        options = dict(slot_options or {})
        options.setdefault("state_root", self.state_root)
        options.setdefault("workspace", self.workspace)
        self.slot_options = options

    def _make_slot(self, code: str) -> SlotConfig:
        index = allocate_index(
            self.state_root, code, self.slot_options.get("tcp443_policy"),
        )
        entry = self.client.entry(code)
        name = entry.name if entry is not None else country_name(code)
        options = dict(self.slot_options)
        options.pop("country_name_value", None)
        return make_slot(
            code, index, country_name_value=name, **options,
        )

    def refresh(self) -> tuple[list[SlotConfig], bool]:
        self.client.refresh()
        catalog = self.client.catalog()
        countries = catalog.get("countries") if isinstance(catalog, dict) else {}
        if not isinstance(countries, dict):
            countries = {}
        codes = sorted(
            code for code, value in countries.items()
            if isinstance(value, dict) and int(value.get("candidate_count") or 0) > 0
        )
        current = {code: self._make_slot(code) for code in codes}
        return [current[code] for code in codes], True


def _start_engine(
    slot: SlotConfig, fetcher=None,
) -> tuple[SlotEngine, threading.Event, threading.Thread]:
    engine = SlotEngine(slot, log=_log, fetcher=fetcher)
    stop_event = threading.Event()
    thread = threading.Thread(
        target=engine.loop,
        args=(stop_event.is_set,),
        name=f"slot-{slot.country}",
        daemon=True,
    )
    thread.start()
    return engine, stop_event, thread


def _stop_engine(slot: SlotConfig, engine: SlotEngine, stop_event: threading.Event,
                 thread: threading.Thread | None) -> None:
    stop_event.set()
    try:
        gateway.stop_tunnel(slot)
    except Exception as exc:  # noqa: BLE001
        _log(f"[{slot.country}] stop tunnel during retirement failed: {exc}")
    try:
        engine.stop_openvpn()
        engine.stop_socks()
        engine.ns.down()
        engine.clear_current()
        engine.set_state("STOPPED", reason="country unavailable in catalog")
    except Exception as exc:  # noqa: BLE001
        _log(f"[{slot.country}] retirement cleanup failed: {exc}")
    if thread is not None and thread.is_alive():
        thread.join(timeout=1.0)


def run_daemon(
    slots: list[SlotConfig],
    *,
    workspace: Path = DEFAULT_WORKSPACE,
    interval: float = 5.0,
    auto_countries: bool = False,
    state_root: Path | None = None,
    slot_options: dict | None = None,
    catalog_interval: float | None = None,
) -> int:
    active_slots: list[SlotConfig] = list(slots)
    root = (
        Path(state_root)
        if state_root is not None
        else (active_slots[0].state_root if active_slots else DEFAULT_STATE_ROOT)
    )
    stop = threading.Event()
    dynamic = None
    if auto_countries:
        dynamic = DynamicSlots(
            root, workspace, slot_options=slot_options,
        )
        discovered, _ = dynamic.refresh()
        active_slots[:] = discovered
    elif state_root is not None:
        root = Path(state_root)

    def _signal(_signum=None, _frame=None):
        stop.set()

    signal.signal(signal.SIGTERM, _signal)
    signal.signal(signal.SIGINT, _signal)

    _ensure_once(workspace, list(active_slots), root, scan_ips=True)

    def _engine_fetcher(slot: SlotConfig):
        if dynamic is None:
            return None
        return lambda: dynamic.client.candidates_for(slot.country)

    engines: dict[str, tuple[SlotEngine, threading.Event, threading.Thread]] = {}
    for slot in list(active_slots):
        engines[slot.country] = _start_engine(slot, _engine_fetcher(slot))

    health_thread = threading.Thread(
        target=public_health.run_loop,
        # run_loop/tick operate on the isolated enhanced root, not the legacy
        # slot state root that also holds meta.json for legacy slots.
        args=(enhanced.enhanced_root(root), active_slots, stop, _log),
        name="public-health",
        daemon=True,
    )
    health_thread.start()
    ip_thread = threading.Thread(
        target=ipscan.run_ip_health_loop,
        args=(root, workspace, lambda: list(active_slots), stop, _log),
        name="ip-health",
        daemon=True,
    )
    ip_thread.start()
    _log(f"[supervisor] daemon started for {', '.join(s.country for s in active_slots)}")

    now_monotonic = time.monotonic()
    next_ensure = now_monotonic + interval
    catalog_every = (
        float(catalog_interval)
        if catalog_interval is not None
        else DEFAULT_CATALOG_INTERVAL
    )
    next_catalog = now_monotonic + catalog_every
    while not stop.is_set():
        now = time.monotonic()
        if dynamic is not None and now >= next_catalog:
            next_catalog = now + catalog_every
            try:
                desired, _ = dynamic.refresh()
                desired_by_code = {slot.country: slot for slot in desired}
                current_by_code = {slot.country: slot for slot in active_slots}
                removed = [
                    code for code in current_by_code
                    if code not in desired_by_code
                ]
                added = [
                    code for code in desired_by_code
                    if code not in current_by_code
                ]
                if removed or added:
                    for code in removed:
                        entry = engines.pop(code, None)
                        if entry is not None:
                            engine, ev, thread = entry
                            _stop_engine(
                                current_by_code[code], engine, ev, thread,
                            )
                    active_slots[:] = desired
                    for code in added:
                        slot = desired_by_code[code]
                        engines[code] = _start_engine(
                            slot, _engine_fetcher(slot),
                        )
                    _log(
                        "[supervisor] catalog reconciled: added="
                        f"{','.join(added) or '-'} removed="
                        f"{','.join(removed) or '-'}"
                    )
                    _ensure_once(
                        workspace, list(active_slots), root, scan_ips=True,
                    )
            except Exception as exc:  # noqa: BLE001 - catalog refresh must not die
                _log(f"[supervisor] catalog reconcile failed: {exc}")
        if now >= next_ensure:
            _ensure_once(
                workspace, list(active_slots), root, scan_ips=False,
            )
            next_ensure = now + interval
        slots_now = list(active_slots)
        try:
            links.write_all_links(workspace, slots_now)
        except Exception as exc:  # noqa: BLE001
            _log(f"[supervisor] link file update failed: {exc}")
        try:
            enhanced.refresh_enhanced_links(workspace, slots_now, root)
        except Exception as exc:  # noqa: BLE001 - enhanced is isolated
            _log(f"[supervisor] enhanced link update failed: {exc}")
        stop.wait(0.5)
    _log("[supervisor] daemon stopping")
    return 0
