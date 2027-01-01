"""Persistent slot allocation and dynamic country discovery.

Country slots are no longer a fixed list.  A persisted allocation table maps
each ISO country code to a stable slot index (and therefore stable ports,
subnets, state directory and credentials).  Existing JP/AU/KR live identities
are preserved; new countries receive the lowest free index.
"""

from __future__ import annotations

import re
import time
from pathlib import Path

from .catalog import CatalogClient, country_name, valid_country_code
from .config import (
    COUNTRY_INDEX,
    DEFAULT_STATE_ROOT,
    DEFAULT_WORKSPACE,
    LEGACY_COUNTRY_INDEX,
    MAX_SLOTS,
    make_slot,
)
from .state import file_lock, read_dict, write_json

ALLOC_SCHEMA = "slot-allocations-v1"
_NODE_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$")


def normalize_allocation_key(key: str) -> str:
    value = str(key or "").strip()
    if len(value) == 2 and value.isalpha():
        return value.upper()
    value = value.lower()
    if not _NODE_KEY_RE.fullmatch(value):
        raise ValueError(f"invalid slot/node key: {key!r}")
    if value.startswith(("psiphon-", "riseup-")):
        suffix = value.split("-", 1)[1]
        if len(suffix) != 2 or not suffix.isalpha():
            raise ValueError(f"invalid provider node key: {key!r}")
    return value


def allocation_path(state_root: Path | str = DEFAULT_STATE_ROOT) -> Path:
    return Path(state_root) / "slots.json"


def _read_table(path: Path) -> dict:
    raw = read_dict(path)
    countries = raw.get("countries")
    if not isinstance(countries, dict):
        countries = {}
    clean: dict[str, int] = {}
    used: set[int] = set()
    # Preserve legacy live identities first if present in the table.
    for code, value in countries.items():
        if not isinstance(code, str) or not _NODE_KEY_RE.fullmatch(code):
            continue
        if not isinstance(value, int) or isinstance(value, bool):
            continue
        if not (1 <= value <= MAX_SLOTS) or value in used:
            continue
        try:
            normalized = normalize_allocation_key(code)
        except ValueError:
            continue
        if normalized in clean:
            continue
        clean[normalized] = value
        used.add(value)
    return {
        "schema": ALLOC_SCHEMA,
        "updated": int(raw.get("updated") or 0),
        "countries": clean,
    }


def load_allocations(state_root: Path | str = DEFAULT_STATE_ROOT) -> dict[str, int]:
    table = _read_table(allocation_path(state_root))
    countries = dict(table["countries"])
    # Always reserve legacy live indices so an inactive JP/AU/KR can return
    # with its original link identity and a new country can never steal it.
    for code, index in LEGACY_COUNTRY_INDEX.items():
        if code not in countries and index not in countries.values():
            countries[code] = index
    return countries


def save_allocations(state_root: Path | str, countries: dict[str, int]) -> None:
    path = allocation_path(state_root)
    path.parent.mkdir(parents=True, exist_ok=True)
    write_json(path, {
        "schema": ALLOC_SCHEMA,
        "updated": int(time.time()),
        "countries": {k: countries[k] for k in sorted(countries)},
    })


def allocate_index(
    state_root: Path | str,
    code: str,
    tcp443_policy: str | None = None,
) -> int:
    code = normalize_allocation_key(code)
    if len(code) == 2 and not valid_country_code(code):
        raise ValueError(f"unsupported country code: {code}")
    path = allocation_path(state_root)
    with file_lock(Path(state_root) / ".alloc.lock"):
        table = _read_table(path)
        countries = dict(table["countries"])
        for legacy_code, legacy_index in LEGACY_COUNTRY_INDEX.items():
            if legacy_code not in countries and legacy_index not in countries.values():
                countries[legacy_code] = legacy_index
        if code in countries:
            if table["countries"] != countries or not path.exists():
                save_allocations(state_root, countries)
            return countries[code]
        used = set(countries.values())
        available = next(
            (i for i in range(1, MAX_SLOTS + 1) if i not in used),
            None,
        )
        if available is None:
            raise ValueError("slot allocation capacity exhausted")
        countries[code] = available
        save_allocations(state_root, countries)
        return available


def discover_slots(
    *,
    state_root: Path | str = DEFAULT_STATE_ROOT,
    netns_prefix: str = "netns",
    subnet_base: str = "10.210.0.0/16",
    probe_subnet_base: str = "10.250.0.0/16",
    test_mode: bool = False,
    base_ports: dict[str, int] | None = None,
    workspace: Path | str | None = None,
    tcp443_policy: str | None = None,
    client: CatalogClient | None = None,
    force_refresh: bool = False,
) -> list:
    """Discover all currently available VPN Gate countries as SlotConfigs."""
    client = client or CatalogClient(state_root=state_root)
    catalog = client.refresh(force=force_refresh)
    codes = [
        code
        for code in sorted(
            (catalog.get("countries") or {}).keys()
        )
        if int(
            ((catalog.get("countries") or {}).get(code) or {}).get("candidate_count") or 0
        ) > 0
    ]
    result = []
    for code in codes:
        index = allocate_index(state_root, code, tcp443_policy)
        entry = client.entry(code)
        name = entry.name if entry is not None else country_name(code)
        result.append(make_slot(
            code,
            index,
            state_root=state_root,
            netns_prefix=netns_prefix,
            subnet_base=subnet_base,
            probe_subnet_base=probe_subnet_base,
            test_mode=test_mode,
            base_ports=base_ports,
            workspace=workspace,
            tcp443_policy=tcp443_policy,
            country_name_value=name,
        ))
    return result


def slot_for_country(
    code: str,
    state_root: Path | str = DEFAULT_STATE_ROOT,
    **kwargs,
) -> object:
    code = str(code).strip().upper()
    index = allocate_index(state_root, code, kwargs.get("tcp443_policy"))
    return make_slot(
        code,
        index,
        state_root=state_root,
        country_name_value=kwargs.pop("country_name_value", None) or country_name(code),
        **kwargs,
    )


def slot_from_key(
    key: str,
    state_root: Path | str = DEFAULT_STATE_ROOT,
    **kwargs,
):
    """Rebuild a SlotConfig from an allocation key (country or provider node)."""
    key = normalize_allocation_key(key)
    allocations = load_allocations(state_root)
    index = allocations.get(key)
    if index is None:
        index = allocate_index(state_root, key, kwargs.get("tcp443_policy"))
    country = key
    provider = "vpn-gate"
    node_id = ""
    provider_label = ""
    socks_host = ""
    if key.startswith("psiphon-"):
        country = key.split("-", 1)[1].upper()
        provider = "psiphon"
        node_id = key
        provider_label = "Psiphon"
        socks_host = "127.0.0.1"
    elif key.startswith("riseup-"):
        country = key.split("-", 1)[1].upper()
        provider = "riseup"
        node_id = key
        provider_label = "Riseup"
    name = kwargs.pop("country_name_value", None)
    if not name:
        try:
            from .catalog import CatalogClient
            entry = CatalogClient(state_root=state_root, ttl=0).entry(country)
            name = entry.name if entry is not None else country_name(country)
        except Exception:
            name = country_name(country)
    return make_slot(
        country,
        index,
        state_root=state_root,
        country_name_value=name,
        provider=provider,
        node_id=node_id,
        provider_label=provider_label,
        socks_host=socks_host,
        **kwargs,
    )
