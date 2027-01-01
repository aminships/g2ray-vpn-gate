"""Dynamic VPN Gate country catalog.

The catalog is the single source of truth for which countries currently have
usable VPN Gate relays and for their canonical full country names.  Country
availability is never hardcoded; it is rebuilt from the live VPN Gate API
snapshot.
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import api
from .state import read_json, write_json

SCHEMA = "vpn-gate-country-catalog-v1"
DEFAULT_TTL = 60.0

# ISO 3166-1 alpha-2 -> canonical English short country name.  This is standard
# reference metadata used to render accurate labels; it does not decide which
# countries are available (that always comes from the live VPN Gate API).
COUNTRY_NAMES: dict[str, str] = {
    "AD": "Andorra", "AE": "United Arab Emirates", "AF": "Afghanistan",
    "AG": "Antigua and Barbuda", "AI": "Anguilla", "AL": "Albania",
    "AM": "Armenia", "AO": "Angola", "AQ": "Antarctica", "AR": "Argentina",
    "AS": "American Samoa", "AT": "Austria", "AU": "Australia", "AW": "Aruba",
    "AX": "Aland Islands", "AZ": "Azerbaijan", "BA": "Bosnia and Herzegovina",
    "BB": "Barbados", "BD": "Bangladesh", "BE": "Belgium",
    "BF": "Burkina Faso", "BG": "Bulgaria", "BH": "Bahrain", "BI": "Burundi",
    "BJ": "Benin", "BL": "Saint Barthelemy", "BM": "Bermuda",
    "BN": "Brunei Darussalam", "BO": "Bolivia", "BQ": "Bonaire",
    "BR": "Brazil", "BS": "Bahamas", "BT": "Bhutan", "BV": "Bouvet Island",
    "BW": "Botswana", "BY": "Belarus", "BZ": "Belize", "CA": "Canada",
    "CC": "Cocos Islands", "CD": "Democratic Republic of the Congo",
    "CF": "Central African Republic", "CG": "Congo", "CH": "Switzerland",
    "CI": "Cote d'Ivoire", "CK": "Cook Islands", "CL": "Chile",
    "CM": "Cameroon", "CN": "China", "CO": "Colombia", "CR": "Costa Rica",
    "CU": "Cuba", "CV": "Cabo Verde", "CW": "Curacao", "CX": "Christmas Island",
    "CY": "Cyprus", "CZ": "Czechia", "DE": "Germany", "DJ": "Djibouti",
    "DK": "Denmark", "DM": "Dominica", "DO": "Dominican Republic",
    "DZ": "Algeria", "EC": "Ecuador", "EE": "Estonia", "EG": "Egypt",
    "EH": "Western Sahara", "ER": "Eritrea", "ES": "Spain", "ET": "Ethiopia",
    "FI": "Finland", "FJ": "Fiji", "FK": "Falkland Islands",
    "FM": "Micronesia", "FO": "Faroe Islands", "FR": "France", "GA": "Gabon",
    "GB": "United Kingdom", "GD": "Grenada", "GE": "Georgia",
    "GF": "French Guiana", "GG": "Guernsey", "GH": "Ghana",
    "GI": "Gibraltar", "GL": "Greenland", "GM": "Gambia", "GN": "Guinea",
    "GP": "Guadeloupe", "GQ": "Equatorial Guinea", "GR": "Greece",
    "GS": "South Georgia", "GT": "Guatemala", "GU": "Guam", "GW": "Guinea-Bissau",
    "GY": "Guyana", "HK": "Hong Kong", "HM": "Heard Island",
    "HN": "Honduras", "HR": "Croatia", "HT": "Haiti", "HU": "Hungary",
    "ID": "Indonesia", "IE": "Ireland", "IL": "Israel", "IM": "Isle of Man",
    "IN": "India", "IO": "British Indian Ocean Territory", "IQ": "Iraq",
    "IR": "Iran", "IS": "Iceland", "IT": "Italy", "JE": "Jersey",
    "JM": "Jamaica", "JO": "Jordan", "JP": "Japan", "KE": "Kenya",
    "KG": "Kyrgyzstan", "KH": "Cambodia", "KI": "Kiribati", "KM": "Comoros",
    "KN": "Saint Kitts and Nevis", "KP": "North Korea", "KR": "South Korea",
    "KW": "Kuwait", "KY": "Cayman Islands", "KZ": "Kazakhstan",
    "LA": "Laos", "LB": "Lebanon", "LC": "Saint Lucia", "LI": "Liechtenstein",
    "LK": "Sri Lanka", "LR": "Liberia", "LS": "Lesotho", "LT": "Lithuania",
    "LU": "Luxembourg", "LV": "Latvia", "LY": "Libya", "MA": "Morocco",
    "MC": "Monaco", "MD": "Moldova", "ME": "Montenegro",
    "MF": "Saint Martin", "MG": "Madagascar", "MH": "Marshall Islands",
    "MK": "North Macedonia", "ML": "Mali", "MM": "Myanmar", "MN": "Mongolia",
    "MO": "Macao", "MP": "Northern Mariana Islands", "MQ": "Martinique",
    "MR": "Mauritania", "MS": "Montserrat", "MT": "Malta", "MU": "Mauritius",
    "MV": "Maldives", "MW": "Malawi", "MX": "Mexico", "MY": "Malaysia",
    "MZ": "Mozambique", "NA": "Namibia", "NC": "New Caledonia",
    "NE": "Niger", "NF": "Norfolk Island", "NG": "Nigeria", "NI": "Nicaragua",
    "NL": "Netherlands", "NO": "Norway", "NP": "Nepal", "NR": "Nauru",
    "NU": "Niue", "NZ": "New Zealand", "OM": "Oman", "PA": "Panama",
    "PE": "Peru", "PF": "French Polynesia", "PG": "Papua New Guinea",
    "PH": "Philippines", "PK": "Pakistan", "PL": "Poland",
    "PM": "Saint Pierre and Miquelon", "PN": "Pitcairn", "PR": "Puerto Rico",
    "PS": "Palestine", "PT": "Portugal", "PW": "Palau", "PY": "Paraguay",
    "QA": "Qatar", "RE": "Reunion", "RO": "Romania", "RS": "Serbia",
    "RU": "Russia", "RW": "Rwanda", "SA": "Saudi Arabia", "SB": "Solomon Islands",
    "SC": "Seychelles", "SD": "Sudan", "SE": "Sweden", "SG": "Singapore",
    "SH": "Saint Helena", "SI": "Slovenia", "SJ": "Svalbard and Jan Mayen",
    "SK": "Slovakia", "SL": "Sierra Leone", "SM": "San Marino",
    "SN": "Senegal", "SO": "Somalia", "SR": "Suriname", "SS": "South Sudan",
    "ST": "Sao Tome and Principe", "SV": "El Salvador", "SX": "Sint Maarten",
    "SY": "Syria", "SZ": "Eswatini", "TC": "Turks and Caicos Islands",
    "TD": "Chad", "TF": "French Southern Territories", "TG": "Togo",
    "TH": "Thailand", "TJ": "Tajikistan", "TK": "Tokelau",
    "TL": "Timor-Leste", "TM": "Turkmenistan", "TN": "Tunisia", "TO": "Tonga",
    "TR": "Turkey", "TT": "Trinidad and Tobago", "TV": "Tuvalu",
    "TW": "Taiwan", "TZ": "Tanzania", "UA": "Ukraine", "UG": "Uganda",
    "UM": "United States Minor Outlying Islands", "US": "United States",
    "UY": "Uruguay", "UZ": "Uzbekistan", "VA": "Holy See",
    "VC": "Saint Vincent and the Grenadines", "VE": "Venezuela",
    "VG": "British Virgin Islands", "VI": "U.S. Virgin Islands",
    "VN": "Vietnam", "VU": "Vanuatu", "WF": "Wallis and Futuna",
    "WS": "Samoa", "YE": "Yemen", "YT": "Mayotte", "ZA": "South Africa",
    "ZM": "Zambia", "ZW": "Zimbabwe",
}


def valid_country_code(code: object) -> bool:
    return (
        isinstance(code, str)
        and len(code) == 2
        and code.isalpha()
        and code.isupper()
    )


def country_name(code: str) -> str:
    value = str(code or "").strip().upper()
    return COUNTRY_NAMES.get(value, value)


@dataclass
class CountryEntry:
    code: str
    name: str
    country_long: str
    server_count: int = 0
    candidates: list[api.RelayCandidate] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "code": self.code,
            "name": self.name,
            "country_long": self.country_long,
            "server_count": self.server_count,
            "candidate_count": len(self.candidates),
            "candidates": [candidate.as_dict() for candidate in self.candidates],
        }


def build_catalog(raw: str) -> dict:
    """Parse a full VPN Gate CSV snapshot into countries and candidates."""
    groups: dict[str, CountryEntry] = {}
    for fields in api.parse_rows(raw):
        try:
            candidate = api.parse_row(fields)
        except (ValueError, IndexError):
            continue
        code = candidate.country.strip().upper()
        if not valid_country_code(code):
            continue
        if candidate.api_ping <= 0 or candidate.api_speed <= 0:
            continue
        if not candidate.config_text:
            continue
        entry = groups.get(code)
        if entry is None:
            fallback = (candidate.country_long or "").strip()
            entry = CountryEntry(
                code=code,
                name=COUNTRY_NAMES.get(code) or fallback or code,
                country_long=fallback or COUNTRY_NAMES.get(code, code),
            )
            groups[code] = entry
        entry.server_count += 1
        entry.candidates.append(candidate)
    countries = {}
    for code in sorted(groups):
        entry = groups[code]
        entry.candidates.sort(
            key=lambda c: (c.api_ping, -c.api_speed, -c.score, c.ip)
        )
        countries[code] = entry
    return {
        "schema": SCHEMA,
        "updated": int(time.time()),
        "countries": {
            code: {
                "code": entry.code,
                "name": entry.name,
                "country_long": entry.country_long,
                "server_count": entry.server_count,
                "candidate_count": len(entry.candidates),
            }
            for code, entry in countries.items()
        },
    }


def catalog_codes(catalog: dict) -> list[str]:
    countries = catalog.get("countries") if isinstance(catalog, dict) else {}
    if not isinstance(countries, dict):
        return []
    return sorted(
        code for code, value in countries.items()
        if isinstance(value, dict) and int(value.get("candidate_count") or 0) > 0
    )


class CatalogClient:
    """Thread-safe VPN Gate catalog with a shared TTL cache."""

    def __init__(
        self,
        state_root: Path | str | None = None,
        *,
        ttl: float = DEFAULT_TTL,
        fetcher=None,
        clock=None,
    ):
        self.state_root = Path(state_root) if state_root else None
        self.ttl = float(ttl)
        self.fetcher = fetcher or api.fetch_raw
        self.clock = clock or time.time
        self._lock = threading.RLock()
        self._raw = ""
        self._catalog: dict = {"schema": SCHEMA, "updated": 0, "countries": {}}
        self._loaded_at = 0.0
        self._fetched_at = 0.0
        self._stale = False
        self._last_error = ""
        self._entries: dict[str, CountryEntry] = {}
        self._load_cache()

    @property
    def cache_path(self) -> Path | None:
        if self.state_root is None:
            return None
        return self.state_root / "catalog.json"

    def _load_cache(self) -> None:
        path = self.cache_path
        if path is None:
            return
        cached = read_json(path, {})
        if not isinstance(cached, dict):
            return
        raw = cached.get("raw")
        if isinstance(raw, str) and raw.strip():
            try:
                catalog = build_catalog(raw)
            except Exception:
                return
            if catalog_codes(catalog):
                fetched_at = float(cached.get("updated") or 0)
                self._apply(raw, catalog, fetched_at=fetched_at)
                self._loaded_at = fetched_at

    def _apply(self, raw: str, catalog: dict, *, fetched_at: float) -> None:
        entries: dict[str, CountryEntry] = {}
        for fields in api.parse_rows(raw):
            try:
                candidate = api.parse_row(fields)
            except (ValueError, IndexError):
                continue
            code = candidate.country.strip().upper()
            if code not in catalog["countries"]:
                continue
            if candidate.api_ping <= 0 or candidate.api_speed <= 0:
                continue
            if not candidate.config_text:
                continue
            entry = entries.get(code)
            if entry is None:
                fallback = (candidate.country_long or "").strip()
                entry = CountryEntry(
                    code=code,
                    name=COUNTRY_NAMES.get(code) or fallback or code,
                    country_long=fallback or COUNTRY_NAMES.get(code, code),
                )
                entries[code] = entry
            entry.server_count += 1
            entry.candidates.append(candidate)
        for entry in entries.values():
            entry.candidates.sort(
                key=lambda c: (c.api_ping, -c.api_speed, -c.score, c.ip)
            )
        self._raw = raw
        self._catalog = catalog
        self._entries = entries
        self._fetched_at = fetched_at
        self._stale = False

    def refresh(self, *, force: bool = False) -> dict:
        now = self.clock()
        with self._lock:
            if (
                not force
                and self._raw
                and now - self._loaded_at < self.ttl
            ):
                return self._catalog
        try:
            raw = self.fetcher()
        except Exception as exc:  # noqa: BLE001 - API outage keeps last good catalog
            with self._lock:
                self._last_error = str(exc)[:200]
                self._stale = True
                self._loaded_at = now
                if self._catalog.get("countries"):
                    return self._catalog
                empty = {"schema": SCHEMA, "updated": 0, "countries": {}}
                self._catalog = empty
                return empty
        catalog = build_catalog(raw)
        with self._lock:
            self._apply(raw, catalog, fetched_at=now)
            self._loaded_at = now
            self._last_error = ""
            self._stale = False
            path = self.cache_path
            if path is not None:
                try:
                    path.parent.mkdir(parents=True, exist_ok=True)
                    write_json(path, {
                        "schema": SCHEMA,
                        "updated": int(now),
                        "raw": raw,
                    })
                except OSError:
                    pass
            return self._catalog

    def catalog(self) -> dict:
        with self._lock:
            return self._catalog

    def is_stale(self) -> bool:
        with self._lock:
            return self._stale

    def last_error(self) -> str:
        with self._lock:
            return self._last_error

    def entry(self, code: str) -> CountryEntry | None:
        code = str(code or "").strip().upper()
        with self._lock:
            entry = self._entries.get(code)
            if entry is not None:
                return entry
            # Explicitly requested country not in the latest catalog: let the
            # caller fall back to a direct API fetch (engine fetch path).
            return None

    def candidates_for(self, code: str) -> list[api.RelayCandidate]:
        entry = self.entry(code)
        if entry is not None and entry.candidates:
            return list(entry.candidates)
        return api.fetch_candidates(code)

    def codes(self) -> list[str]:
        with self._lock:
            return sorted(self._entries)

    def save_state_snapshot(self) -> None:
        path = self.cache_path
        if path is None:
            return
        with self._lock:
            if not self._raw:
                return
            try:
                write_json(path, {
                    "schema": SCHEMA,
                    "updated": int(self._fetched_at or time.time()),
                    "raw": self._raw,
                })
            except OSError:
                pass


def load_catalog_snapshot(state_root: Path | str) -> dict:
    """Read the cached catalog metadata without fetching the network."""
    client = CatalogClient(state_root, ttl=0)
    return client.catalog()
