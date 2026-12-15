"""Record normalization into :class:`NormalizedEvent`.

Supported input schemas are documented in docs/SCHEMA.md. Aliases come from
config/field_mappings.yaml.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo

from app.core.utils import make_id
from app.schemas.events import NormalizedEvent

MAX_FIELD_LEN = 512
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_KEYNORM = re.compile(r"[\s_.\-@]+")
_MIN_TS = datetime(1990, 1, 1, tzinfo=timezone.utc)


class RecordRejected(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _norm_key(k: str) -> str:
    return _KEYNORM.sub("", str(k).lower())


class Normalizer:
    def __init__(self, mapping_config: dict, assume_timezone: str = "UTC"):
        self.aliases: dict[str, list[str]] = {
            field: [_norm_key(a) for a in aliases] for field, aliases in mapping_config["aliases"].items()
        }
        self.outcome_values = {
            canon: {str(v).lower() for v in vals} for canon, vals in mapping_config["outcome_values"].items()
        }
        self.win_codes: dict[str, dict] = {str(k): v for k, v in mapping_config.get("windows_event_codes", {}).items()}
        self.event_type_values = {
            canon: {_norm_key(v) for v in vals} for canon, vals in mapping_config.get("event_type_values", {}).items()
        }
        self.assume_tz = ZoneInfo(assume_timezone)

    # ------------------------------------------------------------------ helpers
    def _lookup(self, rec_norm: dict[str, Any], field: str) -> Any:
        for alias in self.aliases.get(field, []):
            if alias in rec_norm and rec_norm[alias] not in (None, ""):
                return rec_norm[alias]
        return None

    @staticmethod
    def _clean_str(value: Any, flags: list[str], name: str) -> str | None:
        if value is None:
            return None
        s = _CTRL.sub("", str(value)).strip()
        if not s or s.lower() in {"null", "none", "nan", "-", "n/a"}:
            return None
        if len(s) > MAX_FIELD_LEN:
            flags.append(f"{name}_truncated")
            s = s[:MAX_FIELD_LEN]
        return s

    def parse_timestamp(self, value: Any, flags: list[str]) -> datetime:
        if value is None or (isinstance(value, str) and not value.strip()):
            raise RecordRejected("missing_timestamp")
        dt: datetime | None = None
        s = str(value).strip()
        # Epoch seconds / milliseconds
        if re.fullmatch(r"\d{9,13}(\.\d+)?", s):
            num = float(s)
            if num > 1e11:
                num /= 1000.0
                flags.append("timestamp_epoch_ms")
            else:
                flags.append("timestamp_epoch_s")
            dt = datetime.fromtimestamp(num, tz=timezone.utc)
        else:
            candidate = s.replace("Z", "+00:00").replace("z", "+00:00")
            try:
                dt = datetime.fromisoformat(candidate)
            except ValueError:
                for fmt in ("%d/%m/%Y %H:%M:%S", "%m/%d/%Y %H:%M:%S", "%Y/%m/%d %H:%M:%S",
                            "%d-%b-%Y %H:%M:%S", "%b %d %Y %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
                    try:
                        dt = datetime.strptime(s, fmt)
                        flags.append("timestamp_nonstandard_format")
                        break
                    except ValueError:
                        continue
            if dt is None:
                raise RecordRejected("unparseable_timestamp")
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=self.assume_tz)
                flags.append("timezone_assumed")
        dt = dt.astimezone(timezone.utc)
        if dt < _MIN_TS or dt > datetime.now(timezone.utc) + timedelta(days=1):
            raise RecordRejected("timestamp_out_of_range")
        return dt

    @staticmethod
    def _ip(value: str | None, flags: list[str], name: str) -> str | None:
        if value is None:
            return None
        try:
            return str(ipaddress.ip_address(value.strip("[]")))
        except ValueError:
            flags.append(f"invalid_{name}")
            return None

    @staticmethod
    def _port(value: Any, flags: list[str], name: str) -> int | None:
        if value is None:
            return None
        try:
            p = int(float(str(value)))
        except ValueError:
            flags.append(f"invalid_{name}")
            return None
        if not 0 <= p <= 65535:
            flags.append(f"invalid_{name}")
            return None
        return p

    def _outcome(self, value: Any) -> str | None:
        if value is None:
            return None
        v = str(value).strip().lower()
        for canon, vals in self.outcome_values.items():
            if v in vals:
                return canon
        return None

    def _event_type(self, value: str | None) -> str | None:
        if value is None:
            return None
        k = _norm_key(value)
        for canon, vals in self.event_type_values.items():
            if k in vals:
                return canon
        return re.sub(r"[^a-z0-9_]+", "_", value.lower()).strip("_")[:64] or None

    # --------------------------------------------------------------- normalize
    def normalize(
        self, record: dict[str, Any], *, batch_id: str, source_file: str, index: int, raw: dict[str, Any]
    ) -> NormalizedEvent:
        if not record:
            raise RecordRejected("empty_record")
        flags: list[str] = []
        rec = {_norm_key(k): v for k, v in record.items()}

        ts = self.parse_timestamp(self._lookup(rec, "timestamp"), flags)
        user = self._clean_str(self._lookup(rec, "user"), flags, "user")
        user = user.lower() if user else None
        src_ip = self._ip(self._clean_str(self._lookup(rec, "src_ip"), flags, "src_ip"), flags, "src_ip")
        dst_ip = self._ip(self._clean_str(self._lookup(rec, "dst_ip"), flags, "dst_ip"), flags, "dst_ip")
        src_port = self._port(self._lookup(rec, "src_port"), flags, "src_port")
        dst_port = self._port(self._lookup(rec, "dst_port"), flags, "dst_port")
        host = self._clean_str(self._lookup(rec, "host"), flags, "host")
        host = host.lower() if host else None
        protocol = self._clean_str(self._lookup(rec, "protocol"), flags, "protocol")
        protocol = protocol.lower() if protocol else None
        auth_method = self._clean_str(self._lookup(rec, "auth_method"), flags, "auth_method")
        message = self._clean_str(self._lookup(rec, "message"), flags, "message")
        raw_outcome = self._lookup(rec, "outcome")
        outcome = self._outcome(raw_outcome)
        if raw_outcome is not None and outcome is None:
            flags.append("unrecognized_outcome")
        event_type = self._event_type(self._clean_str(self._lookup(rec, "event_type"), flags, "event_type"))
        category = self._clean_str(self._lookup(rec, "category"), flags, "category")
        category = category.lower() if category else None
        if category in {"auth", "authentication", "login", "security"}:
            category = "authentication"
        elif category in {"network", "net", "firewall", "flow", "netflow"}:
            category = "network"
        elif category in {"system", "sys", "host", "os", "audit"}:
            category = "system"
        else:
            category = None

        code = self._lookup(rec, "event_id_code")
        if code is not None:
            code_s = str(code).strip().split(".")[0]
            spec = self.win_codes.get(code_s)
            if spec:
                # A recognised Windows event code is authoritative for the event type.
                event_type = spec["event_type"]
                outcome = outcome or spec["outcome"]
                category = category or spec["category"]

        if category is None:
            if event_type == "connection" or (dst_port is not None and user is None and outcome is None):
                category = "network"
            elif event_type in {"login", "logout"} or (event_type is None and outcome is not None):
                category = "authentication"
            elif event_type is not None and (host is not None or user is not None):
                category = "system"
            else:
                raise RecordRejected("cannot_determine_event_category")

        if category == "authentication":
            if user is None:
                raise RecordRejected("missing_user")
            event_type = event_type or "login"
            if outcome is None:
                flags.append("missing_outcome")
        elif category == "network":
            if src_ip is None or (dst_ip is None and dst_port is None):
                raise RecordRejected("network_event_missing_endpoints")
            event_type = event_type or "connection"
        else:  # system
            if event_type is None:
                raise RecordRejected("system_event_missing_event_type")
            if host is None and user is None:
                raise RecordRejected("system_event_missing_host_and_user")

        label_val = self._lookup(rec, "label")
        label = None if label_val is None else str(label_val).strip().lower()[:64]

        canonical = {
            "timestamp": ts.isoformat(), "category": category, "type": event_type,
            "outcome": outcome or "unknown", "user": user, "src_ip": src_ip, "dst_ip": dst_ip,
            "src_port": src_port, "dst_port": dst_port, "host": host, "protocol": protocol,
            "auth_method": auth_method, "message": message,
        }
        return NormalizedEvent(
            event_id=make_id("evt", canonical, length=20),
            timestamp=ts,
            event_category=category,
            event_type=event_type,
            outcome=outcome or "unknown",
            user=user,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            host=host,
            protocol=protocol,
            auth_method=auth_method,
            message=message,
            batch_id=batch_id,
            source_file=source_file,
            source_record_index=index,
            raw=raw,
            quality_flags=sorted(set(flags)),
            label=label,
        )
