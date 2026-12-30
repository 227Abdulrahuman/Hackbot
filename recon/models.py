"""Data models and normalization helpers for the recon inventory module.

The models are plain standard-library dataclasses so the module has no runtime
dependencies beyond the Python standard library.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

__all__ = [
    "normalize_hostname",
    "normalize_domain",
    "is_in_scope",
    "Subdomain",
    "DNSRecord",
    "HTTPService",
    "Asset",
    "Inventory",
]

# Hostname labels: letters, digits, hyphen and underscore (some DNS records such
# as _dmarc use underscores). Labels cannot be empty or start/end with a hyphen.
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)"
    r"(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*"
    r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$"
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def normalize_hostname(value: Any) -> str | None:
    """Normalize a hostname or URL-ish string into a bare lowercase hostname.

    Returns ``None`` when the value cannot be interpreted as a valid hostname.
    Wildcard prefixes (``*.``), a trailing dot, a URL scheme/path/query, and an
    explicit numeric port are stripped.
    """

    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None

    if "://" in text:
        try:
            parsed = urlsplit(text)
        except ValueError:
            return None
        text = parsed.hostname or ""
    else:
        text = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if text.startswith("*."):
            text = text[2:]
        # Strip a trailing :port, but leave IPv6 literals (multiple colons) alone.
        if text.count(":") == 1:
            host_part, port_part = text.split(":", 1)
            if port_part.isdigit():
                text = host_part

    text = text.strip().rstrip(".").lower()
    if not text or not _HOSTNAME_RE.match(text):
        return None
    return text


def normalize_domain(value: Any) -> str:
    """Normalize a target domain for recon; raises ``ValueError`` if invalid."""

    host = normalize_hostname(value)
    if host is None:
        raise ValueError(f"Invalid domain: {value!r}")
    if "." not in host:
        raise ValueError(f"Domain must contain at least one dot: {value!r}")
    return host


def is_in_scope(host: str, domain: str) -> bool:
    """Return True when ``host`` is the domain itself or one of its subdomains."""

    return host == domain or host.endswith("." + domain)


def _opt_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value if item is not None and str(item) != ""]
    return []


@dataclass
class Subdomain:
    """A consolidated subdomain and the providers that discovered it."""

    host: str
    sources: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"host": self.host, "sources": list(self.sources)}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Subdomain":
        return cls(
            host=str(data.get("host", "")),
            sources=_str_list(data.get("sources")),
        )


@dataclass
class DNSRecord:
    """DNS resolution result for a host.

    ``resolved`` means the host resolves to at least one IP address (A/AAAA).
    A host with only a CNAME chain and no IP address is treated as unresolved.
    """

    host: str
    resolved: bool = False
    a: list[str] = field(default_factory=list)
    aaaa: list[str] = field(default_factory=list)
    cname: list[str] = field(default_factory=list)
    status_code: str | None = None
    ttl: int | None = None

    def __post_init__(self) -> None:
        self.a = _str_list(self.a)
        self.aaaa = _str_list(self.aaaa)
        self.cname = _str_list(self.cname)
        self.ttl = _opt_int(self.ttl)
        self.resolved = bool(self.a or self.aaaa)

    @property
    def ips(self) -> list[str]:
        """All resolved IP addresses (IPv4 followed by IPv6)."""

        return [*self.a, *self.aaaa]

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "resolved": self.resolved,
            "a": list(self.a),
            "aaaa": list(self.aaaa),
            "cname": list(self.cname),
            "status_code": self.status_code,
            "ttl": self.ttl,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "DNSRecord":
        status = data.get("status_code")
        return cls(
            host=str(data.get("host", "")),
            a=_str_list(data.get("a")),
            aaaa=_str_list(data.get("aaaa")),
            cname=_str_list(data.get("cname")),
            status_code=str(status) if status is not None else None,
            ttl=_opt_int(data.get("ttl")),
        )


@dataclass
class HTTPService:
    """An HTTP/HTTPS service discovered on a host."""

    host: str
    url: str
    scheme: str = "https"
    port: int | None = None
    status_code: int | None = None
    title: str | None = None
    content_length: int | None = None
    content_type: str | None = None
    webserver: str | None = None
    tech: list[str] = field(default_factory=list)
    ip: str | None = None
    cdn_name: str | None = None
    cdn_type: str | None = None
    location: str | None = None

    def __post_init__(self) -> None:
        self.port = _opt_int(self.port)
        self.status_code = _opt_int(self.status_code)
        self.content_length = _opt_int(self.content_length)
        if self.content_length is not None and self.content_length < 0:
            self.content_length = None
        self.tech = _str_list(self.tech)
        if not self.scheme and self.url:
            self.scheme = urlsplit(self.url).scheme or "https"

    @property
    def is_https(self) -> bool:
        return self.scheme == "https"

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "url": self.url,
            "scheme": self.scheme,
            "port": self.port,
            "status_code": self.status_code,
            "title": self.title,
            "content_length": self.content_length,
            "content_type": self.content_type,
            "webserver": self.webserver,
            "tech": list(self.tech),
            "ip": self.ip,
            "cdn_name": self.cdn_name,
            "cdn_type": self.cdn_type,
            "location": self.location,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "HTTPService":
        def _opt_str(key: str) -> str | None:
            value = data.get(key)
            return str(value) if value is not None else None

        return cls(
            host=str(data.get("host", "")),
            url=str(data.get("url", "")),
            scheme=str(data.get("scheme") or ""),
            port=_opt_int(data.get("port")),
            status_code=_opt_int(data.get("status_code")),
            title=_opt_str("title"),
            content_length=_opt_int(data.get("content_length")),
            content_type=_opt_str("content_type"),
            webserver=_opt_str("webserver"),
            tech=_str_list(data.get("tech")),
            ip=_opt_str("ip"),
            cdn_name=_opt_str("cdn_name"),
            cdn_type=_opt_str("cdn_type"),
            location=_opt_str("location"),
        )


@dataclass
class Asset:
    """A consolidated inventory entry for a single hostname."""

    host: str
    sources: list[str] = field(default_factory=list)
    dns: DNSRecord | None = None
    services: list[HTTPService] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.sources = _str_list(self.sources)

    @property
    def resolved(self) -> bool:
        return bool(self.dns and self.dns.resolved)

    @property
    def ips(self) -> list[str]:
        return list(self.dns.ips) if self.dns else []

    @property
    def is_web(self) -> bool:
        return bool(self.services)

    @property
    def has_http(self) -> bool:
        return any(service.scheme == "http" for service in self.services)

    @property
    def has_https(self) -> bool:
        return any(service.scheme == "https" for service in self.services)

    @property
    def is_reportable(self) -> bool:
        """True when this asset resolved to an IP and has an HTTP/HTTPS service.

        Only reportable assets are stored as detailed persistence records;
        excluded assets contribute only to run-level aggregate statistics.
        """

        return bool(
            self.resolved
            and self.ips
            and any(service.scheme in ("http", "https") for service in self.services)
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "sources": list(self.sources),
            "dns": self.dns.to_dict() if self.dns else None,
            "services": [service.to_dict() for service in self.services],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Asset":
        dns_data = data.get("dns")
        dns = DNSRecord.from_dict(dns_data) if isinstance(dns_data, Mapping) else None
        services_data = data.get("services") or []
        services = [
            HTTPService.from_dict(item)
            for item in services_data
            if isinstance(item, Mapping)
        ]
        return cls(
            host=str(data.get("host", "")),
            sources=_str_list(data.get("sources")),
            dns=dns,
            services=services,
        )


@dataclass
class Inventory:
    """Consolidated recon asset inventory for a single target domain."""

    domain: str
    assets: list[Asset] = field(default_factory=list)
    generated_at: str = field(default_factory=_utc_now)
    providers: list[str] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)

    def summary(self) -> dict[str, int]:
        """Return aggregate counts for the inventory."""

        resolved_assets = [asset for asset in self.assets if asset.resolved]
        web_assets = [asset for asset in self.assets if asset.services]
        http_services = sum(
            1 for asset in self.assets for s in asset.services if s.scheme == "http"
        )
        https_services = sum(
            1 for asset in self.assets for s in asset.services if s.scheme == "https"
        )
        total_services = sum(len(asset.services) for asset in self.assets)
        return {
            "subdomains": len(self.assets),
            "resolved": len(resolved_assets),
            "unresolved": len(self.assets) - len(resolved_assets),
            "web_hosts": len(web_assets),
            "http_hosts": sum(1 for asset in self.assets if asset.has_http),
            "https_hosts": sum(1 for asset in self.assets if asset.has_https),
            "http_services": http_services,
            "https_services": https_services,
            "services": total_services,
        }

    def resolved_assets(self) -> list[Asset]:
        return [asset for asset in self.assets if asset.resolved]

    def web_assets(self) -> list[Asset]:
        return [asset for asset in self.assets if asset.services]

    def get_asset(self, host: str) -> Asset | None:
        normalized = normalize_hostname(host)
        for asset in self.assets:
            if asset.host == normalized or asset.host == host:
                return asset
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "generated_at": self.generated_at,
            "providers": list(self.providers),
            "summary": self.summary(),
            "errors": dict(self.errors),
            "assets": [asset.to_dict() for asset in self.assets],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Inventory":
        assets_data = data.get("assets") or []
        assets = [
            Asset.from_dict(item) for item in assets_data if isinstance(item, Mapping)
        ]
        errors_data = data.get("errors") or {}
        errors = {
            str(key): str(value) for key, value in errors_data.items()
        } if isinstance(errors_data, Mapping) else {}
        return cls(
            domain=str(data.get("domain", "")),
            assets=assets,
            generated_at=str(data.get("generated_at") or _utc_now()),
            providers=_str_list(data.get("providers")),
            errors=errors,
        )

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=False)

    @classmethod
    def from_json(cls, payload: str) -> "Inventory":
        data = json.loads(payload)
        if not isinstance(data, Mapping):
            raise ValueError("Inventory JSON must be an object")
        return cls.from_dict(data)

    def save(self, path: str | os.PathLike[str]) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(self.to_json() + "\n", encoding="utf-8")
        return target

    @classmethod
    def load(cls, path: str | os.PathLike[str]) -> "Inventory":
        return cls.from_json(Path(path).read_text(encoding="utf-8"))
