"""Hackbot recon: asset discovery and inventory.

Public API::

    from recon import ReconPipeline, run_recon

    inventory = run_recon("example.com")
    inventory.save("inventory.json")
"""

from __future__ import annotations

from typing import Any

from .dns_resolver import DNSResolver, DNSResolverError
from .http_checker import HTTPChecker, HTTPCheckerError
from .models import (
    Asset,
    DNSRecord,
    HTTPService,
    Inventory,
    Subdomain,
    is_in_scope,
    normalize_domain,
    normalize_hostname,
)
from .persistence import (
    SCHEMA_PATH,
    ReconStore,
    default_db_path,
)
from .providers import (
    DiscoveryProvider,
    DiscoveryOutcome,
    ProviderError,
    SubfinderProvider,
    available_providers,
    consolidate_discovery,
    get_provider,
    get_providers,
    register_provider,
)

# Pipeline symbols are loaded lazily so `python -m recon.pipeline` does not
# trigger a "module found in sys.modules before execution" warning.
_PIPELINE_EXPORTS = frozenset({"ReconPipeline", "format_summary", "main", "run_recon"})


def __getattr__(name: str) -> Any:
    if name in _PIPELINE_EXPORTS:
        from . import pipeline

        value = getattr(pipeline, name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

__all__ = [
    "Asset",
    "DNSRecord",
    "DNSResolver",
    "DNSResolverError",
    "DiscoveryOutcome",
    "DiscoveryProvider",
    "HTTPChecker",
    "HTTPCheckerError",
    "HTTPService",
    "Inventory",
    "ProviderError",
    "ReconPipeline",
    "ReconStore",
    "SCHEMA_PATH",
    "Subdomain",
    "SubfinderProvider",
    "available_providers",
    "consolidate_discovery",
    "default_db_path",
    "format_summary",
    "get_provider",
    "get_providers",
    "is_in_scope",
    "main",
    "normalize_domain",
    "normalize_hostname",
    "register_provider",
    "run_recon",
]
