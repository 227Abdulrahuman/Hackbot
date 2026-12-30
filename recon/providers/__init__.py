"""Discovery providers and provider consolidation.

A provider implements :class:`DiscoveryProvider` and returns raw hostnames for
a target domain.  :func:`consolidate_discovery` runs all selected providers in
isolation, normalizes and de-duplicates their results, and records which
provider(s) discovered each host.  A failure in one provider never aborts the
others; it is reported in :attr:`DiscoveryOutcome.errors`.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Iterable, Sequence

from ..models import is_in_scope, normalize_domain, normalize_hostname

log = logging.getLogger(__name__)

__all__ = [
    "ProviderError",
    "DiscoveryProvider",
    "DiscoveryOutcome",
    "SubfinderProvider",
    "register_provider",
    "get_provider",
    "get_providers",
    "available_providers",
    "consolidate_discovery",
]


class ProviderError(RuntimeError):
    """Raised when a discovery provider cannot produce results."""


class DiscoveryProvider(ABC):
    """Base class for subdomain discovery providers."""

    name: str = "base"

    @abstractmethod
    def discover(self, domain: str) -> set[str]:
        """Return the set of in-scope hostnames discovered for ``domain``."""

    def available(self) -> bool:
        """Return True when the provider's underlying tool is usable."""

        return True


@dataclass
class DiscoveryOutcome:
    """Consolidated result of running discovery providers."""

    subdomains: dict[str, set[str]] = field(default_factory=dict)
    providers: list[str] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)


_REGISTRY: dict[str, type[DiscoveryProvider]] = {}


def register_provider(provider_cls: type[DiscoveryProvider]) -> type[DiscoveryProvider]:
    """Register a provider class under its ``name`` attribute."""

    name = getattr(provider_cls, "name", None)
    if not isinstance(name, str) or not name.strip():
        raise ValueError("Provider class must define a non-empty 'name'")
    _REGISTRY[name] = provider_cls
    return provider_cls


def get_provider(name: str) -> DiscoveryProvider:
    """Instantiate a registered provider by name."""

    try:
        provider_cls = _REGISTRY[name]
    except KeyError as exc:
        available = ", ".join(sorted(_REGISTRY)) or "(none)"
        raise ValueError(
            f"Unknown discovery provider {name!r}; available: {available}"
        ) from exc
    return provider_cls()


def get_providers(names: Iterable[str] | None = None) -> list[DiscoveryProvider]:
    """Instantiate the named providers, or all registered providers when None."""

    if names is None:
        return [provider_cls() for _, provider_cls in sorted(_REGISTRY.items())]
    return [get_provider(name) for name in names]


def available_providers() -> list[str]:
    """Return the names of registered providers whose tool is available."""

    return [
        name
        for name in sorted(_REGISTRY)
        if _REGISTRY[name]().available()
    ]


def _resolve_provider_specs(
    providers: Sequence[str | DiscoveryProvider] | None,
) -> list[DiscoveryProvider]:
    if providers is None:
        return get_providers()

    resolved: list[DiscoveryProvider] = []
    seen: set[str] = set()
    for spec in providers:
        if isinstance(spec, str):
            provider = get_provider(spec)
        elif hasattr(spec, "discover") and hasattr(spec, "name"):
            provider = spec  # duck-typed provider (also supports test doubles)
        else:
            raise TypeError(
                "providers entries must be provider names or provider instances"
            )
        name = str(provider.name)
        if name in seen:
            continue
        seen.add(name)
        resolved.append(provider)
    return resolved


def consolidate_discovery(
    domain: str,
    providers: Sequence[str | DiscoveryProvider] | None = None,
) -> DiscoveryOutcome:
    """Run discovery providers and consolidate/deduplicate their hosts.

    Hostnames are normalized, filtered to the target scope, and mapped to the
    set of provider names that reported them.
    """

    normalized_domain = normalize_domain(domain)
    selected = _resolve_provider_specs(providers)
    outcome = DiscoveryOutcome(providers=[str(p.name) for p in selected])

    for provider in selected:
        provider_name = str(provider.name)
        try:
            discovered = provider.discover(normalized_domain)
        except Exception as exc:  # isolate provider failures
            outcome.errors[provider_name] = str(exc) or exc.__class__.__name__
            log.warning("Discovery provider %s failed: %s", provider_name, exc)
            continue

        count_before = len(outcome.subdomains)
        for raw_host in discovered:
            host = normalize_hostname(raw_host)
            if host is None or not is_in_scope(host, normalized_domain):
                continue
            outcome.subdomains.setdefault(host, set()).add(provider_name)
        log.debug(
            "Provider %s contributed %d new host(s)",
            provider_name,
            len(outcome.subdomains) - count_before,
        )

    return outcome


# Register built-in providers at the end to avoid circular imports.
from .subfinder import SubfinderProvider  # noqa: E402

register_provider(SubfinderProvider)
