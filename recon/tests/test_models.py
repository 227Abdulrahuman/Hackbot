from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from recon.models import (
    Asset,
    DNSRecord,
    HTTPService,
    Inventory,
    Subdomain,
    is_in_scope,
    normalize_domain,
    normalize_hostname,
)


class NormalizeHostnameTests(unittest.TestCase):
    def test_basic_normalization(self) -> None:
        self.assertEqual(normalize_hostname("Example.COM."), "example.com")
        self.assertEqual(normalize_hostname("  api.example.com  "), "api.example.com")

    def test_wildcard_and_url_forms(self) -> None:
        self.assertEqual(normalize_hostname("*.API.example.com"), "api.example.com")
        self.assertEqual(
            normalize_hostname("https://Foo.example.com:8443/path?x=1"),
            "foo.example.com",
        )
        self.assertEqual(
            normalize_hostname("http://example.com/a/b"), "example.com"
        )

    def test_invalid_values_return_none(self) -> None:
        for value in [None, "", "   ", "bad host", "a..b.com", "-bad.com", "bad-.com"]:
            self.assertIsNone(normalize_hostname(value), msg=repr(value))

    def test_allows_underscore_labels(self) -> None:
        self.assertEqual(
            normalize_hostname("_dmarc.example.com"), "_dmarc.example.com"
        )

    def test_non_string_returns_none(self) -> None:
        self.assertIsNone(normalize_hostname(123))
        self.assertIsNone(normalize_hostname(["example.com"]))


class NormalizeDomainTests(unittest.TestCase):
    def test_accepts_urls_and_wildcards(self) -> None:
        self.assertEqual(normalize_domain("https://Example.com/"), "example.com")
        self.assertEqual(normalize_domain("*.example.com"), "example.com")

    def test_rejects_invalid(self) -> None:
        for value in ["", "localhost", "bad host", "-example.com"]:
            with self.assertRaises(ValueError, msg=repr(value)):
                normalize_domain(value)


class ScopeTests(unittest.TestCase):
    def test_scope(self) -> None:
        self.assertTrue(is_in_scope("example.com", "example.com"))
        self.assertTrue(is_in_scope("a.example.com", "example.com"))
        self.assertTrue(is_in_scope("a.b.example.com", "example.com"))
        self.assertFalse(is_in_scope("badexample.com", "example.com"))
        self.assertFalse(is_in_scope("example.com.evil.com", "example.com"))


class AssetReportabilityTests(unittest.TestCase):
    def _asset(self, **overrides) -> Asset:
        params = dict(
            host="api.example.com",
            dns=DNSRecord(host="api.example.com", a=["1.2.3.4"]),
            services=[
                HTTPService(
                    host="api.example.com",
                    url="https://api.example.com",
                    scheme="https",
                    port=443,
                    status_code=200,
                )
            ],
        )
        params.update(overrides)
        return Asset(**params)

    def test_reportable_requires_resolved_dns_only(self) -> None:
        # Resolved + HTTP/HTTPS service -> stored.
        self.assertTrue(self._asset().is_reportable)
        # Resolved + no HTTP/HTTPS service (DNS-only) -> stored.
        self.assertTrue(self._asset(services=[]).is_reportable)
        # Resolved + non-HTTP service only (e.g. ftp) -> stored.
        self.assertTrue(
            self._asset(
                services=[
                    HTTPService(
                        host="api.example.com",
                        url="ftp://api.example.com",
                        scheme="ftp",
                        port=21,
                    )
                ]
            ).is_reportable
        )
        # Unresolved DNS -> never stored, even when a service was observed.
        self.assertFalse(
            self._asset(dns=DNSRecord(host="api.example.com")).is_reportable
        )
        self.assertFalse(
            self._asset(
                dns=DNSRecord(host="api.example.com"),
                services=[
                    HTTPService(
                        host="api.example.com",
                        url="https://api.example.com",
                        scheme="https",
                        port=443,
                    )
                ],
            ).is_reportable
        )
        self.assertFalse(self._asset(dns=None).is_reportable)
        # IPv6-only resolution still counts as resolved.
        self.assertTrue(
            self._asset(
                dns=DNSRecord(host="api.example.com", aaaa=["2001:db8::1"]),
                services=[],
            ).is_reportable
        )

    def test_asset_round_trip_has_no_review_state(self) -> None:
        asset = self._asset()
        restored = Asset.from_dict(asset.to_dict())
        self.assertEqual(restored, asset)
        self.assertNotIn("reviewed", asset.to_dict())


class DNSRecordTests(unittest.TestCase):
    def test_resolved_derived_from_ips(self) -> None:
        record = DNSRecord(host="example.com", a=["1.2.3.4"])
        self.assertTrue(record.resolved)
        self.assertEqual(record.ips, ["1.2.3.4"])

        record6 = DNSRecord(host="example.com", aaaa=["2001:db8::1"])
        self.assertTrue(record6.resolved)

    def test_cname_only_is_unresolved(self) -> None:
        record = DNSRecord(host="www.example.com", cname=["example.com"])
        self.assertFalse(record.resolved)
        self.assertEqual(record.ips, [])

    def test_round_trip(self) -> None:
        record = DNSRecord(
            host="example.com",
            a=["1.2.3.4", "5.6.7.8"],
            aaaa=["2001:db8::1"],
            cname=["cdn.example.com"],
            status_code="NOERROR",
            ttl=300,
        )
        self.assertEqual(DNSRecord.from_dict(record.to_dict()), record)


class HTTPServiceTests(unittest.TestCase):
    def test_round_trip_and_defaults(self) -> None:
        service = HTTPService(
            host="example.com",
            url="https://example.com",
            scheme="https",
            port="443",
            status_code="200",
            title="Example",
            content_length="123",
            tech=["nginx"],
            ip="1.2.3.4",
        )
        self.assertEqual(service.port, 443)
        self.assertEqual(service.status_code, 200)
        self.assertEqual(service.content_length, 123)
        self.assertTrue(service.is_https)
        self.assertEqual(HTTPService.from_dict(service.to_dict()), service)

    def test_negative_content_length_becomes_none(self) -> None:
        service = HTTPService(
            host="example.com", url="https://example.com", content_length=-1
        )
        self.assertIsNone(service.content_length)


class InventoryTests(unittest.TestCase):
    def _sample_inventory(self) -> Inventory:
        return Inventory(
            domain="example.com",
            providers=["subfinder"],
            errors={"provider:other": "boom"},
            assets=[
                Asset(
                    host="api.example.com",
                    sources=["subfinder"],
                    dns=DNSRecord(host="api.example.com", a=["1.2.3.4"]),
                    services=[
                        HTTPService(
                            host="api.example.com",
                            url="http://api.example.com",
                            scheme="http",
                            port=80,
                            status_code=301,
                        ),
                        HTTPService(
                            host="api.example.com",
                            url="https://api.example.com",
                            scheme="https",
                            port=443,
                            status_code=200,
                            title="API",
                            tech=["nginx"],
                        ),
                    ],
                ),
                Asset(
                    host="www.example.com",
                    sources=["subfinder", "other"],
                    dns=DNSRecord(host="www.example.com", a=["5.6.7.8"]),
                    services=[
                        HTTPService(
                            host="www.example.com",
                            url="https://www.example.com",
                            scheme="https",
                            port=443,
                            status_code=200,
                        )
                    ],
                ),
                Asset(
                    host="dead.example.com",
                    sources=["subfinder"],
                    dns=DNSRecord(host="dead.example.com"),
                ),
            ],
        )

    def test_summary(self) -> None:
        summary = self._sample_inventory().summary()
        self.assertEqual(
            summary,
            {
                "subdomains": 3,
                "resolved": 2,
                "unresolved": 1,
                "web_hosts": 2,
                "http_hosts": 1,
                "https_hosts": 2,
                "http_services": 1,
                "https_services": 2,
                "services": 3,
            },
        )

    def test_round_trip_dict_and_json(self) -> None:
        inventory = self._sample_inventory()
        data = inventory.to_dict()
        self.assertEqual(data["summary"]["subdomains"], 3)
        self.assertEqual(data["errors"], {"provider:other": "boom"})

        restored = Inventory.from_json(inventory.to_json())
        self.assertEqual(restored.domain, inventory.domain)
        self.assertEqual(restored.providers, inventory.providers)
        self.assertEqual(restored.errors, inventory.errors)
        self.assertEqual(len(restored.assets), 3)
        self.assertEqual(restored.assets[0].host, "api.example.com")
        self.assertEqual(len(restored.assets[0].services), 2)
        self.assertEqual(
            restored.assets[0].services[1].tech, ["nginx"]
        )
        self.assertEqual(restored.assets[2].dns.resolved, False)

    def test_save_and_load(self) -> None:
        inventory = self._sample_inventory()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nested" / "inventory.json"
            saved = inventory.save(path)
            self.assertEqual(saved, path)
            on_disk = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(on_disk["domain"], "example.com")

            loaded = Inventory.load(path)
            self.assertEqual(loaded.to_dict()["assets"], inventory.to_dict()["assets"])

    def test_helpers(self) -> None:
        inventory = self._sample_inventory()
        self.assertEqual(len(inventory.resolved_assets()), 2)
        self.assertEqual(len(inventory.web_assets()), 2)
        self.assertEqual(inventory.get_asset("API.example.com").host, "api.example.com")
        self.assertIsNone(inventory.get_asset("missing.example.com"))

    def test_subdomain_round_trip(self) -> None:
        sub = Subdomain(host="example.com", sources=["subfinder"])
        self.assertEqual(Subdomain.from_dict(sub.to_dict()), sub)


if __name__ == "__main__":
    unittest.main()
