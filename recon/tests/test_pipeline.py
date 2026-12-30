from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from recon.models import Asset, DNSRecord, HTTPService, Inventory
from recon.pipeline import ReconPipeline, format_summary, main, run_recon
from recon.providers import DiscoveryProvider


class FakeProvider(DiscoveryProvider):
    def __init__(self, name: str, hosts: set[str] | None = None, error: Exception | None = None) -> None:
        self.name = name
        self.hosts = set(hosts or set())
        self.error = error
        self.calls: list[str] = []

    def discover(self, domain: str) -> set[str]:
        self.calls.append(domain)
        if self.error is not None:
            raise self.error
        return set(self.hosts)


class FakeResolver:
    def __init__(self, records: dict[str, DNSRecord] | None = None, error: Exception | None = None) -> None:
        self.records = records or {}
        self.error = error
        self.calls: list[list[str]] = []

    def resolve(self, hosts):
        hosts = list(hosts)
        self.calls.append(hosts)
        if self.error is not None:
            raise self.error
        return dict(self.records)


class FakeChecker:
    def __init__(self, services: dict[str, list[HTTPService]] | None = None, error: Exception | None = None) -> None:
        self.services = services or {}
        self.error = error
        self.calls: list[list[str]] = []

    def check(self, hosts):
        hosts = list(hosts)
        self.calls.append(hosts)
        if self.error is not None:
            raise self.error
        return {host: list(self.services[host]) for host in hosts if host in self.services}


class ReconPipelineTests(unittest.TestCase):
    def _resolver(self) -> FakeResolver:
        return FakeResolver(
            {
                "api.example.com": DNSRecord(host="api.example.com", a=["1.2.3.4"]),
                "www.example.com": DNSRecord(host="www.example.com", aaaa=["2001:db8::1"]),
                "dead.example.com": DNSRecord(host="dead.example.com"),
            }
        )

    def test_full_pipeline_merges_dedupes_and_inventories(self) -> None:
        p1 = FakeProvider("one", {"API.example.com.", "www.example.com", "dead.example.com"})
        p2 = FakeProvider("two", {"api.example.com"})
        resolver = self._resolver()
        checker = FakeChecker(
            {
                "api.example.com": [
                    HTTPService(host="api.example.com", url="https://api.example.com", scheme="https", port=443, status_code=200),
                    HTTPService(host="api.example.com", url="http://api.example.com", scheme="http", port=80, status_code=301),
                ],
                "www.example.com": [
                    HTTPService(host="www.example.com", url="https://www.example.com", scheme="https", port=443, status_code=200),
                ],
            }
        )

        inventory = ReconPipeline(providers=[p1, p2], resolver=resolver, checker=checker).run(
            "https://Example.com/"
        )

        self.assertEqual(inventory.domain, "example.com")
        self.assertEqual(inventory.providers, ["one", "two"])
        self.assertEqual(inventory.errors, {})
        self.assertEqual(p1.calls, ["example.com"])
        self.assertEqual(p2.calls, ["example.com"])

        # Consolidated, sorted, de-duplicated host list passed to DNS resolution.
        self.assertEqual(
            resolver.calls,
            [["api.example.com", "dead.example.com", "www.example.com"]],
        )

        # Only hosts that resolved to IP addresses are probed over HTTP.
        self.assertEqual(checker.calls, [["api.example.com", "www.example.com"]])

        self.assertEqual(
            [asset.host for asset in inventory.assets],
            ["api.example.com", "dead.example.com", "www.example.com"],
        )

        api = inventory.get_asset("api.example.com")
        self.assertEqual(api.sources, ["one", "two"])
        self.assertTrue(api.resolved)
        self.assertEqual(api.ips, ["1.2.3.4"])
        self.assertEqual(len(api.services), 2)
        self.assertTrue(api.has_http)
        self.assertTrue(api.has_https)

        dead = inventory.get_asset("dead.example.com")
        self.assertEqual(dead.sources, ["one"])
        self.assertFalse(dead.resolved)
        self.assertEqual(dead.services, [])

        www = inventory.get_asset("www.example.com")
        self.assertEqual(www.ips, ["2001:db8::1"])
        self.assertEqual(len(www.services), 1)

        summary = inventory.summary()
        self.assertEqual(summary["subdomains"], 3)
        self.assertEqual(summary["resolved"], 2)
        self.assertEqual(summary["unresolved"], 1)
        self.assertEqual(summary["web_hosts"], 2)
        self.assertEqual(summary["services"], 3)
        self.assertEqual(summary["http_services"], 1)
        self.assertEqual(summary["https_services"], 2)

    def test_provider_failure_is_recorded_and_others_continue(self) -> None:
        good = FakeProvider("good", {"api.example.com"})
        bad = FakeProvider("bad", error=RuntimeError("binary missing"))
        resolver = FakeResolver(
            {"api.example.com": DNSRecord(host="api.example.com", a=["1.2.3.4"])}
        )
        checker = FakeChecker()

        inventory = ReconPipeline(
            providers=[bad, good], resolver=resolver, checker=checker
        ).run("example.com")

        self.assertEqual(inventory.errors, {"provider:bad": "binary missing"})
        self.assertEqual([asset.host for asset in inventory.assets], ["api.example.com"])
        self.assertEqual(inventory.providers, ["bad", "good"])

    def test_dns_failure_is_recorded_and_skips_http(self) -> None:
        provider = FakeProvider("one", {"api.example.com"})
        resolver = FakeResolver(error=RuntimeError("dnsx exploded"))
        checker = FakeChecker()

        inventory = ReconPipeline(
            providers=[provider], resolver=resolver, checker=checker
        ).run("example.com")

        self.assertEqual(inventory.errors, {"dns": "dnsx exploded"})
        self.assertEqual(checker.calls, [])
        asset = inventory.get_asset("api.example.com")
        self.assertFalse(asset.resolved)
        self.assertEqual(asset.services, [])

    def test_http_failure_is_recorded_and_dns_is_kept(self) -> None:
        provider = FakeProvider("one", {"api.example.com"})
        resolver = FakeResolver(
            {"api.example.com": DNSRecord(host="api.example.com", a=["1.2.3.4"])}
        )
        checker = FakeChecker(error=RuntimeError("httpx exploded"))

        inventory = ReconPipeline(
            providers=[provider], resolver=resolver, checker=checker
        ).run("example.com")

        self.assertEqual(inventory.errors, {"http": "httpx exploded"})
        asset = inventory.get_asset("api.example.com")
        self.assertTrue(asset.resolved)
        self.assertEqual(asset.services, [])

    def test_no_subdomains_skips_all_stages(self) -> None:
        resolver = FakeResolver()
        checker = FakeChecker()
        inventory = ReconPipeline(
            providers=[FakeProvider("empty")], resolver=resolver, checker=checker
        ).run("example.com")
        self.assertEqual(inventory.assets, [])
        self.assertEqual(resolver.calls, [])
        self.assertEqual(checker.calls, [])
        self.assertEqual(inventory.errors, {})

    def test_invalid_domain_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            ReconPipeline(
                providers=[FakeProvider("empty")],
                resolver=FakeResolver(),
                checker=FakeChecker(),
            ).run("not a domain")

    def test_run_recon_wrapper(self) -> None:
        resolver = FakeResolver(
            {"api.example.com": DNSRecord(host="api.example.com", a=["1.2.3.4"])}
        )
        inventory = run_recon(
            "example.com",
            providers=[FakeProvider("one", {"api.example.com"})],
            resolver=resolver,
            checker=FakeChecker(),
        )
        self.assertIsInstance(inventory, Inventory)
        self.assertEqual(inventory.domain, "example.com")
        self.assertEqual(len(inventory.assets), 1)

    def test_format_summary_and_json_round_trip(self) -> None:
        resolver = FakeResolver(
            {"api.example.com": DNSRecord(host="api.example.com", a=["1.2.3.4"])}
        )
        checker = FakeChecker(
            {
                "api.example.com": [
                    HTTPService(
                        host="api.example.com",
                        url="https://api.example.com",
                        scheme="https",
                        port=443,
                        status_code=200,
                        title="API",
                        webserver="nginx",
                        tech=["nginx"],
                    )
                ]
            }
        )
        inventory = ReconPipeline(
            providers=[FakeProvider("one", {"api.example.com"})],
            resolver=resolver,
            checker=checker,
        ).run("example.com")

        text = format_summary(inventory)
        self.assertIn("Domain: example.com", text)
        self.assertIn("Subdomains: 1 (resolved: 1, unresolved: 0)", text)
        self.assertIn("https://api.example.com -> 200", text)
        self.assertIn("api.example.com", text)

        restored = Inventory.from_json(inventory.to_json())
        self.assertEqual(restored.to_dict()["assets"], inventory.to_dict()["assets"])


class PipelineCliTests(unittest.TestCase):
    def _inventory(self) -> Inventory:
        return Inventory(
            domain="example.com",
            providers=["subfinder"],
            assets=[
                Asset(
                    host="example.com",
                    sources=["subfinder"],
                    dns=DNSRecord(host="example.com", a=["1.2.3.4"]),
                )
            ],
        )

    def test_cli_summary_and_output_file(self) -> None:
        inventory = self._inventory()

        class StubPipeline:
            def __init__(self, providers=None):
                self.providers = providers

            def run(self, domain):
                return inventory

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "inv.json"
            stdout = io.StringIO()
            with mock.patch("recon.pipeline.ReconPipeline", StubPipeline):
                with redirect_stdout(stdout):
                    code = main(
                        ["example.com", "--no-db", "--output", str(out)]
                    )
            self.assertEqual(code, 0)
            self.assertIn("Domain: example.com", stdout.getvalue())
            self.assertTrue(out.exists())
            self.assertEqual(json.loads(out.read_text())["domain"], "example.com")

    def test_cli_json_output(self) -> None:
        inventory = self._inventory()

        class StubPipeline:
            def __init__(self, providers=None):
                pass

            def run(self, domain):
                return inventory

        stdout = io.StringIO()
        with mock.patch("recon.pipeline.ReconPipeline", StubPipeline):
            with redirect_stdout(stdout):
                code = main(["example.com", "--no-db", "--json"])
        self.assertEqual(code, 0)
        parsed = json.loads(stdout.getvalue())
        self.assertEqual(parsed["domain"], "example.com")
        self.assertEqual(parsed["summary"]["subdomains"], 1)

    def test_cli_invalid_domain_returns_2(self) -> None:
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            code = main(["not a domain"])
        self.assertEqual(code, 2)
        self.assertIn("error:", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
