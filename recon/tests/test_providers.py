from __future__ import annotations

import unittest
from unittest import mock

from recon.models import normalize_hostname
from recon.providers import (
    DiscoveryProvider,
    ProviderError,
    SubfinderProvider,
    consolidate_discovery,
    get_provider,
    get_providers,
)
from recon.providers.subfinder import _ProcessResult


class FakeProvider(DiscoveryProvider):
    def __init__(
        self,
        name: str,
        hosts: set[str] | None = None,
        error: Exception | None = None,
    ) -> None:
        self.name = name
        self.hosts = set(hosts or set())
        self.error = error
        self.calls: list[str] = []

    def discover(self, domain: str) -> set[str]:
        self.calls.append(domain)
        if self.error is not None:
            raise self.error
        return set(self.hosts)


class RegistryTests(unittest.TestCase):
    def test_subfinder_is_registered(self) -> None:
        provider = get_provider("subfinder")
        self.assertIsInstance(provider, SubfinderProvider)
        self.assertEqual([p.name for p in get_providers(["subfinder"])], ["subfinder"])
        self.assertIn("subfinder", [p.name for p in get_providers()])

    def test_unknown_provider_raises(self) -> None:
        with self.assertRaises(ValueError):
            get_provider("does-not-exist")


class SubfinderProviderTests(unittest.TestCase):
    def test_build_command(self) -> None:
        provider = SubfinderProvider(
            sources=["crtsh", "github"],
            all_sources=True,
            max_time=3,
            extra_args=["-rl", "5"],
        )
        cmd = provider.build_command("example.com")
        self.assertEqual(cmd[:6], ["subfinder", "-d", "example.com", "-silent", "-json", "-duc"])
        self.assertIn("-all", cmd)
        self.assertEqual(cmd[cmd.index("-s") : cmd.index("-s") + 2], ["-s", "crtsh"])
        self.assertEqual(cmd.index("-s", cmd.index("-s") + 1), len(cmd) - 6)
        self.assertEqual(cmd[cmd.index("-max-time") : cmd.index("-max-time") + 2], ["-max-time", "3"])
        self.assertEqual(cmd[-2:], ["-rl", "5"])

    def test_parses_json_and_plain_output_and_filters_scope(self) -> None:
        stdout = "\n".join(
            [
                '{"host":"api.example.com","input":"example.com","source":"crtsh"}',
                '{"host":"API.EXAMPLE.COM.","input":"example.com","source":"anubis"}',
                '{"host":"*.wild.example.com","input":"example.com","source":"x"}',
                '{"host":"evil.com","input":"example.com","source":"x"}',
                "plain.example.com",
                "example.com",
                "[INF] log line with spaces",
                "not a host",
                "",
                "{not json",
            ]
        )
        provider = SubfinderProvider()
        with mock.patch.object(
            provider,
            "_run_command",
            return_value=_ProcessResult(0, stdout, ""),
        ):
            hosts = provider.discover("example.com")

        self.assertEqual(
            hosts,
            {"api.example.com", "wild.example.com", "plain.example.com", "example.com"},
        )

    def test_missing_binary_raises_provider_error(self) -> None:
        provider = SubfinderProvider(binary="definitely-not-installed")
        with mock.patch.object(provider, "_run_command", side_effect=FileNotFoundError):
            with self.assertRaises(ProviderError):
                provider.discover("example.com")

    def test_nonzero_exit_without_results_raises(self) -> None:
        provider = SubfinderProvider()
        with mock.patch.object(
            provider,
            "_run_command",
            return_value=_ProcessResult(1, "", "config error\n"),
        ):
            with self.assertRaises(ProviderError) as ctx:
                provider.discover("example.com")
        self.assertIn("config error", str(ctx.exception))

    def test_nonzero_exit_with_partial_results_returns_them(self) -> None:
        provider = SubfinderProvider()
        stdout = '{"host":"api.example.com","source":"crtsh"}\n'
        with mock.patch.object(
            provider,
            "_run_command",
            return_value=_ProcessResult(1, stdout, "warn"),
        ):
            self.assertEqual(provider.discover("example.com"), {"api.example.com"})

    def test_timeout_without_results_raises(self) -> None:
        provider = SubfinderProvider(timeout=5)
        with mock.patch.object(
            provider,
            "_run_command",
            return_value=_ProcessResult(-9, "", "", timed_out=True),
        ):
            with self.assertRaises(ProviderError) as ctx:
                provider.discover("example.com")
        self.assertIn("timed out", str(ctx.exception))

    def test_timeout_with_partial_results_returns_them(self) -> None:
        provider = SubfinderProvider(timeout=5)
        stdout = '{"host":"api.example.com","source":"crtsh"}\n'
        with mock.patch.object(
            provider,
            "_run_command",
            return_value=_ProcessResult(-9, stdout, "", timed_out=True),
        ):
            self.assertEqual(provider.discover("example.com"), {"api.example.com"})

    def test_invalid_domain_rejected(self) -> None:
        provider = SubfinderProvider()
        with mock.patch.object(provider, "_run_command") as run:
            with self.assertRaises(ValueError):
                provider.discover("-e")
            run.assert_not_called()


class ConsolidateDiscoveryTests(unittest.TestCase):
    def test_dedupes_hosts_and_tracks_sources(self) -> None:
        p1 = FakeProvider("one", {"API.example.com", "www.example.com", "api.example.com."})
        p2 = FakeProvider("two", {"api.example.com", "cdn.example.com"})

        outcome = consolidate_discovery("example.com", [p1, p2])

        self.assertEqual(outcome.providers, ["one", "two"])
        self.assertEqual(outcome.errors, {})
        self.assertEqual(
            outcome.subdomains,
            {
                "api.example.com": {"one", "two"},
                "www.example.com": {"one"},
                "cdn.example.com": {"two"},
            },
        )
        self.assertEqual(p1.calls, ["example.com"])
        self.assertEqual(p2.calls, ["example.com"])

    def test_drops_out_of_scope_and_invalid_hosts(self) -> None:
        provider = FakeProvider(
            "one",
            {"example.com", "a.example.com", "notexample.com", "bad host", "example.com.evil.org"},
        )
        outcome = consolidate_discovery("example.com", [provider])
        self.assertEqual(
            outcome.subdomains,
            {"example.com": {"one"}, "a.example.com": {"one"}},
        )

    def test_provider_failure_is_isolated(self) -> None:
        good = FakeProvider("good", {"api.example.com"})
        bad = FakeProvider("bad", error=ProviderError("tool missing"))

        outcome = consolidate_discovery("example.com", [bad, good])

        self.assertEqual(outcome.subdomains, {"api.example.com": {"good"}})
        self.assertEqual(outcome.errors, {"bad": "tool missing"})
        self.assertEqual(outcome.providers, ["bad", "good"])

    def test_duplicate_provider_specs_run_once(self) -> None:
        provider = FakeProvider("one", {"api.example.com"})
        outcome = consolidate_discovery("example.com", [provider, provider])
        self.assertEqual(outcome.providers, ["one"])
        self.assertEqual(len(provider.calls), 1)

    def test_normalizes_domain_argument(self) -> None:
        provider = FakeProvider("one", {"api.example.com"})
        outcome = consolidate_discovery("https://Example.COM/", [provider])
        self.assertEqual(provider.calls, ["example.com"])
        self.assertEqual(outcome.subdomains, {"api.example.com": {"one"}})

    def test_invalid_domain_raises(self) -> None:
        with self.assertRaises(ValueError):
            consolidate_discovery("bad domain", [FakeProvider("one")])

    def test_normalize_hostname_helper(self) -> None:
        self.assertEqual(normalize_hostname("Example.COM."), "example.com")


if __name__ == "__main__":
    unittest.main()
