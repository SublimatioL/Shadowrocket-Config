import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import update_rules as rules


class RuleTests(unittest.TestCase):
    def test_shared_suffixes_are_filtered(self):
        rows = [("DOMAIN-SUFFIX", root) for root in rules.SHARED_ROOTS]
        rows.append(("DOMAIN-SUFFIX", "cn"))
        self.assertEqual(rules.filter_rules(rows), [])

    def test_specific_endpoints_survive(self):
        rows = [
            ("DOMAIN", "www.aliyun.com"),
            ("DOMAIN-SUFFIX", "oss-cn-hangzhou.aliyuncs.com"),
            ("DOMAIN-SUFFIX", "cos.ap-guangzhou.myqcloud.com"),
            ("DOMAIN-SUFFIX", "obs.cn-north-4.myhuaweicloud.com"),
            ("DOMAIN-SUFFIX", "qq.com"),
        ]
        self.assertEqual(rules.filter_rules(rows), rows)
        self.assertEqual(rules.filter_rules(rules.filter_rules(rows)), rows)

    def test_suffix_matching_has_label_boundaries(self):
        self.assertTrue(rules.matches("DOMAIN-SUFFIX", "qq.com", "img.qq.com"))
        self.assertFalse(rules.matches("DOMAIN-SUFFIX", "qq.com", "notqq.com"))
        self.assertFalse(rules.matches("DOMAIN-SUFFIX", "qq.com", "qq.com.example"))


class ProfileTests(unittest.TestCase):
    def check_rejected_profile(self, original, modified, message):
        self.assertNotEqual(original, modified)
        with tempfile.TemporaryDirectory() as directory:
            profile = Path(directory) / "profile.conf"
            profile.write_text(modified, encoding="utf-8")
            with patch.object(rules, "PROFILE", profile):
                with self.assertRaisesRegex(AssertionError, message):
                    rules.check_profile("")

    def test_rejects_forced_client_resolution(self):
        original = rules.PROFILE.read_text(encoding="utf-8")
        self.assertIn("always-ip-address = false", original)
        self.check_rejected_profile(original, original.replace(
            "always-ip-address = false", "always-ip-address = true", 1,
        ), "always-ip-address")

    def test_requires_ipv6_enabled(self):
        original = rules.PROFILE.read_text(encoding="utf-8")
        self.check_rejected_profile(original, original.replace(
            "ipv6 = true", "ipv6 = false", 1,
        ), "ipv6")

    def test_rejects_blanket_ipv6_block(self):
        original = rules.PROFILE.read_text(encoding="utf-8")
        self.check_rejected_profile(original, original.replace(
            "DST-PORT,853,REJECT-NO-DROP\n",
            "DST-PORT,853,REJECT-NO-DROP\nIP-CIDR6,::/0,REJECT,no-resolve\n", 1,
        ), "IPv6 catch-all rejection")

    def test_requires_ipv6_preference_off(self):
        original = rules.PROFILE.read_text(encoding="utf-8")
        self.check_rejected_profile(original, original.replace(
            "prefer-ipv6 = false", "prefer-ipv6 = true", 1,
        ), "prefer-ipv6")

    def test_rejects_dot_keyword_before_geoip(self):
        original = rules.PROFILE.read_text(encoding="utf-8")
        self.check_rejected_profile(original, original.replace(
            "GEOIP,CN,DIRECT,no-resolve\n",
            "DOMAIN-KEYWORD,.,PROXY\nGEOIP,CN,DIRECT,no-resolve\n", 1,
        ), "unclassified keyword catch-all")

    def test_requires_no_resolve_on_geoip(self):
        original = rules.PROFILE.read_text(encoding="utf-8")
        self.check_rejected_profile(original, original.replace(
            "GEOIP,CN,DIRECT,no-resolve\n", "GEOIP,CN,DIRECT\n", 1,
        ), "tail geoip fallback")

    def test_rejects_dns_bypass_or_forced_subnet(self):
        original = rules.PROFILE.read_text(encoding="utf-8")
        for fragment in ("", "#proxy&ecs=223.5.5.0/24&ecs-override=true"):
            with self.subTest(fragment=fragment):
                self.check_rejected_profile(original, original.replace(
                    "/dns-query#proxy", "/dns-query" + fragment, 1,
                ), "dns-server")
        for fallback in ("system", "https://doh.pub/dns-query", "https://8.8.8.8/dns-query"):
            with self.subTest(fallback=fallback):
                self.check_rejected_profile(original, original.replace(
                    "fallback-dns-server = ", f"fallback-dns-server = {fallback},", 1,
                ), "fallback-dns-server")

    def test_requires_direct_and_node_doh(self):
        original = rules.PROFILE.read_text(encoding="utf-8")
        for key in ("direct-dns-server", "proxy-dns-server"):
            with self.subTest(key=key):
                self.check_rejected_profile(original, original.replace(
                    key + " = ", key + " = system,", 1,
                ), key)
        self.check_rejected_profile(original, original.replace(
            "doh.pub = 1.12.12.12,120.53.53.53", "doh.pub = 8.8.8.8", 1,
        ), "doh.pub")

    def test_web_and_asset_routes_do_not_depend_on_remote_tables(self):
        original = rules.PROFILE.read_text(encoding="utf-8")
        for domain in ("sina.com.cn", "autoimg.cn", "alicdn.com"):
            with self.subTest(domain=domain):
                self.check_rejected_profile(original, original.replace(
                    f"DOMAIN-SUFFIX,{domain},DIRECT\n", "", 1,
                ), domain)

    def test_rejects_public_dns_in_tun_excluded_routes(self):
        original = rules.PROFILE.read_text(encoding="utf-8")
        self.check_rejected_profile(original, original.replace(
            ",ff02::fb/128", ",223.5.5.5/32,ff02::fb/128", 1,
        ), "tun-excluded-routes includes public range")

    def test_rejects_apple_direct_before_apple_proxy(self):
        original = rules.PROFILE.read_text(encoding="utf-8")
        self.check_rejected_profile(original, original.replace(
            "# Apple Proxy\n",
            "DOMAIN-SUFFIX,apple.com,DIRECT\n# Apple Proxy\n", 1,
        ), "Apple proxy must precede Apple direct")

    def test_preserves_media_exceptions_before_apple_defaults(self):
        original = rules.PROFILE.read_text(encoding="utf-8")
        for suffix in ("podcasts.apple.com", "applepodcasts.com", "shazam.com"):
            with self.subTest(suffix=suffix):
                rule = f"DOMAIN-SUFFIX,{suffix},PROXY\n"
                moved = original.replace(rule, "", 1).replace(
                    "# Remote rules\n", rule + "# Remote rules\n", 1,
                )
                self.check_rejected_profile(original, moved, "Apple proxy must precede Apple direct")

    def test_preserves_relay_and_tv_before_apple_defaults(self):
        original = rules.PROFILE.read_text(encoding="utf-8")
        for suffix in ("apple-dns.net", "applemusic.com", "apple"):
            with self.subTest(suffix=suffix):
                rule = f"DOMAIN-SUFFIX,{suffix},DIRECT\n"
                moved = original.replace(rule, "", 1).replace(
                    "# Apple Proxy\n", rule + "# Apple Proxy\n", 1,
                )
                self.check_rejected_profile(original, moved, "Apple proxy must precede Apple direct")

    def test_rejects_expanded_push_networks(self):
        original = rules.PROFILE.read_text(encoding="utf-8")
        for cidr, expanded in (
            ("17.249.0.0/16", "17.0.0.0/8"), ("2403:300:a42::/48", "2403:300::/32"),
        ):
            with self.subTest(cidr=cidr):
                self.check_rejected_profile(
                    original, original.replace(cidr, expanded, 1), "APNs fallback ranges",
                )

    def test_icloud_and_game_update_routes_are_local(self):
        original = rules.PROFILE.read_text(encoding="utf-8")
        for domain in ("apzones.com", "gclouddolphin.com"):
            with self.subTest(domain=domain):
                self.check_rejected_profile(original, original.replace(
                    f"DOMAIN-SUFFIX,{domain},DIRECT\n", "", 1,
                ), domain)

    def test_requires_exact_certificate_host(self):
        original = rules.PROFILE.read_text(encoding="utf-8")
        self.check_rejected_profile(original, original.replace(
            "DOMAIN,ocsp.digicert.cn,DIRECT", "DOMAIN-SUFFIX,digicert.cn,DIRECT", 1,
        ), "ocsp.digicert.cn")


class SnapshotTests(unittest.TestCase):
    upstream = "a" * 40
    snapshot = "b" * 40

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.direct = root / "direct.list"
        self.profile = root / "profile.conf"
        self.text = (
            f"# Source: https://raw.githubusercontent.com/{rules.UPSTREAM}/"
            f"{self.upstream}/ruleset/direct.txt\nDOMAIN-SUFFIX,qq.com\n"
        )
        self.direct.write_text(self.text, encoding="utf-8")
        for name, value in (("DIRECT_PATH", self.direct), ("PROFILE", self.profile)):
            handle = patch.object(rules, name, value)
            handle.start()
            self.addCleanup(handle.stop)
        self.git = patch.object(rules.subprocess, "check_output", return_value=self.text.encode())
        self.git_mock = self.git.start()
        self.addCleanup(self.git.stop)

    def test_rejects_floating_ref(self):
        with self.assertRaises(AssertionError):
            rules.snapshot_urls("main")
        self.git_mock.assert_not_called()

    def test_rejects_different_committed_content(self):
        self.git_mock.return_value = b"DOMAIN-SUFFIX,other.example\n"
        with self.assertRaises(AssertionError):
            rules.snapshot_urls(self.snapshot)

    def test_pins_all_sources_and_preserves_settings(self):
        original = (
            "[General]\nipv6 = false\n[Rule]\nDOMAIN-SUFFIX,qq.com,DIRECT\n"
            "RULE-SET,https://example.org/release/proxy.txt,PROXY\n"
            "RULE-SET,https://example.org/main/direct.list,DIRECT\n"
            "RULE-SET,https://example.org/release/telegramcidr.txt,PROXY,no-resolve\n"
            "FINAL,PROXY\n"
        )
        self.profile.write_text(original, encoding="utf-8")
        rules.pin_profile(self.snapshot)
        pinned = self.profile.read_text(encoding="utf-8")
        self.assertIn("[General]\nipv6 = false\n", pinned)
        self.assertIn("DOMAIN-SUFFIX,qq.com,DIRECT\n", pinned)
        self.assertTrue(pinned.endswith("FINAL,PROXY\n"))
        self.assertIn(f"/{self.snapshot}/rules/direct.list,DIRECT", pinned)
        self.assertIn(f"/{self.upstream}/ruleset/proxy.txt,PROXY", pinned)
        self.assertIn(f"/{self.upstream}/ruleset/telegramcidr.txt,PROXY,no-resolve", pinned)
        rules.pin_profile(self.snapshot)
        self.assertEqual(self.profile.read_text(encoding="utf-8"), pinned)


if __name__ == "__main__":
    unittest.main()
