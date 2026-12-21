import argparse
import configparser
import csv
import fnmatch
import io
import ipaddress
import json
import os
import subprocess
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[1]
UPSTREAM = "Loyalsoldier/surge-rules"
PROFILE = ROOT / "safe and high speed- China to overseas.conf"
DIRECT_PATH = ROOT / "rules" / "direct.list"
DOMAIN_PATH = ROOT / "rules" / "domestic.txt"
CLOUD_PATH = ROOT / "rules" / "cloud-direct.list"
SHARED_ROOTS = {
    "aliyun.com", "jdcloud.com", "aliyuncs.com", "myqcloud.com", "qcloud.com",
    "tencentcloud.com", "myhuaweicloud.com", "huaweicloud.com", "hwclouds.com",
    "amazonaws.com", "cloudfront.net", "azurewebsites.net", "cloudflare.net",
}
APP_REAL_IP_DOMAINS = (
    "push.apple.com", "mail.me.com",
    "qq.com", "weixin.com", "wechat.com", "servicewechat.com",
    "weixinbridge.com", "tenpay.com", "gtimg.com", "gtimg.cn",
    "qpic.cn", "qlogo.cn", "unionpay.com", "unionpaysecure.com",
    "95516.com", "chinapay.com", "chinaums.com", "alipay.com",
    "alipayobjects.com", "taobao.com", "tmall.com", "jd.com", "jdpay.com",
    "pinduoduo.com", "yangkeduo.com",
)
ASSET_DOMAINS = ("tbcdn.cn", "alicdn.com", "360buyimg.com", "pddpic.com")
WEB_DOMAINS = (
    "sina.com.cn", "sina.cn", "thepaper.cn", "people.com.cn", "news.cn",
    "chinanews.com.cn", "10086.cn", "189.cn", "chinatelecom.com.cn",
    "chsi.com.cn", "360.cn", "acfun.cn", "autohome.com.cn", "autoimg.cn",
)
PAYMENT_DOMAINS = (
    "unionpay.com", "unionpay.net", "unionpaysecure.com", "chinaunionpay.com",
    "95516.com", "95516.net", "chinapay.com", "chinaums.com",
)
# Apple Support 102266: use the narrower APNs ranges, not all of 17/8.
APNS_NETWORKS = (
    "17.249.0.0/16", "17.252.0.0/16", "17.57.144.0/22", "17.188.128.0/18",
    "17.188.20.0/23", "2620:149:a44::/48", "2403:300:a42::/48",
    "2403:300:a51::/48", "2a01:b740:a42::/48",
)
REPO_RAW = "https://raw.githubusercontent.com/SublimatioL/Shadowrocket-Config/"


def download(url):
    headers = {"User-Agent": "Shadowrocket-Config"}
    token = os.environ.get("GITHUB_TOKEN")
    if token and urlsplit(url).hostname == "api.github.com":
        headers["Authorization"] = "Bearer " + token
    request = Request(url, headers=headers)
    with urlopen(request, timeout=30) as response:
        return response.read().decode("utf-8-sig")


def read_domain_rules(text):
    lines = (
        line for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    )
    rows = []
    for row in csv.reader(lines):
        if len(row) != 2 or row[0] not in {"DOMAIN", "DOMAIN-SUFFIX"}:
            raise ValueError(f"Unsupported domain rule: {row!r}")
        if not row[1] or row[1] != row[1].strip():
            raise ValueError(f"Invalid domain: {row!r}")
        rows.append(tuple(row))
    return rows


def filter_rules(rows):
    return [
        row for row in rows
        if not (
            row[0] == "DOMAIN-SUFFIX"
            and ("." not in row[1] or row[1] in SHARED_ROOTS)
        )
    ]


def refresh(ref):
    if len(ref) != 40 or any(c not in "0123456789abcdef" for c in ref):
        raise ValueError("Expected an upstream commit SHA")
    source = f"https://raw.githubusercontent.com/{UPSTREAM}/{ref}/ruleset/direct.txt"
    original = read_domain_rules(download(source))
    filtered = sorted(set(filter_rules(original) + cloud_rules()))
    if len(filtered) < 50000:
        raise ValueError("Unexpectedly small upstream list")
    output = io.StringIO(newline="")
    output.write(f"# Modified from {UPSTREAM}; GPL-3.0\n# Source: {source}\n")
    output.write("# Regional additions: cloud-direct.list\n")
    csv.writer(output, lineterminator="\n").writerows(filtered)
    license_path = DIRECT_PATH.parent / "LICENSE"
    license_text = None
    if not license_path.exists():
        license_text = download(
            f"https://raw.githubusercontent.com/{UPSTREAM}/master/LICENSE"
        )
        if "GNU GENERAL PUBLIC LICENSE" not in license_text:
            raise ValueError("Unexpected upstream license")
    DIRECT_PATH.parent.mkdir(parents=True, exist_ok=True)
    if license_text is not None:
        license_path.write_text(license_text, encoding="utf-8", newline="\n")
    DIRECT_PATH.write_text(output.getvalue(), encoding="utf-8", newline="\n")
    print(json.dumps({
        "upstream": ref, "sourceRules": len(original),
        "filteredRules": len(filtered),
        "removed": len(original) - len(filter_rules(original)),
        "regionalRules": len(cloud_rules()),
    }))


def cloud_rules():
    rows = read_domain_rules(CLOUD_PATH.read_text(encoding="utf-8"))
    assert rows and len(rows) == len(set(rows))
    for kind, domain in rows:
        assert kind == "DOMAIN-SUFFIX" and domain not in SHARED_ROOTS
        assert any(domain.endswith("." + root) for root in SHARED_ROOTS)
    return rows


def valid_ref(ref):
    return len(ref) == 40 and all(c in "0123456789abcdef" for c in ref)


def source_ref():
    lines = DIRECT_PATH.read_text(encoding="utf-8").splitlines()
    source = next(line.removeprefix("# Source: ") for line in lines if line.startswith("# Source: "))
    prefix = f"https://raw.githubusercontent.com/{UPSTREAM}/"
    assert source.startswith(prefix) and source.endswith("/ruleset/direct.txt")
    ref = source[len(prefix):].split("/", 1)[0]
    assert valid_ref(ref)
    return ref


def snapshot_urls(ref):
    assert valid_ref(ref)
    committed = subprocess.check_output(
        ["git", "show", f"{ref}:rules/direct.list"], cwd=ROOT,
    ).decode("utf-8")
    assert committed.replace("\r\n", "\n") == DIRECT_PATH.read_text(encoding="utf-8"), "Snapshot differs from checked rules"
    upstream = f"https://raw.githubusercontent.com/{UPSTREAM}/{source_ref()}/ruleset/"
    return {
        "proxy.txt": upstream + "proxy.txt",
        "direct.list": REPO_RAW + ref + "/rules/direct.list",
        "telegramcidr.txt": upstream + "telegramcidr.txt",
    }


def pin_profile(ref):
    urls = snapshot_urls(ref)
    lines = PROFILE.read_text(encoding="utf-8").splitlines()
    found = []
    for index, line in enumerate(lines):
        if line.startswith("RULE-SET,"):
            row = next(csv.reader([line]))
            name = row[1].rsplit("/", 1)[-1]
            row[1] = urls[name]
            lines[index] = ",".join(row)
            found.append(name)
    assert sorted(found) == sorted(urls)
    PROFILE.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def check_telegram(text):
    rows = list(csv.reader(line for line in text.splitlines() if line and not line.startswith("#")))
    assert rows
    for row in rows:
        assert len(row) == 2 and row[0] in {"IP-CIDR", "IP-CIDR6"}, row
        network = ipaddress.ip_network(row[1])
        assert network.version == (4 if row[0] == "IP-CIDR" else 6), row


def matches(kind, value, domain):
    if kind == "DOMAIN":
        return domain == value
    if kind == "DOMAIN-SUFFIX":
        return domain == value or domain.endswith("." + value)
    if kind == "DOMAIN-KEYWORD":
        return value in domain
    return False


def domain_text():
    rows = read_domain_rules(DIRECT_PATH.read_text(encoding="utf-8"))
    values = {
        ("+." if kind == "DOMAIN-SUFFIX" else "") + domain
        for kind, domain in rows
        if not (kind == "DOMAIN-SUFFIX" and ("." not in domain or domain in SHARED_ROOTS))
    }
    assert len(values) > 50000
    return "# Derived from direct.list; GPL-3.0\n" + "\n".join(sorted(values)) + "\n"


def check_profile(proxy_text, pending=False):
    text = PROFILE.read_text(encoding="utf-8")
    sections = {}
    current = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            if current in sections:
                raise ValueError(f"Duplicate section: {current}")
            sections[current] = []
        elif current is None:
            raise ValueError("Entry outside a section")
        else:
            sections[current].append(line)
    settings = configparser.ConfigParser(interpolation=None)
    settings.read_string(
        "[General]\n" + "\n".join(sections["General"])
        + "\n[Host]\n" + "\n".join(sections["Host"])
    )
    general = settings["General"]
    assert general["compatibility-mode"] == "3", "compatibility-mode"
    assert general["ipv6"] == "true", "ipv6"
    for key in ("prefer-ipv6", "dns-direct-system", "dns-direct-fallback-proxy"):
        assert general[key] == "false", key
    assert general["always-ip-address"] == "false", "always-ip-address"
    assert general["udp-policy-not-supported-behaviour"] == "REJECT"
    assert general["use-local-host-item-for-proxy"] == "false", "use-local-host-item-for-proxy"
    domestic_hosts = {
        "dns.alidns.com": ["223.5.5.5", "223.6.6.6"],
        "doh.pub": ["1.12.12.12", "120.53.53.53"],
    }
    domestic_dns = [f"https://{host}/dns-query" for host in domestic_hosts]
    for key in ("direct-dns-server", "proxy-dns-server"):
        assert general[key].split(",") == domestic_dns, key
    foreign_dns_ips = ("1.1.1.1", "8.8.8.8")
    foreign_dns = [f"https://{ip}/dns-query#proxy" for ip in foreign_dns_ips]
    assert general["dns-server"].split(",") == foreign_dns, "dns-server"
    assert general["fallback-dns-server"] == foreign_dns[-1], "fallback-dns-server"
    excluded_nets = [
        ipaddress.ip_network(item)
        for item in general["tun-excluded-routes"].split(",")
    ]
    assert ipaddress.ip_network("ff02::fb/128") in excluded_nets, "tun-excluded-routes"
    for net in excluded_nets:
        assert (not net.is_global) or net.is_multicast, f"tun-excluded-routes includes public range: {net}"
        if net.version == 4:
            assert not net.overlaps(ipaddress.ip_network("198.18.0.0/15")), net
    real_ip_patterns = general["always-real-ip"].split(",")
    expected_patterns = {
        "localhost", "*.local", "*.lan", "*.home.arpa",
        "captive.apple.com", "time.apple.com", "time-ios.apple.com",
    }
    for domain in APP_REAL_IP_DOMAINS:
        expected_patterns.update((domain, "*." + domain))
    assert len(real_ip_patterns) == len(expected_patterns)
    assert set(real_ip_patterns) == expected_patterns
    assert sections["MITM"] == ["enable = false"]
    rules = list(csv.reader(sections["Rule"]))
    assert rules[:2] == [
        ["DST-PORT", "53", "REJECT-NO-DROP"],
        ["DST-PORT", "853", "REJECT-NO-DROP"],
    ]
    assert not any(
        row[0] in {"IP-CIDR", "IP-CIDR6"} and row[1] == "::/0" and row[2] == "REJECT"
        for row in rules
    ), "IPv6 catch-all rejection"
    apple_direct_idx = min(
        rules.index(["DOMAIN-SUFFIX", suffix, "DIRECT"])
        for suffix in ("apple", "apple.com", "icloud.com", "apple-dns.net", "applemusic.com")
    )
    for apple_proxy_rule in (
        ["DOMAIN", "apple-relay.apple.com", "PROXY"],
        ["DOMAIN", "mask.icloud.com", "PROXY"],
        ["DOMAIN-SUFFIX", "mask.apple-dns.net", "PROXY"],
        ["DOMAIN-SUFFIX", "tv.apple.com", "PROXY"],
        ["DOMAIN-SUFFIX", "appletvapp.apple", "PROXY"],
        ["DOMAIN", "tv.applemusic.com", "PROXY"],
        ["DOMAIN", "play-edge.itunes.apple.com", "PROXY"],
        ["DOMAIN-SUFFIX", "apple.news", "PROXY"],
        ["DOMAIN-SUFFIX", "books.apple.com", "PROXY"],
        ["DOMAIN-SUFFIX", "fitness.apple.com", "PROXY"],
        ["DOMAIN-SUFFIX", "podcasts.apple.com", "PROXY"],
        ["DOMAIN-SUFFIX", "applepodcasts.com", "PROXY"],
        ["DOMAIN", "podcasters.apple.com", "PROXY"],
        ["DOMAIN", "podcastsconnect.apple.com", "PROXY"],
        ["DOMAIN-SUFFIX", "shazam.com", "PROXY"],
    ):
        assert rules.index(apple_proxy_rule) < apple_direct_idx, "Apple proxy must precede Apple direct"
    first_remote = next(i for i, row in enumerate(rules) if row[0] == "RULE-SET")
    for domain in ("apzones.com", "apple-dns.net", "gclouddolphin.com"):
        assert ["DOMAIN-SUFFIX", domain, "DIRECT"] in rules[:first_remote], domain
    assert ["DOMAIN", "ocsp.digicert.cn", "DIRECT"] in rules[:first_remote], "ocsp.digicert.cn"
    for hostname, addresses in domestic_hosts.items():
        assert settings["Host"].get(hostname, "").split(",") == addresses, hostname
        assert rules.index(["DOMAIN", hostname, "DIRECT"]) < first_remote
        for address in addresses:
            assert rules.index([
                "IP-CIDR", address + "/32", "DIRECT", "no-resolve",
            ]) < first_remote
    for cidr in ("fe80::/10", "fc00::/7"):
        assert rules.index([
            "IP-CIDR6", cidr, "DIRECT", "no-resolve",
        ]) < first_remote
    for address in foreign_dns_ips:
        assert rules.index([
            "IP-CIDR", address + "/32", "PROXY", "no-resolve",
        ]) < first_remote
    for domain in PAYMENT_DOMAINS + WEB_DOMAINS + ASSET_DOMAINS:
        assert ["DOMAIN-SUFFIX", domain, "DIRECT"] in rules[:first_remote], domain
    direct = read_domain_rules(DIRECT_PATH.read_text(encoding="utf-8"))
    proxy = read_domain_rules(proxy_text)
    assert direct == filter_rules(direct)
    assert len(direct) >= 50000
    remote_rules = [row for row in rules if row[0] == "RULE-SET"]
    assert [row[1].rsplit("/", 1)[-1] for row in remote_rules] == [
        "proxy.txt", "direct.list", "telegramcidr.txt",
    ]
    assert [row[2:] for row in remote_rules] == [["PROXY"], ["DIRECT"], ["PROXY", "no-resolve"]]
    fallback_ips = [
        row for row in rules[rules.index(remote_rules[-1]) + 1:]
        if row[0] in {"IP-CIDR", "IP-CIDR6"}
    ]
    assert len(fallback_ips) == len(APNS_NETWORKS), "APNs fallback ranges"
    for cidr in APNS_NETWORKS:
        kind = "IP-CIDR6" if ipaddress.ip_network(cidr).version == 6 else "IP-CIDR"
        assert [kind, cidr, "DIRECT", "no-resolve"] in fallback_ips, "APNs fallback ranges"
    if not pending:
        direct_url = remote_rules[1][1]
        assert direct_url.startswith(REPO_RAW)
        ref = direct_url[len(REPO_RAW):].split("/", 1)[0]
        expected_urls = snapshot_urls(ref)
        assert all(row[1] == expected_urls[row[1].rsplit("/", 1)[-1]] for row in remote_rules)
    assert ["DOMAIN-KEYWORD", ".", "PROXY"] not in rules, "unclassified keyword catch-all"
    assert rules[-2:] == [["GEOIP", "CN", "DIRECT", "no-resolve"], ["FINAL", "PROXY"]], "tail geoip fallback"
    assert not any(row[0] in {"GEOIP", "FINAL"} for row in rules[:-2]), "early fallback"
    for row in rules:
        if row[0] in {"IP-CIDR", "IP-CIDR6"}:
            assert row[-1] == "no-resolve", row
        if row[0] == "IP-CIDR":
            assert not ipaddress.ip_network(row[1]).overlaps(
                ipaddress.ip_network("198.18.0.0/15")
            ), row
    tables = {"proxy.txt": proxy, "direct.list": direct}

    def policy(domain, remote_available=True, *, known_country=None):
        for row in rules:
            kind = row[0]
            if kind == "RULE-SET":
                if not remote_available:
                    continue
                table = tables.get(row[1].rsplit("/", 1)[-1], ())
                if any(matches(*entry, domain) for entry in table):
                    return row[2]
            elif kind == "GEOIP":
                if known_country == row[1]:
                    return row[2]
            elif matches(kind, row[1], domain):
                return row[2]
            elif kind == "FINAL":
                return row[1]
        raise ValueError(f"No route: {domain}")

    # Model only the fallback decision, not an IP database or a DNS lookup.
    unmatched = "unclassified-review-sample.example"
    assert policy(unmatched, known_country="CN") == "DIRECT"
    assert policy(unmatched, known_country="US") == "PROXY"
    cases = {
        "localhost": "DIRECT", "printer.local": "DIRECT",
        "nas.home.arpa": "DIRECT", "dns.alidns.com": "DIRECT",
        "doh.pub": "DIRECT", "captive.apple.com": "DIRECT",
        "time.apple.com": "DIRECT", "mp.weixin.qq.com": "DIRECT",
        "lolm.qq.com": "DIRECT", "game.gtimg.cn": "DIRECT",
        "dldir1.qq.com": "DIRECT", "sample.gclouddolphin.com": "DIRECT",
        "gclouddolphin.com.unrelated.example": "PROXY",
        "mobile.alipay.com": "DIRECT", "www.icbc.com.cn": "DIRECT",
        "api.amap.com": "DIRECT", "www.bilibili.com": "DIRECT",
        "api.douyin.com": "DIRECT", "www.jd.com": "DIRECT",
        "www.xiaomi.com": "DIRECT", "www.mi.com": "DIRECT",
        "www.aliyun.com": "DIRECT", "www.jdcloud.com": "DIRECT",
        "chatgpt.com": "PROXY", "api.openai.com": "PROXY",
        "www.youtube.com": "PROXY", "api.github.com": "PROXY",
        "web.telegram.org": "PROXY", "www.google.cn": "PROXY",
        "www.alibabacloud.com": "PROXY",
        "unclassified-review-sample.cn": "PROXY",
        unmatched: "PROXY",
        "unclassified-review-sample.aliyun.com": "PROXY",
        "unclassified-review-sample.jdcloud.com": "PROXY",
        "user.95516.com": "DIRECT", "wallet.95516.com": "DIRECT",
        "yunshanfu.unionpay.com": "DIRECT", "appcashier.95516.com": "DIRECT",
        "updates.cdn-apple.com": "DIRECT", "iosapps.itunes.apple.com": "DIRECT",
        "apps.apple.com": "DIRECT", "www.icloud.com": "DIRECT",
        "account.apple.com": "DIRECT", "appleid.cdn-apple.com": "DIRECT",
        "idmsa.apple.com": "DIRECT", "gsa.apple.com": "DIRECT",
        "setup.icloud.com": "DIRECT", "setup.icloud.com.cn": "DIRECT",
        "probe.icloud.com": "DIRECT", "pong.icloud.com": "DIRECT",
        "sample.apzones.com": "DIRECT", "sample.apple-dns.net": "DIRECT",
        "ocsp.digicert.cn": "DIRECT", "ocsp.digicert.com": "PROXY",
        "apzones.com.unrelated.example": "PROXY",
        "apple-dns.net.unrelated.example": "PROXY",
        "imap.mail.me.com": "DIRECT", "p101-imap.mail.me.com": "DIRECT",
        "smtp.mail.me.com": "DIRECT", "courier.push.apple.com": "DIRECT",
        "music.apple.com": "DIRECT", "amp-api.music.apple.com": "DIRECT",
        "play.itunes.apple.com": "DIRECT", "fpinit.itunes.apple.com": "DIRECT",
        "aod-ssl.itunes.apple.com": "DIRECT", "aod.itunes.apple.com": "DIRECT",
        "streamingaudio.itunes.apple.com": "DIRECT", "audio-ssl.itunes.apple.com": "DIRECT",
        "mvod.itunes.apple.com": "DIRECT", "bag.itunes.apple.com": "DIRECT",
        "init.itunes.apple.com": "DIRECT",
        "gspe1-ssl.ls.apple.com": "DIRECT", "maps.apple.com": "DIRECT",
        "guzzoni.apple.com": "DIRECT", "guzzoni.smoot.apple.com": "DIRECT",
        "seed.siri.apple.com": "DIRECT", "search.smoot.apple.com": "DIRECT",
        "token.safebrowsing.apple": "DIRECT", "app-site-association.networking.apple": "DIRECT",
        "apple.cn": "DIRECT", "apple.co": "DIRECT", "icloud.net.cn": "DIRECT",
        "apple-dns.com": "DIRECT", "apple-dns.cn": "DIRECT", "apple-dns.com.cn": "DIRECT",
        "mac.com": "DIRECT", "appstore.com": "DIRECT", "appsto.re": "DIRECT",
        "itunes.com": "DIRECT", "applemusic.com": "DIRECT", "musickit.net": "DIRECT",
        "applepodcasts.com": "PROXY", "podcasts.apple.com": "PROXY",
        "amp-api.podcasts.apple.com": "PROXY", "podcasters.apple.com": "PROXY",
        "podcastsconnect.apple.com": "PROXY", "shazam.com": "PROXY", "www.shazam.com": "PROXY",
        "podcasts-demo.apple.com": "DIRECT", "shazam-demo.apple.com": "DIRECT",
        "upload.appleschoolcontent.com": "DIRECT", "icons.axm-usercontent-apple.com": "DIRECT",
        "appldnld.apple.com.edgesuite.net": "DIRECT", "valid.origin-apple.com.akadns.net": "DIRECT",
        "certs-lb.apple.com.akadns.net": "DIRECT", "www.apple.com.edgekey.net": "DIRECT",
        "icloud.com.akadns.net": "DIRECT", "icloud.com.edgekey.net": "DIRECT",
        "other.akadns.net": "PROXY", "other.edgekey.net": "PROXY", "other.edgesuite.net": "PROXY",
        "apple.com.unrelated.example": "PROXY", "notapplemusic.com.unrelated.example": "PROXY",
        "apple-relay.apple.com": "PROXY", "apple-relay.cloudflare.com": "PROXY",
        "apple-relay.fastly-edge.com": "PROXY", "cp4.cloudflare.com": "PROXY",
        "mask.icloud.com": "PROXY", "news.apple.com": "PROXY",
        "tv.applemusic.com": "PROXY", "appletvapp.apple": "PROXY",
        "hls-svod.itunes.apple.com": "PROXY", "apple-tv-plus-press.apple.com": "PROXY",
        "news-client-search.apple.com": "PROXY", "news-assets.apple.com": "PROXY",
        "news-edge.apple.com": "PROXY", "news-events.apple.com": "PROXY",
        "mask.apple-dns.net": "PROXY", "apple-relay.mask.apple-dns.net": "PROXY",
        "sample.mask.apple-dns.net": "PROXY", "mask-api.icloud.com": "PROXY",
        "mask-h2.icloud.com": "PROXY", "tv.apple.com": "PROXY",
        "play-edge.itunes.apple.com": "PROXY", "np-edge.itunes.apple.com": "PROXY",
        "hls.itunes.apple.com": "PROXY", "hls-amt.itunes.apple.com": "PROXY",
        "uts-api.itunes.apple.com": "PROXY", "apple.news": "PROXY",
        "news-client.apple.com": "PROXY", "books.apple.com": "PROXY",
        "books.itunes.apple.com": "PROXY", "fitness.apple.com": "PROXY",
    }
    for domain in SHARED_ROOTS:
        cases["unclassified-review-sample." + domain] = "PROXY"
    regional_cases = set()
    for _, domain in cloud_rules():
        for sample in (domain, "review-bucket." + domain):
            cases[sample] = "DIRECT"
            regional_cases.add(sample)
        cases[domain + ".unrelated.example"] = "PROXY"
    for domain in (
        "oss-cn-hongkong.aliyuncs.com", "oss-ap-southeast-1.aliyuncs.com",
        "cos.ap-hongkong.myqcloud.com", "cos.ap-singapore.myqcloud.com",
        "obs.ap-southeast-1.myhuaweicloud.com",
    ):
        cases[domain] = "PROXY"
        cases["review-bucket." + domain] = "PROXY"
    for domain in PAYMENT_DOMAINS + WEB_DOMAINS + ASSET_DOMAINS:
        cases[domain] = "DIRECT"
        cases[("api." if domain in PAYMENT_DOMAINS else "www.") + domain] = "DIRECT"
        cases[domain + ".unrelated.example"] = "PROXY"
    for domain in APP_REAL_IP_DOMAINS:
        for sample in (domain, "media." + domain):
            cases[sample] = "DIRECT"
            assert any(fnmatch.fnmatchcase(sample, p) for p in real_ip_patterns)
        assert not any(
            fnmatch.fnmatchcase(domain + ".unrelated.example", p)
            for p in real_ip_patterns
        )
    for domain, expected in cases.items():
        actual = policy(domain)
        assert actual == expected, (domain, expected, actual)
        if expected == "PROXY":
            assert not any(
                fnmatch.fnmatchcase(domain, p) for p in real_ip_patterns
            ), domain
    # Model missing tables; native download/compile failures require device testing.
    independent_cases = {
        domain: expected for domain, expected in cases.items()
        if domain not in {"www.xiaomi.com", "www.mi.com"} | regional_cases
    }
    for domain, expected in independent_cases.items():
        assert policy(domain, remote_available=False) == expected, domain
    print(json.dumps({
        "result": "PASS - static checks only", "domainCases": len(cases),
        "profileRules": len(rules), "directRules": len(direct),
        "realIpExceptions": len(real_ip_patterns),
        "withoutRemoteTables": len(independent_cases),
        "snapshotPinned": not pending,
        "clientRuntimeTested": False,
    }))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--ref")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--pin-ref")
    args = parser.parse_args()
    ref = args.ref or (source_ref() if args.check or args.pin_ref else None)
    if ref is None:
        ref = json.loads(download(
            f"https://api.github.com/repos/{UPSTREAM}/commits/release"
        ))["sha"]
    proxy_text = download(
        f"https://raw.githubusercontent.com/{UPSTREAM}/{ref}/ruleset/proxy.txt"
    )
    read_domain_rules(proxy_text)
    check_telegram(download(
        f"https://raw.githubusercontent.com/{UPSTREAM}/{ref}/ruleset/telegramcidr.txt"
    ))
    if not args.check and not args.pin_ref:
        refresh(ref)
        DOMAIN_PATH.write_text(domain_text(), encoding="utf-8", newline="\n")
    else:
        assert ref == source_ref(), "Check the same upstream revision as direct.list"
        assert DOMAIN_PATH.read_text(encoding="utf-8") == domain_text()
    if args.pin_ref:
        pin_profile(args.pin_ref)
    check_profile(proxy_text, pending=not (args.check or args.pin_ref))


if __name__ == "__main__":
    main()
