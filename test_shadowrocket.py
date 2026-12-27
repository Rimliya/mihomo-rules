"""Offline checks for the public iOS profile. No device, nodes or network needed."""
import ipaddress
import re
import unittest

import build_shadowrocket as sr


class ShadowrocketLite(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = sr.render()
        cls.config = cls.files["Lite.conf"].decode("utf-8")
        cls.rules = [line.split(",") for line in cls.config.split("[Rule]\n")[1].splitlines()
                     if line and not line.startswith("#")]
        raw = cls.config.split("[Proxy Group]\n")[1].split("[Rule]")[0].strip()
        cls.groups = dict(line.split(" = ") for line in raw.splitlines())

    def test_reproducible(self):
        folder = sr.ROOT / "shadowrocket"
        actual = {p.relative_to(folder).as_posix(): p.read_bytes()
                  for p in folder.rglob("*") if p.is_file()}
        self.assertEqual(set(actual), set(self.files))
        for k, v in actual.items():
            self.assertEqual(v, self.files[k], k)
        self.assertEqual(len(actual), 11)
        self.assertLess(len(actual["Lite.conf"]), 256 * 1024)
        self.assertTrue(1800 <= len(self.rules) <= 8000)
        self.assertEqual(sum(v.count(b"\n") for k, v in actual.items() if k.endswith(".list")),
                         len(self.rules) - 2)

    def test_profile_scope(self):
        self.assertEqual(re.findall(r"(?m)^\[.*\]$", self.config),
                         ["[General]", "[Proxy Group]", "[Rule]"])
        self.assertEqual(re.findall(r"(?m)^update-url = (.*)$", self.config), [sr.CDN])
        self.assertEqual(re.findall(r"\w+://[^,\s]+", self.config),
                         [sr.CDN, "https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"])
        self.assertNotRegex(self.config, r"(?i)anti-ip|\.mrs\b|RULE-SET,|[?&]token=|password=|^include\s*=")
        self.assertEqual(len(self.groups), 8)
        known = {"PROXY", "DIRECT", "REJECT"}
        for group, spec in self.groups.items():
            kind, *fields = spec.split(",")
            self.assertEqual(kind, "select")
            choices = [x for x in fields if "=" not in x]
            self.assertTrue(set(choices) <= known, group)
            if choices:
                self.assertIn("policy-select-name=" + choices[0], fields)
            else:
                self.assertEqual(fields, ["policy-regex-filter=" + sr.US])
            known.add(group)
        for node in ("US01", "美国 02", "🇺🇸 West", "abc-US-3"):
            self.assertRegex(node, sr.US)
        self.assertNotRegex("Australia 01", sr.US)
        self.assertEqual(self.rules[-2:], [["GEOIP", "CN", "DIRECT"], ["FINAL", "漏网之鱼"]])
        values = set()
        for kind, value, policy, *opts in self.rules[:-2]:
            self.assertIn(policy, known)
            self.assertIn(kind, {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR"})
            self.assertEqual(opts, ["no-resolve"] if kind == "IP-CIDR" else [])
            self.assertNotIn(value, values)
            values.add(value)

    def test_routes(self):
        def route(host):
            for kind, pattern, policy, *rest in self.rules[:-2]:
                if kind == "DOMAIN" and host == pattern:
                    return policy
                if kind == "DOMAIN-SUFFIX" and (host == pattern or host.endswith("." + pattern)):
                    return policy
                if kind == "DOMAIN-KEYWORD" and pattern in host:
                    return policy
            return None
        samples = {
            "Claude": "claude.ai api.anthropic.com bridge.claudeusercontent.com js.stripe.com challenges.cloudflare.com",
            "AI": "gemini.google.com chatgpt.com api.openai.com copilot.microsoft.com",
            "Google": "www.google.com youtube.com dl.google.com",
            "Telegram": "api.telegram.org t.me",
            "Apple": "apps.apple.com icloud.com",
            "PROXY": "api.github.com codeload.github.com raw.githubusercontent.com",
            "DIRECT": "captive.apple.com localhost example.local api.bilibili.com tieba.baidu.com "
                      "www.xiaohongshu.com api.coolapk.com api.xiaoheihe.cn www.douyin.com "
                      "www.baidu.com www.jd.com www.taobao.com",
        }
        for expected, hosts in samples.items():
            for host in hosts.split():
                self.assertEqual(route(host), expected, host)
        self.assertIsNone(route("notapple.com"))
        ads = [x for x in self.rules if len(x) >= 3 and x[2] == "广告拦截"]
        self.assertGreater(len(ads), 500)
        self.assertTrue(any(route(x[1]) == "广告拦截" for x in ads if x[0] == "DOMAIN"))
        for ip, target in [("192.168.1.1", "DIRECT"), ("::1", "DIRECT"),
                           ("149.154.167.51", "Telegram"), ("2001:b28:f23d::1", "Telegram")]:
            match = next(x[2] for x in self.rules if x[0] == "IP-CIDR"
                         and ipaddress.ip_address(ip) in ipaddress.ip_network(x[1]))
            self.assertEqual(match, target)

    def test_input_boundaries(self):
        self.assertEqual(sr.domains(["a.example", "+.b.example"]),
                         ["DOMAIN,a.example", "DOMAIN-SUFFIX,b.example"])
        for row in ("MATCH,PROXY", "IP-CIDR,0.0.0.0/0", "DOMAIN-SUFFIX,com",
                    "DOMAIN,foo.example,DIRECT", "DOMAIN,test.example\n[MITM]",
                    "DOMAIN,https://example.org", "DOMAIN-KEYWORD,a", "IP-CIDR6,10.1.1.0/24"):
            with self.assertRaises(ValueError, msg=row):
                sr.normalize(row)


if __name__ == "__main__":
    unittest.main()
