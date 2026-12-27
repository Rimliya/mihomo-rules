"""Offline checks for the two Loon profiles and their published resources."""
import ipaddress
import re
import unittest

import build_loon as loon


def parse(data):
    sections = {}
    for line in data.decode("utf8").splitlines():
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            key = line[1:-1]
            if not line.endswith("]") or key in sections:
                raise ValueError("invalid section")
            sections[key] = []
        else:
            sections[key].append(line)
    return sections


class LoonLite(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = loon.render()
        cls.main = parse(cls.files["Lite.lcf"])
        cls.full = parse(cls.files["Lite-Standalone.lcf"])

    def test_published_files(self):
        folder = loon.ROOT / "loon"
        self.assertEqual({p.relative_to(folder).as_posix() for p in folder.rglob("*")
                          if p.is_file()}, set(self.files))
        for rel, expected in self.files.items():
            self.assertEqual((folder / rel).read_bytes(), expected, rel)
        self.assertLess(len(self.files["Lite.lcf"]), 8192)
        self.assertLess(len(self.files["Lite-Standalone.lcf"]), 256 * 1024)

    def test_profile_and_groups(self):
        core = ["General", "Proxy", "Remote Proxy", "Remote Filter", "Proxy Group", "Rule"]
        self.assertEqual(list(self.main), core + ["Remote Rule"])
        self.assertEqual(list(self.full), core)
        for key in core[:-1]:
            self.assertEqual(self.main[key], self.full[key])
        self.assertFalse(self.main["Proxy"] or self.main["Remote Proxy"])
        self.assertIn("allow-wifi-access = false", self.main["General"])
        self.assertNotIn(b"://", self.files["Lite-Standalone.lcf"])
        filters = {}
        for row in self.main["Remote Filter"]:
            name, value = row.split(' = NameRegex,FilterKey="')
            self.assertTrue(value.endswith('"'))
            filters[name] = re.compile(value[:-1])
        self.assertTrue(filters["全部节点"].search("香港 01"))
        for name in ("US01", "🇺🇸 West", "美国 02", "Node-USA-1"):
            self.assertTrue(filters["美国节点"].search(name), name)
        for name in ("Australia", "俄罗斯", "剩余流量 US 10 GB"):
            self.assertFalse(filters["美国节点"].search(name), name)
        groups = {"DIRECT", "REJECT"}
        for row in self.main["Proxy Group"]:
            name, members = row.split(" = select,")
            self.assertNotIn(name, groups)
            self.assertTrue(set(members.split(",")) <= groups | set(filters), row)
            groups.add(name)
        self.assertEqual(len(groups), 10)
        for row in self.full["Rule"]:
            parts = row.split(",")
            self.assertIn(parts[1] if parts[0] == "FINAL" else parts[2], groups, row)

    def test_remote_equivalence(self):
        self.assertEqual(self.main["Rule"][-1], "FINAL,漏网之鱼")
        expanded = self.main["Rule"][:-1]
        tags = []
        for feed in self.main["Remote Rule"]:
            url, policy, tag, enabled = feed.split(",")
            self.assertEqual(enabled, "enabled=true")
            self.assertTrue(policy.startswith("policy="))
            action = policy.removeprefix("policy=")
            name = tag.removeprefix("tag=Lite-")
            tags.append(name)
            path = f"rules/{name}.lsr"
            self.assertEqual(url, loon.CDN + "/" + path)
            for item in self.files[path].decode().splitlines():
                if item == "GEOIP,CN,DIRECT":
                    self.assertEqual(action, "DIRECT")
                    expanded.append(item)
                else:
                    kind, dest, *opts = item.split(",")
                    expanded.append(",".join([kind, dest, action, *opts]))
        self.assertEqual(tags, ["Claude", "AI", "Telegram", "Ads", "Apple", "Google",
                                "Proxy", "Download", "China"])
        self.assertEqual(expanded[-1], "GEOIP,CN,DIRECT")
        self.assertCountEqual(expanded, self.full["Rule"][:-1])

    def test_native_rules(self):
        rows = self.full["Rule"]
        self.assertEqual(rows[-2:], ["GEOIP,CN,DIRECT", "FINAL,漏网之鱼"])
        profile = (loon.ROOT / "shadowrocket/Lite.conf").read_bytes()
        expected = parse(profile)["Rule"]
        converted = []
        for line in rows[:-2]:
            kind, dest, policy, *flags = line.split(",")
            if kind in ("IP-CIDR", "IP-CIDR6"):
                version = ipaddress.ip_network(dest).version
                self.assertEqual(kind, "IP-CIDR6" if version == 6 else "IP-CIDR")
                self.assertEqual(flags, ["no-resolve"])
                kind = "IP-CIDR"
            else:
                self.assertIn(kind, {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"})
                self.assertFalse(flags)
            converted.append(",".join([kind, dest, "PROXY" if policy == "节点选择" else policy, *flags]))
        # The companion profile has its own independent checks of live service
        # examples. Require exact parity of both destinations and order.
        self.assertEqual(converted + rows[-2:], expected)


if __name__ == "__main__":
    unittest.main()
