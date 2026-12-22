import unittest
import json
import hashlib
from pathlib import Path
import build

ROOT = Path(__file__).resolve().parent

class Rules(unittest.TestCase):
    def test_output_hashes(self):
        m=json.loads((ROOT/"manifest.json").read_bytes())
        for folder in ("outputs","sources"):
            root=ROOT/("rules" if folder=="outputs" else folder)
            self.assertEqual(set(p.name for p in root.iterdir()),set(m[folder]))
            for name,data in m[folder].items():
                content=(root/name).read_bytes()
                self.assertEqual(hashlib.sha256(content).hexdigest(),data["sha256"])
                if name.endswith(".mrs"):
                    self.assertTrue(content.startswith(b"\x28\xb5\x2f\xfd"))
        expected=len(build.entries((ROOT/"sources/awa.yaml").read_text("utf-8")))
        self.assertEqual(m["sources"]["awa.yaml"]["count"],expected)
        if "input_count" in m["outputs"]["awa-domain.mrs"]:
            self.assertEqual(expected,sum(m["outputs"][key]["input_count"]
                                          for key in ("awa-domain.mrs","awa-other.yaml")))
            for info in m["outputs"].values():
                self.assertGreaterEqual(info["input_count"],info["count"])
                self.assertGreater(info["count"],0)

    def test_scope_and_order(self):
        raw=(ROOT/"sources/social.yaml").read_text("utf-8")
        parts=build.select_social(raw+"\n  # ======= 测试 ======= #\n  - DOMAIN,unrelated.example\n")
        self.assertEqual(set(parts),set(build.SIX))
        d,p,r,c=build.social_rules(parts)
        self.assertNotIn("DOMAIN,unrelated.example",p)
        self.assertNotIn("DOMAIN,www.baidu.com",p)
        self.assertNotIn("DOMAIN-SUFFIX,akamaized.net",d)
        self.assertIn("DOMAIN-SUFFIX,bilivideo.com",d)
        self.assertIn("DOMAIN,dotsocr.xiaohongshu.com",d)
        self.assertIn("DOMAIN,httpdns.bilivideo.com",r)
        self.assertIn("DOMAIN-SUFFIX,rnote.com",p)
        self.assertIn("DOMAIN,sso.douyin.com",p)
        self.assertIn("DOMAIN,tiebac.baidu.com",p)
        self.assertIn("203.107.1.0/24",c)
        self.assertFalse(any(x.startswith("DOMAIN-KEYWORD,") for x in p))
        self.assertFalse(set(d)&set(p))
        for tag,rules in (("direct",d),("proxy",p),("reject",r)):
            self.assertEqual(build.payload(rules),(ROOT/f"rules/social-{tag}.yaml").read_text("utf-8"))

    def test_fail_closed(self):
        original=(ROOT/"sources/social.yaml").read_text("utf-8")
        with self.assertRaises(ValueError):
            build.select_social(original.replace("抖音","其他"))
        with self.assertRaises(ValueError):
            build.entries("<html>temporary outage</html>")
        parts=build.select_social(original)
        for bad in ("IP-CIDR,0.0.0.0/0","MATCH,anything","DOMAIN,example.org,DROP"):
            with self.assertRaises(ValueError):
                build.social_rules({**parts,"抖音":parts["抖音"]+[bad]})

if __name__=="__main__":
    unittest.main()
