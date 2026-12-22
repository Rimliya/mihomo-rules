import unittest
import json
import hashlib
from pathlib import Path
import build
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent

class Rules(unittest.TestCase):
    def test_provider_inventory(self):
        meta=json.loads((ROOT/"manifest.json").read_bytes())
        self.assertEqual(set(meta["outputs"]),set(build.OWNERS))
        self.assertEqual(len(build.OWNERS),28)
        self.assertEqual(sum(map(len,build.GROUPS.values())),28)
        self.assertEqual(set(meta["sources"]),set(build.SOURCES))
        for name,info in build.MIRRORS.items():
            output=meta["outputs"][name]
            self.assertEqual(info["behavior"],output["behavior"])
            self.assertEqual(info["url"],output["url"])
            if name.endswith(".mrs"):
                dump=(ROOT/"readable"/(name+".txt")).read_bytes()
                self.assertEqual(hashlib.sha256(dump).hexdigest(),output["readable_sha256"])
                self.assertEqual(len(dump.splitlines()),output["count"])

    def test_bad_downloads(self):
        for data in (b"",b"<!DOCTYPE html>",b"payload:\n  - MATCH,Proxy",b"payload:\n  - IP-CIDR,0.0.0.0/0"):
            with self.assertRaises(ValueError):
                build.mirror_rows("steam.yaml",data,None,None,"classical")
        with self.assertRaises(ValueError):
            build.mirror_rows("cncidr.mrs",b"not an mrs",None,None,"ipcidr")

    def test_isolated_fallback(self):
        import shutil
        def simulated(name,inputs,root):
            if name=="social.yaml":
                raise TimeoutError()
            if name=="steam.yaml":
                return b"payload:\n  - DOMAIN,lost.example\n"
            if name=="ai.txt":
                return b"<html>error</html>"
            if name=="applications.yaml":
                return (root/"rules"/name).read_bytes()+b"\n  - PROCESS-NAME,temp-fixture\n"
            return b""
        with tempfile.TemporaryDirectory() as td:
            base=Path(td)
            for folder in ("rules","sources","readable"):
                shutil.copytree(ROOT/folder,base/folder)
            shutil.copyfile(ROOT/"manifest.json",base/"manifest.json")
            stage=base/"stage"
            stage.mkdir()
            with patch.object(build,"obtain",simulated),patch("builtins.print"):
                failures=build.build(stage,None,None,root=base)
            self.assertEqual(failures,set(build.GROUPS)-{"applications.yaml"})
            for filename in build.OWNERS:
                same=(ROOT/"rules"/filename).read_bytes()==(base/"rules"/filename).read_bytes()
                self.assertEqual(same,filename!="applications.yaml")
            with self.assertRaises(ValueError):
                build.checked_snapshot(base/"rules"/"steam.yaml","bad-hash")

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
