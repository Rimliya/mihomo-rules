"""Load only staged public rule files, with an authenticated loopback controller."""
from pathlib import Path
import json, secrets, socket, subprocess, time, urllib.request, shutil, tempfile

def validate(core, rules, outputs, asn=None):
    from build import fetch, check
    core=core.resolve()
    db=core.parent/"ASN.mmdb"
    if asn:
        shutil.copyfile(asn,db)
    if not db.exists():
        db.write_bytes(fetch("https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/GeoLite2-ASN.mmdb",35_000_000))
    check(b"\xab\xcd\xefMaxMind.com" in db.read_bytes()[-131072:], "invalid ASN test database")
    with tempfile.TemporaryDirectory(dir=core.parent) as folder:
        work=Path(folder)
        shutil.copyfile(db,work/"ASN.mmdb")
        shutil.copytree(rules,work/"rules")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            addr="127.0.0.1:"+str(sock.getsockname()[1])
        token=secrets.token_hex(24)
        sources={}
        for name,row in outputs.items():
            fmt={"yaml":"yaml","txt":"text","mrs":"mrs"}[name.rsplit(".",1)[1]]
            sources[name]={"type":"file","path":"./rules/"+name,"format":fmt,"behavior":row["behavior"]}
        cfg={"allow-lan":False,"mixed-port":0,"dns":{"enable":False},"secret":token,
             "external-controller":addr,"rule-providers":sources,
             "rules":["RULE-SET,"+n+",REJECT" for n in sources]+["MATCH,REJECT"]}
        (work/"config.yaml").write_text(json.dumps(cfg),encoding="utf8")
        cmd=[str(core),"-d",str(work),"-f",str(work/"config.yaml")]
        subprocess.run(cmd+["-t"],cwd=work,check=True,capture_output=True,timeout=40)
        req=urllib.request.Request("http://"+addr+"/providers/rules",headers={"Authorization":"Bearer "+token})
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        result={}
        with (work/"smoke.log").open("wb") as log:
            proc=subprocess.Popen(cmd,cwd=work,stdout=log,stderr=log)
            try:
                for _ in range(100):
                    check(proc.poll() is None,"Mihomo stopped during validation")
                    time.sleep(.1)
                    try:
                        with opener.open(req,timeout=1) as r:
                            result=json.load(r)["providers"]
                    except OSError:
                        continue
                    if len(result)==len(outputs) and all(x["ruleCount"]>0 for x in result.values()):
                        break
            finally:
                proc.terminate()
                proc.wait(timeout=10)
        check(bool(result),"controller unavailable")
        invalid=set()
        for name,row in outputs.items():
            count=result.get(name,{}).get("ruleCount",0)
            if count<=0 or (not name.endswith(".mrs") and count!=row["count"]):
                invalid.add(name)
        logs=(work/"smoke.log").read_text(encoding="utf8",errors="replace")
        for line in logs.splitlines():
            # Linux processes SIGTERM via executor.Shutdown; Windows terminates directly.
            if proc.returncode==0 and line.endswith('level=warning msg="Mihomo shutting down"'):
                continue
            if any(tag in line.lower() for tag in ("level=error","level=warning","level=fatal")):
                tagged={name for name in outputs if name in line}
                if not tagged and not invalid:
                    message=line.replace(token,"<redacted>")[:300]
                    raise RuntimeError("Mihomo validation failed: "+message)
                invalid.update(tagged)
        print(f"Mihomo loaded {len(outputs)-len(invalid)}/{len(outputs)} rule providers")
        return invalid
