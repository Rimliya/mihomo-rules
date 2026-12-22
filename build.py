from pathlib import Path
import json, hashlib, gzip, io, os, subprocess, re, ipaddress, sys, time, urllib.request, argparse, tempfile, shutil

ROOT = Path(__file__).resolve().parent
VERSION = "v1.19.35"
ASSETS = {
    "linux": ("mihomo-linux-amd64-v1-v1.19.35.gz", "9380a643f794c115f4ac25ee6a78267e88992290222dea2b3e3523ae5e622ccb"),
    "win32": ("mihomo-windows-amd64-v1-v1.19.35.zip", "41c6bb95874d4975a4438e7afbebbb148cfc3167bf81d421a7243ceb9a338962"),
}
SOURCES = {
    "reject.yaml": "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/reject.txt",
    "awa.yaml": "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/Filters/AWAvenue-Ads-Rule-Clash-Classical.yaml",
    "download.txt": "https://ruleset.skk.moe/Clash/domainset/download.txt",
    "lancidr.yaml": "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/lancidr.txt",
    "social.yaml": "https://raw.githubusercontent.com/SunsetMkt/anti-ip-attribution/main/rules.yaml",
}
SIX = ("哔哩哔哩", "百度贴吧", "抖音", "小红书", "酷安", "小黑盒")
LIMITS = {"reject.yaml": (120000,450000), "download.txt": (800,6000), "lancidr.yaml": (15,80),
          "awa.yaml": (500,5000), "social.yaml": (85,350)}

def check(value, why):
    if not value:
        raise ValueError(why)

def digest(data):
    return hashlib.sha256(data).hexdigest()

def fetch(url, limit=18_000_000):
    for attempt in range(3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent":"mihomo-rules-builder/1"})
            with urllib.request.urlopen(req, timeout=45) as r:
                check(r.url.startswith("https://"), "unexpected redirect")
                data = r.read(limit + 1)
                check(0 < len(data) <= limit, "invalid download size")
                return data
        except OSError:
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)

def get_core(temp, archive=None):
    name, expected = ASSETS[sys.platform]
    data = archive.read_bytes() if archive else fetch(
        "https://github.com/MetaCubeX/mihomo/releases/download/" + VERSION + "/" + name, 35_000_000)
    check(digest(data) == expected, "Mihomo digest mismatch")
    exe = temp / ("mihomo.exe" if sys.platform == "win32" else "mihomo")
    if sys.platform == "win32":
        import zipfile
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            exe.write_bytes(z.read("mihomo-windows-amd64-v1.exe"))
    else:
        exe.write_bytes(gzip.decompress(data))
    exe.chmod(0o700)
    return exe

def convert(core, kind, fmt, source, dest):
    r = subprocess.run([str(core),"convert-ruleset",kind,fmt,str(source),str(dest)],
                       cwd=core.parent, capture_output=True, timeout=90)
    log = (r.stdout + r.stderr).lower()
    check(r.returncode == 0 and not any(x in log for x in (b"warning",b"error",b"panic",b"invalid")),
          "conversion failed: " + source.name)
    check(dest.stat().st_size > 0, "empty file: " + dest.name)

def entries(text, plain=False):
    values = []
    for s in text.splitlines():
        s = s.strip()
        if not s or s.startswith("#") or s == "payload:":
            continue
        if not plain:
            check(s.startswith("- "), "unsupported YAML layout")
            s = s[2:].split("#")[0].strip().strip("'\"")
        check(re.fullmatch(r"[A-Za-z0-9_.,+:/\-]+",s), "unexpected rule syntax")
        values.append(s)
    return values

def payload(values):
    return "payload:\n" + "".join(f"  - '{v}'\n" for v in dict.fromkeys(values))

def select_social(text):
    sections = {}
    current = None
    for line in text.splitlines():
        match = re.fullmatch(r"\s*#\s*=+\s*(.*?)\s*=+\s*#\s*",line)
        if match:
            current = match[1]
            if current in SIX:
                check(current not in sections,"upstream section repeated")
                sections[current] = []
        elif current in SIX and line.strip() and not line.strip().startswith("#"):
            sections[current].extend(entries(line))
    check(set(sections)==set(SIX) and all(sections.values()),"missing social section")
    return sections

def social_rules(sections):
    direct, proxy, reject, cidrs = [], [], [], []
    # Explicit boundaries for shared domains used by non-social sites.
    skip = {"DOMAIN-SUFFIX,akamaized.net,DIRECT","DOMAIN,www.baidu.com","IP-CIDR,180.76.76.0/24",
            "DOMAIN-KEYWORD,rednote","DOMAIN-KEYWORD,xiaohongshu"}
    for platform, rows in sections.items():
        for line in rows:
            if line in skip:
                continue
            kind, val, *flags = line.split(",")
            check(kind in {"DOMAIN","DOMAIN-SUFFIX","DOMAIN-KEYWORD","IP-CIDR","IP-CIDR6"} and
                  all(a in ("DIRECT","REJECT","no-resolve") for a in flags),"unsupported social rule")
            ip = kind in ("IP-CIDR","IP-CIDR6")
            if ip:
                net=ipaddress.ip_network(val)
                check(net.is_global and net.prefixlen >= (24 if net.version==4 else 64),"unexpected social network")
            else:
                check("." in val or (platform=="抖音" and kind=="DOMAIN-KEYWORD"),"broad social rule")
            if platform=="抖音" and kind=="DOMAIN-KEYWORD":
                check(re.fullmatch(r"-?(?:core|normal|search)(?:-c|-quic)?-(?:lq|lf|hl)",val),"unknown keyword")
                # Limit matches to Douyin service domains, never the whole web.
                proxy.append("AND,((DOMAIN-KEYWORD,"+val+"),(OR,((DOMAIN-SUFFIX,douyin.com),(DOMAIN-SUFFIX,amemv.com),(DOMAIN-SUFFIX,snssdk.com),(DOMAIN-SUFFIX,awemeughun.com))))")
            elif ip and not ({"DIRECT","REJECT"} & set(flags)):
                cidrs.append(val)
            else:
                dest = reject if "REJECT" in flags else direct if "DIRECT" in flags else proxy
                dest.append(f"{kind},{val}" + (",no-resolve" if ip else ""))
    direct.append("DOMAIN,upos-hz-mirrorakam.akamaized.net")
    proxy.extend(["DOMAIN,douyin.com","DOMAIN-SUFFIX,coolapk.com","DOMAIN-SUFFIX,xiaoheihe.cn",
                  "DOMAIN-SUFFIX,amemv.com"])
    check("DOMAIN,httpdns.bilivideo.com" in reject and len(reject)>=12 and len(cidrs)>=30,
          "missing IP protections")
    check({"DOMAIN-SUFFIX,bilibili.com","DOMAIN,www.douyin.com","DOMAIN,tieba.baidu.com",
           "DOMAIN-SUFFIX,xiaohongshu.com","DOMAIN-SUFFIX,rnote.com","DOMAIN,api.coolapk.com",
           "DOMAIN,api.xiaoheihe.cn"} <= set(proxy), "missing platform APIs")
    return direct,proxy,reject,cidrs

def build(temp, core, inputs):
    src = temp / "sources"
    out = temp / "rules"
    src.mkdir()
    out.mkdir()
    old = ROOT / "manifest.json"
    last = json.loads(old.read_bytes()) if old.exists() else {}
    manifest = {"mihomo":VERSION,"sources":{},"outputs":{}}
    def save_input(name, data, count):
        lo,hi = LIMITS[name]
        previous = last.get("sources",{}).get(name,{}).get("count",count)
        check(lo<=count<=hi and 0.8*previous<=count<=1.25*previous, "unexpected count: "+name)
        (src/name).write_bytes(data)
        manifest["sources"][name] = {"url":SOURCES[name],"count":count,"sha256":digest(data)}

    def mrs(name,kind,fmt,path,values):
        dest=out/name
        convert(core,kind,fmt,path,dest)
        restored=temp/"roundtrip.txt"
        convert(core,kind,"mrs",dest,restored)
        after=restored.read_text("utf-8").splitlines()
        if kind=="domain":
            def canonical(domains):
                keys={s.lower() for s in domains}
                return keys - {s[2:] for s in keys if s.startswith("+.")}
            check(canonical(values)==canonical(after), "domain mismatch: "+name)
        else:
            def normalize(items):
                nets = [ipaddress.ip_network(item) for item in items]
                return [n for ver in (4,6) for n in ipaddress.collapse_addresses(net for net in nets if net.version==ver)]
            check(normalize(values)==normalize(after), "network mismatch: "+name)
        register(name,len(after),kind,len(values))

    def register(name,count,kind,input_count=None):
        data=(out/name).read_bytes()
        check(count>0, "empty ruleset")
        manifest["outputs"][name]={"count":count,"input_count":input_count if input_count is not None else count,
                                    "behavior":kind,"bytes":len(data),"sha256":digest(data)}
        print(name,count,len(data),digest(data)[:12])

    def classical(name,items):
        (out/name).write_bytes(payload(items).encode())
        register(name,len(set(items)),"classical",len(items))

    for name,url in SOURCES.items():
        raw=(inputs/name).read_bytes() if inputs else fetch(url)
        text=raw.decode("utf-8-sig")
        if name=="social.yaml":
            sections=select_social(text)
            scoped="payload:\n"+"".join(f"  # ======= {k} ======= #\n"+"".join("  - "+item+"\n" for item in values) for k,values in sections.items())
            save_input(name,scoped.encode(),sum(map(len,sections.values())))
            direct,proxy,reject,cidrs=social_rules(sections)
            classical("social-direct.yaml",direct)
            classical("social-proxy.yaml",proxy)
            classical("social-reject.yaml",reject)
            f=temp/"social-cidrs.txt"
            f.write_bytes(("\n".join(cidrs)+"\n").encode())
            mrs("social-ip.mrs","ipcidr","text",f,cidrs)
            continue
        plain=name.endswith(".txt")
        values=entries(text,plain)
        save_input(name,raw,len(values))
        if name=="awa.yaml":
            domains,other=[],[]
            for rule in values:
                kind,value,*options=rule.split(",")
                if kind in ("DOMAIN","DOMAIN-SUFFIX"):
                    check(not options,"unknown domain option")
                    domains.append(("+." if kind=="DOMAIN-SUFFIX" else "")+value)
                elif kind=="DOMAIN-KEYWORD" and not options:
                    other.append(rule)
                elif kind in ("IP-CIDR","IP-CIDR6") and options==["no-resolve"]:
                    ipaddress.ip_network(value)
                    other.append(rule)
                else:
                    raise ValueError("unsupported AWAvenue syntax")
            check(len(domains)>=500 and len(other)<200,"AWAvenue distribution changed")
            f=temp/"awa-domains.txt"
            f.write_bytes(("\n".join(domains)+"\n").encode())
            mrs("awa-domain.mrs","domain","text",f,domains)
            classical("awa-other.yaml",other)
        else:
            mrs(Path(name).stem+".mrs","ipcidr" if name=="lancidr.yaml" else "domain",
                "text" if plain else "yaml",src/name,values)
    check(len(manifest["outputs"])==9,"output set mismatch")
    data=(json.dumps(manifest,indent=2,sort_keys=True,ensure_ascii=False)+"\n").encode()
    for folder in (src,out):
        target=ROOT/folder.name
        target.mkdir(exist_ok=True)
        for item in folder.iterdir():
            shutil.copyfile(item,target/item.name)
    (ROOT/"manifest.json").write_bytes(data)

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--input-dir",type=Path,help="use local snapshots instead of the network")
    parser.add_argument("--archive",type=Path,help="use a locally cached official release")
    args=parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        build(root,get_core(root,args.archive),args.input_dir)
