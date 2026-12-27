"""Generate a self-contained Shadowrocket profile from verified public snapshots."""
import ipaddress
import json
import os
from pathlib import Path
import re

from build import ROOT, check, checked_snapshot, entries

CDN = "https://cdn.jsdelivr.net/gh/Rimliya/mihomo-rules@main/shadowrocket/Lite.conf"
US = r"(?i)🇺🇸|美国|美國|洛杉矶|西雅图|硅谷|纽约|United States|(?:^|[^a-z])usa?(?:[^a-z]|$)"
HEADER = f"""# Rimliya · Shadowrocket Lite
# 在首页选择自己的节点，全局路由选「配置」。PROXY 跟随首页节点。
# Claude 默认使用美国节点。没有匹配节点时，请将 Claude 切换到 PROXY。
# Claude 组也包含部分共享支付、客服和验证域名，其他网站访问这些域名时同样生效。
# 本文件内置规则。来源与许可见 Rimliya/mihomo-rules 仓库 README。

[General]
update-url = {CDN}
skip-proxy = 127.0.0.1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,localhost,*.local,captive.apple.com
dns-server = system
fallback-dns-server = https://dns.alidns.com/dns-query,https://doh.pub/dns-query
ipv6 = true
prefer-ipv6 = false
udp-policy-not-supported-behaviour = REJECT

[Proxy Group]
美国节点 = select,policy-regex-filter={US}
Claude = select,美国节点,PROXY,policy-select-name=美国节点
AI = select,PROXY,美国节点,policy-select-name=PROXY
Telegram = select,PROXY,美国节点,policy-select-name=PROXY
Apple = select,DIRECT,PROXY,policy-select-name=DIRECT
Google = select,PROXY,美国节点,DIRECT,policy-select-name=PROXY
广告拦截 = select,REJECT,DIRECT,policy-select-name=REJECT
漏网之鱼 = select,PROXY,DIRECT,policy-select-name=PROXY

[Rule]
"""

# Keep fixed exceptions here, never read a user's profile or subscription.
SHARED = """intercom.io intercomcdn.com statsig.com statsigapi.net featuregates.org
segment.io segment.com stripe.com stripe.network withpersona.com captcha.cloudflare.com
challenges.cloudflare.com cf-challenge.com cdnjs.cloudflare.com"""
APPLE = """apple.com apple.com.cn apple.cn apple.co apple-cloudkit.com apple-dns.net
apple.news aaplimg.com cdn-apple.com icloud.com icloud.com.cn icloud-content.com
itunes.com mzstatic.com me.com apple-mapkit.com apple-livephotoskit.com"""
GOOGLE = """google.com google.cn googleapis.com googleapis.cn googleusercontent.com
gstatic.com googlevideo.com googlesource.com googleblog.com google.dev googlecode.com
googlemail.com gmail.com youtube.com youtu.be youtube-nocookie.com ytimg.com ggpht.com
xn--ngstr-lra8j.com"""
GLOBAL = """github.com github.dev github.io githubassets.com githubusercontent.com
githubapp.com githubstatus.com ghcr.io gitlab.com gitlab.io discord.com discord.gg
discordapp.com discordapp.net twitter.com x.com t.co twimg.com reddit.com redd.it
redditstatic.com facebook.com fbcdn.net instagram.com cdninstagram.com whatsapp.com
whatsapp.net wikipedia.org wikimedia.org signal.org"""
DOMESTIC = """baidu.com bdstatic.com baidubce.com qq.com weixin.com wechat.com gtimg.com
qpic.cn qlogo.cn jd.com 360buyimg.com alipay.com alipayobjects.com taobao.com tmall.com
alicdn.com aliyuncs.com bilibili.com biliapi.com biliapi.net bilivideo.com bilivideo.cn
hdslb.com biliimg.com douyin.com amemv.com snssdk.com awemeughun.com douyinvod.com
douyinpic.com byteimg.com bytecdn.cn ibytedtos.com zijieapi.com xiaohongshu.com
xhscdn.com xhslink.com coolapk.com coolapkmarket.com xiaoheihe.cn zhihu.com zhimg.com
163.com 126.com netease.com sina.com.cn weibo.com sinaimg.cn mi.com miui.com
xiaomi.com meituan.com dianping.com amap.com douban.com doubanio.com"""
LAN = """10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 127.0.0.0/8 169.254.0.0/16
100.64.0.0/10 ::1/128 fc00::/7 fe80::/10"""


def suffixes(names):
    return ["DOMAIN-SUFFIX," + name for name in names.split()]


def domains(names):
    # A bare Mihomo domain is exact. Only '+.' also matches subdomains.
    return ["DOMAIN-SUFFIX," + x[2:] if x.startswith("+.") else "DOMAIN," + x for x in names]


def sections(root):
    manifest = json.loads((root / "manifest.json").read_bytes())

    def source(name):
        key = "sources" if name in manifest["sources"] else "outputs"
        folder = "sources" if key == "sources" else "rules"
        desc = manifest[key][name]
        raw = checked_snapshot(root / folder / name, desc["sha256"])
        rows = entries(raw.decode("utf-8-sig"), name.endswith(".txt"))
        check(len(rows) == desc["count"], "unexpected source length: " + name)
        return rows

    info = manifest["outputs"]["anthropic.mrs"]
    anthropic = checked_snapshot(root / "readable/anthropic.mrs.txt", info["readable_sha256"])
    claude = domains(anthropic.decode().splitlines()) + source("claude-bm7.yaml")
    claude += suffixes(SHARED)
    ai = source("ai.txt") + suffixes("githubcopilot.com openai.com oaiusercontent.com openai.org")
    # GitHub API also serves ordinary repository traffic. Avoid routing Bing and
    # general Microsoft telemetry through the AI group just for Copilot.
    ai = [r for r in ai if r not in {"DOMAIN,api.github.com", "DOMAIN-KEYWORD,openai"}]
    ai += domains(x for x in source("copilot.yaml") if x in {
        "copilot.microsoft.com", "+.designer.microsoft.com", "sydney.bing.com"})
    tg = [x for x in source("telegram.yaml") if not x.startswith(("PROCESS-NAME,", "IP-ASN,"))]
    yield "Local", "DIRECT", suffixes("localhost local lan home.arpa") + [
        "DOMAIN,captive.apple.com", "DOMAIN,localhost.weixin.qq.com",
        *["IP-CIDR," + x for x in LAN.split()]]
    yield "Claude", "Claude", claude
    yield "AI", "AI", ai
    yield "Telegram", "Telegram", tg
    yield "Ads", "广告拦截", source("awa.yaml")
    yield "Apple", "Apple", suffixes(APPLE)
    yield "Google", "Google", suffixes(GOOGLE)
    yield "Proxy", "PROXY", suffixes(GLOBAL)
    yield "China", "DIRECT", source("steamcn.yaml") + source("115.yaml") + suffixes(DOMESTIC)
    yield "Download", "DIRECT", domains(source("download.txt"))


def normalize(row):
    kind, value, *flags = row.split(",")
    check(flags in ([], ["no-resolve"]), "unexpected options")
    if kind in {"IP-CIDR", "IP-CIDR6"}:
        net = ipaddress.ip_network(value)
        check(net.prefixlen > 0 and (kind != "IP-CIDR6" or net.version == 6), "unsafe CIDR")
        return "IP-CIDR", str(net)
    check(not flags and kind in {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"}, "unexpected rule")
    if kind == "DOMAIN-KEYWORD":
        check(re.fullmatch(r"[A-Za-z0-9_.-]{4,253}", value), "bad keyword")
    else:
        label = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
        check(len(value) <= 253 and (value in {"local", "lan", "localhost"} or
              re.fullmatch(r"(?:" + label + r"\.)+" + label, value)), "bad domain")
    return kind, value.lower()


def mobile_sections(root=ROOT):
    """Yield the same ordered, checked destinations for both mobile clients."""
    seen, suffix = set(), set()
    for name, policy, rows in sections(root):
        items = []
        normalized = [normalize(row) for row in rows]
        # One rule per literal: a suffix also covers the apex. Keep a more
        # specific exception when a later section has a broader parent.
        section_suffixes = {v for k, v in normalized if k == "DOMAIN-SUFFIX"}
        for kind, value in normalized:
            if kind == "DOMAIN" and value in section_suffixes:
                continue
            # Avoid duplicate destinations and overrides of earlier service rules.
            if (kind, value) in seen:
                continue
            if kind in {"DOMAIN", "DOMAIN-SUFFIX"}:
                parts = value.split(".")
                if any(".".join(parts[i:]) in suffix for i in range(len(parts))):
                    continue
                if kind == "DOMAIN-SUFFIX":
                    suffix.add(value)
            seen.add((kind, value))
            items.append((kind, value))
        check(items, "empty list: " + name)
        yield name, policy, items


def render(root=ROOT):
    files = {}
    lines = [HEADER.rstrip()]
    for name, policy, items in mobile_sections(root):
        lines.extend(["", f"# {name} · {len(items)}"])
        export = []
        for kind, value in items:
            flag = ",no-resolve" if kind == "IP-CIDR" else ""
            export.append(f"{kind},{value}{flag}")
            lines.append(f"{kind},{value},{policy}{flag}")
        files[f"rules/{name}.list"] = ("\n".join(export) + "\n").encode()
    lines.extend(["", "# 中国大陆 IP 直连，其余连接跟随兜底选择。", "GEOIP,CN,DIRECT", "FINAL,漏网之鱼"])
    files["Lite.conf"] = ("\n".join(lines) + "\n").encode()
    return files


def main():
    files = render()
    out = ROOT / "shadowrocket"
    for key, data in files.items():
        path = out / key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    size = len(files["Lite.conf"])
    count = sum(data.count(b"\n") for k, data in files.items() if k.endswith(".list")) + 2
    msg = f"Shadowrocket Lite: {count} rules, {size} bytes, {len(files)-1} reusable lists."
    print(msg)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as f:
            f.write(msg + "\n")


if __name__ == "__main__":
    main()
