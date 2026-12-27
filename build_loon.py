"""Loon .lcf profiles and .lsr feeds. All inputs are public rule snapshots."""
from pathlib import Path
import os

from build import ROOT
from build_shadowrocket import US, mobile_sections

CDN = "https://cdn.jsdelivr.net/gh/Rimliya/mihomo-rules@main/loon"
NOT_NOTICE = r"^(?!.*(?:剩余流量|流量重置|剩余套餐|套餐到期|到期时间|过期时间|官网地址|订阅地址|更新订阅|使用说明))"
US_FILTER = "(?i)" + NOT_NOTICE + ".*(?:" + US.removeprefix("(?i)") + ").*$"
HEADER = f"""# Rimliya · Loon 轻量分流
# 导入后在 Loon 中添加自己的节点或订阅，在「节点选择」中指定线路，并使用分流模式。
# Claude 优先列出美国节点。没有对应节点时，请手动选「节点选择」。
# Stripe、Intercom、Segment 和部分 Cloudflare 验证域名也跟随 Claude。
# 来源与许可见 Rimliya/mihomo-rules 仓库 README。

[General]
skip-proxy = 127.0.0.1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,localhost,*.local,captive.apple.com
bypass-tun = 10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.168.0.0/16,224.0.0.0/4,255.255.255.255/32
dns-server = system
ip-mode = dual
ipv6-vif = auto
allow-wifi-access = false
udp-fallback-mode = REJECT

[Proxy]

[Remote Proxy]

[Remote Filter]
全部节点 = NameRegex,FilterKey="{NOT_NOTICE}.+$"
美国节点 = NameRegex,FilterKey="{US_FILTER}"

[Proxy Group]
节点选择 = select,全部节点
Claude = select,美国节点,节点选择
AI = select,节点选择,美国节点
Telegram = select,节点选择,美国节点
Apple = select,DIRECT,节点选择
Google = select,节点选择,美国节点,DIRECT
广告拦截 = select,REJECT,DIRECT
漏网之鱼 = select,节点选择,DIRECT

[Rule]"""
END = ["", "GEOIP,CN,DIRECT", "FINAL,漏网之鱼"]


def encode(lines):
    return ("\n".join(lines) + "\n").encode("utf-8")


def render(root=ROOT):
    files = {}
    local, standalone, feeds = [HEADER], [HEADER], []
    for name, policy, items in mobile_sections(root):
        if policy == "PROXY":
            policy = "节点选择"
        block = ["", f"# {name} · {len(items)}"]
        rules = []
        for kind, value in items:
            if kind == "IP-CIDR" and ":" in value:
                kind = "IP-CIDR6"
            opts = ",no-resolve" if kind in ("IP-CIDR", "IP-CIDR6") else ""
            block.append(f"{kind},{value},{policy}{opts}")
            rules.append(f"{kind},{value}{opts}")
        standalone.extend(block)
        if name == "Local":
            local.extend(block)
            continue
        # Keep CN GeoIP behind Telegram and ad CIDRs. A local GeoIP rule
        # would take precedence over IP rules downloaded via Remote Rule.
        if name == "China":
            rules.append("GEOIP,CN,DIRECT")
        rel = f"rules/{name}.lsr"
        files[rel] = encode(rules)
        feeds.append(f"{CDN}/{rel},policy={policy},tag=Lite-{name},enabled=true")

    feeds.sort(key=lambda line: "/China.lsr," in line)
    files["Lite.lcf"] = encode(local + ["", END[-1], "", "[Remote Rule]"] + feeds)
    files["Lite-Standalone.lcf"] = encode(standalone + END)
    return files


def main():
    files = render()
    folder = ROOT / "loon"
    for rel, data in files.items():
        path = folder / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    rules = files["Lite-Standalone.lcf"].split(b"[Rule]\n")[1].splitlines()
    count = sum(bool(line) and not line.startswith(b"#") for line in rules)
    message = f"Loon: {count} rules, {len(files)-2} remote lists, standalone copy included."
    print(message)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as target:
            target.write(message + "\n")


if __name__ == "__main__":
    main()
