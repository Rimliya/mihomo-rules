# Mihomo 规则集与 iOS 轻量分流

这里提供 [Loon](#loon)、[Shadowrocket](#shadowrocket-lite) 和 [Mihomo / OpenClash](#mihomo--openclash-订阅) 的分流配置和规则集。仓库只包含公开规则、无节点配置及构建工具。

## Loon

[在 iPhone 上导入 Loon 订阅版](https://www.nsloon.com/openloon/import?sub=https%3A%2F%2Fcdn.jsdelivr.net%2Fgh%2FRimliya%2Fmihomo-rules%40main%2Floon%2FLite.lcf) · [查看主配置](loon/Lite.lcf) · [查看规则源](loon/rules/)

如果上面的链接没有唤起 Loon，请复制下面的 CDN 地址，作为远程配置导入。

```text
https://cdn.jsdelivr.net/gh/Rimliya/mihomo-rules@main/loon/Lite.lcf
```

1. 已有自定义配置时请先备份，再导入新配置。在 Loon 添加自己的节点订阅。
2. 使用分流模式，在「节点选择」里选好默认线路。Claude 优先列出美国节点，无匹配时可手动切换到「节点选择」。
3. 确认 9 份订阅规则均已加载。以后刷新订阅资源即可更新这些规则。若有资源下载失败，可改用[内置全部规则的单文件版](https://cdn.jsdelivr.net/gh/Rimliya/mihomo-rules@main/loon/Lite-Standalone.lcf)。[GitHub 单文件备用地址](https://raw.githubusercontent.com/Rimliya/mihomo-rules/main/loon/Lite-Standalone.lcf)不依赖 CDN，规则随文件更新。

常用国内服务、局域网和 Apple 默认直连。AI、Telegram、Google 和其他境外流量默认跟随所选节点。广告拦截可手动关闭。Claude 组包含 Stripe、Intercom、Segment 及部分 Cloudflare 验证域名，其他网站调用这些服务也会使用同一出口。两版都不包含节点、属地分流、脚本或 HTTPS 解密。

格式参考 Loon 的[配置示例](https://nsloon.app/docs/Loon/config-example/)、[规则优先级](https://nsloon.app/docs/Rule/)和[导入链接说明](https://nsloon.app/docs/Scheme/)。

## Shadowrocket Lite

在小火箭的「配置」页点右上角「+」，粘贴下面的 CDN 地址。下载后选中 `Lite.conf` 并使用配置。回到首页，选择自己的节点，将「全局路由」设为「配置」。

```text
https://cdn.jsdelivr.net/gh/Rimliya/mihomo-rules@main/shadowrocket/Lite.conf
```

[GitHub 备用下载](https://raw.githubusercontent.com/Rimliya/mihomo-rules/main/shadowrocket/Lite.conf) · [查看配置](shadowrocket/Lite.conf) · [单独使用各类规则](shadowrocket/rules/)

配置不提供节点。请在首页单独添加自己的节点或订阅。全部规则都已写入同一份文件，不需要逐项导入 `.list`，也无需安装证书、启用 HTTPS 解密或脚本。要定期拉取新版，请在「设置 → 自动更新 → 配置」开启自动后台更新，间隔选 1 天，并允许 iOS 后台 App 刷新。手机实际获取时间受 iOS 后台调度和 CDN 缓存影响。自行修改前请另存副本。

| 策略 | 默认行为 |
| --- | --- |
| 国内常用服务、局域网、下载域名 | 直连。下载列表也包含海外文件托管站。GitHub 和 Google 的专用规则优先 |
| 美国节点、Claude | 按名称筛选美国节点，手动选择。没有匹配项时将 Claude 改选 PROXY |
| AI、Google、Telegram | 跟随首页节点，也可手动切换 |
| Apple | 默认直连 |
| 广告拦截 | 默认拒绝。排查误拦截时可暂时切换到直连 |
| 漏网之鱼 | 中国大陆 IP 直连，其余默认跟随首页节点 |

Claude 组也涵盖 Stripe、Intercom、Segment 和部分 Cloudflare 验证域名，其他网站使用这些域名时同样会经过该组。轻量版使用秋风广告规则，不加载完整的 Loyalsoldier 广告库、桌面进程规则或属地分流，也不进行周期性节点测速。

## Mihomo / OpenClash 订阅

24 个上游输入生成 28 份订阅，包含 14 份 MRS、13 份 YAML、1 份 TXT。[完整清单](manifest.json) 列出文件大小、行为类型、条目数与 SHA-256。下表前 9 份由本仓库筛选或编译，其余 19 份按[来源映射](mirrors.json)保留原格式。原生 MRS 的可读导出见 [readable](readable/)。

文件地址以 `https://raw.githubusercontent.com/Rimliya/mihomo-rules/main/rules/` 开头。下表顺序仅表示分组，具体匹配优先级由配置文件决定。

| 文件 | behavior | format | 用途 |
| --- | --- | --- | --- |
| [reject.mrs](rules/reject.mrs) | domain | mrs | Loyalsoldier 广告与追踪域名 |
| [awa-domain.mrs](rules/awa-domain.mrs) | domain | mrs | 秋风的精确域名和后缀 |
| [awa-other.yaml](rules/awa-other.yaml) | classical | yaml | 秋风的关键词和 IP 规则，与上一份一起用 |
| [download.mrs](rules/download.mrs) | domain | mrs | Sukka 大文件与软件下载 |
| [lancidr.mrs](rules/lancidr.mrs) | ipcidr | mrs | 局域网和保留地址 |
| [social-reject.yaml](rules/social-reject.yaml) | classical | yaml | B 站的 HTTPDNS 拦截 |
| [social-direct.yaml](rules/social-direct.yaml) | classical | yaml | 媒体 CDN 等直连例外 |
| [social-proxy.yaml](rules/social-proxy.yaml) | classical | yaml | 社交平台接口域名 |
| [social-ip.mrs](rules/social-ip.mrs) | ipcidr | mrs | 已知目标 IP 网段 |
| [private-domain.mrs](rules/private-domain.mrs) | domain | mrs | 私有域名 |
| [proxy-domain.mrs](rules/proxy-domain.mrs) | domain | mrs | 通用代理域名 |
| [telegram.yaml](rules/telegram.yaml) | classical | yaml | Telegram |
| [cncidr.mrs](rules/cncidr.mrs) | ipcidr | mrs | 中国大陆 IP |
| [applications.yaml](rules/applications.yaml) | classical | yaml | 应用进程 |
| [steam.yaml](rules/steam.yaml) | classical | yaml | Steam |
| [steamcn.yaml](rules/steamcn.yaml) | classical | yaml | Steam 国内服务 |
| [onedrive.mrs](rules/onedrive.mrs) | domain | mrs | OneDrive |
| [ehgallery.yaml](rules/ehgallery.yaml) | classical | yaml | EHGallery |
| [epic.yaml](rules/epic.yaml) | classical | yaml | Epic |
| [115.yaml](rules/115.yaml) | classical | yaml | 115 云盘 |
| [ai.txt](rules/ai.txt) | classical | text | AI 服务 |
| [copilot.yaml](rules/copilot.yaml) | domain | yaml | Copilot |
| [fakeip-filter.mrs](rules/fakeip-filter.mrs) | domain | mrs | Fake-IP 过滤 |
| [direct-666os.mrs](rules/direct-666os.mrs) | domain | mrs | 直连域名 |
| [private-666os.mrs](rules/private-666os.mrs) | domain | mrs | 私有网络 |
| [geolocation-not-cn.mrs](rules/geolocation-not-cn.mrs) | domain | mrs | 非大陆域名 |
| [anthropic.mrs](rules/anthropic.mrs) | domain | mrs | Anthropic |
| [claude-bm7.yaml](rules/claude-bm7.yaml) | classical | yaml | Claude 补充规则 |

```yaml
rule-providers:
  ads:
    type: http
    behavior: domain
    format: mrs
    interval: 86400
    path: ./rule_provider/reject.mrs
    url: https://raw.githubusercontent.com/Rimliya/mihomo-rules/main/rules/reject.mrs
rules:
  - RULE-SET,ads,REJECT
```

社交规则按拦截、直连例外、接口域名、IP 网段顺序匹配。最后两类使用同一选择组。带 IP 的规则建议加 `no-resolve`，避免匹配时主动查询其他域名。按需选择线路，平台最终显示的 IP 归属地取决于其采集和缓存机制。

只取哔哩哔哩、百度贴吧、抖音、小红书、酷安、小黑盒。限定关键词的服务域名，排除百度搜索主页和整段公共 DNS，Akamai 仅直连已知 B 站媒体域名。没有使用覆盖所有网站的 RedNote 关键词。IP 会变化，共享 IP 也可能被其他服务使用。

## 构建与校验

在 Windows x64 或 Linux x64 下使用 Python 3.11 以上版本。运行 `python build.py` 拉取公开数据，或者运行 `python build.py --input-dir sources` 使用仓库快照复现。首次运行会下载指定版本的 Mihomo 并验证 SHA-256，也可用 `--archive` 指定对应的官方压缩包。运行 `python -m unittest -v` 验证来源范围、规则边界和文件摘要。

[Refresh Mihomo rules](.github/workflows/refresh.yml) 每天北京时间 **06:23**（前一天 UTC 22:23）自动检查上游。校验通过且内容有变化时，工作流会将三种格式一起提交到 `main`。GitHub Actions 排队可能导致实际启动时间稍晚。

运行 `python build_shadowrocket.py` 和 `python build_loon.py` 可分别生成两种移动端配置。两者共用已校验、去重和排序的规则。Loon 生成器将 IPv6 网段写成 `IP-CIDR6`，使用 `[Remote Filter]` 选择节点，并把中国大陆 IP 直连规则放在最后一份远程列表的末尾，避免优先于更具体的订阅网段。局域网规则保留在主配置中。

在已更新或回退的快照上执行 `python build_shadowrocket.py` 可离线生成 `shadowrocket/Lite.conf` 及 10 份独立的 `.list`。生成器使用公开清单校验输入摘要，保留精确域名与后缀的区别。移动端更新复用秋风广告、Sukka 的 AI 和下载列表、Anthropic、Claude、Copilot、Telegram、SteamCN 和 115 规则。常用国内域名、美国节点筛选和服务例外在 [生成器](build_shadowrocket.py) 中维护。修改生成器后请运行 `python -m unittest -v` 并一同提交生成文件。测试覆盖配置结构、策略引用和代表性域名的预期匹配，未启动 iOS 客户端。

也可以在 Actions 中选择 **Refresh Mihomo rules** 并点击 **Run workflow**。取消勾选发布选项时只校验。

在线更新按来源隔离。下载失败、空文件、网页响应、格式错误或数量异常时，工作流在摘要中标出异常来源，并校验上一版文件的摘要后整组沿用，其他来源仍可更新。一个来源的多份产物一起回退。全源失败、上一版损坏或最终校验失败时禁止发布。历史版本可将订阅地址中的 `main` 改为目标提交 SHA。

Actions 使用 `python3 build.py --verify`，将 28 份规则作为本地文件交给临时 Mihomo 实例加载，检查条目与日志，不加载节点订阅。依赖公开的 ASN 数据库验证 Telegram 规则，可用 `--asn` 指定本地文件。离线复现时，`sources/` 提供转换输入，`rules/` 提供原样镜像文件，任何校验错误都会停止复现。

清单中 `input_count` 表示送入编译器的条目数，`count` 表示还原后的条目数。例如，同一域名同时有精确匹配和后缀匹配时，导出的后缀匹配已覆盖精确项。连续 IP 会合并成等价网段。

## 来源及许可

- [Loyalsoldier/clash-rules](https://github.com/Loyalsoldier/clash-rules) 的 reject 和 lancidr，按 [GPL-3.0](licenses/GPL-3.0.txt) 转换。
- [TG-Twilight/AWAvenue-Ads-Rule](https://github.com/TG-Twilight/AWAvenue-Ads-Rule) 的 Clash Classical 版本，按 [GPL-3.0](licenses/GPL-3.0.txt) 拆分。
- [SunsetMkt/anti-ip-attribution](https://github.com/SunsetMkt/anti-ip-attribution) 的六个分组，按 [GPL-3.0](licenses/GPL-3.0.txt) 筛选、调整和转换。
- [SukkaW/Surge](https://github.com/SukkaW/Surge) 的下载域名和 AI 列表，见 [AGPL-3.0](licenses/AGPL-3.0.txt)。
- [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script) 的 Telegram、Steam、SteamCN、EHGallery、Epic、115 和 Claude，见 [GPL-2.0](licenses/GPL-2.0.txt) 和上游转载说明。
- [Accademia/Additional_Rule_For_Clash](https://github.com/Accademia/Additional_Rule_For_Clash) 的 Copilot，见 [MIT](licenses/MIT-Accademia.txt)。
- [QuixoticHeart/rule-set](https://github.com/QuixoticHeart/rule-set) 的 private、proxy、onedrive 和 fake-ip-filter，见 [GPL-3.0](licenses/GPL-3.0.txt)。请遵守上游关于禁止转载或发布至中国大陆地区的说明。
- [666OS/rules](https://github.com/666OS/rules) 的 Direct 和 Private、[MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat) 的 geolocation-!cn 和 anthropic、[Loyalsoldier/clash-rules](https://github.com/Loyalsoldier/clash-rules) 的 applications，见 [GPL-3.0](licenses/GPL-3.0.txt)。
- [Loyalsoldier/geoip](https://github.com/Loyalsoldier/geoip) 的 CN 网段，见 [CC-BY-SA-4.0](licenses/CC-BY-SA-4.0.txt) 和 [GPL-3.0](licenses/GPL-3.0.txt)。
- 编译工具使用 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo)。本仓库保留相应的 [可读规则源](sources/)、转换脚本及 Git 修改记录。
