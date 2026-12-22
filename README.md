# Mihomo 规则集

给 Mihomo 和 OpenClash 使用的公开规则。包含广告过滤、下载域名、局域网地址和六个平台的分流。仓库只发布规则、公开源数据和构建工具。

## 订阅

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

[Refresh Mihomo rules](.github/workflows/refresh.yml) 每天北京时间 **06:23**（前一天 UTC 22:23）自动检查上游。校验通过且内容有变化时，工作流会提交到 `main`。GitHub Actions 排队可能导致实际启动时间稍晚。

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
