# Mihomo 规则集

给 Mihomo 和 OpenClash 使用的公开规则。包含广告过滤、下载域名、局域网地址和六个平台的分流。仓库只发布规则、公开源数据和构建工具。

## 订阅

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

任一输入下载失败、必要分组消失、格式不兼容或条目数异常，构建就会停止。每个 MRS 都反向导出，按域名大小写、后缀覆盖和网段合并后的语义比对。匹配重复项时，导出后的数量可能小于输入量。所有结果通过后才会提交，具体数目和 SHA-256 见 [manifest.json](manifest.json)。出现上游误判时，可以把订阅地址中的 `main` 替换成已验证的历史提交 SHA。

清单中 `input_count` 表示送入编译器的条目数，`count` 表示还原后的条目数。例如，同一域名同时有精确匹配和后缀匹配时，导出的后缀匹配已覆盖精确项。连续 IP 会合并成等价网段。

## 来源及许可

- [Loyalsoldier/clash-rules](https://github.com/Loyalsoldier/clash-rules) 的 reject 和 lancidr，按 [GPL-3.0](licenses/GPL-3.0.txt) 转换。
- [TG-Twilight/AWAvenue-Ads-Rule](https://github.com/TG-Twilight/AWAvenue-Ads-Rule) 的 Clash Classical 版本，按 [GPL-3.0](licenses/GPL-3.0.txt) 拆分。
- [SunsetMkt/anti-ip-attribution](https://github.com/SunsetMkt/anti-ip-attribution) 的六个分组，按 [GPL-3.0](licenses/GPL-3.0.txt) 筛选、调整和转换。
- [SukkaW/Surge](https://github.com/SukkaW/Surge) 的下载域名列表，按 [AGPL-3.0](licenses/AGPL-3.0.txt) 转换。
- 编译工具使用 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo)。本仓库保留相应的 [可读规则源](sources/)、转换脚本及 Git 修改记录。
