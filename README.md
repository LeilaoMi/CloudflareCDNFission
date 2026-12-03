# CloudflareCDNFission（LeilaoMi 改造版）

只做一件事：**找 IP**。从测绘平台和反查裂变里收集“美国、走 Cloudflare 的反代”候选 IP，去掉 Cloudflare 官方段，输出一个纯 IP 列表。

**不做可用性验证。** 列表里的 IP 可能已失效，请在自己的工具里验证后再用（例如 [preferred-sub-generator](https://github.com/LeilaoMi/preferred-sub-generator) 的美国初筛 + 国内三网实测）。

原版思路来自 [snowfal1/CloudflareCDNFission](https://github.com/snowfal1/CloudflareCDNFission)。

## 输出

| 文件 | 内容 |
|---|---|
| `output/ips.txt` | 一行一个 IPv4，累积去重，已剔除 Cloudflare 官方段和私网地址 |
| `output/report.json` | 本轮各来源的数量、健康状态与重叠度 |
| `output/netlas_state.json` | Netlas 切片进度与连续空跑计数 |
| `output/ips-meta.json` | 每条 IP 的首次/末次见到时间与来源（`netlas` / `fission` / `seed` / `unknown`），陈旧只标记不删除；末次见到时间只在真实再次发现（Netlas 下载或裂变解析到）时更新，仅保留不刷新；已不在列表里的条目随列表清理 |
| `output/verify-sample.txt` | 本轮新增 IP 的抽样记录（默认 30 条，同日同结果） |

直接引用：`https://raw.githubusercontent.com/LeilaoMi/CloudflareCDNFission/main/output/ips.txt`

## 一轮做什么

1. **Netlas**（有 `NETLAS_API_KEY` 时）：查询 `http.headers.server:"cloudflare" AND port:443 AND http.status_code:403 AND geo.country:US AND host_type:ip`。免费版单次最多 200 条，所以按 IP 段对半切片：直接下载，返回满 200 条就继续切（切到 /26 为止，再满就记一条截断日志，不静默丢尾部）。进度存 `netlas_state.json`，每轮最多 `NETLAS_MAX_REQUESTS` 次请求，几轮轮完一遍后从头再来。
2. **种子**：`seeds.txt`（本地运行时自己建，一行一个 IP 或直接放 FOFA CSV）+ secret `FISSION_SEEDS`（仅 Actions，会追加进 `seeds.txt`）+ 本轮 Netlas 拿到的 IP；不够 `MAX_SEEDS` 时用已入库的 IP 自举补齐——裂变本身不依赖 Netlas，Netlas 额度用完也能继续跑。按 /24 去重，每天轮换取同一 /24 里的不同条。
3. **裂变**：反查同 IP 绑定过的域名（AlienVault OTX passive DNS + site.ip138.com，取并集），再经 DoH（dns.google）解析回 IPv4。ipchaxun.com 已下线：它与 ip138 在 600 个种子上返回的域名数完全相同，纯属冗余。
4. **过滤合并**：剔除 Cloudflare 官方段、私网 / 保留地址，并进 `output/ips.txt`；同时更新 `ips-meta.json`，算与已知源的重叠度（见下），抽 `verify-sample.txt`。连续 3 轮空跑（没有新增 IP 且 Netlas 无产出）工作流会标红。

## GitHub Actions

`Fission` 工作流每天北京时间 04:30 跑一次，也可手动触发；结果提交回仓库。

- Secret `NETLAS_API_KEY`（推荐）：netlas.io 免费注册，Community 版每月约 2,500 search coins；默认每天约 15 次请求，是节流方向——单次请求的币成本未确认（11-25 至 11-27 三天 108 次请求后归零，但期初余额未确认），12-24 刷新后按实测再调。额度用完会 402，工作流连续 3 轮空跑会标红。
- Secret `OTX_API_KEY`（推荐）：otx.alienvault.com 免费注册；不填很快会被 429 限流。
- Secret `FISSION_SEEDS`（可选，仅 Actions）：额外种子。注意：种子本身也会写进公开的 `output/ips.txt`，只填可以公开的地址。
- Variable `NETLAS_QUERY`（可选）：换查询语句（换了会从头切片）。
- Variable `OVERLAP_KNOWN_URLS`（可选）：重叠度对照源，逗号分隔的 URL 列表；默认是 generator 除 fission 外的四个 relay 源（zip、countrymerge、NiREvil、cmliu-dns，实时拉取）。要换对照源改这个变量；留空用默认源，填 `none` 跳过重叠度计算（本地运行时设空串同样跳过）。

## 本地运行

```bash
pip install --require-hashes -r requirements.txt
# 种子写进 seeds.txt（可选）
NETLAS_API_KEY=... OTX_API_KEY=... python Fission.py
```

| 环境变量 | 默认 | 说明 |
|---|---|---|
| `NETLAS_API_KEY` | 空（跳过 Netlas） | Netlas key |
| `NETLAS_QUERY` | 见上 | Netlas 查询 |
| `NETLAS_MAX_REQUESTS` | `15` | 每轮最多调 Netlas 多少次 |
| `NETLAS_DEADLINE` | `900` | Netlas 阶段最多花多少秒，到点就停并保存进度 |
| `MAX_SEEDS` | `200` | 每轮最多裂变多少个种子，`0` = 不裂变（种子仍会写入输出） |
| `OTX_API_KEY` | 空 | OTX key |
| `OTX_TIMEOUT` | `25` | OTX 单次超时秒数 |
| `OTX_BUDGET` | `1500` | 本轮花在 OTX 上的总秒数上限 |
| `DOH_DEADLINE` | `1200` | DoH 阶段最多花多少秒 |
| `OVERLAP_KNOWN_URLS` | 见上 | 重叠度对照源，逗号分隔；留空用默认，`none` 或空串跳过 |
| `VERIFY_SAMPLE_N` | `30` | 本轮新增 IP 里抽多少条写进 `verify-sample.txt`，`0` = 不抽样 |

数值型环境变量非法时会回落默认值并记一行日志，不会整轮退出。

在有 HTTP 代理的环境里，ip138 可能拒绝代理连接，需要直连。

## 价值验证：这个列表到底新增了多少

`report.json` 的 `overlap` 字段每轮报告两组数：全量列表里有多少已在对照源里（`total`），以及本轮新增里有多少是新的（`new_run`）。对照源默认是 generator 除 fission 外的 relay 源——generator 已经直接拉本仓的 `output/ips.txt`（`relay-us-fission`），所以拿 fission 自己当对照没有意义；看的是 fission 相对别的源的新增。如果 `new_run.new` 长期接近 0，说明裂变只是在重复别的源已有的东西。注意对照的是各源的原始列表（没做 generator 那边的美国 + 443 过滤），`known` 是上界。

`verify-sample.txt` 是本轮新增的抽样，只是一份“本轮新出了哪些”的记录，不用手动拿去筛：generator 每 6 小时自动做美国初筛、每 2 小时自动做国内三网实测，`output/ips.txt` 里的新 IP 本来就会被它筛一遍。“验证过的新增可用 IP”这个数，看 generator 那边的结果就行。

## 边界

只查询公开测绘数据和被动 DNS，不做任何主动扫描。
