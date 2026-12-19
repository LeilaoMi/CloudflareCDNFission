# CloudflareCDNFission（LeilaoMi 改造版）

只做一件事：**找 IP**。从测绘平台和反查裂变里收集“美国、走 Cloudflare 的反代”候选 IP，去掉 Cloudflare 官方段，输出一个纯 IP 列表。

**不做可用性验证。** 列表里的 IP 可能已失效，请在自己的工具里验证后再用（例如 [preferred-sub-generator](https://github.com/LeilaoMi/preferred-sub-generator) 的美国初筛 + 国内三网实测）。

原版思路来自 [snowfal1/CloudflareCDNFission](https://github.com/snowfal1/CloudflareCDNFission)。

## 输出

| 文件 | 内容 |
|---|---|
| `output/ips.txt` | 一行一个 IPv4，累积去重，已剔除 Cloudflare 官方段和私网地址 |
| `output/report.json` | 本轮各来源的数量、健康状态与重叠度；含告警计数（`netlas_error_runs`、`cliff`）、各反查源错误汇总（`sources`）、DoH 超限/失败计数（`doh`）、逐对照源明细（`overlap.source_details`） |
| `output/netlas_state.json` | Netlas 切片进度、自然月请求用量计数与上次尝试日期（月度硬上限，见下）、连续空跑计数、Netlas 连续报错计数与近几轮产出历史（供断崖告警） |
| `output/ips-meta.json` | 每条 IP 的建档日期与建档来源（`first_seen` / `source`：`netlas` / `fission` / `seed` / `unknown`，写定后不再改）分开记末次真实观测日期（`last_observed`，Netlas 下载或裂变 DoH 解析到才算；经这两条渠道首次建档当天即观测，`seed` 建档与旧库保留记 `null`）；真实观测只前进不回退。陈旧计数（`meta_stale_30d`）只按 `last_observed` 算，没有可信观测的条目单列 `meta_no_observation`、不进陈旧分母，陈旧只标记不删除；已不在列表里的条目随列表清理 |
| `output/verify-sample.txt` | 本轮新增 IP 的抽样记录（默认 30 条，同日同结果） |

直接引用：`https://raw.githubusercontent.com/LeilaoMi/CloudflareCDNFission/main/output/ips.txt`

## 一轮做什么

1. **Netlas**（有 `NETLAS_API_KEY` 且到尝试间隔时）：查询 `http.headers.server:"cloudflare" AND port:443 AND http.status_code:403 AND geo.country:US AND host_type:ip`。免费版单次最多 200 条，所以按 IP 段对半切片：直接下载，返回满 200 条就继续切（切到 /26 为止，再满就记一条截断日志，不静默丢尾部）。进度存 `netlas_state.json`，每片下载成功后立刻保存；每次请求发出前先把月度用量与尝试日期保存（Actions 里还会先行 commit/push 状态，见下文“Netlas 额度”），月度用量达到硬上限就整轮跳过、不发请求。
2. **种子**：`seeds.txt`（本地运行时自己建，一行一个 IP 或直接放 FOFA CSV）+ secret `FISSION_SEEDS`（仅 Actions，会追加进 `seeds.txt`）+ 本轮 Netlas 拿到的 IP；不够 `MAX_SEEDS` 时用已入库的 IP 自举补齐——裂变本身不依赖 Netlas，Netlas 额度用完也能继续跑。按 /24 去重：自举 /24 批次按日期轮换窗口取（不再固定前 `MAX_SEEDS` 个 /24），同一 /24 里每天换一条。外部种子本身超过上限时，同样按日期整批轮换。
3. **裂变**：反查同 IP 绑定过的域名（AlienVault OTX passive DNS + site.ip138.com，取并集），再经 DoH（dns.google）解析回 IPv4。各来源的成功/跳过/错误计数（`report.json` 的 `sources`）与 DoH 的尝试/失败/截止跳过计数（`doh`）会进报告，来源掉质量时看这里。ipchaxun.com 已下线：它与 ip138 在 600 个种子上返回的域名数完全相同，纯属冗余。
4. **过滤合并**：剔除 Cloudflare 官方段、私网 / 保留地址，并进 `output/ips.txt`；同时更新 `ips-meta.json`，算与已知源的重叠度（见下），抽 `verify-sample.txt`。

**健康告警**：`healthy=false` 不止空跑一种情况，以下任一成立都标红（工作流 `Check alarms` 步）：连续 3 轮空跑（没有新增 IP 且 Netlas 无产出）；Netlas 配了 key 且本轮真试过却报错、连续 ≥2 轮（`netlas_error_runs`，间隔跳过的轮次不计数）；产出断崖——`domains` 或 `fission_ips` 跌破此前几轮（最多近 7 轮）中位数的 20%（`cliff`，不足 3 轮历史不判）。

## Netlas 额度

额度数字以 Leo 于 2026-12-19 从 [Netlas 定价页](https://netlas.io/pricing/) 核实的 Community 档为准：每月 2,500 search results、每天至多 50 requests、仅限个人非商业使用、不可多账号。**单次下载实际扣多少 results 仍未实测确认**（本仓不实跑验证），下面的算法按最坏情况「单次满额 200 条」估算：

- **每日**：工作流每天只跑一轮，正常路径每轮至多 1 次请求（`NETLAS_MAX_REQUESTS=1`），离 50 次/天上限很远；手动触发同样受尝试间隔与月度上限约束。
- **每月节奏**：默认每 3 天才尝试一轮（`NETLAS_INTERVAL_DAYS=3`），31 天月至多 11 轮。
- **月度硬上限**：`NETLAS_MONTHLY_MAX_REQUESTS=12` 次（自然月计数，存在 `netlas_state.json`，换 `NETLAS_QUERY` 只重置切片进度、用量不清零）。每次请求发出前先把用量加一并保存尝试日期，工作流里再先行 commit/push 状态后才发请求（`NETLAS_STATE_PRECOMMIT=1`，`fission.yml` 固定开启；推送失败就停手不调 Netlas），末尾 Commit 步也改 `if: always()`——Run 崩溃或末尾提交失败，次日也不会重打已计次数。12 次 × 每次至多 200 条 = 至多 2,400 条结果，低于每月 2,500 的上限（按一条结果计一次额度估算；实际扣额口径不同时，仍有请求次数硬上限兜底）。
- 此前默认每天 15 次（约 450 次/月）远超这个量，故改为每轮次数、尝试间隔、月度硬上限三层。额度用完会 402；靠上面的连续报错告警标红，不会再静默绿。`NETLAS_MAX_REQUESTS`、`NETLAS_INTERVAL_DAYS` 和 `NETLAS_MONTHLY_MAX_REQUESTS` 只能在本地或改工作流时调整（见下表）。
- **条款提醒**：免费档仅限个人非商业、不可多账号。本仓是公开仓，公开再分发从 Netlas 得到的 IP 是否符合其使用条款未核实，需要时先确认（见公开面提醒）。

## 公开面提醒

以下内容会进公开提交的文件，填自定义值时按公开处理：

- 种子会出现在公开的 `output/report.json` 的 `per_seed` 里（实际拿去裂变的种子 IP）。这包括 secret `FISSION_SEEDS` 里、即使因落在 Cloudflare 官方段而进不了 `output/ips.txt` 的地址，只填可以公开的种子。
- 自定义 `NETLAS_QUERY` 会原样写进公开的 `output/netlas_state.json`。
- 自定义 `OVERLAP_KNOWN_URLS` 的每个 URL 会原样写进 `output/report.json` 的 `overlap.sources` / `source_details`。

## GitHub Actions

`Fission` 工作流每天北京时间 04:30 跑一次，也可手动触发（手动触发时可填 `max_seeds` 输入：最多用多少个种子做裂变，0 = 不裂变但种子仍写入输出）；结果提交回仓库。GitHub 调度可能漂移数小时，别按分毫不差假设。

Actions 里**真正可调的**只有下面这些（仓库 Secrets / Variables 和工作流输入）。其余环境变量在 Actions 里设了也不会生效（工作流没传），只能本地跑或改工作流：

| 名称 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `NETLAS_API_KEY` | Secret | 空（跳过 Netlas） | Netlas key（推荐；netlas.io 免费注册） |
| `OTX_API_KEY` | Secret | 空 | OTX key（推荐；不填很快会被 429 限流） |
| `FISSION_SEEDS` | Secret | 空 | 额外种子，只填可公开的地址（见公开面提醒） |
| `NETLAS_QUERY` | Variable | 默认查询 | 换了会从头切片；月度用量不重置 |
| `NETLAS_STATE_PRECOMMIT` | 工作流固定 | `1` | 每次 Netlas 请求前先把用量状态 commit/push 回仓；推送失败停手不调。关掉它需改 `fission.yml` |
| `OVERLAP_KNOWN_URLS` | Variable | 默认对照源（见下） | 逗号分隔的 URL 列表；留空用默认，填 `none` 跳过重叠度计算 |
| `max_seeds`（仅手动触发） | 输入 | `200` | 等同 `MAX_SEEDS` |

## 本地运行

需要 Python 3.12（与 CI 一致；依赖锁文件按 3.12 生成）。在**仓库根目录**运行（`seeds.txt`、`output/` 都是相对当前目录的路径）。

```bash
pip install --only-binary :all: --require-hashes -r requirements.txt
# 种子写进 seeds.txt（可选，一行一个 IP 或 FOFA CSV）
NETLAS_API_KEY=... OTX_API_KEY=... python Fission.py
```

零种子零 key 时：没有 `seeds.txt`、没有 key、也没有已入库 IP 可自举时，本轮种子为 0 跳过裂变，照常写出（空的）`ips.txt` / `report.json` / `ips-meta.json` / `verify-sample.txt` 并以 0 退出——`report.json` 里 `healthy=false`、`empty_runs` 递增，别把空产出当成跑挂了。已有入库 IP 时会自动自举补齐。

跑测试（核心采集链路已有直接测试，全部用桩不发真实网络）：

```bash
pip install --only-binary :all: --require-hashes -r requirements.txt -r requirements-dev.txt
pytest -q
```

仅本地可调的变量（Actions 不传，设仓库 Variable 不生效）：

| 环境变量 | 默认 | 说明 |
|---|---|---|
| `NETLAS_MAX_REQUESTS` | `1` | 每轮最多调 Netlas 多少次 |
| `NETLAS_INTERVAL_DAYS` | `3` | Netlas 尝试间隔天数，`0` = 每天都试（31 天月至多 11 轮） |
| `NETLAS_MONTHLY_MAX_REQUESTS` | `12` | Netlas 自然月请求次数硬上限（计数在请求前落盘）；`0` = 不调 Netlas |
| `NETLAS_STATE_PRECOMMIT` | 关 | `1` = 请求前先 commit/push 状态文件；本地仓库开启会产生提交，慎用 |
| `NETLAS_DEADLINE` | `900` | Netlas 阶段最多花多少秒，到点就停并保存进度 |
| `OTX_TIMEOUT` | `25` | OTX 单次超时秒数 |
| `OTX_BUDGET` | `1500` | 本轮花在 OTX 上的总秒数上限 |
| `DOH_DEADLINE` | `1200` | DoH 阶段最多花多少秒 |
| `OVERLAP_KNOWN_URLS` | 见上 | 本地运行时同样：未设置/空串用默认，`none` 跳过 |
| `VERIFY_SAMPLE_N` | `30` | 本轮新增 IP 里抽多少条写进 `verify-sample.txt`，`0` = 不抽样 |

数值型环境变量非法时回落默认值并记一行日志，不会整轮退出；`inf`/`nan` 这类非有限值同样回落。

在有 HTTP 代理的环境里，ip138 可能拒绝代理连接，需要直连。

## 价值验证：这个列表到底新增了多少

`report.json` 的 `overlap` 字段每轮报告两组数：全量列表里有多少已在对照源里（`total`），以及本轮新增里有多少是新的（`new_run`）；并逐源记录条数与失败状态（`source_details`：每个源的 `url`、`ok`、`ips`，失败时带 `error`）。某源失败时 `partial=true`：`known` 只是成功源的子集（偏小）、`new` 偏大，读数时留意。

对照源默认包含 generator 除 fission 外的 relay 源——generator 已经直接拉本仓的 `output/ips.txt`（`relay-us-fission`），所以拿 fission 自己当对照没有意义；看的是 fission 相对别的源的新增。默认源里还纳入了 generator 本地收录的 FOFA / Netlas / IPDB / Quake 四个目录（`sources/relay/*` 下的日期快照，程序实时拉目录清单再逐个下载当时的快照）——和 generator 本地收录重合的也会算进 `known`。如果 `new_run.new` 长期接近 0，说明裂变只是在重复别的源已有的东西。注意对照的是各源的原始列表（没做 generator 那边的美国 + 443 过滤），全部源成功时 `known` 是上界。

`verify-sample.txt` 是本轮新增的抽样，只是一份“本轮新出了哪些”的记录，不用手动拿去筛：generator 每 6 小时自动做美国初筛、每 2 小时自动做国内三网实测，`output/ips.txt` 里的新 IP 本来就会被它筛一遍。“验证过的新增可用 IP”这个数，看 generator 那边的结果就行。

## 边界

只查询公开测绘数据和被动 DNS，不做任何主动扫描。
