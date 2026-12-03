# CloudflareCDNFission -- 只采集 IP（2026-11-25 改造）
#
# 本仓库只负责“找 IP”，不做可用性验证；验证交给下游（如 preferred-sub-generator）或使用者自己。
#
# 一轮流程：
#   1. Netlas（可选，需 NETLAS_API_KEY）：按 IP 段切片下载“美国、server=cloudflare、443、403”的主机，
#      进度存在 output/netlas_state.json，每轮只花 NETLAS_MAX_REQUESTS 次请求，几轮轮完一遍再从头开始；
#      只下载不数数：返回满 200 条就对半切（切到 /26 为止，再满记截断不静默丢）
#   2. 种子 = seeds.txt + secret FISSION_SEEDS + 本轮 Netlas 新 IP，不够 MAX_SEEDS 时用已入库 IP 自举补齐，
#      按 /24 去重（每天轮换取同一 /24 里的不同条；轮换按日期走，Netlas 死时照样转）
#   3. 反查同 IP 域名（AlienVault OTX passive DNS + ip138，取并集）
#   4. DoH 解析回 IPv4
#   5. 丢掉 Cloudflare 官方段和私网/保留地址
#   6. 并进 output/ips.txt（一行一个 IP，累积去重），写 output/report.json；同时维护
#      output/ips-meta.json（每条 IP 的首次/末次见到时间与来源）与 output/verify-sample.txt
#      （本轮新增 IP 的抽样记录）；有配置时算与已知源的重叠度；连续 3 轮空跑
#      （无新增 IP 且 Netlas 无产出）记为不健康
#
# 环境变量：
#   NETLAS_API_KEY       Netlas key（可选）；不填就跳过 Netlas
#   NETLAS_QUERY         Netlas 查询，默认见 NETLAS_DEFAULT_QUERY
#   NETLAS_MAX_REQUESTS  本轮最多调多少次 Netlas API，默认 15（Community 档每月约 2,500 search coins；
#                        15 次/天是节流方向，单次成本未确认——11-25 至 11-27 三天 108 次请求后归零，
#                        但期初余额未确认；12-24 刷新后按实测再调。额度用完会 402，工作流连续 3 轮空跑会标红）
#   MAX_SEEDS            每轮最多用多少个种子做裂变（/24 去重后），默认 200；0 表示不裂变（种子仍会写入输出）
#   OTX_API_KEY          AlienVault OTX 免费 key（可选；不填很快会被 429 限流）
#   OTX_TIMEOUT          OTX 单次请求超时秒数，默认 25
#   OTX_BUDGET           本轮花在 OTX 上的总秒数上限，默认 1500
#   OVERLAP_KNOWN_URLS   已知 IP 源的 URL，逗号分隔，默认是 generator 除 fission 外的 relay 源
#                        （实时拉取）；未设置用默认源，为空或 none 则跳过重叠度计算
#   VERIFY_SAMPLE_N      本轮新增 IP 里抽多少条写进 verify-sample.txt，默认 30；0 表示不抽样

import concurrent.futures as cf
import datetime
import email.utils
import hashlib
import ipaddress
import json
import os
import re
import sys
import threading
import time

import requests
from lxml import etree

SEEDS_FILE = "seeds.txt"
OUT_DIR = "output"
IPS_FILE = f"{OUT_DIR}/ips.txt"
NETLAS_STATE_FILE = f"{OUT_DIR}/netlas_state.json"
META_FILE = f"{OUT_DIR}/ips-meta.json"
SAMPLE_FILE = f"{OUT_DIR}/verify-sample.txt"


def log(*a):
    print(*a, flush=True)


def _env_int(name, default, minimum=None):
    """读整数环境变量：非法回落默认值并记一行日志，低于下限钳到下限。"""
    try:
        v = int(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        log(f"环境变量 {name} 非法，回落默认值 {default}")
        return default
    if minimum is not None and v < minimum:
        log(f"环境变量 {name}={v} 小于下限 {minimum}，按 {minimum} 计")
        return minimum
    return v


def _env_float(name, default, minimum=None):
    try:
        v = float(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        log(f"环境变量 {name} 非法，回落默认值 {default}")
        return default
    if minimum is not None and v < minimum:
        log(f"环境变量 {name}={v} 小于下限 {minimum}，按 {minimum} 计")
        return minimum
    return v


NETLAS_API_KEY = os.environ.get("NETLAS_API_KEY", "").strip()
NETLAS_DEFAULT_QUERY = ('http.headers.server:"cloudflare" AND port:443 AND http.status_code:403 '
                        'AND geo.country:US AND host_type:ip')
NETLAS_QUERY = os.environ.get("NETLAS_QUERY", "").strip() or NETLAS_DEFAULT_QUERY
NETLAS_MAX_REQUESTS = _env_int("NETLAS_MAX_REQUESTS", 15, minimum=0)
NETLAS_API = "https://app.netlas.io/api"
NETLAS_PAGE = 200          # 免费版单次下载上限
NETLAS_MIN_PREFIX = 26     # 切到 /26 还满 200 条就记截断，不再静默丢尾部
NETLAS_DEADLINE = _env_float("NETLAS_DEADLINE", 900, minimum=0)
MAX_SEEDS = _env_int("MAX_SEEDS", 200, minimum=0)
OTX_API_KEY = os.environ.get("OTX_API_KEY", "").strip()
OTX_TIMEOUT = _env_float("OTX_TIMEOUT", 25, minimum=1)
OTX_BUDGET = _env_float("OTX_BUDGET", 1500, minimum=0)

# 重叠度对照：generator 除 fission 外的 relay 源（实时拉取的原始列表）。
# generator 已通过 relay-us-fission 直接拉本仓 output/ips.txt，所以对照源里不含 fission
# 自己——否则拿自己跟自己比，永远 100% 已知。注意对照的是原始列表，未做 generator
# 那边的美国 + 443 过滤，known 是上界；要换对照源改 OVERLAP_KNOWN_URLS 即可。
DEFAULT_OVERLAP_URLS = [
    "https://zip.cm.edu.kg/all.txt",
    "https://countrymerge.pages.dev/all.txt",
    "https://raw.githubusercontent.com/NiREvil/vless/main/sub/country_proxies/US.txt",
    "https://dns.google/resolve?name=ProxyIP.US.CMLiussss.net&type=A",
]


def _overlap_urls():
    """OVERLAP_KNOWN_URLS 的解析：未设置用默认源；为空或 none 跳过重叠度计算。

    区分“未设置”与“空”很关键：Actions Variables 里没填的变量到工作流里就是空串，
    直接透传会误关默认对照——工作流只在填了时才设变量，none 是 Actions 里显式关闭的写法。
    """
    raw = os.environ.get("OVERLAP_KNOWN_URLS")
    if raw is None:
        return list(DEFAULT_OVERLAP_URLS)
    if raw.strip().lower() in ("", "none"):
        return []
    return [u.strip() for u in raw.split(",") if u.strip()]


OVERLAP_KNOWN_URLS = _overlap_urls()
VERIFY_SAMPLE_N = _env_int("VERIFY_SAMPLE_N", 30, minimum=0)

DOH_URL = "https://dns.google/resolve"
CF_IPS_URL = "https://www.cloudflare.com/ips-v4/"
CF_IPV4_FALLBACK = [
    "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "104.16.0.0/13", "104.24.0.0/14", "108.162.192.0/18",
    "131.0.72.0/22", "141.101.64.0/18", "162.158.0.0/15",
    "172.64.0.0/13", "173.245.48.0/20", "188.114.96.0/20",
    "190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17",
]

USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/120.0 Safari/537.36")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

session = requests.Session()
session.headers.update({"User-Agent": USER_AGENT, "Accept": "*/*"})


# ---------- 工具 ----------

def extract_ips(text):
    """从任意文本里抽 IPv4，保持首次出现顺序。"""
    seen, out = set(), []
    for ip in IPV4_RE.findall(text or ""):
        if ip not in seen:
            seen.add(ip)
            out.append(ip)
    return out


def read_ips(path):
    """从任意文本（含 FOFA CSV）里抽 IPv4，保持首次出现顺序。"""
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8", errors="ignore") as f:
        return extract_ips(f.read())


def dedupe_by_24(ips, offset=0):
    """每 /24 只留一条；offset 轮换取同一 /24 里的不同条（offset 取日期序数时每天换一条）。"""
    groups, order = {}, []
    for ip in ips:
        key = ip.rsplit(".", 1)[0]
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(ip)
    return [groups[k][offset % len(groups[k])] for k in order]


def is_public(ip):
    try:
        addr = ipaddress.ip_address(ip)
        return addr.version == 4 and addr.is_global and not addr.is_multicast
    except ValueError:
        return False


def load_cf_networks():
    try:
        r = session.get(CF_IPS_URL, timeout=15)
        r.raise_for_status()
        nets = [ipaddress.ip_network(l.strip()) for l in r.text.splitlines() if l.strip()]
        # 只按条数校验：恰好在行边界截断且仍 ≥15 条时无法察觉，属已知限制
        #（内容无更稳的校验锚点，不编启发式规则凑数）
        if len(nets) >= len(CF_IPV4_FALLBACK):
            return nets
        log(f"CF 段只拉到 {len(nets)} 条，少于内置清单 {len(CF_IPV4_FALLBACK)} 条，用内置清单")
    except Exception as e:
        log(f"CF 段拉取失败，用内置清单：{e}")
    return [ipaddress.ip_network(c) for c in CF_IPV4_FALLBACK]


def in_networks(ip, nets):
    addr = ipaddress.ip_address(ip)
    return any(addr in n for n in nets)


# ---------- 反查 ----------

class RateLimiter:
    def __init__(self, interval):
        self.interval = interval
        self.lock = threading.Lock()
        self.last = 0.0

    def wait(self):
        with self.lock:
            gap = self.interval - (time.monotonic() - self.last)
            if gap > 0:
                time.sleep(gap)
            self.last = time.monotonic()


_limits = {"otx": RateLimiter(1.0), "ip138": RateLimiter(1.0)}


def clean_domains(names):
    out = set()
    for n in names:
        n = (n or "").strip().lower().rstrip(".")
        if n.startswith("*."):
            n = n[2:]
        if DOMAIN_RE.match(n):
            out.add(n)
    return out


class OtxStopped(Exception):
    """OTX 要求的冷却超过本轮预算，或预算已用完：本轮不再查 OTX。"""


_otx_state = {"deadline": None, "stopped": None, "cooldown_until": 0.0}
_otx_lock = threading.Lock()


def retry_after_seconds(value, now=None):
    """解析 Retry-After：秒数或 HTTP-date；无法解析返回 None。"""
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return float(value)
    try:
        when = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=datetime.timezone.utc)
    now = now or datetime.datetime.now(datetime.timezone.utc)
    return max(0.0, (when - now).total_seconds())


def _otx_remaining():
    if _otx_state["deadline"] is None:
        _otx_state["deadline"] = time.monotonic() + OTX_BUDGET
    return _otx_state["deadline"] - time.monotonic()


def _otx_stop(reason):
    if not _otx_state["stopped"]:
        _otx_state["stopped"] = reason
        log(f"OTX 本轮停用：{reason}")
    raise OtxStopped(reason)


def reverse_otx(ip):
    if _otx_state["stopped"]:
        raise OtxStopped(_otx_state["stopped"])
    if _otx_remaining() <= 0:
        _otx_stop(f"超过预算 {OTX_BUDGET}s")
    headers = {"X-OTX-API-KEY": OTX_API_KEY} if OTX_API_KEY else {}
    url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/passive_dns"
    for attempt in range(4):
        _limits["otx"].wait()
        # 所有线程共用同一个冷却截止时间；等待后再查一次预算
        while True:
            cool = _otx_state["cooldown_until"] - time.monotonic()
            if cool <= 0:
                break
            if cool > _otx_remaining():
                _otx_stop(f"冷却还需 {int(cool)}s，超过剩余预算")
            time.sleep(cool)
        if _otx_state["stopped"]:
            raise OtxStopped(_otx_state["stopped"])
        if _otx_remaining() <= 0:
            _otx_stop(f"超过预算 {OTX_BUDGET}s")
        r = session.get(url, headers=headers, timeout=min(OTX_TIMEOUT, max(1.0, _otx_remaining())))
        if r.status_code not in (429, 502, 503, 504):
            break
        # 限流或网关超时：按服务端给的 Retry-After 等满；等不起就停用 OTX，不提前重试
        wait = retry_after_seconds(r.headers.get("Retry-After"))
        if wait is None:
            wait = 15.0 * (attempt + 1)
        if wait > _otx_remaining():
            _otx_stop(f"HTTP {r.status_code}，要求等待 {int(wait)}s，超过剩余预算")
        with _otx_lock:
            _otx_state["cooldown_until"] = max(_otx_state["cooldown_until"], time.monotonic() + wait)
    else:
        # 4 次全是限流/网关错误：直接停用 OTX，别再拿预算去等第 5 次
        _otx_stop("OTX 连续 4 次限流/网关错误")
    r.raise_for_status()
    rows = r.json().get("passive_dns", [])
    return clean_domains(x.get("hostname") for x in rows if x.get("record_type") in (None, "A"))


def _scrape(key, url, xpath):
    _limits[key].wait()
    r = session.get(url, timeout=20)
    r.raise_for_status()
    tree = etree.fromstring(r.text, etree.HTMLParser())
    return clean_domains(a.text for a in tree.xpath(xpath) if a.text)


def reverse_ip138(ip):
    return _scrape("ip138", f"https://site.ip138.com/{ip}/", '//ul[@id="list"]/li/a')


REVERSE_SOURCES = {"otx": reverse_otx, "ip138": reverse_ip138}


def _run_source(name, fn, ip):
    try:
        return name, fn(ip)
    except OtxStopped:
        return name, "skipped"
    except Exception as e:
        return name, f"err:{type(e).__name__}"


def reverse_lookup(ip):
    """两个源并行查同一个种子（各自限速），结果取并集。"""
    domains, stats = set(), {}
    with cf.ThreadPoolExecutor(len(REVERSE_SOURCES)) as ex:
        futs = [ex.submit(_run_source, n, fn, ip) for n, fn in REVERSE_SOURCES.items()]
        for f in futs:
            name, got = f.result()
            if isinstance(got, set):
                stats[name] = len(got)
                domains |= got
            else:
                stats[name] = got
    return ip, domains, stats


DOH_DEADLINE = _env_float("DOH_DEADLINE", 1200, minimum=0)  # DoH 阶段最多花多少秒
_doh_stop = [float("inf")]


def doh_a(domain):
    for attempt in range(3):
        if time.monotonic() > _doh_stop[0]:
            break
        try:
            r = session.get(DOH_URL, params={"name": domain, "type": "A"}, timeout=10)
            r.raise_for_status()
            return domain, [a["data"] for a in r.json().get("Answer", []) if a.get("type") == 1]
        except Exception:
            time.sleep(1 + attempt)
    return domain, []


# ---------- Netlas ----------

def _netlas(method, path, **kw):
    headers = {"X-API-Key": NETLAS_API_KEY}
    r = session.request(method, f"{NETLAS_API}{path}", headers=headers, timeout=120, **kw)
    if r.status_code == 429:
        raise RuntimeError("Netlas 429 限流")
    r.raise_for_status()
    return r.json()


def split_cidr(cidr):
    net = ipaddress.ip_network(cidr)
    return [str(n) for n in net.subnets(prefixlen_diff=1)]


def load_netlas_state():
    st = {"query": NETLAS_QUERY, "queue": ["0.0.0.0/0"], "cycles_done": 0, "pending": None}
    try:
        with open(NETLAS_STATE_FILE, encoding="utf-8") as f:
            raw = json.load(f)
        if isinstance(raw, dict) and raw.get("query") == NETLAS_QUERY and isinstance(raw.get("queue"), list):
            st = raw
    except (OSError, ValueError):
        pass
    # 兼容旧状态：pending 是上轮只数过没下完的切片，放回队首；非法 CIDR 丢弃，免得卡死在队首
    if isinstance(st.get("pending"), dict) and st["pending"].get("cidr"):
        cidr = st["pending"]["cidr"]
        st["queue"] = [cidr] + [c for c in st["queue"] if c != cidr]
    st["pending"] = None
    queue = []
    for c in st["queue"]:
        try:
            ipaddress.ip_network(c)
            queue.append(c)
        except (ValueError, TypeError):
            log(f"Netlas 状态里丢弃非法 CIDR：{c}")
    st["queue"] = queue or ["0.0.0.0/0"]
    try:
        st["cycles_done"] = int(st.get("cycles_done") or 0)
    except (TypeError, ValueError):
        st["cycles_done"] = 0
    return st


def save_netlas_state(st):
    if st is None:
        return
    tmp = NETLAS_STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f, ensure_ascii=False, indent=1)
    os.replace(tmp, NETLAS_STATE_FILE)


def netlas_slice_query(cidr):
    return f'({NETLAS_QUERY}) AND ip:"{cidr}"'


def collect_netlas():
    """按 IP 段切片：直接下载，返回满 200 条就对半切再排队（切到 /26 为止）。

    不调 count 接口：一次下载即知切片是否满，省一半请求，也不再有“数过没下完”的
    pending 状态。返回 (本轮 IPv4 集合, 统计, 新状态)。状态由调用方在结果写盘后保存。
    """
    if not NETLAS_API_KEY or NETLAS_MAX_REQUESTS <= 0:
        return set(), {"skipped": True}, None
    st = load_netlas_state()
    got, used = set(), 0
    stats = {"downloads": 0, "slices_done": 0, "truncated_slices": 0}
    stop_at = time.monotonic() + NETLAS_DEADLINE
    while used < NETLAS_MAX_REQUESTS and time.monotonic() < stop_at:
        try:
            if not st["queue"]:
                st["queue"] = ["0.0.0.0/0"]
                st["cycles_done"] = st.get("cycles_done", 0) + 1
                break
            cidr = st["queue"][0]
            prefixlen = ipaddress.ip_network(cidr).prefixlen
            body = {"q": netlas_slice_query(cidr), "fields": ["ip"], "source_type": "include",
                    "size": NETLAS_PAGE, "type": "json", "indices": ""}
            used += 1  # requests 计尝试次数：失败的调用也算一次请求
            rows = _netlas("POST", "/responses/download/", json=body)
            stats["downloads"] += 1
            st["queue"].pop(0)  # 下载成功后才出队；抛错时切片留在队首，下轮重试
            got |= {r.get("data", {}).get("ip") for r in rows} - {None}
            if len(rows) >= NETLAS_PAGE:
                if prefixlen < NETLAS_MIN_PREFIX:
                    st["queue"] = split_cidr(cidr) + st["queue"]
                else:
                    stats["truncated_slices"] += 1
                    log(f"Netlas 切片 {cidr} 已满 {NETLAS_PAGE} 条且不可再分，尾部截断")
            else:
                stats["slices_done"] += 1
        except Exception as e:
            log(f"Netlas 停止：{e}")
            stats["error"] = str(e)[:200]
            break
    filtered = {ip for ip in got if isinstance(ip, str) and IPV4_RE.fullmatch(ip)}
    stats.update(requests=used, ips=len(filtered), queue_left=len(st["queue"]),
                 cycles_done=st.get("cycles_done", 0))
    log(f"Netlas：{stats}")
    return filtered, stats, st


# ---------- 产出附属：来源、重叠度、抽样 ----------

def load_meta():
    """ips-meta.json：{ip: {first_seen, last_seen, source}}；无文件或损坏从空开始。

    形状不对的条目（不是 dict，或日期不是字符串）直接丢弃，下轮按新 IP 重建——
    损坏的元数据不值得让整轮崩掉。
    """
    try:
        with open(META_FILE, encoding="utf-8") as f:
            m = json.load(f)
        if isinstance(m, dict):
            good = {ip: e for ip, e in m.items()
                    if isinstance(e, dict)
                    and isinstance(e.get("first_seen"), str)
                    and isinstance(e.get("last_seen"), str)}
            if len(good) < len(m):
                log(f"ips-meta.json 丢弃 {len(m) - len(good)} 条形状不对的条目")
            return good
    except (OSError, ValueError):
        pass
    return {}


def save_meta(meta):
    tmp = META_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=1, sort_keys=True)
    os.replace(tmp, META_FILE)


def load_known_ips(urls):
    """从已知源 URL 拉 IP 集合；单个源失败只记日志并跳过，不让整轮失败。"""
    known, loaded = set(), []
    for url in urls:
        try:
            r = session.get(url, timeout=15)
            r.raise_for_status()
            known |= set(extract_ips(r.text))
            loaded.append(url)
        except Exception as e:
            log(f"Overlap 源拉取失败，跳过：{url}：{e}")
    return known, loaded


def overlap_stats(ips, known):
    ips, known = set(ips), set(known)
    return {"total": len(ips), "known": len(ips & known), "new": len(ips - known)}


def pick_verify_sample(new_ips, n, seed):
    """从本轮新增 IP 里确定性抽样（同日同结果），仅作本轮新增记录；n<=0 或无新增返回空。

    不用 random：按 (seed, IP) 的 SHA-256 排序取前 n 条——确定性、可复现，
    抽样对象是公开 IP、种子是公开日期，本来就不需要随机数。
    """
    if n <= 0 or not new_ips:
        return []
    keyed = sorted(new_ips, key=lambda ip: hashlib.sha256(f"{seed}:{ip}".encode()).hexdigest())
    return sorted(keyed[:n])


# ---------- 主流程 ----------

def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    cf_nets = load_cf_networks()
    today = datetime.date.today()
    today_s = today.isoformat()

    def keep(ip):
        return is_public(ip) and not in_networks(ip, cf_nets)

    # 1. Netlas
    netlas_ips, netlas_stats, netlas_state = collect_netlas()
    netlas_ips = {ip for ip in netlas_ips if keep(ip)}

    # 2. 种子：seeds.txt + 本轮 Netlas 新 IP；不够 MAX_SEEDS 时用已入库 IP 自举补齐，
    #    裂变不依赖 Netlas 也能跑；按 /24 去重，每天轮换取同一 /24 里的不同条
    #    （轮换按日期序数走，不依赖 Netlas 周期——Netlas 死时周期不推进，日期照样走）
    seeds_all = [ip for ip in read_ips(SEEDS_FILE) + sorted(netlas_ips) if is_public(ip)]
    seeds_bootstrapped = 0
    # 缺口按 /24 数算：同一 /24 里多条种子最终只裂变一条，条数够不代表 /24 够；
    # 补齐时排除已占用的 /24，否则补充项在最终去重时被丢弃、白占名额
    present_24 = {ip.rsplit(".", 1)[0] for ip in seeds_all}
    if MAX_SEEDS > 0 and len(present_24) < MAX_SEEDS:
        old_ips = [ip for ip in read_ips(IPS_FILE) if is_public(ip)]
        seen = set(seeds_all)
        extra = [ip for ip in old_ips
                 if ip not in seen and ip.rsplit(".", 1)[0] not in present_24]
        extra = dedupe_by_24(extra, offset=today.toordinal())[:MAX_SEEDS - len(present_24)]
        seeds_all += extra
        seeds_bootstrapped = len(extra)
    # 最终选择也按日期轮换：同一 /24 的多个候选每天换一条，不只轮换补充项
    seeds = dedupe_by_24(seeds_all, offset=today.toordinal())[:MAX_SEEDS] if MAX_SEEDS > 0 else []
    log(f"种子 {len(seeds_all)}（其中自举 {seeds_bootstrapped}），按 /24 去重后裂变 {len(seeds)}")

    # 3. 反查 + 4. DoH 解析
    domains, per_seed, fission_ips = set(), {}, set()
    if seeds:
        with cf.ThreadPoolExecutor(8) as ex:
            for ip, doms, st in ex.map(reverse_lookup, seeds):
                per_seed[ip] = st
                domains |= doms
        log(f"反查域名 {len(domains)}")
        _doh_stop[0] = time.monotonic() + DOH_DEADLINE
        with cf.ThreadPoolExecutor(16) as ex:
            for _, ips in ex.map(doh_a, sorted(domains)):
                fission_ips.update(ip for ip in ips if keep(ip))

    # 5. 合并输出（累积去重）
    old = {ip for ip in read_ips(IPS_FILE) if keep(ip)}
    found = netlas_ips | fission_ips | {ip for ip in seeds_all if keep(ip)}
    new_ips = found - old
    merged = sorted(old | found, key=ipaddress.ip_address)
    tmp = IPS_FILE + ".tmp"
    with open(tmp, "w") as f:
        f.write("\n".join(merged) + ("\n" if merged else ""))
    os.replace(tmp, IPS_FILE)

    # 6. 附属产出：ips-meta（首次/末次见到时间与来源）、空跑计数、重叠度、抽样
    meta = load_meta()
    seeds_set = set(seeds_all)
    # last_seen 只在真实再次发现时更新（Netlas 下载或裂变 DoH 解析到）：
    # 仅从旧库保留、或只被当作种子复用的 IP 不算再次发现，否则陈旧计数永远是 0
    rediscovered = netlas_ips | fission_ips
    for ip in merged:
        if ip in meta:
            if ip in rediscovered:
                meta[ip]["last_seen"] = today_s
        else:
            source = ("netlas" if ip in netlas_ips else
                      "fission" if ip in fission_ips else
                      "seed" if ip in seeds_set else "unknown")
            meta[ip] = {"first_seen": today_s, "last_seen": today_s, "source": source}
    # 已不在列表里的条目随列表清理：否则 meta_total 会超过 total，
    # 陈旧计数会把已出局的 IP 也算进去（“陈旧只标记不删除”指仍在列表里的）
    merged_set = set(merged)
    for ip in list(meta):
        if ip not in merged_set:
            del meta[ip]
    save_meta(meta)
    cutoff = (today - datetime.timedelta(days=30)).isoformat()
    meta_stale_30d = 0
    for entry in meta.values():
        try:
            stale = datetime.date.fromisoformat(entry.get("last_seen", "")) < datetime.date.fromisoformat(cutoff)
        except ValueError:
            stale = True
        meta_stale_30d += stale

    # 空跑 = 本轮没有新增 IP，且 Netlas 没有产出。自举裂变只解析已知的 IP 时也算空跑：
    # 产出来源活着，但没有新东西，连续 3 轮就该标红。
    empty = len(new_ips) == 0 and len(netlas_ips) == 0
    # 空跑计数与 Netlas 尝试分开记：Netlas 被跳过（无 key 或配额 0）时也一样记账，
    # 否则计数会在 key 拔掉后卡在旧值，report 与工作流检查步互相矛盾
    book = netlas_state if isinstance(netlas_state, dict) else load_netlas_state()
    try:
        empty_runs = int(book.get("empty_runs") or 0)
    except (TypeError, ValueError):
        empty_runs = 0
    empty_runs = (empty_runs + 1) if empty else 0
    book["empty_runs"] = empty_runs
    save_netlas_state(book)  # 结果落盘后再推进 Netlas 进度

    if not OVERLAP_KNOWN_URLS:
        overlap = {"skipped": True, "reason": "未配置对照源"}
    else:
        known, loaded = load_known_ips(OVERLAP_KNOWN_URLS)
        if not loaded:
            overlap = {"skipped": True, "reason": "对照源全部拉取失败"}
        else:
            overlap = {"total": overlap_stats(merged, known),
                       "new_run": overlap_stats(new_ips, known), "sources": loaded}

    sample = pick_verify_sample(new_ips, VERIFY_SAMPLE_N, seed=today_s)
    sample_tmp = SAMPLE_FILE + ".tmp"
    with open(sample_tmp, "w") as f:
        f.write("\n".join(sample) + ("\n" if sample else ""))
    os.replace(sample_tmp, SAMPLE_FILE)

    stats = {"netlas": netlas_stats, "seeds_used": len(seeds),
             "seeds_bootstrapped": seeds_bootstrapped, "domains": len(domains),
             "netlas_ips": len(netlas_ips), "fission_ips": len(fission_ips),
             "new_this_run": len(new_ips), "total": len(merged),
             "empty_runs": empty_runs, "healthy": not empty,
             "meta_total": len(meta), "meta_stale_30d": meta_stale_30d,
             "overlap": overlap, "verify_sample": len(sample)}
    with open(f"{OUT_DIR}/report.json", "w") as f:
        json.dump({"stats": stats, "per_seed": per_seed}, f, ensure_ascii=False, indent=1)
    log(f"完成：{stats}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
