import ipaddress
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import Fission as F  # noqa: E402


@pytest.fixture(autouse=True)
def _no_real_network(monkeypatch):
    # 测试封闭：默认拦掉真实网络，单个测试需要时自己 monkeypatch session.get/request 覆盖。
    # 防的正是“带 key 环境里误发真实 Netlas/OTX 请求还照样绿”（Pickle H-4）。
    def blocked(*a, **k):
        raise AssertionError("测试不得发真实网络请求：请在本测试里 stub session.get/request")

    monkeypatch.setattr(F.session, "get", blocked)
    monkeypatch.setattr(F.session, "request", blocked)


def test_read_ips_from_fofa_csv(tmp_path):
    p = tmp_path / "s.csv"
    p.write_text("host,ip,port\nexample.com,1.2.3.4,443\nfoo,1.2.3.4,443\nbar,5.6.7.8,443\n")
    assert F.read_ips(str(p)) == ["1.2.3.4", "5.6.7.8"]


def test_dedupe_by_24():
    assert F.dedupe_by_24(["1.2.3.4", "1.2.3.9", "1.2.4.1"]) == ["1.2.3.4", "1.2.4.1"]


def test_is_public():
    assert F.is_public("8.8.8.8")
    assert not F.is_public("198.18.0.1")
    assert not F.is_public("10.0.0.1")
    assert not F.is_public("nope")


def test_in_networks():
    nets = [ipaddress.ip_network(c) for c in F.CF_IPV4_FALLBACK]
    assert F.in_networks("104.16.1.1", nets)
    assert not F.in_networks("135.84.76.120", nets)


def test_clean_domains():
    got = F.clean_domains(["WWW.Example.COM.", "*.foo.org", "1.2.3.4", "bad_domain", "", None])
    assert got == {"www.example.com", "foo.org"}


def test_retry_after_seconds_and_http_date():
    import datetime
    now = datetime.datetime(2026, 11, 25, 0, 0, 0, tzinfo=datetime.timezone.utc)
    assert F.retry_after_seconds("600") == 600.0
    assert F.retry_after_seconds("Wed, 25 Nov 2026 00:10:00 GMT", now=now) == 600.0
    # 无时区日期按 UTC 解析（Pickle M8：改成 +03:00 时旧测试只喂 GMT 仍全绿）
    assert F.retry_after_seconds("Wed, 25 Nov 2026 00:10:00", now=now) == 600.0
    assert F.retry_after_seconds("nonsense") is None
    assert F.retry_after_seconds(None) is None


def test_split_cidr():
    assert F.split_cidr("0.0.0.0/0") == ["0.0.0.0/1", "128.0.0.0/1"]
    assert F.split_cidr("64.0.0.0/8") == ["64.0.0.0/9", "64.128.0.0/9"]


def test_netlas_state_resets_on_query_change(tmp_path, monkeypatch):
    p = tmp_path / "st.json"
    p.write_text('{"query": "old", "queue": ["1.0.0.0/8"], "cycles_done": 2}')
    monkeypatch.setattr(F, "NETLAS_STATE_FILE", str(p))
    assert F.load_netlas_state()["queue"] == ["0.0.0.0/0"]
    p.write_text('{"query": %s, "queue": ["1.0.0.0/8"]}' % __import__("json").dumps(F.NETLAS_QUERY))
    assert F.load_netlas_state()["queue"] == ["1.0.0.0/8"]


def test_collect_netlas_splits_and_downloads(tmp_path, monkeypatch):
    monkeypatch.setattr(F, "NETLAS_STATE_FILE", str(tmp_path / "st.json"))
    monkeypatch.setattr(F, "NETLAS_API_KEY", "k")
    monkeypatch.setattr(F, "NETLAS_MAX_REQUESTS", 10)
    rows = {"0.0.0.0/0": 200, "0.0.0.0/1": 150, "128.0.0.0/1": 0}

    def fake(method, path, **kw):
        assert method == "POST" and path == "/responses/download/"
        cidr = kw["json"]["q"].rsplit('ip:"', 1)[1].rstrip('"')
        return [{"data": {"ip": "64.1.2.3"}}] * rows[cidr]

    monkeypatch.setattr(F, "_netlas", fake)
    ips, st, state = F.collect_netlas()
    assert ips == {"64.1.2.3"}
    assert st["downloads"] == 3 and st["truncated_slices"] == 0
    assert state["queue"] == ["0.0.0.0/0"] and st["cycles_done"] == 1  # 队空即 refill 后收工
    assert state["pending"] is None


def test_collect_netlas_keeps_head_when_download_fails(tmp_path, monkeypatch):
    monkeypatch.setattr(F, "NETLAS_STATE_FILE", str(tmp_path / "st.json"))
    monkeypatch.setattr(F, "NETLAS_API_KEY", "k")
    monkeypatch.setattr(F, "NETLAS_MAX_REQUESTS", 10)

    def fake(method, path, **kw):
        raise RuntimeError("boom")

    monkeypatch.setattr(F, "_netlas", fake)
    ips, st, state = F.collect_netlas()
    assert ips == set() and "error" in st
    assert state["queue"] == ["0.0.0.0/0"]  # 下载失败的切片留在队首，下轮重试


def test_collect_netlas_truncates_at_floor(tmp_path, monkeypatch):
    monkeypatch.setattr(F, "NETLAS_STATE_FILE", str(tmp_path / "st.json"))
    monkeypatch.setattr(F, "NETLAS_API_KEY", "k")
    monkeypatch.setattr(F, "NETLAS_MAX_REQUESTS", 10)
    (tmp_path / "st.json").write_text(
        __import__("json").dumps({"query": F.NETLAS_QUERY, "queue": ["16.217.18.0/24"],
                                  "cycles_done": 0, "pending": None}))
    monkeypatch.setattr(F, "_netlas",
                        lambda method, path, **kw: [{"data": {"ip": "64.1.2.3"}}] * 200)
    ips, st, state = F.collect_netlas()
    # /24 满→拆 /25，/25 满→拆 /26，4 个 /26 全满记截断，队空后周期+1 收工
    assert st["downloads"] == 7 and st["truncated_slices"] == 4
    assert st["cycles_done"] == 1 and state["queue"] == ["0.0.0.0/0"]


def test_slice_query_is_grouped(monkeypatch):
    monkeypatch.setattr(F, "NETLAS_QUERY", "port:443 OR port:8443")
    assert F.netlas_slice_query("1.0.0.0/8") == '(port:443 OR port:8443) AND ip:"1.0.0.0/8"'


def test_is_public_rejects_multicast():
    assert not F.is_public("224.0.0.1")


def test_dedupe_by_24_rotates():
    ips = ["1.2.3.4", "1.2.3.9", "1.2.4.1"]
    assert F.dedupe_by_24(ips, offset=0) == ["1.2.3.4", "1.2.4.1"]
    assert F.dedupe_by_24(ips, offset=1) == ["1.2.3.9", "1.2.4.1"]
    assert F.dedupe_by_24(ips, offset=2) == ["1.2.3.4", "1.2.4.1"]  # 2 % 2 == 0，回到第一条


def test_env_int_falls_back(monkeypatch):
    assert F._env_int("NO_SUCH_VAR_XYZ", 7) == 7
    monkeypatch.setenv("NO_SUCH_VAR_XYZ", "abc")
    assert F._env_int("NO_SUCH_VAR_XYZ", 7) == 7
    monkeypatch.setenv("NO_SUCH_VAR_XYZ", "-3")
    assert F._env_int("NO_SUCH_VAR_XYZ", 7, minimum=0) == 0
    monkeypatch.setenv("NO_SUCH_VAR_XYZ", "xyz")
    assert F._env_float("NO_SUCH_VAR_XYZ", 2.5) == 2.5


def test_load_cf_networks_truncated_falls_back(monkeypatch):
    class Resp:
        text = "104.16.0.0/13\n104.24.0.0/14\n"

        def raise_for_status(self):
            pass

    monkeypatch.setattr(F.session, "get", lambda *a, **k: Resp())
    assert F.load_cf_networks() == [ipaddress.ip_network(c) for c in F.CF_IPV4_FALLBACK]


def test_reverse_otx_exhaustion_stops(monkeypatch):
    saved = dict(F._otx_state)
    calls = []

    class Resp:
        status_code = 429
        headers = {"Retry-After": "0"}

        def raise_for_status(self):
            pass

    def fake_get(*a, **k):
        calls.append(1)
        return Resp()

    try:
        F._otx_state.update({"deadline": None, "stopped": None, "cooldown_until": 0.0})
        monkeypatch.setattr(F, "OTX_BUDGET", 10000.0)
        monkeypatch.setitem(F._limits, "otx", F.RateLimiter(0))
        monkeypatch.setattr(F.session, "get", fake_get)
        import pytest
        with pytest.raises(F.OtxStopped):
            F.reverse_otx("1.2.3.4")
        assert len(calls) == 4  # 4 次全 429，第 5 次不再试，直接停用
    finally:
        F._otx_state.update(saved)


def _stub_main_env(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(F, "OVERLAP_KNOWN_URLS", [])
    monkeypatch.setattr(F, "VERIFY_SAMPLE_N", 0)
    monkeypatch.setattr(F, "load_cf_networks", lambda: [])
    # 测试封闭：清掉 Netlas key 并 stub 掉采集入口，任何用例在带 key 的本地环境跑
    # 都不会意外发真实 Netlas 请求（Pickle H-4）；需要假采集的用例在 stub 之后覆盖
    monkeypatch.setattr(F, "NETLAS_API_KEY", "")
    monkeypatch.setattr(F, "collect_netlas",
                        lambda: (set(), {"skipped": True, "requests": 0, "ips": 0},
                                 F.load_netlas_state()))


def test_main_max_seeds_zero_merges_seeds(tmp_path, monkeypatch):
    _stub_main_env(monkeypatch, tmp_path)
    monkeypatch.setattr(F, "MAX_SEEDS", 0)
    (tmp_path / "seeds.txt").write_text("1.2.3.4\n5.6.7.8\n")
    assert F.main() == 0
    assert F.read_ips(str(tmp_path / "output" / "ips.txt")) == ["1.2.3.4", "5.6.7.8"]
    import json
    report = json.loads((tmp_path / "output" / "report.json").read_text())
    assert report["stats"]["seeds_used"] == 0 and report["stats"]["new_this_run"] == 2
    meta = json.loads((tmp_path / "output" / "ips-meta.json").read_text())
    assert meta["1.2.3.4"]["source"] == "seed" and len(meta) == 2
    assert meta["1.2.3.4"]["last_observed"] is None  # seed 建档不是真实观测


def test_main_self_seeds_when_netlas_empty(tmp_path, monkeypatch):
    _stub_main_env(monkeypatch, tmp_path)
    monkeypatch.setattr(F, "MAX_SEEDS", 2)
    monkeypatch.setattr(F, "NETLAS_API_KEY", "")
    (tmp_path / "output").mkdir()
    (tmp_path / "output" / "ips.txt").write_text("1.2.3.4\n1.2.3.9\n5.6.7.8\n9.9.9.9\n")
    seen = []
    monkeypatch.setattr(F, "reverse_lookup",
                        lambda ip: (seen.append(ip) or (ip, {"example.com"}, {"otx": 1, "ip138": 0})))
    monkeypatch.setattr(F, "doh_a", lambda d: (d, ["1.1.1.1"]))
    assert F.main() == 0
    import json
    report = json.loads((tmp_path / "output" / "report.json").read_text())
    assert report["stats"]["seeds_bootstrapped"] == 2
    assert report["stats"]["seeds_used"] == 2
    # 每 /24 一条，自举补齐 2 个 /24；哪 2 个按日期轮换窗口取，不再断言固定组
    assert len(set(seen)) == 2
    assert len({ip.rsplit(".", 1)[0] for ip in seen}) == 2


def test_main_empty_runs_counter(tmp_path, monkeypatch):
    _stub_main_env(monkeypatch, tmp_path)
    monkeypatch.setattr(F, "MAX_SEEDS", 0)

    def fake_collect():
        return set(), {"requests": 0, "ips": 0}, F.load_netlas_state()

    monkeypatch.setattr(F, "collect_netlas", fake_collect)
    assert F.main() == 0
    assert F.main() == 0
    import json
    report = json.loads((tmp_path / "output" / "report.json").read_text())
    assert report["stats"]["empty_runs"] == 2 and report["stats"]["healthy"] is False


def test_main_empty_runs_counter_keyless(tmp_path, monkeypatch):
    # Netlas 被跳过（无 key）时空跑计数一样记账，不卡在旧值
    _stub_main_env(monkeypatch, tmp_path)
    monkeypatch.setattr(F, "MAX_SEEDS", 0)
    monkeypatch.setattr(F, "NETLAS_API_KEY", "")
    assert F.main() == 0
    assert F.main() == 0
    import json
    report = json.loads((tmp_path / "output" / "report.json").read_text())
    assert report["stats"]["empty_runs"] == 2 and report["stats"]["healthy"] is False
    state = json.loads((tmp_path / "output" / "netlas_state.json").read_text())
    assert state["empty_runs"] == 2


def test_main_saturated_fission_counts_empty(tmp_path, monkeypatch):
    # 自举裂变只解析已知的 IP、没有新增时也算空跑（Netlas 无产出）
    _stub_main_env(monkeypatch, tmp_path)
    monkeypatch.setattr(F, "MAX_SEEDS", 2)
    monkeypatch.setattr(F, "NETLAS_API_KEY", "")
    (tmp_path / "output").mkdir()
    (tmp_path / "output" / "ips.txt").write_text("1.2.3.4\n5.6.7.8\n")
    monkeypatch.setattr(F, "reverse_lookup",
                        lambda ip: (ip, {"example.com"}, {"otx": 1, "ip138": 0}))
    monkeypatch.setattr(F, "doh_a", lambda d: (d, ["1.2.3.4"]))
    assert F.main() == 0
    import json
    report = json.loads((tmp_path / "output" / "report.json").read_text())
    assert report["stats"]["new_this_run"] == 0 and report["stats"]["fission_ips"] == 1
    assert report["stats"]["empty_runs"] == 1 and report["stats"]["healthy"] is False


def test_load_meta_drops_corrupt_entries(tmp_path, monkeypatch):
    import json
    p = tmp_path / "meta.json"
    p.write_text(json.dumps({
        "1.2.3.4": {"first_seen": "2026-12-01", "last_seen": "2026-12-03", "source": "netlas"},
        "5.6.7.8": "oops",
        "9.9.9.9": {"first_seen": "2026-12-01", "last_seen": 123, "source": "seed"},
    }))
    monkeypatch.setattr(F, "META_FILE", str(p))
    assert list(F.load_meta()) == ["1.2.3.4"]


def test_default_overlap_urls_exclude_fission_itself():
    # 对照源里不许含 fission 自己：generator 已直接拉本仓 output/ips.txt，
    # 拿自己当对照永远 100% 已知（2026-12-04 用 dated 快照犯过这个错）
    assert F.DEFAULT_OVERLAP_URLS
    assert all(u.startswith("https://") for u in F.DEFAULT_OVERLAP_URLS)
    assert all("CloudflareCDNFission" not in u for u in F.DEFAULT_OVERLAP_URLS)


def test_overlap_stats_and_load(monkeypatch):
    assert F.overlap_stats(["1.1.1.1", "2.2.2.2"], {"1.1.1.1"}) == {"total": 2, "known": 1, "new": 1}

    class Resp:
        text = "1.1.1.1\nfoo 2.2.2.2"

        def raise_for_status(self):
            pass

    monkeypatch.setattr(F.session, "get", lambda *a, **k: Resp())
    known, loaded, details = F.load_known_ips(["https://example.com/a.txt"])
    assert known == {"1.1.1.1", "2.2.2.2"} and loaded == ["https://example.com/a.txt"]
    assert details == [{"url": "https://example.com/a.txt", "ok": True, "ips": 2}]
    monkeypatch.setattr(F.session, "get", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("down")))
    known, loaded, details = F.load_known_ips(["https://example.com/a.txt"])
    assert known == set() and loaded == []
    assert details == [{"url": "https://example.com/a.txt", "ok": False, "ips": 0, "error": "RuntimeError"}]


def test_pick_verify_sample_deterministic():
    pool = [f"1.2.3.{i}" for i in range(10)]
    a = F.pick_verify_sample(pool, 3, seed="2026-12-04")
    b = F.pick_verify_sample(pool, 3, seed="2026-12-04")
    assert a == b and len(a) == 3 and set(a) <= set(pool)
    assert F.pick_verify_sample(pool, 0, seed="2026-12-04") == []
    assert F.pick_verify_sample([], 3, seed="2026-12-04") == []


def test_main_full_run_writes_sample_and_overlap(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(F, "VERIFY_SAMPLE_N", 1)
    monkeypatch.setattr(F, "MAX_SEEDS", 2)
    monkeypatch.setattr(F, "OVERLAP_KNOWN_URLS", ["https://example.com/known.txt"])
    monkeypatch.setattr(F, "load_cf_networks", lambda: [])

    def fake_collect():
        return {"8.8.8.8", "9.9.9.9"}, {"requests": 1, "ips": 2}, F.load_netlas_state()

    monkeypatch.setattr(F, "collect_netlas", fake_collect)
    monkeypatch.setattr(F, "reverse_lookup",
                        lambda ip: (ip, {"example.com"}, {"otx": 1, "ip138": 0}))
    monkeypatch.setattr(F, "doh_a", lambda d: (d, ["1.1.1.1"]))

    class Resp:
        text = "8.8.8.8\n"

        def raise_for_status(self):
            pass

    monkeypatch.setattr(F.session, "get", lambda *a, **k: Resp())
    assert F.main() == 0
    import json
    report = json.loads((tmp_path / "output" / "report.json").read_text())
    st = report["stats"]
    assert st["netlas_ips"] == 2 and st["fission_ips"] == 1 and st["seeds_used"] == 2
    assert st["overlap"]["total"] == {"total": 3, "known": 1, "new": 2}
    assert st["overlap"]["new_run"] == {"total": 3, "known": 1, "new": 2}
    assert st["verify_sample"] == 1
    sample = (tmp_path / "output" / "verify-sample.txt").read_text().split()
    assert len(sample) == 1 and sample[0] in {"8.8.8.8", "9.9.9.9", "1.1.1.1"}
    meta = json.loads((tmp_path / "output" / "ips-meta.json").read_text())
    assert meta["1.1.1.1"]["source"] == "fission" and meta["8.8.8.8"]["source"] == "netlas"
    import datetime as _dt
    assert meta["1.1.1.1"]["last_observed"] == _dt.date.today().isoformat()
    assert meta["8.8.8.8"]["last_observed"] == _dt.date.today().isoformat()
    assert st["healthy"] is True and st["empty_runs"] == 0


def test_load_netlas_state_non_dict_json(tmp_path, monkeypatch):
    # 状态文件是合法 JSON 但不是对象（如 [1,2]）时不崩，用默认状态从头开始
    p = tmp_path / "netlas_state.json"
    p.write_text("[1, 2]")
    monkeypatch.setattr(F, "NETLAS_STATE_FILE", str(p))
    st = F.load_netlas_state()
    assert st["queue"] == ["0.0.0.0/0"] and st["cycles_done"] == 0


def test_main_bootstrap_gap_counts_distinct_24s(tmp_path, monkeypatch):
    # CodeRabbit Major 的例子：seeds.txt 两条同 /24，MAX_SEEDS=2 时旧代码按条数算够了、
    # 不补齐，最终只裂变一条；现在按 /24 数算缺口，从库里补一条别的 /24
    _stub_main_env(monkeypatch, tmp_path)
    monkeypatch.setattr(F, "MAX_SEEDS", 2)
    monkeypatch.setattr(F, "NETLAS_API_KEY", "")
    (tmp_path / "seeds.txt").write_text("1.2.3.4\n1.2.3.9\n")
    (tmp_path / "output").mkdir()
    (tmp_path / "output" / "ips.txt").write_text("1.2.3.4\n1.2.3.9\n5.6.7.8\n9.9.9.9\n")
    seen = []
    monkeypatch.setattr(F, "reverse_lookup",
                        lambda ip: (seen.append(ip) or (ip, {"example.com"}, {"otx": 1, "ip138": 0})))
    monkeypatch.setattr(F, "doh_a", lambda d: (d, ["1.1.1.1"]))
    assert F.main() == 0
    import json
    report = json.loads((tmp_path / "output" / "report.json").read_text())
    assert report["stats"]["seeds_bootstrapped"] == 1
    assert report["stats"]["seeds_used"] == 2
    assert len(set(seen)) == 2 and set(seen) & {"1.2.3.4", "1.2.3.9"} and set(seen) & {"5.6.7.8", "9.9.9.9"}


def test_main_final_seed_selection_rotates_by_date(tmp_path, monkeypatch):
    # CodeRabbit Minor：最终选择以前固定 offset=0，同一 /24 永远只裂变第一条；
    # 现在按日期轮换，连续两天应取不同条
    import datetime
    _stub_main_env(monkeypatch, tmp_path)
    monkeypatch.setattr(F, "MAX_SEEDS", 1)
    monkeypatch.setattr(F, "NETLAS_API_KEY", "")
    (tmp_path / "seeds.txt").write_text("1.2.3.4\n1.2.3.9\n")
    seen = []
    monkeypatch.setattr(F, "reverse_lookup",
                        lambda ip: (seen.append(ip) or (ip, {"example.com"}, {"otx": 1, "ip138": 0})))
    monkeypatch.setattr(F, "doh_a", lambda d: (d, ["1.1.1.1"]))

    def _fake_date(day):
        class FakeDate(datetime.date):
            @classmethod
            def today(cls):
                return cls(2026, 12, day)
        return FakeDate

    monkeypatch.setattr(F.datetime, "date", _fake_date(4))
    assert F.main() == 0
    monkeypatch.setattr(F.datetime, "date", _fake_date(5))
    assert F.main() == 0
    assert len(seen) == 2 and seen[0] != seen[1]
    assert set(seen) == {"1.2.3.4", "1.2.3.9"}


def test_main_last_seen_only_on_rediscovery(tmp_path, monkeypatch):
    # CodeRabbit Minor：仅从旧库保留的 IP 不刷新 last_seen，否则陈旧计数永远是 0；
    # 本轮又被 Netlas 下载到的才刷新
    import datetime
    import json
    _stub_main_env(monkeypatch, tmp_path)
    monkeypatch.setattr(F, "MAX_SEEDS", 0)
    (tmp_path / "output").mkdir()
    today = datetime.date.today()
    old_s = (today - datetime.timedelta(days=40)).isoformat()
    (tmp_path / "output" / "ips.txt").write_text("1.2.3.4\n9.9.9.9\n")
    (tmp_path / "output" / "ips-meta.json").write_text(json.dumps({
        "1.2.3.4": {"first_seen": old_s, "last_seen": old_s, "source": "seed"},
        "9.9.9.9": {"first_seen": old_s, "last_seen": old_s, "source": "netlas"},
    }))

    def fake_collect():
        return {"9.9.9.9"}, {"requests": 1, "ips": 1}, F.load_netlas_state()

    monkeypatch.setattr(F, "collect_netlas", fake_collect)
    assert F.main() == 0
    meta = json.loads((tmp_path / "output" / "ips-meta.json").read_text())
    assert meta["1.2.3.4"]["last_seen"] == old_s  # 只保留，没重新发现
    assert meta["9.9.9.9"]["last_seen"] == today.isoformat()  # 本轮又下载到
    # 存量 seed 条目的 last_seen 是可信观测（无回填标记、非统一建档日），物化为 last_observed
    assert meta["1.2.3.4"]["last_observed"] == old_s
    assert meta["9.9.9.9"]["last_observed"] == today.isoformat()
    report = json.loads((tmp_path / "output" / "report.json").read_text())
    assert report["stats"]["meta_stale_30d"] == 1


def test_overlap_urls_env(monkeypatch):
    # 未设置或空串（Actions 没填变量直传到 env 就是空串）用默认源；填 none 跳过。
    # 空串不能误关默认对照，显式关闭统一走 none
    monkeypatch.delenv("OVERLAP_KNOWN_URLS", raising=False)
    assert F._overlap_urls() == F.DEFAULT_OVERLAP_URLS
    monkeypatch.setenv("OVERLAP_KNOWN_URLS", "")
    assert F._overlap_urls() == F.DEFAULT_OVERLAP_URLS
    monkeypatch.setenv("OVERLAP_KNOWN_URLS", "none")
    assert F._overlap_urls() == []
    monkeypatch.setenv("OVERLAP_KNOWN_URLS", "https://a.example/x.txt, https://b.example/y.txt")
    assert F._overlap_urls() == ["https://a.example/x.txt", "https://b.example/y.txt"]


def test_collect_netlas_stats_count_attempts_and_filtered_ips(tmp_path, monkeypatch):
    # fresh-eyes F4：requests 计尝试次数（失败的调用也算），ips 计过滤后的 IPv4 数
    monkeypatch.setattr(F, "NETLAS_STATE_FILE", str(tmp_path / "st.json"))
    monkeypatch.setattr(F, "NETLAS_API_KEY", "k")
    monkeypatch.setattr(F, "NETLAS_MAX_REQUESTS", 10)
    calls = []

    def fake(method, path, **kw):
        calls.append(1)
        if len(calls) == 1:
            # 满 200 条才拆分、队里才有下一片，第二调才会发生
            return [{"data": {"ip": "64.1.2.3"}}] * 199 + [{"data": {"ip": "not-an-ip"}}]
        raise RuntimeError("boom")

    monkeypatch.setattr(F, "_netlas", fake)
    ips, st, state = F.collect_netlas()
    assert ips == {"64.1.2.3"}
    assert st["requests"] == 2 and st["downloads"] == 1 and st["ips"] == 1


def test_save_netlas_state_atomic_write(tmp_path, monkeypatch):
    # fresh-eyes F5 + 复审 Nit：状态文件走 tmp + os.replace 原子写；
    # 只断言可读回不够（plain-open 写法也能通过），须断言 replace 确实被调用
    import os
    p = tmp_path / "st.json"
    monkeypatch.setattr(F, "NETLAS_STATE_FILE", str(p))
    calls = []
    orig_replace = os.replace

    def spy(src, dst):
        calls.append((src, dst))
        return orig_replace(src, dst)

    monkeypatch.setattr(os, "replace", spy)
    F.save_netlas_state({"query": F.NETLAS_QUERY, "queue": ["1.0.0.0/8"],
                         "cycles_done": 2, "empty_runs": 1})
    assert calls == [(str(p) + ".tmp", str(p))]
    assert F.load_netlas_state()["queue"] == ["1.0.0.0/8"]
    assert not os.path.exists(str(p) + ".tmp")


def test_collect_netlas_ignores_non_string_ip(tmp_path, monkeypatch):
    # 复审发现（第 7 单外、前存）：Netlas 行里 ip 不是字符串时，
    # fullmatch 会在循环的 try 外抛错、整轮崩掉；未验证是否真会发生，先守住
    monkeypatch.setattr(F, "NETLAS_STATE_FILE", str(tmp_path / "st.json"))
    monkeypatch.setattr(F, "NETLAS_API_KEY", "k")
    monkeypatch.setattr(F, "NETLAS_MAX_REQUESTS", 10)
    monkeypatch.setattr(F, "_netlas",
                        lambda *a, **kw: [{"data": {"ip": 123}},
                                          {"data": {"ip": "64.1.2.3"}}])
    ips, st, state = F.collect_netlas()
    assert ips == {"64.1.2.3"} and st["ips"] == 1


def test_main_meta_prunes_orphans(tmp_path, monkeypatch):
    # fresh-eyes F1：IP 因 CF 段覆盖掉出列表时，meta 里的孤儿条目随列表清理，
    # 否则 meta_total 会超过 total、陈旧计数会把已出局的 IP 算进去
    import datetime
    import ipaddress
    import json
    _stub_main_env(monkeypatch, tmp_path)
    monkeypatch.setattr(F, "MAX_SEEDS", 0)
    monkeypatch.setattr(F, "NETLAS_API_KEY", "")
    monkeypatch.setattr(F, "load_cf_networks",
                        lambda: [ipaddress.ip_network("1.2.3.0/24")])
    (tmp_path / "output").mkdir()
    today = datetime.date.today().isoformat()
    (tmp_path / "output" / "ips.txt").write_text("1.2.3.4\n")
    (tmp_path / "output" / "ips-meta.json").write_text(json.dumps({
        "1.2.3.4": {"first_seen": today, "last_seen": today, "source": "seed"},
    }))
    assert F.main() == 0
    assert F.read_ips(str(tmp_path / "output" / "ips.txt")) == []
    meta = json.loads((tmp_path / "output" / "ips-meta.json").read_text())
    assert meta == {}
    report = json.loads((tmp_path / "output" / "report.json").read_text())
    assert report["stats"]["meta_total"] == 0 and report["stats"]["meta_stale_30d"] == 0


def test_main_empty_runs_string_coerced(tmp_path, monkeypatch):
    # fresh-eyes F2：状态文件里 empty_runs 是字符串时不崩，按 0 计（与 cycles_done 同款守卫）
    import json
    _stub_main_env(monkeypatch, tmp_path)
    monkeypatch.setattr(F, "MAX_SEEDS", 0)
    monkeypatch.setattr(F, "NETLAS_API_KEY", "")
    (tmp_path / "output").mkdir()
    (tmp_path / "output" / "netlas_state.json").write_text(json.dumps({
        "query": F.NETLAS_QUERY, "queue": ["0.0.0.0/0"], "cycles_done": 0,
        "empty_runs": "x"}))
    assert F.main() == 0
    report = json.loads((tmp_path / "output" / "report.json").read_text())
    assert report["stats"]["empty_runs"] == 1


def test_load_netlas_state_migrates_pending(tmp_path, monkeypatch):
    import json
    p = tmp_path / "st.json"
    p.write_text(json.dumps({"query": F.NETLAS_QUERY, "queue": ["2.0.0.0/8", "bogus"],
                             "cycles_done": 3,
                             "pending": {"cidr": "1.0.0.0/8", "count": 5}}))
    monkeypatch.setattr(F, "NETLAS_STATE_FILE", str(p))
    st = F.load_netlas_state()
    assert st["queue"] == ["1.0.0.0/8", "2.0.0.0/8"]  # pending 放回队首，非法 CIDR 丢弃
    assert st["pending"] is None and st["cycles_done"] == 3



# ---------- 收口补测：核心采集链路直接测试（此前全被 stub，变异仍全绿） ----------

def _reset_doh(monkeypatch):
    F._reset_doh_stats()
    monkeypatch.setattr(F, "_doh_stop", [float("inf")])
    monkeypatch.setattr(F.time, "sleep", lambda *a, **k: None)


def test_doh_a_parses_only_a_records(monkeypatch):
    _reset_doh(monkeypatch)

    class Resp:
        def raise_for_status(self):
            pass

        def json(self):
            return {"Answer": [{"type": 1, "data": "1.2.3.4"},
                                {"type": 5, "data": "alias.example.com"},
                                {"type": 1, "data": "5.6.7.8"}]}

    seen = {}
    monkeypatch.setattr(F.session, "get",
                        lambda url, params=None, timeout=None: seen.update(url=url, params=params) or Resp())
    domain, ips = F.doh_a("Example.COM")
    assert ips == ["1.2.3.4", "5.6.7.8"]
    assert seen["params"] == {"name": "Example.COM", "type": "A"}
    assert F._doh_stats["attempted"] == 1 and F._doh_stats["returned_ips"] == 2


def test_doh_a_missing_answer_and_deadline(monkeypatch):
    _reset_doh(monkeypatch)

    class Resp:
        def raise_for_status(self):
            pass

        def json(self):
            return {}

    monkeypatch.setattr(F.session, "get", lambda *a, **k: Resp())
    assert F.doh_a("x.example.com") == ("x.example.com", [])
    # 截止到点：不再发请求，直接返回空并计数
    monkeypatch.setattr(F, "_doh_stop", [0.0])
    calls = []
    monkeypatch.setattr(F.session, "get", lambda *a, **k: calls.append(1) or Resp())
    assert F.doh_a("y.example.com") == ("y.example.com", [])
    assert calls == [] and F._doh_stats["deadline_skipped"] == 1


def test_doh_a_retries_three_times_then_empty(monkeypatch):
    _reset_doh(monkeypatch)
    calls = []

    def boom(*a, **k):
        calls.append(1)
        raise RuntimeError("down")

    monkeypatch.setattr(F.session, "get", boom)
    assert F.doh_a("z.example.com") == ("z.example.com", [])
    assert len(calls) == 3
    assert F._doh_stats["failed"] == 1 and F._doh_stats["retries"] == 3


def test_run_source_maps_results(monkeypatch):
    assert F._run_source("ok", lambda ip: {"a.com"}, "1.2.3.4") == ("ok", {"a.com"})

    def stopped(ip):
        raise F.OtxStopped("budget")

    def broken(ip):
        raise RuntimeError("boom")

    assert F._run_source("otx", stopped, "1.2.3.4") == ("otx", "skipped")
    assert F._run_source("ip138", broken, "1.2.3.4") == ("ip138", "err:RuntimeError")


def test_reverse_lookup_unions_sources(monkeypatch):
    def fake_otx(ip):
        return {"a.example.com", "b.example.com"}

    def fake_ip138(ip):
        raise F.OtxStopped("nope")

    monkeypatch.setattr(F, "REVERSE_SOURCES", {"otx": fake_otx, "ip138": fake_ip138})
    ip, domains, stats = F.reverse_lookup("1.2.3.4")
    assert ip == "1.2.3.4"
    assert domains == {"a.example.com", "b.example.com"}
    assert stats == {"otx": 2, "ip138": "skipped"}


def test_reverse_ip138_scrapes_html(monkeypatch):
    monkeypatch.setitem(F._limits, "ip138", F.RateLimiter(0))
    seen = {}

    class Resp:
        text = ('<html><body><ul id="list"><li><a>WWW.Foo.COM.</a></li>'
                '<li><a>bar.org</a></li><li><a>bad_domain</a></li></ul></body></html>')

        def raise_for_status(self):
            pass

    monkeypatch.setattr(F.session, "get",
                        lambda url, timeout=None: seen.update(url=url) or Resp())
    assert F.reverse_ip138("1.2.3.4") == {"www.foo.com", "bar.org"}
    assert seen["url"] == "https://site.ip138.com/1.2.3.4/"


def test_reverse_otx_success_path(monkeypatch):
    saved = dict(F._otx_state)
    try:
        F._reset_otx_state()
        monkeypatch.setattr(F, "OTX_BUDGET", 10000.0)
        monkeypatch.setitem(F._limits, "otx", F.RateLimiter(0))

        class Resp:
            status_code = 200
            headers = {}

            def raise_for_status(self):
                pass

            def json(self):
                return {"passive_dns": [
                    {"hostname": "A.Example.COM.", "record_type": "A"},
                    {"hostname": "cname.example.com", "record_type": "CNAME"},
                    {"hostname": "no-type.example.com"},
                    {"record_type": "A"},
                    {"hostname": "not a domain", "record_type": "A"},
                ]}

        monkeypatch.setattr(F.session, "get", lambda *a, **k: Resp())
        assert F.reverse_otx("1.2.3.4") == {"a.example.com", "no-type.example.com"}
    finally:
        F._otx_state.update(saved)


def test_netlas_http_layer(monkeypatch):
    monkeypatch.setattr(F, "NETLAS_API_KEY", "secret-k")
    seen = {}

    class Resp:
        status_code = 200

        def raise_for_status(self):
            pass

        def json(self):
            return [{"data": {"ip": "64.1.2.3"}}]

    def fake_request(method, url, headers=None, timeout=None, **kw):
        seen.update(method=method, url=url, headers=headers, timeout=timeout, kw=kw)
        return Resp()

    monkeypatch.setattr(F.session, "request", fake_request)
    out = F._netlas("POST", "/responses/download/", json={"q": "x"}, timeout=33)
    assert out == [{"data": {"ip": "64.1.2.3"}}]
    assert seen["url"] == F.NETLAS_API + "/responses/download/"
    assert seen["headers"] == {"X-API-Key": "secret-k"} and seen["timeout"] == 33

    class Resp429(Resp):
        status_code = 429

    monkeypatch.setattr(F.session, "request", lambda *a, **k: Resp429())
    with pytest.raises(RuntimeError, match="429"):
        F._netlas("POST", "/responses/download/")

    class Resp402(Resp):
        status_code = 402

        def raise_for_status(self):
            raise RuntimeError("402 Client Error: Payment Required")

    monkeypatch.setattr(F.session, "request", lambda *a, **k: Resp402())
    with pytest.raises(RuntimeError, match="402"):
        F._netlas("POST", "/responses/download/")


def test_load_cf_networks_success_path(monkeypatch):
    nets = [f"{i}.0.0.0/24" for i in range(1, 20)]

    class Resp:
        text = "\n".join(nets)

        def raise_for_status(self):
            pass

    monkeypatch.setattr(F.session, "get", lambda *a, **k: Resp())
    assert [str(n) for n in F.load_cf_networks()] == nets


def test_collect_netlas_malformed_rows_do_not_drop_slice(tmp_path, monkeypatch):
    # 行形状异常（data=None、非 dict 行、ip 非字符串）只跳坏行计数，同片合法 IP 不丢、队列照常推进
    import json as _json
    monkeypatch.setattr(F, "NETLAS_STATE_FILE", str(tmp_path / "st.json"))
    monkeypatch.setattr(F, "NETLAS_API_KEY", "k")
    monkeypatch.setattr(F, "NETLAS_MAX_REQUESTS", 10)
    monkeypatch.setattr(F, "NETLAS_INTERVAL_DAYS", 0)
    (tmp_path / "st.json").write_text(_json.dumps(
        {"query": F.NETLAS_QUERY, "queue": ["1.0.0.0/8", "2.0.0.0/8"],
         "cycles_done": 0, "pending": None}))
    rows = {"1.0.0.0/8": [{"data": None}, "oops", {"data": {"ip": 123}},
                         {"data": {"ip": "64.1.2.3"}}, {"data": {"ip": "64.1.2.4"}}],
            "2.0.0.0/8": []}

    def fake(method, path, **kw):
        cidr = kw["json"]["q"].rsplit('ip:"', 1)[1].rstrip('"')
        return rows[cidr]

    monkeypatch.setattr(F, "_netlas", fake)
    ips, st, state = F.collect_netlas()
    assert ips == {"64.1.2.3", "64.1.2.4"}
    assert st["malformed_rows"] == 3 and st["downloads"] == 2 and "error" not in st
    assert state["queue"] == ["0.0.0.0/0"]  # 两片都走完，队空回填


def test_collect_netlas_saves_progress_after_each_slice(tmp_path, monkeypatch):
    # 进度窗口：第一片成功后立刻落盘，第二片失败停手后从磁盘读到的队列也只剩第二片，
    # 下轮不会重下第一片（此前要等反查/DoH 结束才保存）
    import json as _json
    p = tmp_path / "st.json"
    monkeypatch.setattr(F, "NETLAS_STATE_FILE", str(p))
    monkeypatch.setattr(F, "NETLAS_API_KEY", "k")
    monkeypatch.setattr(F, "NETLAS_MAX_REQUESTS", 10)
    monkeypatch.setattr(F, "NETLAS_INTERVAL_DAYS", 0)
    p.write_text(_json.dumps({"query": F.NETLAS_QUERY,
                              "queue": ["1.0.0.0/8", "2.0.0.0/8"],
                              "cycles_done": 0, "pending": None}))
    calls = []

    def fake(method, path, **kw):
        calls.append(1)
        if len(calls) == 1:
            return [{"data": {"ip": "64.1.2.3"}}]
        raise RuntimeError("boom")

    monkeypatch.setattr(F, "_netlas", fake)
    ips, st, state = F.collect_netlas()
    assert ips == {"64.1.2.3"} and "error" in st
    on_disk = _json.loads(p.read_text())
    assert on_disk["queue"] == ["2.0.0.0/8"]


def test_collect_netlas_interval_skips_recent_run(tmp_path, monkeypatch):
    # 间隔未到直接跳过且不动队列、不发请求；这轮不算报错
    import datetime as _dt
    import json as _json
    monkeypatch.setattr(F, "NETLAS_STATE_FILE", str(tmp_path / "st.json"))
    monkeypatch.setattr(F, "NETLAS_API_KEY", "k")
    monkeypatch.setattr(F, "NETLAS_MAX_REQUESTS", 1)
    monkeypatch.setattr(F, "NETLAS_INTERVAL_DAYS", 3)
    (tmp_path / "st.json").write_text(_json.dumps(
        {"query": F.NETLAS_QUERY, "queue": ["1.0.0.0/8"], "cycles_done": 0,
         "pending": None, "last_netlas_date": _dt.date.today().isoformat()}))

    def fake(*a, **k):
        raise AssertionError("间隔内不应发 Netlas 请求")

    monkeypatch.setattr(F, "_netlas", fake)
    ips, st, state = F.collect_netlas()
    assert ips == set() and st["skipped"] is True and st["reason"] == "interval"
    assert st["requests"] == 0 and state["queue"] == ["1.0.0.0/8"]


def test_rotate_window_and_seed_selection():
    items = list(range(10))
    assert F.rotate_window(items, 3, 0) == [0, 1, 2]
    assert F.rotate_window(items, 3, 1) == [3, 4, 5]
    assert F.rotate_window(items, 3, 3) == [9, 0, 1]  # 回绕
    assert F.rotate_window(items, 20, 5) == items
    assert F.rotate_window(items, 0, 5) == []
    seeds = F.select_seeds_by_24(
        ["1.0.0.1", "2.0.0.1", "3.0.0.1", "4.0.0.1", "1.0.0.2"], 2, 0)
    assert seeds == ["1.0.0.1", "2.0.0.1"]
    seeds2 = F.select_seeds_by_24(
        ["1.0.0.1", "2.0.0.1", "3.0.0.1", "4.0.0.1", "1.0.0.2"], 2, 1)
    assert seeds2 == ["3.0.0.1", "4.0.0.1"]  # 第二天整批轮换到后两个 /24


def test_env_float_finite_and_minimum(monkeypatch):
    monkeypatch.setenv("X_FLOAT_T", "-5")
    assert F._env_float("X_FLOAT_T", 2.5, minimum=0) == 0
    monkeypatch.setenv("X_FLOAT_T", "inf")
    assert F._env_float("X_FLOAT_T", 2.5) == 2.5
    monkeypatch.setenv("X_FLOAT_T", "nan")
    assert F._env_float("X_FLOAT_T", 2.5) == 2.5


def test_load_known_ips_github_dir(monkeypatch):
    # generator 本地源：目录清单 -> 逐个 .txt 快照抽 IP 并集
    def fake_get(url, timeout=None):
        class Resp:
            pass

        r = Resp()
        if "api.github.com" in url:
            r.raise_for_status = lambda: None
            r.json = lambda: [
                {"type": "file", "name": "2026-12-07.txt",
                 "download_url": "https://raw.example/fofa.txt"},
                {"type": "file", "name": "README.md",
                 "download_url": "https://raw.example/readme.md"},
                {"type": "dir", "name": "sub", "download_url": "https://raw.example/sub"},
            ]
            return r
        assert url == "https://raw.example/fofa.txt"
        r.text = "# comment\n1.1.1.1\n2.2.2.2\n"
        r.raise_for_status = lambda: None
        return r

    monkeypatch.setattr(F.session, "get", fake_get)
    url = "https://api.github.com/repos/x/y/contents/sources/relay/fofa"
    known, loaded, details = F.load_known_ips([url])
    assert known == {"1.1.1.1", "2.2.2.2"} and loaded == [url]
    assert details == [{"url": url, "ok": True, "ips": 2}]


def test_main_netlas_error_runs_and_healthy(tmp_path, monkeypatch):
    # 配 key 真试过却报错：连续计数，>=2 时 healthy=False（此前 402 十五轮仍全绿）
    _stub_main_env(monkeypatch, tmp_path)
    monkeypatch.setattr(F, "MAX_SEEDS", 0)
    import json as _json

    def fake_collect():
        return set(), {"requests": 1, "ips": 0, "error": "402 Client Error"}, F.load_netlas_state()

    monkeypatch.setattr(F, "collect_netlas", fake_collect)
    (tmp_path / "seeds.txt").write_text("1.2.3.4\n")
    assert F.main() == 0
    report = _json.loads((tmp_path / "output" / "report.json").read_text())
    assert report["stats"]["netlas_error_runs"] == 1
    (tmp_path / "seeds.txt").write_text("5.6.7.8\n")
    assert F.main() == 0
    report = _json.loads((tmp_path / "output" / "report.json").read_text())
    assert report["stats"]["netlas_error_runs"] == 2
    assert report["stats"]["healthy"] is False  # 本轮有新增也不是健康
    state = _json.loads((tmp_path / "output" / "netlas_state.json").read_text())
    assert state["netlas_error_runs"] == 2  # 工作流检查步读的就是这个计数


def test_main_cliff_alert_on_output_drop(tmp_path, monkeypatch):
    # 前几轮中位数 domains=100，本轮只出 1 个域名：断崖标红
    _stub_main_env(monkeypatch, tmp_path)
    monkeypatch.setattr(F, "MAX_SEEDS", 1)
    monkeypatch.setattr(F, "NETLAS_API_KEY", "")
    import json as _json
    (tmp_path / "seeds.txt").write_text("1.2.3.4\n")
    (tmp_path / "output").mkdir()
    (tmp_path / "output" / "netlas_state.json").write_text(_json.dumps({
        "query": F.NETLAS_QUERY, "queue": ["0.0.0.0/0"], "cycles_done": 0,
        "run_history": [{"domains": 100, "fission_ips": 50}] * 3}))
    monkeypatch.setattr(F, "reverse_lookup",
                        lambda ip: (ip, {"only.example.com"}, {"otx": 1, "ip138": 0}))
    monkeypatch.setattr(F, "doh_a", lambda d: (d, ["9.9.9.9"]))
    assert F.main() == 0
    report = _json.loads((tmp_path / "output" / "report.json").read_text())
    assert report["stats"]["cliff_domains"] is True
    assert report["stats"]["cliff"] is True
    assert report["stats"]["healthy"] is False


def test_main_meta_no_observation_distinguished(tmp_path, monkeypatch):
    # Instinct 高项：建档来源与末次观测分开。统一建档日的 unknown/seed 条目没有
    # 可信观测（单列 meta_no_observation、不进陈旧分母）；旧 backfilled 标记但
    # last_seen 晚于建档日的条目有真实再发现证据，按 last_seen 算陈旧；unknown
    # 条目真实再发现后 source（建档来源）不变、last_observed 写实，下一轮没发现
    # 也不能靠 source=unknown 翻回“无观测”（旧口径的翻转 bug）。
    _stub_main_env(monkeypatch, tmp_path)
    monkeypatch.setattr(F, "MAX_SEEDS", 0)
    import datetime as _dt
    import json as _json
    (tmp_path / "output").mkdir()
    today = _dt.date.today()
    archive_s = F.META_ARCHIVE_DATE  # 2026-12-05 统一建档日
    first_50 = (today - _dt.timedelta(days=50)).isoformat()
    last_40 = (today - _dt.timedelta(days=40)).isoformat()
    (tmp_path / "output" / "ips.txt").write_text("1.2.3.4\n9.9.9.9\n5.6.7.8\n2.2.2.2\n")
    (tmp_path / "output" / "ips-meta.json").write_text(_json.dumps({
        "1.2.3.4": {"first_seen": archive_s, "last_seen": archive_s, "source": "unknown"},
        "9.9.9.9": {"first_seen": archive_s, "last_seen": archive_s, "source": "unknown"},
        "5.6.7.8": {"first_seen": archive_s, "last_seen": archive_s, "source": "seed"},
        "2.2.2.2": {"first_seen": first_50, "last_seen": last_40, "source": "unknown",
                    "backfilled": True},
    }))

    def fake_collect():
        return {"9.9.9.9"}, {"requests": 1, "ips": 1}, F.load_netlas_state()

    monkeypatch.setattr(F, "collect_netlas", fake_collect)
    assert F.main() == 0
    meta = _json.loads((tmp_path / "output" / "ips-meta.json").read_text())
    report = _json.loads((tmp_path / "output" / "report.json").read_text())
    assert meta["1.2.3.4"]["last_observed"] is None  # 统一建档的 unknown：只有建档日
    assert meta["5.6.7.8"]["last_observed"] is None  # 统一建档的 seed 同理（Instinct 178 条）
    assert meta["9.9.9.9"]["last_observed"] == today.isoformat()  # 本轮真实再发现
    assert meta["9.9.9.9"]["source"] == "unknown"  # 建档来源不随再发现改写
    assert meta["9.9.9.9"]["first_seen"] == archive_s
    assert meta["2.2.2.2"]["last_observed"] == last_40  # 旧标记 + 再发现证据
    assert all("backfilled" not in e for e in meta.values())  # 旧字段迁移后删除
    assert report["stats"]["meta_no_observation"] == 2
    assert report["stats"]["meta_stale_30d"] == 1  # 只有 2.2.2.2（40 天前观测）算陈旧
    assert "meta_backfilled" not in report["stats"]

    # 第二轮不发现 9.9.9.9：已有真实观测不能回退，仍按本轮（再发现日）计、不单列
    monkeypatch.setattr(F, "collect_netlas",
                        lambda: (set(), {"requests": 0, "ips": 0}, F.load_netlas_state()))
    assert F.main() == 0
    meta = _json.loads((tmp_path / "output" / "ips-meta.json").read_text())
    report = _json.loads((tmp_path / "output" / "report.json").read_text())
    assert meta["9.9.9.9"]["last_observed"] == today.isoformat()
    assert report["stats"]["meta_no_observation"] == 2
    assert report["stats"]["meta_stale_30d"] == 1

def test_main_source_and_doh_stats(tmp_path, monkeypatch):
    # OTX 错误、ip138 计数、DoH 超限/失败计数都进 stats，不再只埋在 per_seed 里
    _stub_main_env(monkeypatch, tmp_path)
    monkeypatch.setattr(F, "MAX_SEEDS", 1)
    monkeypatch.setattr(F, "NETLAS_API_KEY", "")
    import json as _json
    (tmp_path / "seeds.txt").write_text("1.2.3.4\n")
    monkeypatch.setattr(F, "reverse_lookup",
                        lambda ip: (ip, {"a.example.com", "b.example.com"},
                                    {"otx": "err:ReadTimeout", "ip138": 2}))
    _reset_doh(monkeypatch)

    class Resp:
        def raise_for_status(self):
            pass

        def json(self):
            return {"Answer": [{"type": 1, "data": "9.9.9.9"}]}

    monkeypatch.setattr(F.session, "get", lambda *a, **k: Resp())
    assert F.main() == 0
    report = _json.loads((tmp_path / "output" / "report.json").read_text())
    src = report["stats"]["sources"]
    assert src["otx"]["err:ReadTimeout"] == 1 and src["otx"]["ok_seeds"] == 0
    assert src["ip138"] == {"ok_seeds": 1, "domains": 2}
    assert report["stats"]["doh"]["attempted"] == 2
    assert report["stats"]["doh"]["returned_ips"] == 2
    assert report["stats"]["fission_ips"] == 1


# ---------- 续修补测：Pickle 残留 6 变异（M8-M12、M14）与 OTX/Netlas 边界 ----------

def test_load_netlas_state_invalid_cycles_done_falls_back_zero(tmp_path, monkeypatch):
    # M9：cycles_done 非法时回落 0（变异成 999 时本测试变红）
    import json as _json
    p = tmp_path / "st.json"
    monkeypatch.setattr(F, "NETLAS_STATE_FILE", str(p))
    for bad in ("abc", {"x": 1}):
        p.write_text(_json.dumps({"query": F.NETLAS_QUERY, "queue": ["1.0.0.0/8"],
                                  "cycles_done": bad, "pending": None}))
        assert F.load_netlas_state()["cycles_done"] == 0


def test_save_netlas_state_none_is_noop(tmp_path, monkeypatch):
    # M10：save_netlas_state(None) 守卫——无状态时静默跳过、不建文件
    p = tmp_path / "st.json"
    monkeypatch.setattr(F, "NETLAS_STATE_FILE", str(p))
    F.save_netlas_state(None)
    assert not p.exists()


def test_rate_limiter_waits_gap_with_fake_clock(monkeypatch):
    # M14：wait 必须真的 sleep(gap)（删掉 sleep 时旧测试用 RateLimiter(0) 全绿）
    clock = [100.0]
    sleeps = []
    monkeypatch.setattr(F.time, "monotonic", lambda: clock[0])

    def fake_sleep(s):
        sleeps.append(s)
        clock[0] += s

    monkeypatch.setattr(F.time, "sleep", fake_sleep)
    lim = F.RateLimiter(10.0)
    lim.last = 100.0
    lim.wait()  # 距上次 0 秒，等满 10
    assert sleeps == [10.0] and lim.last == 110.0
    clock[0] += 4.0  # 过去 4 秒，只需再等 6
    lim.wait()
    assert sleeps == [10.0, 6.0] and lim.last == 120.0


def test_main_invalid_last_observed_counts_stale(tmp_path, monkeypatch):
    # M11：末次观测日期非法时按陈旧计（except 分支 stale=True），不静默放过
    _stub_main_env(monkeypatch, tmp_path)
    monkeypatch.setattr(F, "MAX_SEEDS", 0)
    import datetime as _dt
    import json as _json
    (tmp_path / "output").mkdir()
    old_s = (_dt.date.today() - _dt.timedelta(days=40)).isoformat()
    (tmp_path / "output" / "ips.txt").write_text("1.2.3.4\n")
    (tmp_path / "output" / "ips-meta.json").write_text(_json.dumps({
        "1.2.3.4": {"first_seen": old_s, "last_seen": old_s, "source": "seed",
                    "last_observed": "not-a-date"}}))
    assert F.main() == 0
    report = _json.loads((tmp_path / "output" / "report.json").read_text())
    assert report["stats"]["meta_stale_30d"] == 1
    assert report["stats"]["meta_no_observation"] == 0


def test_main_overlap_all_sources_failed_is_skipped(tmp_path, monkeypatch):
    # M12：对照源全部拉取失败走 skipped 分支并保留逐源明细，不报成零重叠/正常总数
    _stub_main_env(monkeypatch, tmp_path)
    monkeypatch.setattr(F, "MAX_SEEDS", 0)
    monkeypatch.setattr(F, "OVERLAP_KNOWN_URLS", ["https://example.com/known.txt"])
    (tmp_path / "seeds.txt").write_text("1.2.3.4\n")

    def boom(*a, **k):
        raise RuntimeError("down")

    monkeypatch.setattr(F.session, "get", boom)
    assert F.main() == 0
    import json as _json
    report = _json.loads((tmp_path / "output" / "report.json").read_text())
    overlap = report["stats"]["overlap"]
    assert overlap["skipped"] is True and overlap["sources"] == []
    assert overlap["source_details"] == [{"url": "https://example.com/known.txt",
                                           "ok": False, "ips": 0, "error": "RuntimeError"}]
    assert "total" not in overlap


def test_load_cf_networks_exception_falls_back(monkeypatch):
    # H-3 残留：拉取抛异常（不是截断）时回落内置清单
    def boom(*a, **k):
        raise RuntimeError("down")

    monkeypatch.setattr(F.session, "get", boom)
    assert F.load_cf_networks() == [ipaddress.ip_network(c) for c in F.CF_IPV4_FALLBACK]


def _fake_clock(monkeypatch, start=1000.0):
    clock = [start]
    sleeps = []
    monkeypatch.setattr(F.time, "monotonic", lambda: clock[0])

    def fake_sleep(s):
        sleeps.append(s)
        clock[0] += s

    monkeypatch.setattr(F.time, "sleep", fake_sleep)
    return clock, sleeps


def test_reverse_otx_missing_retry_after_uses_default_backoff(monkeypatch):
    # 缺 Retry-After 时默认退避 15*(attempt+1)：首轮 429 等 15 秒共享冷却后再试成功
    saved = dict(F._otx_state)
    try:
        F._reset_otx_state()
        monkeypatch.setattr(F, "OTX_BUDGET", 10000.0)
        monkeypatch.setitem(F._limits, "otx", F.RateLimiter(0))
        _clock, sleeps = _fake_clock(monkeypatch)
        calls = [0]

        class Resp429:
            status_code = 429
            headers = {}

            def raise_for_status(self):
                pass

        class Resp200:
            status_code = 200
            headers = {}

            def raise_for_status(self):
                pass

            def json(self):
                return {"passive_dns": [{"hostname": "a.example.com", "record_type": "A"}]}

        def fake_get(*a, **k):
            calls[0] += 1
            return Resp429() if calls[0] == 1 else Resp200()

        monkeypatch.setattr(F.session, "get", fake_get)
        assert F.reverse_otx("1.2.3.4") == {"a.example.com"}
        assert calls[0] == 2
        assert sleeps and sleeps[0] == 15.0  # 默认退避；改成 0 时这里为红
    finally:
        F._otx_state.update(saved)


def test_reverse_otx_cooldown_exceeds_budget_stops(monkeypatch):
    # Retry-After 远超剩余预算：停用 OTX 本轮，不傻等也不提前重试
    saved = dict(F._otx_state)
    try:
        F._reset_otx_state()
        monkeypatch.setattr(F, "OTX_BUDGET", 100.0)
        monkeypatch.setitem(F._limits, "otx", F.RateLimiter(0))
        _fake_clock(monkeypatch)
        calls = [0]

        class Resp429:
            status_code = 429
            headers = {"Retry-After": "9999"}

            def raise_for_status(self):
                pass

        def fake_get(*a, **k):
            calls[0] += 1
            return Resp429()

        monkeypatch.setattr(F.session, "get", fake_get)
        with pytest.raises(F.OtxStopped):
            F.reverse_otx("1.2.3.4")
        assert calls[0] == 1
        assert "超过剩余预算" in (F._otx_state["stopped"] or "")
    finally:
        F._otx_state.update(saved)


def test_reverse_otx_already_stopped_and_budget_exhausted(monkeypatch):
    saved = dict(F._otx_state)
    try:
        def no_call(*a, **k):
            raise AssertionError("已停用/预算用尽时不应发请求")

        monkeypatch.setattr(F.session, "get", no_call)
        F._reset_otx_state()
        F._otx_state["stopped"] = "已停用：旧原因"
        with pytest.raises(F.OtxStopped):
            F.reverse_otx("1.2.3.4")
        # 预算已用尽（截止已过）：同样停用，不发请求
        clock, _sleeps = _fake_clock(monkeypatch)
        F._reset_otx_state()
        F._otx_state["deadline"] = clock[0] - 1.0
        monkeypatch.setattr(F, "OTX_BUDGET", 100.0)
        with pytest.raises(F.OtxStopped):
            F.reverse_otx("1.2.3.4")
        assert "超过预算" in (F._otx_state["stopped"] or "")
    finally:
        F._otx_state.update(saved)


def _netlas_month_now():
    import datetime as _dt
    t = _dt.date.today()
    return f"{t.year:04d}-{t.month:02d}"


def test_collect_netlas_monthly_cap_skips(tmp_path, monkeypatch):
    # Polsia 中项：自然月用量达到硬上限后整轮跳过、不发请求、不算报错
    import json as _json
    monkeypatch.setattr(F, "NETLAS_STATE_FILE", str(tmp_path / "st.json"))
    monkeypatch.setattr(F, "NETLAS_API_KEY", "k")
    monkeypatch.setattr(F, "NETLAS_MAX_REQUESTS", 5)
    monkeypatch.setattr(F, "NETLAS_MONTHLY_MAX_REQUESTS", 2)
    monkeypatch.setattr(F, "NETLAS_INTERVAL_DAYS", 0)
    (tmp_path / "st.json").write_text(_json.dumps(
        {"query": F.NETLAS_QUERY, "queue": ["1.0.0.0/8"], "cycles_done": 0, "pending": None,
         "netlas_usage_month": _netlas_month_now(), "netlas_usage_requests": 2}))

    def fake(*a, **k):
        raise AssertionError("月度上限内不应发 Netlas 请求")

    monkeypatch.setattr(F, "_netlas", fake)
    ips, st, state = F.collect_netlas()
    assert ips == set() and st["skipped"] is True and st["reason"] == "monthly_cap"
    assert st["requests"] == 0 and st["monthly_requests"] == 2
    assert st["monthly_max_requests"] == 2 and state["queue"] == ["1.0.0.0/8"]


def test_collect_netlas_monthly_cap_stops_mid_run(tmp_path, monkeypatch):
    # 本轮从月用量 0 起、最多再打 2 次就停（不是只在轮首查一次）
    import json as _json
    p = tmp_path / "st.json"
    monkeypatch.setattr(F, "NETLAS_STATE_FILE", str(p))
    monkeypatch.setattr(F, "NETLAS_API_KEY", "k")
    monkeypatch.setattr(F, "NETLAS_MAX_REQUESTS", 10)
    monkeypatch.setattr(F, "NETLAS_MONTHLY_MAX_REQUESTS", 2)
    monkeypatch.setattr(F, "NETLAS_INTERVAL_DAYS", 0)
    p.write_text(_json.dumps({"query": F.NETLAS_QUERY,
                              "queue": ["1.0.0.0/8", "2.0.0.0/8", "3.0.0.0/8"],
                              "cycles_done": 0, "pending": None}))
    monkeypatch.setattr(F, "_netlas", lambda *a, **k: [])
    ips, st, state = F.collect_netlas()
    assert st["downloads"] == 2 and st["monthly_requests"] == 2 and st["monthly_capped"] is True
    assert state["queue"] == ["3.0.0.0/8"]
    assert _json.loads(p.read_text())["netlas_usage_requests"] == 2


def test_collect_netlas_usage_saved_before_failed_call(tmp_path, monkeypatch):
    # 状态先行（本地落盘）：请求失败也已计数，次轮磁盘状态看得到这次尝试与日期
    import datetime as _dt
    import json as _json
    p = tmp_path / "st.json"
    monkeypatch.setattr(F, "NETLAS_STATE_FILE", str(p))
    monkeypatch.setattr(F, "NETLAS_API_KEY", "k")
    monkeypatch.setattr(F, "NETLAS_MAX_REQUESTS", 10)
    monkeypatch.setattr(F, "NETLAS_MONTHLY_MAX_REQUESTS", 12)
    monkeypatch.setattr(F, "NETLAS_INTERVAL_DAYS", 0)

    def fake(*a, **k):
        raise RuntimeError("boom")

    monkeypatch.setattr(F, "_netlas", fake)
    ips, st, state = F.collect_netlas()
    assert "error" in st and st["requests"] == 1
    on_disk = _json.loads(p.read_text())
    assert on_disk["netlas_usage_requests"] == 1
    assert on_disk["last_netlas_date"] == _dt.date.today().isoformat()
    assert on_disk["queue"] == ["0.0.0.0/0"]  # 失败切片仍在队首等下轮，但次数已计


def test_collect_netlas_usage_rolls_over_new_month(tmp_path, monkeypatch):
    # 跨自然月后计数归零，旧月 999 不挡新月
    import json as _json
    monkeypatch.setattr(F, "NETLAS_STATE_FILE", str(tmp_path / "st.json"))
    monkeypatch.setattr(F, "NETLAS_API_KEY", "k")
    monkeypatch.setattr(F, "NETLAS_MAX_REQUESTS", 10)
    monkeypatch.setattr(F, "NETLAS_MONTHLY_MAX_REQUESTS", 12)
    monkeypatch.setattr(F, "NETLAS_INTERVAL_DAYS", 0)
    (tmp_path / "st.json").write_text(_json.dumps(
        {"query": F.NETLAS_QUERY, "queue": ["1.0.0.0/8"], "cycles_done": 0, "pending": None,
         "netlas_usage_month": "2000-01", "netlas_usage_requests": 999}))
    monkeypatch.setattr(F, "_netlas", lambda *a, **k: [])
    ips, st, state = F.collect_netlas()
    assert st["downloads"] == 1 and st["monthly_requests"] == 1
    assert state["netlas_usage_month"] == _netlas_month_now()
    assert state["netlas_usage_requests"] == 1


def test_load_netlas_state_query_change_preserves_monthly_usage(tmp_path, monkeypatch):
    # 换 query 只重置切片，不把月度用量/尝试日期一起丢掉（防绕过硬上限）
    import datetime as _dt
    import json as _json
    p = tmp_path / "st.json"
    monkeypatch.setattr(F, "NETLAS_STATE_FILE", str(p))
    yesterday = (_dt.date.today() - _dt.timedelta(days=1)).isoformat()
    p.write_text(_json.dumps(
        {"query": "old-query", "queue": ["1.0.0.0/8"], "cycles_done": 3, "pending": None,
         "netlas_usage_month": _netlas_month_now(), "netlas_usage_requests": 5,
         "last_netlas_date": yesterday}))
    st = F.load_netlas_state()
    assert st["queue"] == ["0.0.0.0/0"] and st["cycles_done"] == 0  # 切片进度重置
    assert st["netlas_usage_requests"] == 5 and st["last_netlas_date"] == yesterday  # 用量保留


def test_collect_netlas_precommit_failure_blocks_call(tmp_path, monkeypatch):
    # 状态先行落仓失败：停手不调 Netlas（fail-closed），本轮记 error 供告警
    import json as _json
    p = tmp_path / "st.json"
    monkeypatch.setattr(F, "NETLAS_STATE_FILE", str(p))
    monkeypatch.setattr(F, "NETLAS_API_KEY", "k")
    monkeypatch.setattr(F, "NETLAS_MAX_REQUESTS", 5)
    monkeypatch.setattr(F, "NETLAS_MONTHLY_MAX_REQUESTS", 12)
    monkeypatch.setattr(F, "NETLAS_INTERVAL_DAYS", 0)
    monkeypatch.setattr(F, "_netlas_precommit_state", lambda: False)

    def fake(*a, **k):
        raise AssertionError("先行落仓失败时不应发 Netlas 请求")

    monkeypatch.setattr(F, "_netlas", fake)
    ips, st, state = F.collect_netlas()
    assert "先行落仓" in st["error"] and st["requests"] == 0
    assert _json.loads(p.read_text())["netlas_usage_requests"] == 1  # 已预留计数


def test_netlas_precommit_state_pushes_and_fails_closed(monkeypatch):
    # 先行落仓 helper：add -> 有差异才 commit -> push 到当前分支；push 失败返回 False；
    # 未开启（本地默认）时直接放行且不碰 git
    monkeypatch.setenv("NETLAS_STATE_PRECOMMIT", "1")
    monkeypatch.setenv("GITHUB_REF_NAME", "main")
    commands = []

    class R:
        def __init__(self, rc, stdout="", stderr=""):
            self.returncode = rc
            self.stdout = stdout
            self.stderr = stderr

    def fake_ok(args, capture_output=True, text=True, timeout=None, env=None):
        commands.append(list(args))
        if args[1:3] == ["diff", "--cached"]:
            return R(1)  # 有暂存差异
        return R(0)

    monkeypatch.setattr(F.subprocess, "run", fake_ok)
    assert F._netlas_precommit_state() is True
    assert any("commit" in c for c in commands)
    assert any("push" in c and "HEAD:refs/heads/main" in c for c in commands)

    def fake_push_fail(args, capture_output=True, text=True, timeout=None, env=None):
        if "push" in args:
            return R(1, stderr="rejected")
        if args[1:3] == ["diff", "--cached"]:
            return R(1)
        return R(0)

    monkeypatch.setattr(F.subprocess, "run", fake_push_fail)
    assert F._netlas_precommit_state() is False

    monkeypatch.delenv("NETLAS_STATE_PRECOMMIT", raising=False)

    def no_git(*a, **k):
        raise AssertionError("未开启先行落仓时不应调 git")

    monkeypatch.setattr(F.subprocess, "run", no_git)
    assert F._netlas_precommit_state() is True


def test_collect_netlas_no_key_or_zero_max_skips(tmp_path, monkeypatch):
    monkeypatch.setattr(F, "NETLAS_STATE_FILE", str(tmp_path / "st.json"))
    monkeypatch.setattr(F, "NETLAS_API_KEY", "")
    monkeypatch.setattr(F, "NETLAS_MONTHLY_MAX_REQUESTS", 12)
    ips, st, state = F.collect_netlas()
    assert ips == set() and st == {"skipped": True} and state is None
    monkeypatch.setattr(F, "NETLAS_API_KEY", "k")
    monkeypatch.setattr(F, "NETLAS_MAX_REQUESTS", 0)
    ips, st, state = F.collect_netlas()
    assert ips == set() and st == {"skipped": True} and state is None


def test_collect_netlas_non_list_response_is_error_and_keeps_slice(tmp_path, monkeypatch):
    # 返回非列表走失败分支：切片留队首，错误进 stats（不静默当空片消费掉）
    monkeypatch.setattr(F, "NETLAS_STATE_FILE", str(tmp_path / "st.json"))
    monkeypatch.setattr(F, "NETLAS_API_KEY", "k")
    monkeypatch.setattr(F, "NETLAS_MAX_REQUESTS", 10)
    monkeypatch.setattr(F, "NETLAS_MONTHLY_MAX_REQUESTS", 12)
    monkeypatch.setattr(F, "NETLAS_INTERVAL_DAYS", 0)
    monkeypatch.setattr(F, "_netlas", lambda *a, **k: {"not": "a list"})
    ips, st, state = F.collect_netlas()
    assert ips == set() and "不是列表" in st["error"] and st["requests"] == 1
    assert state["queue"] == ["0.0.0.0/0"]
