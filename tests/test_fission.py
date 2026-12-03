import ipaddress
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import Fission as F  # noqa: E402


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
    # 每 /24 一条，自举补齐；1.2.3.x 那条按当天日期轮换，具体是哪条不固定
    assert len(set(seen)) == 2 and set(seen) & {"1.2.3.4", "1.2.3.9"} and "5.6.7.8" in seen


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
    known, loaded = F.load_known_ips(["https://example.com/a.txt"])
    assert known == {"1.1.1.1", "2.2.2.2"} and loaded == ["https://example.com/a.txt"]
    monkeypatch.setattr(F.session, "get", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("down")))
    known, loaded = F.load_known_ips(["https://example.com/a.txt"])
    assert known == set() and loaded == []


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
    report = json.loads((tmp_path / "output" / "report.json").read_text())
    assert report["stats"]["meta_stale_30d"] == 1


def test_overlap_urls_env(monkeypatch):
    # CodeRabbit Minor：未设置用默认源；空串或 none 跳过——Actions 里没填的变量就是空串，
    # 不能让它误关默认对照
    monkeypatch.delenv("OVERLAP_KNOWN_URLS", raising=False)
    assert F._overlap_urls() == F.DEFAULT_OVERLAP_URLS
    monkeypatch.setenv("OVERLAP_KNOWN_URLS", "")
    assert F._overlap_urls() == []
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

