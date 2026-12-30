from unittest import TestCase
from pathlib import Path
from nc.ifnet_history import parse_ifnet, advance, pending, acknowledge

PORT="Ten-GigabitEthernet1/0/2"
def event(ms, kind, direction, port=PORT, second=44):
    subject="Physical state" if kind=="PHY" else "Line protocol state"
    return f"%Oct 22 13:12:{second:02}:{ms:03} 2026 BB-3 IFNET/3/{kind}_UPDOWN: {subject} on the interface {port} changed to {direction.lower()}."
def stream(*lines):
    return "\n".join(lines)

class IfnetHistoryTests(TestCase):
    def test_real_fixture_first_baseline_and_two_down_logs(self):
        raw=(Path(__file__).parent/"fixtures/comware_logbuffer_reverse.txt").read_text()
        events=parse_ifnet(raw)["events"]
        self.assertEqual(len(events),2)
        self.assertEqual({r["kind"] for r in events},{"PHY","LINK"})
        self.assertEqual({r["port"] for r in events},{"ten-gigabitethernet1/0/2"})
        first=advance(None,raw,observed=1,interface_states={PORT:"UP"})
        self.assertEqual(pending(first),[])
        baseline=advance(None,"",observed=1,interface_states={PORT:"UP"})
        fresh=advance(baseline,raw,observed=2,interface_states={})
        row=pending(fresh)[0]
        self.assertEqual((row["phy"],row["link"],row["down"],row["state"]),(1,1,1,"DOWN"))
        again=advance(fresh,raw,observed=3,interface_states={})
        self.assertEqual(pending(again)[0]["count"],2)

    def test_new_port_observed_up_after_first_collection_then_down(self):
        state=advance(None,"",observed=1,interface_states={})
        up=advance(state,"",observed=2,interface_states={PORT:"UP"})
        self.assertEqual(pending(up),[])
        self.assertNotIn("ten-gigabitethernet1/0/2",state["ports"])
        down=advance(up,event(100,"PHY","DOWN"),observed=3,interface_states={PORT:"DOWN"})
        row=pending(down)[0]
        self.assertEqual((row["phy"],row["link"],row["down"],row["state"]),(1,0,1,"DOWN"))
        repeat=advance(down,event(100,"PHY","DOWN"),observed=4,interface_states={PORT:"DOWN"})
        self.assertEqual((pending(repeat)[0]["count"],pending(repeat)[0]["down"]),(1,1))

    def test_new_port_simultaneous_snapshot_cannot_invent_prior_up(self):
        state=advance(None,"",observed=1,interface_states={})
        same_round=advance(state,event(100,"PHY","DOWN"),observed=2,interface_states={PORT:"UP"})
        self.assertEqual(pending(same_round)[0]["down"],0)
        # A later poll may not overwrite the event-derived seed or turn an
        # already-seen historical DOWN into a new disconnection.
        later=advance(same_round,event(100,"PHY","DOWN"),observed=3,interface_states={PORT:"UP"})
        self.assertEqual(pending(later)[0]["down"],0)

    def test_four_transitions_reverse_and_same_second_no_time_bucket_merge(self):
        state=advance(None,"",observed=1,interface_states={PORT:"UP"})
        lines=[]
        for i,direction in enumerate(("DOWN","UP","DOWN","UP"),1):
            lines.extend([event(i*100,"PHY",direction),event(i*100+9,"LINK",direction)])
            state=advance(state,stream(*reversed(lines)),observed=1+i,interface_states={})
            row=pending(state)[0]
            self.assertEqual((row["phy"],row["link"],row["down"],row["state"]),(i,i,(i+1)//2,direction))
        self.assertEqual(len(row["events"]),8)

    def test_split_round_duplicate_and_exact_ack_preserves_later_new_events(self):
        state=advance(None,"",observed=1,interface_states={PORT:"UP"})
        d1=event(100,"PHY","DOWN");d2=event(109,"LINK","DOWN")
        state=advance(state,d1,observed=2,interface_states={})
        review=pending(state)[0]
        self.assertEqual(review["down"],1)
        state=advance(state,stream(d2,d1),observed=3,interface_states={})
        self.assertEqual(pending(state)[0]["down"],1)
        state=acknowledge(state,review["target"],review["event_ids"])
        row=pending(state)[0]
        self.assertEqual((row["phy"],row["link"],row["down"],row["state"]),(0,1,0,"DOWN"))
        self.assertEqual(len(state["ports"][review["target"]]["events"]),2)
        u=event(200,"PHY","UP");u2=event(209,"LINK","UP");d3=event(300,"PHY","DOWN")
        state=advance(state,stream(d3,u2,u,d2,d1),observed=4,interface_states={})
        self.assertEqual(pending(state)[0]["down"],1)

    def test_unknown_timestamp_conflict_and_gap_dont_invent_count(self):
        state=advance(None,"",observed=1,interface_states={PORT:"UP"})
        bad=f"%IFNET/3/PHY_UPDOWN: Physical state on the interface {PORT} changed to down."
        state=advance(state,bad,observed=2,interface_states={})
        row=pending(state)[0]
        self.assertEqual(row["down"],0);self.assertEqual(row["state"],"확인 불가")
        conflict=stream(event(100,"PHY","DOWN"),event(100,"LINK","UP"))
        state=advance(state,conflict,observed=3,interface_states={})
        row=pending(state)[0]
        self.assertEqual(row["down"],0)
        self.assertIn(row["state"],("상태 상이","확인 불가"))

    def test_ignores_echo_other_ifnet_and_normalizes_abbreviations(self):
        raw=stream("<BB-3>show logbuffer reverse | inc IFNET",
            "%Oct 22 13:12:44:001 2026 BB-3 IFNET/3/OTHER: not a transition",
            event(100,"PHY","DOWN","XGE1/0/2"),event(100,"PHY","DOWN","Ten-GigabitEthernet1/0/2"))
        rows=parse_ifnet(raw)["events"]
        self.assertEqual(len(rows),1);self.assertEqual(rows[0]["port"],"ten-gigabitethernet1/0/2")

    def test_empty_result_and_failed_observation_preserve_baseline(self):
        state=advance(None,"",observed=1,interface_states={PORT:"UP"})
        next_state=advance(state,event(100,"PHY","DOWN"),observed=2,interface_states={})
        self.assertEqual(pending(next_state)[0]["down"],1)
        self.assertEqual(next_state["last_success"],2)
        # Empty after nonempty collection is a potential reset/rotation, not recovery.
        empty=advance(next_state,"",observed=4,interface_states={PORT:"UP"})
        self.assertEqual(pending(empty)[0]["state"],"확인 불가")
        self.assertEqual(pending(empty)[0]["count"],1)
        self.assertEqual(pending(empty)[0]["down"],1)

    def test_compiled_command_only_on_verified_comware_version(self):
        from nc.collector import collect_device
        from nc.commands import commands_for,IFNET_COMMAND,IFNET_SPEC
        from nc.credentials import Credential
        for platform,version,want in (("comware","HPE Comware Software, Version 7.1.070",True),
                                      ("comware","ArubaOS-Switch KB.16",False),("aos-s","HPE Comware Software, Version 7.1.070",False)):
            class Driver:
                def __init__(self):self.sent=[]
                def open(self,*args):return self
                def run_batch(self,commands,timeout):
                    self.sent.extend(commands)
                    return {c:version if "version" in c else "synthetic" for c in commands}
                def run(self,command,timeout):
                    self.sent.append(command);return "" if command==IFNET_COMMAND else version
                def close(self):pass
            driver=Driver()
            dev={"id":"fixture","name":"Fixture","role":"BB","platform":platform,"host":"192.0.2.1","protocol":"ssh","port":22}
            specs=commands_for("BB",platform=platform)
            # Keep the actual version and compiled IFNET specs, exercising
            # the command dispatch gate without any transport to a device.
            specs=[s for s in specs if s.id in ("version","ifnet")]
            dc=collect_device(driver,dev,specs,Credential("fixture","secret"),
                              {"retries":0,"command_timeout":5,"connect_timeout":5})
            self.assertEqual(IFNET_COMMAND in driver.sent,want)
            if want:self.assertTrue(dc.results[IFNET_SPEC.id].ok)
            else:self.assertNotIn("ifnet",dc.results)

    def test_eval_ifnet_excluded_does_not_advance_and_failure_preserves_pending(self):
        from nc.collector import CmdResult,DeviceCollection
        from nc.commands import IFNET_COMMAND
        from nc.evaluate import eval_ifnet
        base={"ifnet":advance(None,"",observed=1,interface_states={PORT:"UP"})}
        dc=DeviceCollection("fixture",True,results={"ifnet":CmdResult("ifnet","IFNET 변동",IFNET_COMMAND,
            event(100,"PHY","DOWN"),True)})
        nb=dict(base);checks=[];metrics={}
        eval_ifnet(dc,base,nb,checks,metrics,2)
        self.assertEqual(checks[0]["items"][0]["down"],1)
        self.assertEqual(nb["ifnet"]["last_success"],2)
        dc.results["ifnet"].ok=False;dc.results["ifnet"].error="권한 거부"
        old=dict(nb);checks=[];metrics={}
        eval_ifnet(dc,old,nb,checks,metrics,3)
        self.assertEqual(nb,old);self.assertEqual(checks[0]["items"][0]["down"],1)
        dc.results.clear();checks=[];eval_ifnet(dc,old,nb,checks,{},4)
        self.assertEqual(checks,[]);self.assertEqual(nb,old)

    def test_durable_identity_bound_history_survives_ordinary_reset(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path
        from nc.store import Store
        from nc.config import ConfigStore
        with TemporaryDirectory() as temp:
            path=Path(temp)
            cfg=ConfigStore(path/"config.json")
            cfg.save({"devices":[dict(id="fixture",host="192.0.2.1",role="BB",platform="comware")]})
            device=cfg.get()["devices"][0]
            registration=cfg.account_target_revision(device)
            from nc.secure import Cipher
            cipher=Cipher(b"1"*32,False)
            store=Store(path/"obs.db",cipher)
            self.assertIsNone(store.ifnet_state(device,registration))
            initial=advance(None,"",observed=1,interface_states={PORT:"UP"})
            later=advance(initial,event(100,"PHY","DOWN"),observed=2,interface_states={})
            with store.atomic():
                store.save_ifnet_state(device,registration,later)
            store.reset_baseline(None)
            self.assertIsInstance(store._db.execute("SELECT data FROM ifnet_history").fetchone()[0],bytes)
            store._db.close()
            store=Store(path/"obs.db",cipher)
            try:
                self.assertEqual(store.ifnet_state(device,registration),later)
                self.assertIsNone(store.ifnet_state(device,"a"*32))
                other=dict(device,host="192.0.2.2")
                self.assertIsNone(store.ifnet_state(other,registration))
                row=pending(later)[0]
                with store.atomic():
                    store.save_ifnet_state(device,registration,acknowledge(later,row["target"],row["event_ids"]))
                self.assertFalse(pending(store.ifnet_state(device,registration)))
            finally:
                store._db.close()

    def test_actual_app_ifnet_review_requires_exact_view_and_preserves_later_events(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path
        from nc.store import Store
        from nc.config import ConfigStore
        from nc.credentials import CredentialStore
        from nc.engine import Engine
        from nc.server import App
        # TestCase cleanups are LIFO: close SQLite before removing the
        # disposable directory (Windows does not unlink an open database).
        root=Path(self.enterContext(TemporaryDirectory()))
        cfg=ConfigStore(root/"config.json")
        cfg.save({"devices":[dict(id="fixture",host="192.0.2.1",role="BB",platform="comware")]})
        device=cfg.get()["devices"][0];reg=cfg.account_target_revision(device)
        store=Store(root/"obs.db")
        self.addCleanup(store._db.close)
        class NoWire:
            def open(self,*args):raise AssertionError("ack must not use a device")
        engine=Engine(cfg,store,CredentialStore(persistent=False),NoWire())
        app=App(engine,root)
        store.save_baselines({"fixture":{"crc_ack":{"port":34}}})
        old=advance(None,"",observed=1,interface_states={PORT:"UP"})
        one=advance(old,event(100,"PHY","DOWN"),observed=2,interface_states={})
        with store.atomic():store.save_ifnet_state(device,reg,one)
        row=app.state()["ifnet_pending"][0]
        self.assertEqual(row["down"],1)
        self.assertNotIn("events",row)
        from unittest.mock import patch
        unreadable = {"devices":{"fixture":{"checks":[{"key":"ifnet"}], "admin_coverage":{"ifnet":"unparsed"},
                                            "metrics":{"ifnet":{"failed":False}}}}}
        with patch.object(store,"get_run",return_value=unreadable):
            self.assertEqual(app.state()["ifnet_pending"][0]["result_status"],"unavailable")
        status,detail=app.handle_get("/api/ifnet/detail",{"device":"fixture","target":row["target"]})
        self.assertEqual(status,200)
        self.assertEqual(detail["events"][0]["direction"],"DOWN")
        two=advance(one,stream(event(109,"LINK","DOWN"),event(100,"PHY","DOWN")),observed=3,interface_states={})
        with store.atomic():store.save_ifnet_state(device,reg,two)
        body={k:detail[k] for k in ("device","target","event_ids","receipt")}
        self.assertEqual(app.handle_post("/api/ifnet/ack",{**body,"receipt":"bad"})[0],409)
        self.assertEqual(app.handle_post("/api/ifnet/ack",body)[0],200)
        self.assertEqual(app.handle_post("/api/ifnet/ack",body)[0],409)
        after=app.state()["ifnet_pending"][0]
        self.assertEqual((after["phy"],after["link"],after["down"]),(0,1,0))
        self.assertEqual(store.baselines()["fixture"]["crc_ack"],{"port":34})

    def test_actual_browser_ifnet_row_detail_confirm_no_ssh(self):
        from tests.product_browser import BROWSER_SELECTED,launch_options
        if not BROWSER_SELECTED:self.skipTest("select actual browser")
        from tempfile import TemporaryDirectory
        from pathlib import Path
        from threading import Thread
        from playwright.sync_api import sync_playwright,expect
        from nc.store import Store
        from nc.config import ConfigStore
        from nc.credentials import CredentialStore
        from nc.engine import Engine
        from nc.server import App,serve
        with TemporaryDirectory() as temp:
            root=Path(temp);cfg=ConfigStore(root/"config.json")
            cfg.save({"devices":[dict(id="fixture",name="Synthetic BB",host="192.0.2.1",role="BB",platform="comware")]})
            device=cfg.get()["devices"][0];reg=cfg.account_target_revision(device)
            store=Store(root/"obs.db")
            class NoWire:
                def open(self,*args):raise AssertionError("No transport")
            engine=Engine(cfg,store,CredentialStore(persistent=False),NoWire())
            state=advance(None,"",observed=1,interface_states={PORT:"UP"})
            state=advance(state,stream(event(100,"PHY","DOWN"),event(109,"LINK","DOWN")),observed=2,interface_states={})
            with store.atomic():store.save_ifnet_state(device,reg,state)
            app=App(engine,Path(__file__).resolve().parents[1]/"web")
            server=serve(app,"127.0.0.1",0);Thread(target=server.serve_forever,daemon=True).start()
            try:
                with sync_playwright() as pw,pw.chromium.launch(**launch_options()) as browser:
                    page=browser.new_page()
                    page.goto(f"http://127.0.0.1:{server.server_port}")
                    page.get_by_role("tab",name="포트·RADIUS").click()
                    summary=page.locator("#adminSummary")
                    expect(summary).to_have_text("확인할 항목 1건 · 카운터 0 · IFNET 1")
                    table=page.locator("#admin-ifnet")
                    expect(table.locator("tbody tr")).to_have_count(1)
                    expect(table).to_contain_text("실제 DOWN")
                    expect(table.locator("tbody tr")).to_contain_text("1회")
                    table.get_by_role("button",name="IFNET 기록 확인").click()
                    detail=page.get_by_role("dialog")
                    expect(detail).to_contain_text("PHY")
                    expect(detail).to_contain_text("LINK")
                    expect(detail).to_contain_text("Physical state")
                    expect(detail).to_contain_text("장비 로그는 지우지 않고 CRC 기준도 유지합니다")
                    detail.get_by_role("button",name="닫기").click()
                    expect(table.locator("tbody tr")).to_have_count(1)
                    table.get_by_role("button",name="IFNET 기록 확인").click()
                    with page.expect_response(lambda r:r.url.endswith("/api/ifnet/ack")) as response:
                        detail.get_by_role("button",name="확인 완료로 표시",exact=True).click()
                    self.assertEqual(response.value.status,200)
                    expect(table).to_have_count(0)
                    expect(summary).to_have_text("확인할 항목 0건 · 카운터 0 · IFNET 0")
                self.assertFalse(pending(store.ifnet_state(device,reg)))
            finally:
                server.shutdown();server.server_close();store._db.close()
