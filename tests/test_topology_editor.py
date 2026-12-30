from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from copy import deepcopy
from nc.config import ConfigError, ConfigStore

def cfg(tmp_path):
    store=ConfigStore(tmp_path/"config.json")
    value=store.get()
    value["devices"]=[dict(id="test-a",name="A",role="BB",host="192.0.2.10"),
                      dict(id="test-b",name="B",role="BB",host="192.0.2.11")]
    return store,store.save(value)

class TopologyEditor(unittest.TestCase):
    def test_owned_display_edits_restart_and_delete(self):
        tmp_path=Path(self.enterContext(TemporaryDirectory()))
        store, old=cfg(tmp_path)
        before=old["topology"]
        draft=deepcopy(before)
        draft["groups"][0]["name"]=" 연구망 "
        draft["positions"]={"seocho":{"test-a":[.2,.3],"test-b":[.5,.1]}}
        draft["groups"][1]["hidden"]=True
        saved=store.save_topology(draft,before)
        assert saved["devices"]==old["devices"]
        assert saved["topology"]["groups"][0]["name"]=="연구망"
        store=ConfigStore(store.path)
        assert store.get()["topology"]==saved["topology"]
        revised=store.get()["topology"]
        revised["groups"].pop(0)
        result=store.save_topology(revised,saved["topology"])
        assert result["topology"]["membership"]=={"test-a":None,"test-b":None}
        assert result["topology"]["positions"]=={}
        try: store.save_topology(draft,before)
        except ConfigError: pass
        else: raise AssertionError("stale save accepted")
        assert store.delete_devices([old["devices"][0]],[])["topology"]["membership"]=={"test-b":None}

    def test_validation_last_area_and_names(self):
        tmp_path=Path(self.enterContext(TemporaryDirectory()))
        store,old=cfg(tmp_path)
        before=old["topology"];draft=deepcopy(before)
        for a in draft["areas"]: a["hidden"]=True
        try: store.save_topology(draft,before)
        except ConfigError: pass
        else: raise AssertionError("hidden last area")
        draft=deepcopy(before)
        draft["groups"][1]["name"]="백본"
        try: store.save_topology(draft,before)
        except ConfigError: pass
        else: raise AssertionError("duplicate name allowed")

from tests.product_browser import BROWSER_SELECTED, launch_options
@unittest.skipUnless(BROWSER_SELECTED,"Chrome or Edge selected")
class TopologyBrowser(unittest.TestCase):
    def test_settings_and_relative_layout_are_saved_through_real_app(self):
        from threading import Thread
        from nc.server import App, serve
        from tests.test_device_account_commit import AccountCommit
        from playwright.sync_api import expect,sync_playwright
        case=AccountCommit();self.addCleanup(case.doCleanups);case.setUp()
        original=case.engine.cfg.get()["devices"]
        server=serve(App(case.engine,Path(__file__).resolve().parents[1]/"web"),"127.0.0.1",0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever,daemon=True).start();self.addCleanup(server.shutdown)
        with sync_playwright() as pw, pw.chromium.launch(**launch_options()) as browser:
            page=browser.new_page()
            page.goto(f"http://127.0.0.1:{server.server_port}")
            topo=page.locator("#topo")
            manage=topo.get_by_role("button",name="구성도 관리")
            expect(manage).to_have_attribute("aria-expanded","false")
            expect(topo.get_by_role("button",name="배치 편집")).to_be_hidden()
            device=topo.locator("[data-device=reject]")
            expect(device.locator(".net-top-status")).to_have_text("확인 불가")
            expect(device).to_have_attribute("data-level","unknown")
            viewport=topo.locator(".net-top-viewport")
            expect(viewport).to_be_visible()
            self.assertLess(viewport.bounding_box()["height"],topo.locator(".net-top-canvas").bounding_box()["height"]/2)
            self.assertTrue(device.evaluate("node=>node.getBoundingClientRect().bottom<=node.closest('.net-top-viewport').getBoundingClientRect().bottom"))
            manage.press("Enter")
            expect(manage).to_have_attribute("aria-expanded","true")
            topo.get_by_role("button",name="그룹·소속 편집").click()
            member=topo.locator("[data-membership=reject]")
            expect(member.locator('option[value="bb"]')).to_have_text("서초 / 백본")
            expect(member.locator('option[value="dev-bb"]')).to_have_text("개발망 / 백본")
            member.select_option("mm")
            device.click()
            page.locator("#drawerManage summary").click()
            page.locator("#drawerTopology").click()
            expect(member).to_be_focused()
            expect(member).to_have_value("mm")
            topo.get_by_role("button",name="되돌리기").click()
            expect(member).to_have_value("bb")
            member.select_option("dev-bb")
            topo.get_by_role("button",name="취소").click()
            expect(topo.get_by_role("status")).to_contain_text("취소했습니다")
            self.assertEqual(case.engine.cfg.get()["topology"]["membership"]["reject"], "bb")
            manage.click()
            topo.get_by_role("button",name="그룹·소속 편집").click()
            expect(member).to_have_value("bb")
            topo.get_by_label("백본 이름",exact=True).fill("연구팀")
            topo.get_by_label("백본 이름",exact=True).press("Tab")
            from tests.product_browser import acceptance_screen
            acceptance_screen(page,"05-topology-groups.png")
            topo.get_by_role("button",name="구성도 저장").click()
            expect(topo.get_by_role("button",name="구성도 관리")).to_be_visible()
            expect(topo.get_by_role("status")).to_contain_text("저장했습니다")
            expect(topo.locator("[data-device=reject]")).to_contain_text("연구팀")
            expect(device.locator(".net-top-status")).to_have_text("확인 불가")
            topo.get_by_role("button",name="구성도 관리").click()
            topo.get_by_role("button",name="배치 편집").click()
            expect(viewport).to_have_count(0)
            topo.get_by_role("button",name="격자 맞춤").click()
            first=topo.locator("[data-device=reject]"); second=topo.locator("[data-device=slow]")
            a,b=first.bounding_box(),second.bounding_box()
            page.mouse.move(a["x"]+10,a["y"]+10);page.mouse.down()
            page.mouse.move(b["x"]+10,b["y"]+10,steps=8);page.mouse.up()
            self.assertEqual(first.evaluate("n=>parseFloat(n.style.left)"),20)
            self.assertEqual(second.evaluate("n=>parseFloat(n.style.left)"),0)
            topo.get_by_role("button",name="되돌리기").click()
            topo.locator("[data-device=reject]").click()
            topo.locator("[data-device=reject]").press("ArrowDown")
            topo.get_by_role("button",name="배치 저장").click()
            expect(topo.get_by_role("button",name="구성도 관리")).to_be_visible()
            self.assertEqual(case.engine.cfg.get()["devices"],original)
            y=case.engine.cfg.get()["topology"]["positions"]["seocho"]["reject"][1]
            self.assertGreater(y,0)
            expect(viewport).to_have_count(0)
            page.reload()
            self.assertEqual(topo.locator("[data-device=reject]").evaluate("n=>parseFloat(n.style.top)"), y*100)
            original_graph=topo.locator("svg").get_attribute("data-topology-relations")
            self.assertIn('"main-bus"',original_graph)
            expect(topo.locator("#topologyActions")).to_be_hidden()
            topo.get_by_role("button",name="구성도 관리").click()
            topo.get_by_role("button",name="기존 회선도").click()
            self.assertEqual(topo.locator("svg").get_attribute("data-topology-relations"),original_graph)
            topo.get_by_role("button",name="편집 가능한 구성도").click()
            topo.get_by_role("button",name="구성도 관리").click()
            topo.get_by_role("button",name="그룹·소속 편집").click()
            topo.get_by_label("연구팀 이름",exact=True).fill("저장하지 않을 이름")
            topo.get_by_label("연구팀 이름",exact=True).press("Tab")
            topo.get_by_role("button",name="취소",exact=True).click()
            expect(topo.locator("[data-device=reject]")).to_contain_text("연구팀")
            # Independent tablet context, real touch taps + real persisted state.
            tablet=browser.new_page(viewport={"width":760,"height":900},has_touch=True)
            tablet.goto(page.url)
            pane=tablet.locator("#topo")
            pane.get_by_role("button",name="구성도 관리").tap()
            pane.get_by_role("button",name="배치 편집").tap()
            pane.get_by_role("button",name="다중 선택",exact=True).tap()
            aa=pane.locator("[data-device=reject]");bb=pane.locator("[data-device=slow]")
            read=lambda card:card.evaluate("n=>[parseFloat(n.style.left),parseFloat(n.style.top)]")
            before_a,before_b=read(aa),read(bb)
            aa.tap();bb.tap()
            expect(pane).to_contain_text("선택 2대")
            acceptance_screen(tablet,"08-tablet-multi-layout.png")
            canvas=pane.locator(".net-top-canvas")
            rect=canvas.bounding_box()
            tablet.touchscreen.tap(rect["x"]+rect["width"]*.4,rect["y"]+rect["height"]*.4)
            a2,b2=read(aa),read(bb)
            self.assertNotEqual(a2,before_a)
            for j in (0,1): self.assertAlmostEqual(a2[j]-b2[j],before_a[j]-before_b[j],places=4)
            self.assertEqual(pane.locator("svg").get_attribute("data-topology-relations"),original_graph)
            pane.get_by_role("button",name="되돌리기").tap()
            self.assertEqual(read(aa),before_a)
            self.assertEqual(read(bb),before_b)
            pane.get_by_role("button",name="취소",exact=True).tap()
            expect(pane.get_by_role("button",name="구성도 관리")).to_be_visible()
            self.assertEqual(case.engine.cfg.get()["topology"]["positions"]["seocho"]["reject"][1],y)
            self.assertEqual(case.driver.calls,[])
            res=page.evaluate("""() => {const move=window.NetcheckTopology.move;
              const p={a:[0,0],b:[.2,0],c:[.6,0]};
              return [move(p,['a'],'a',[.2,0],true),
                      move(p,['a'],'a',[.2,0],false),
                      move(p,['a','b'],'a',[.2,.28],true),
                      move(p,['a','b'],'a',[.4,0],true)]; }""")
            self.assertEqual(res[0],{"a":[.2,0],"b":[0,0],"c":[.6,0]})
            self.assertIsNone(res[1])
            self.assertEqual(res[2]["b"],[.4,.28])
            self.assertIsNone(res[3])
            topo.get_by_role("button",name="구성도 관리").click()
            topo.get_by_role("button",name="그룹·소속 편집").click()
            group=topo.get_by_label("연구팀 이름",exact=True).locator("xpath=..")
            group.get_by_role("button",name="숨김",exact=True).click()
            topo.get_by_role("button",name="구성도 저장").click()
            expect(topo.get_by_role("button",name="구성도 관리")).to_be_visible()
            expect(topo.get_by_role("status")).to_contain_text("저장했습니다")
            expect(topo.locator("[data-device=reject]")).to_have_count(0)
            page.reload()
            expect(topo.locator("[data-device=reject]")).to_have_count(0)
            topo.get_by_role("button",name="구성도 관리").click()
            topo.get_by_role("button",name="그룹·소속 편집").click()
            group=topo.get_by_label("연구팀 이름",exact=True).locator("xpath=..")
            group.get_by_role("button",name="다시 표시",exact=True).click()
            expect(topo.locator("[data-device=reject]")).to_be_visible()
            messages=[]
            def accept(d):
                messages.append(d.message);d.accept()
            page.once("dialog",accept)
            group.get_by_role("button",name="그룹 삭제",exact=True).click()
            self.assertIn("2대를 미분류",messages[0])
            topo.get_by_role("button",name="이 화면의 기본 배치 복원",exact=True).click()
            expect(topo.get_by_label("연구팀 이름",exact=True)).to_have_count(0)
            topo.get_by_role("button",name="구성도 저장").click()
            expect(topo.get_by_role("button",name="구성도 관리")).to_be_visible()
            expect(topo.get_by_role("status")).to_contain_text("저장했습니다")
            topo.get_by_label("구성도 영역").select_option("unclassified")
            expect(topo.locator("[data-device=reject]")).to_be_visible()
            value=case.engine.cfg.get()
            self.assertEqual(value["topology"]["membership"],{"reject":None,"slow":None})
            self.assertFalse(any(g["id"]=="bb" for g in value["topology"]["groups"]))
            self.assertEqual(value["devices"],original)


    def test_delayed_group_save_keeps_commit_pending_and_blocks_second_edit(self):
        from threading import Thread, Event
        from unittest.mock import patch
        from nc.server import App,serve
        from tests.test_device_account_commit import AccountCommit
        from playwright.sync_api import expect,sync_playwright
        case=AccountCommit();self.addCleanup(case.doCleanups);case.setUp()
        cfg=case.engine.cfg
        before=cfg.get()
        entered,release=Event(),Event()
        actual=cfg.save_topology
        def delayed(proposed,expected):
            entered.set()
            if not release.wait(15):raise OSError("fixture delayed save timeout")
            return actual(proposed,expected)
        server=serve(App(case.engine,Path(__file__).resolve().parents[1]/"web"),"127.0.0.1",0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever,daemon=True).start();self.addCleanup(server.shutdown)
        with patch.object(cfg,"save_topology",side_effect=delayed) as saves,sync_playwright() as pw,pw.chromium.launch(**launch_options()) as browser:
            page=browser.new_page();page.goto(f"http://127.0.0.1:{server.server_port}")
            topo=page.locator("#topo")
            topo.get_by_role("button",name="구성도 관리").click()
            topo.get_by_role("button",name="그룹·소속 편집").click()
            row=topo.get_by_label("백본 이름",exact=True).locator("xpath=..")
            page.once("dialog",lambda d:d.accept())
            row.get_by_role("button",name="그룹 삭제",exact=True).click()
            topo.get_by_role("button",name="구성도 저장").click()
            try:
                self.assertTrue(entered.wait(5))
                self.assertEqual(cfg.get(),before)
                expect(topo).to_have_attribute("aria-busy","true",timeout=1000)
                expect(topo.get_by_role("button",name="구성도 저장")).to_be_disabled(timeout=1000)
                expect(topo.get_by_role("button",name="취소",exact=True)).to_be_disabled(timeout=1000)
                expect(topo.get_by_label("구성도 영역")).to_be_disabled(timeout=1000)
                # A scripted repeated click must not issue a second write.
                topo.get_by_role("button",name="구성도 저장").evaluate("b=>b.click()")
                self.assertEqual(saves.call_count,1)
            finally: release.set()
            expect(topo.get_by_role("button",name="구성도 관리")).to_be_visible()
            expect(topo.get_by_role("status")).to_contain_text("저장했습니다")
            topo.get_by_label("구성도 영역").select_option("unclassified")
            expect(topo.locator("[data-device=reject]")).to_be_visible()
            self.assertEqual(cfg.get()["topology"]["membership"],{"reject":None,"slow":None})
            self.assertEqual(cfg.get()["devices"],before["devices"])
            self.assertEqual(saves.call_count,1)
            # A failed write must release controls but preserve the draft.
            from nc.config import ConfigError
            persisted=cfg.get()
            saves.side_effect=ConfigError("fixture write refused")
            topo.get_by_label("구성도 영역").select_option("seocho")
            topo.get_by_role("button",name="구성도 관리").click()
            topo.get_by_role("button",name="그룹·소속 편집").click()
            topo.get_by_label("MM 이름",exact=True).fill("새 연구 MM")
            topo.get_by_label("MM 이름",exact=True).press("Tab")
            topo.get_by_role("button",name="구성도 저장").click()
            expect(topo.get_by_role("status")).to_contain_text("fixture write refused")
            expect(topo.get_by_label("새 연구 MM 이름",exact=True)).to_have_value("새 연구 MM")
            expect(topo.get_by_role("button",name="구성도 저장")).to_be_enabled()
            self.assertEqual(cfg.get(),persisted)
            saves.side_effect=actual
            topo.get_by_role("button",name="구성도 저장").click()
            expect(topo.get_by_role("status")).to_contain_text("저장했습니다")
            expect(topo.get_by_role("button",name="구성도 관리")).to_be_visible()
            self.assertTrue(any(g["name"]=="새 연구 MM" for g in cfg.get()["topology"]["groups"]))
            self.assertEqual(saves.call_count,3)
            self.assertEqual(case.driver.calls,[])
            expect(topo).to_have_attribute("aria-busy","false")
