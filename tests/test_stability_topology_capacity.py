"""Actual product topology cards must never silently omit displayed IDs."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from os import environ
from tests.topology_teardown import TopologyTeardown
from unittest import TestCase,skipUnless

from nc.config import ConfigStore
from nc.credentials import CredentialStore
from nc.engine import Engine
from nc.server import App,serve
from nc.store import Store
from tests.product_browser import BROWSER_SELECTED,launch_options,acceptance_screen


@skipUnless(BROWSER_SELECTED,"Actual browser required")
class TopologyCapacity(TestCase):
    def _check(self,page,case,visible,active,registered,manual):
        from playwright.sync_api import expect
        topo=page.locator("#topo")
        expect(topo.locator(".net-top-canvas")).to_be_visible()
        cards=topo.locator(".net-top-canvas [data-device]")
        actual=cards.evaluate_all("els=>els.map(b=>b.dataset.device)")
        missing=sorted(set(visible)-set(actual))
        expected=["대기" if i in active else "제외" for i in actual]
        self.assertEqual(cards.locator(".net-top-status").all_text_contents(),expected)
        print(case,json.dumps({"registered":registered,"active":active,
                              "expected":visible,"rendered":actual,"missing":missing}),flush=True)
        acceptance_screen(page,case+".png")
        from os import environ
        if target:=environ.get("NC_ACCEPTANCE_SCREENSHOTS"):
            topo.locator(".net-top-canvas").screenshot(path=str(Path(target)/(case+"-canvas.png")))
        self.assertEqual(len(actual),len(set(actual)))
        self.assertEqual(set(actual),set(visible))
        if manual:
            point=topo.locator("[data-device='bb-01']").evaluate("el=>[parseFloat(el.style.left),parseFloat(el.style.top)]")
            self.assertAlmostEqual(point[0],10);self.assertAlmostEqual(point[1],7)
        else:
            # Exact old default grid formula is unchanged whenever it fits.
            pages=max(1,(len(visible)+34)//35)
            points=cards.evaluate_all("els=>els.map(e=>[parseFloat(e.style.left),parseFloat(e.style.top)])")
            for i,point in enumerate(points):
                self.assertAlmostEqual(point[0],(i%5)*20);self.assertAlmostEqual(point[1],(i//5)*14/pages)
        # Card boxes must not overlap. Geometry is from actual product CSS.
        rects=cards.evaluate_all("els=>els.map(e=>[e.getBoundingClientRect().left,e.getBoundingClientRect().top,e.getBoundingClientRect().right,e.getBoundingClientRect().bottom])")
        for i,a in enumerate(rects):
            self.assertFalse(any(min(a[2],b[2])-max(a[0],b[0])>1 and min(a[3],b[3])-max(a[1],b[1])>1 for b in rects[i+1:]))
        return topo

    def test_12_visible_ids_manual_coordinate_and_default(self):
        from playwright.sync_api import sync_playwright,expect
        with sync_playwright() as pw,pw.chromium.launch(**launch_options()) as browser:
            for n in (33,35,36):
                for manual in (False,True):
                    with self.subTest(n=n,manual=manual),TemporaryDirectory() as tmp:
                        root=Path(tmp);cfg=ConfigStore(root/"config.json")
                        devices=[{"id":f"bb-{i:02}","name":f"Synthetic BB {i:02}","host":f"192.0.2.{i}","role":"BB","enabled":i!=n}
                                 for i in range(1,n+1)]
                        saved=cfg.save({"devices":devices})
                        topology=saved["topology"]
                        topology["groups"].append({"id":"hidden-later","name":"Synthetic hidden","area":"seocho","hidden":False})
                        for d in devices[-2:]:topology["membership"][d["id"]]="hidden-later"
                        if manual:topology["positions"]={"seocho":{"bb-01":[.10,.07]}}
                        cfg.save_topology(topology,cfg.get()["topology"])
                        store=Store(root/"db.sqlite3")
                        engine=Engine(cfg,store,CredentialStore(persistent=False),object())
                        app=App(engine,Path(__file__).resolve().parents[1]/"web")
                        server=serve(app,"127.0.0.1",0)
                        teardown=TopologyTeardown(app,store,server,delayed=environ.get("NC_TOPOLOGY_TEARDOWN_DELAY")=="1",
                                                   legacy=environ.get("NC_TOPOLOGY_TEARDOWN_LEGACY")=="1")
                        completed=False
                        label=f"12-{n}-{'manual' if manual else 'auto'}"
                        page=None
                        try:
                            page=browser.new_page(viewport={"width":1366,"height":900})
                            page.goto(f"http://127.0.0.1:{server.server_port}")
                            ids=[d["id"] for d in devices];active=ids[:-1]
                            topo=self._check(page,label,ids,active,ids,manual)
                            topo.get_by_role("button",name="구성도 관리").click()
                            topo.get_by_role("button",name="그룹·소속 편집").click()
                            group=topo.get_by_label("Synthetic hidden 이름",exact=True).locator("xpath=..")
                            group.get_by_role("button",name="숨김",exact=True).click()
                            topo.get_by_role("button",name="구성도 저장").click()
                            expect(topo.get_by_role("status")).to_contain_text("저장했습니다")
                            self._check(page,label+"-hidden",ids[:-2],active,ids,manual)
                            teardown.arm_reloaded_status()
                            page.reload();self._check(page,label+"-reopened",ids[:-2],active,ids,manual)
                            fresh=ConfigStore(cfg.path).get()
                            self.assertEqual(fresh["devices"],saved["devices"])
                            self.assertEqual(fresh["topology"]["positions"],topology["positions"])
                            self.assertTrue(next(g["hidden"] for g in fresh["topology"]["groups"] if g["id"]=="hidden-later"))
                            completed=True
                        finally:
                            try:
                                if page is not None:
                                    page.close()
                            finally:
                                teardown.close(label,completed=completed)
