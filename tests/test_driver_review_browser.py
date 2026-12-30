"""Actual Chromium dialog contract; the injected API never contacts a device."""
from pathlib import Path
import os
import unittest
try:
    from playwright.sync_api import sync_playwright, expect
except ImportError:
    sync_playwright=None

@unittest.skipIf(sync_playwright is None or not (os.getenv("NC_TEST_CHROMIUM") or os.getenv("AWQM_VALIDATION_CHROMIUM") or os.getenv("NC_TEST_EDGE")=="1"),"Actual browser opt-in required")
class DriverReviewBrowser(unittest.TestCase):
    def test_review_change_cancel_retest_scope_and_save(self):
        with sync_playwright() as pw:
            args={}
            if os.getenv("NC_TEST_CHROMIUM") or os.getenv("AWQM_VALIDATION_CHROMIUM"):
                args["executable_path"]=os.getenv("NC_TEST_CHROMIUM") or os.environ["AWQM_VALIDATION_CHROMIUM"]
            elif os.getenv("NC_TEST_EDGE")=="1":args["channel"]="msedge"
            browser=pw.chromium.launch(**args)
            try:
                page=browser.new_page(viewport={"width":980,"height":720})
                page.set_content("<!doctype html><html lang='ko'><body></body></html>")
                web = Path(__file__).resolve().parents[1] / "web"
                page.add_style_tag(path=str(web / "app.css"))
                page.add_script_tag(path=str(web / "driver-review.js"))
                page.evaluate("""() => {
                    window.calls=[];window.refreshes=[];window.held=false;window.release=null;
                    window.row={id:"bb-1",name:"Synthetic",host:"192.0.2.50",role:"BB",protocol:"ssh",platform:"comware",device_type:"aruba_os"};
                    window.api=async(path,body)=>{
                       calls.push({path,body});
                       if(body.action==="status")return {status:"ok",recent_error:"X".repeat(300),recommended:{platform:"comware",device_type:"hp_comware"},
                         identity:{hostname:"LAB",model_name:"HPE FF 5945 4-slot",platform:"comware",version:"7.1.070 R6616"}};
                       if(body.action==="test"){
                          if(window.held)await new Promise(resolve=>window.release=resolve);
                          return {status:"ready",receipt:"a".repeat(48),steps:{tcp:"success",ssh:"success",login:"success",initialization:"success",identity:"success"},
                            identity:{hostname:"LAB",model_name:"HPE FF 5945 4-slot",platform:"comware",version:"7.1.070 R6616"}};
                       }
                       if(body.action==="save")return {status:"saved",device:{id:"bb-1",platform:body.platform,device_type:body.device_type}};
                       return {status:"cancelled"};
                    };
                    window.openDriverReview(row,api,value=>refreshes.push(value));
                }""")
                dialog=page.get_by_role("dialog")
                expect(dialog).to_be_visible()
                save=page.locator("#driverReviewSave");test=page.locator("#driverReviewTest")
                expect(save).to_be_disabled()
                expect(dialog).to_contain_text("192.0.2.50")
                expect(page.locator("#driverReviewStages")).to_be_hidden()
                controls = [test, save, page.locator("#driverReviewCancel"), page.locator("#driverReviewFeedback")]
                for control in controls:
                    expect(control).to_be_in_viewport(ratio=1)
                self.assertEqual(page.evaluate("calls.map(x=>x.body.action)"), ["status"])
                page.locator("#driverReviewRecommend").click()
                expect(page.locator("#driverReviewType")).to_have_value("hp_comware")
                expect(save).to_be_disabled()
                test.click();expect(save).to_be_enabled()
                expect(page.locator("#driverReviewStages dd")).to_have_count(5)
                expect(page.locator("#driverReviewFeedback")).to_contain_text("성공")
                page.set_viewport_size({"width": 390, "height": 480})
                for control in controls:
                    expect(control).to_be_in_viewport(ratio=1)
                self.assertTrue(dialog.evaluate("d => d.scrollWidth <= d.clientWidth"))
                page.get_by_label("OS",exact=True).select_option("aos-s")
                expect(page.locator("#driverReviewStages")).to_be_hidden()
                expect(save).to_be_disabled()
                page.get_by_label("드라이버",exact=True).select_option("aruba_procurve")
                expect(save).to_be_disabled()
                page.locator("#driverReviewCancel").click();expect(dialog).to_have_count(0)
                self.assertFalse(page.evaluate("calls.some(x=>x.body.action==='save')"))
                # In-flight old test completion cannot authorize a new window.
                page.evaluate("held=true;openDriverReview(row,api,value=>refreshes.push(value))")
                page.locator("#driverReviewRecommend").click();test.click()
                page.wait_for_function("window.release!==null")
                page.keyboard.press("Escape");expect(dialog).to_have_count(0)
                page.evaluate("release();held=false;openDriverReview(row,api,value=>refreshes.push(value))")
                page.locator("#driverReviewRecommend").click();expect(save).to_be_disabled()
                test.click();expect(save).to_be_enabled();save.click();expect(dialog).to_have_count(0)
                page.wait_for_function("refreshes.length===1")
                calls=page.evaluate("calls")
                writes=[c["body"] for c in calls if c["body"]["action"]=="save"]
                self.assertEqual(len(writes),1)
                self.assertEqual(writes[0]["device_id"],"bb-1")
                self.assertEqual(writes[0]["device_type"],"hp_comware")
                self.assertEqual(writes[0]["receipt"],"a"*48)
                matching=[c["body"] for c in calls if c["body"]["action"]=="test" and c["body"]["window"]==writes[0]["window"]]
                self.assertEqual(len(matching),1)
                self.assertEqual(matching[0]["platform"],writes[0]["platform"])
                self.assertEqual(matching[0]["device_type"],writes[0]["device_type"])
                self.assertTrue(all(set(c["body"])<= {"action","window","device_id","platform","device_type","receipt"} for c in calls))
                page.evaluate("""() => openDriverReview({...row,device_type:""}, async () => ({
                    status:"status",platform:"comware",selected_driver:"hp_comware",
                    steps:{tcp:"unknown",ssh:"unknown",login:"unknown",initialization:"unknown",identity:"unknown"}
                }))""")
                expect(page.locator("#driverReviewRecommend")).to_be_hidden()
                expect(page.locator("#driverReviewStages")).to_be_hidden()
                expect(page.locator("#driverReviewType")).to_have_value("hp_comware")
                expect(test).to_be_enabled()
                expect(save).to_be_disabled()
                page.keyboard.press("Escape")
                expect(dialog).to_have_count(0)
            finally:browser.close()

if __name__=="__main__":unittest.main()
