"""Bounded, payload-free browser test evidence; never a readiness gate."""
import json
import os
import re
import sys
import time
from collections import deque
from contextlib import contextmanager
from urllib.parse import urlsplit

_KNOWN_ROUTES = frozenset("""
/ /app.js /topology.js /driver-review.js /style.css /static/app.js /static/topology.js /static/driver-review.js /static/style.css
/api/state /api/heartbeat /api/config /api/events /api/trends /api/vrrp
/api/device-account /api/portable-config /api/switch-registration /api/model-command
/api/driver-review /api/credentials /api/check /api/run /api/runs
""".split())
_SAFE_ERROR_CLASSES = frozenset(("Error", "TypeError", "ReferenceError", "SyntaxError",
                                  "RangeError", "URIError", "EvalError", "TimeoutError"))
_SAFE_FAILURES = frozenset(("net::ERR_ABORTED", "net::ERR_FAILED", "net::ERR_CONNECTION_RESET",
                             "net::ERR_CONNECTION_REFUSED", "net::ERR_TIMED_OUT",
                             "net::ERR_INTERNET_DISCONNECTED"))
_SELECTOR = re.compile(r"#[a-zA-Z][a-zA-Z0-9_-]{0,63}\Z")


def route_label(url):
    path = urlsplit(url).path
    return path if path in _KNOWN_ROUTES else "other"


def error_class(error):
    name = getattr(error, "name", None) or type(error).__name__
    return name if name in _SAFE_ERROR_CLASSES else "other"


class BrowserTelemetry:
    def __init__(self, page, selectors):
        if not all(_SELECTOR.fullmatch(s) for s in selectors):
            raise ValueError("Telemetry requires fixed ID selectors")
        self.page = page
        self.selectors = tuple(selectors)
        self.events = deque(maxlen=160)
        self.started = time.monotonic()
        self.sequence = 0
        self.pending = {}
        self.listeners = [
            ("request", self.request),
            ("response", self.response),
            ("requestfinished", self.finished),
            ("requestfailed", self.failed),
            ("pageerror", lambda error: self.add("pageerror", error=error_class(error))),
            ("domcontentloaded", lambda: self.add("domcontentloaded")),
            ("load", lambda: self.add("load")),
        ]

    def add(self, kind, **detail):
        self.sequence += 1
        self.events.append({"sequence": self.sequence,
                            "ms": round(1000 * (time.monotonic() - self.started)),
                            "kind": kind, **detail})

    def request(self, request):
        route = route_label(request.url)
        method = request.method if request.method in ("GET", "POST", "HEAD") else "other"
        self.add("request", route=route, method=method)
        self.pending[request] = self.sequence
        if len(self.pending) > 160:
            self.pending.pop(next(iter(self.pending)))

    def response(self, response):
        self.add("response", route=route_label(response.url), status=response.status,
                 request=self.pending.get(response.request))

    def finished(self, request):
        self.add("finished", route=route_label(request.url),
                 request=self.pending.pop(request, None))

    def failed(self, request):
        reason = request.failure
        self.add("requestfailed", route=route_label(request.url),
                 request=self.pending.pop(request, None),
                 reason=reason if reason in _SAFE_FAILURES else "other")

    def start(self):
        for event, listener in self.listeners:
            self.page.on(event, listener)
        # A passive observer gives ordering even if the very first click fails.
        # Never collect input values, HTML, text content, headers, URLs or bodies.
        selectors = json.dumps(self.selectors)
        self.page.add_init_script(script=r"""
        (() => {
          const targets = """ + selectors + r""";
          const validTabs = new Set(["devices","cluster","admin","history","settings"]);
          const read = () => {
            const tab=document.querySelector(".tabs [aria-selected=true]")?.dataset.tab;
            const panel=document.querySelector("#tab-settings");
            return {ready: document.readyState, visibility:document.visibilityState,
              selected:validTabs.has(tab)?tab:null, settingsPresent:!!panel,
              settingsVisible:!!panel&&!panel.hidden,
              counts:Object.fromEntries(targets.map(s=>[s,document.querySelectorAll(s).length]))};
          };
          const events=[];let prior="";
          const record=()=>{
            const state=read(), next=JSON.stringify(state);
            if(next===prior)return;prior=next;
            events.push({ms:Math.round(performance.now()),...state});
            if(events.length>80)events.shift();
          };
          Object.defineProperty(window,"__ncTestBrowserTelemetry",{value:()=>({events:[...events],current:read()})});
          new MutationObserver(record).observe(document,{subtree:true,childList:true,
            attributes:true,attributeFilter:["aria-selected","hidden"]});
          document.addEventListener("DOMContentLoaded",record);
          window.addEventListener("load",record);
          document.addEventListener("visibilitychange",record);
          record();
        })()
        """)

    def checkpoint(self, label):
        # Checkpoint labels are fixed test-source identifiers, not runtime values.
        self.add("checkpoint", label=label)

    def emit(self, outcome):
        try:
            dom = self.page.evaluate("window.__ncTestBrowserTelemetry?.() ?? null")
        except Exception as error:
            dom = {"snapshotUnavailable": error_class(error)}
        print("NC_BROWSER_TELEMETRY " + json.dumps({
            "outcome": outcome, "networkClock": "test monotonic ms",
            "DOMClock": "navigation performance ms",
            "events": list(self.events), "dom": dom,
        }, ensure_ascii=True, separators=(",", ":")), file=sys.stderr, flush=True)

    def close(self):
        for event, listener in self.listeners:
            self.page.remove_listener(event, listener)


@contextmanager
def browser_telemetry(page, selectors):
    trace = BrowserTelemetry(page, selectors)
    trace.start()
    try:
        yield trace
    except Exception:
        try:
            trace.emit("failure")
        except Exception:
            # Diagnostics must never replace the original assertion/error.
            pass
        raise
    else:
        if os.environ.get("NC_BROWSER_TELEMETRY_ALL") == "1":
            trace.emit("success")
    finally:
        trace.close()
