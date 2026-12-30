"""Test-only lifecycle diagnostics for the topology browser fixture."""
from threading import Condition, Event, Lock, Thread, Timer, local
from time import monotonic
import json
import socket


class TopologyTeardown:
    def __init__(self, app, store, server, *, delayed, legacy=False):
        self.store, self.server, self.delayed = store, server, delayed
        self.legacy = legacy
        self.entered, self.release, self.status_done = Event(), Event(), Event()
        self.first_status_done, self.armed = Event(), Event()
        self.held_status_number = None
        self.local = local()
        self.lock = Lock()
        self.workers = set()
        self.changed = Condition(self.lock)
        self.status_count = 0
        self.trace_expired = False
        self.held_at = self.released_at = None
        serve_request = server.process_request_thread
        account = app.handle_device_account

        def tracked_request(sock, address):
            with self.changed:
                self.workers.add(address)
                self.changed.notify_all()
            try:
                return serve_request(sock, address)
            finally:
                with self.changed:
                    self.workers.remove(address)
                    self.changed.notify_all()

        def tracked_status(body, **kwargs):
            with self.lock:
                if body.get("action") == "status":
                    self.status_count += 1
                    self.local.status_number = self.status_count
                    self.local.hold = self.delayed and self.armed.is_set() and self.held_status_number is None
                    if self.local.hold:
                        self.held_status_number = self.status_count
            try:
                return account(body, **kwargs)
            finally:
                if getattr(self.local, "held", False):
                    self.status_done.set()
                if getattr(self.local, "status_number", None) == 1:
                    self.first_status_done.set()
                self.local.hold = self.local.held = False

        def trace(_sql):
            if getattr(self.local, "hold", False):
                self.local.hold = False
                self.local.held = True
                self.held_at = monotonic()
                self.entered.set()
                # Fail safely if the browser fails to reach the teardown.
                self.trace_expired = not self.release.wait(10)
                self.released_at = monotonic()

        # Scope the repair to this test server only. Stop accepting, then join
        # every non-daemon request worker before closing its shared SQLite DB.
        # Bound idle header reads; keep the product handler's existing body limit.
        if not legacy:
            server.daemon_threads = False
            server.block_on_close = True
            server.RequestHandlerClass.timeout = 1.0
        server.process_request_thread = tracked_request
        app.handle_device_account = tracked_status
        if delayed:
            store._db.set_trace_callback(trace)
        self.thread = Thread(target=server.serve_forever,
                             kwargs={"poll_interval": .02}, daemon=True)
        self.thread.start()

    def arm_reloaded_status(self):
        """Do not delay a pre-reload poll or the save request itself."""
        if self.delayed:
            if not self.first_status_done.wait(3):
                raise AssertionError("initial account-status request did not complete")
            self.armed.set()

    def close(self, label, *, completed):
        idle = None
        timer = None
        observed = {}
        try:
            if completed and self.delayed:
                if not self.entered.wait(3):
                    raise AssertionError("reloaded account status never reached SQLite")
                # Prove an actual accepted idle HTTP connection is bounded.
                idle = socket.create_connection(("127.0.0.1", self.server.server_port),
                                                timeout=2)
                with self.changed:
                    if not self.changed.wait_for(lambda: idle.getsockname() in self.workers, timeout=2):
                        raise AssertionError("idle HTTP request was not accepted")
            self.server.shutdown()
            self.thread.join(2)
            if self.thread.is_alive():
                raise AssertionError("accept loop still active")
            before = monotonic()
            with self.lock:
                observed["workers_before_server_close"] = len(self.workers)
            observed["delayed_status_pending_before_close"] = self.entered.is_set() and not self.status_done.is_set()
            if self.delayed and completed and not observed["delayed_status_pending_before_close"]:
                raise AssertionError("delayed SQLite read was not active at close boundary")
            if not self.legacy:
                timer = Timer(.2, self.release.set)
                timer.start()
            self.server.server_close()
            observed["server_close_seconds"] = round(monotonic() - before, 3)
            with self.lock:
                observed["workers_at_db_close_boundary"] = len(self.workers)
            observed["delayed_status_pending_at_db_close"] = self.entered.is_set() and not self.status_done.is_set()
            observed["idle_socket_eof"] = idle.recv(1) == b"" if idle and not observed["workers_at_db_close_boundary"] else None
            observed["trace_expired"] = self.trace_expired
            observed["status_requests"] = self.status_count
            observed["held_status_number"] = self.held_status_number
            observed["sqlite_hold_seconds"] = round((self.released_at or monotonic()) - self.held_at, 3) if self.held_at else None
            print("TOPOLOGY_TEARDOWN", label, json.dumps(observed), flush=True)
            if observed["workers_at_db_close_boundary"] or observed["delayed_status_pending_at_db_close"]:
                if not self.legacy or completed:
                    raise AssertionError("server_close returned before request workers exited")
            if completed and self.delayed and (not observed["idle_socket_eof"] or self.trace_expired):
                raise AssertionError("idle socket or delayed SQLite lifecycle not verified")
        finally:
            # RED runs never actually close SQLite while a request is running.
            self.release.set()
            if idle:
                idle.close()
            if timer:
                timer.cancel()
                timer.join()
            self.server.shutdown()
            self.thread.join(2)
            self.server.server_close()
            with self.changed:
                drained = self.changed.wait_for(lambda: not self.workers, timeout=5)
            if not drained:
                raise AssertionError("request workers still live; refusing unsafe SQLite close")
            self.store._db.set_trace_callback(None)
            self.store._db.close()
