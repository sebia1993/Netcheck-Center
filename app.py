"""무선망 통합 점검 센터 — 실행 진입점.

    python app.py              프로그램 창으로 실행 (실장비, config/config.json)
    python app.py --demo       장비 없이 데모 데이터로 실행
    python app.py --browser    프로그램 창(Edge 앱 모드) 대신 기본 웹 브라우저로 열기
"""

from __future__ import annotations

import argparse
import json
import logging
import mimetypes
import os
import sys
import threading
import time
import webbrowser
from logging.handlers import RotatingFileHandler
from pathlib import Path

from nc.collector import NetmikoDriver
from nc.config import BackupReadError, CREDENTIAL_PROFILES, ConfigStore
from nc.credentials import Credential, CredentialStore
from nc.engine import Engine
from nc.server import App, serve
from nc.store import Store

VERSION = "1.10.0"
# 자동 검사(CI)에서 '이전 버전' 역할을 흉내 낼 때만 사용
if __import__("os").environ.get("NC_VERSION_OVERRIDE"):
    VERSION = __import__("os").environ["NC_VERSION_OVERRIDE"]


def base_dirs() -> tuple[Path, Path]:
    """(리소스 폴더, 실행 폴더). PyInstaller EXE에서도 동작."""
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent)), Path(sys.executable).parent
    here = Path(__file__).resolve().parent
    return here, here


def load_build_info(resource_dir: Path) -> dict[str, str]:
    """Optional packaged identity; source checkouts need no generated metadata."""
    try:
        data = json.loads((resource_dir / "build-info.json").read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {key: value for key in ("version", "commit")
            if isinstance(value := data.get(key), str) and value.strip()}


def migrate_old_config(target: Path) -> None:
    """v1.6.6 이하에서 쓰던 폴더의 설정을 새 버전으로 한 번 옮김.
    PC 사용자 폴더에 사본이 없고 새 폴더에도 설정이 없을 때, 예전 버전이 작업 스케줄러에 남긴 폴더에서 가져옴."""
    from nc.config import BACKUP_NAME, state_dir

    sd = state_dir()
    if target.exists() or not sd or (sd / BACKUP_NAME).exists():
        return
    try:
        from nc import wintask

        old = wintask.previous_folder()
        src = old / "config" / "config.json" if old else None
        if src and src.exists() and src.resolve() != target.resolve():
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(src.read_text(encoding="utf-8-sig"), encoding="utf-8")
            logging.info("예전 버전 폴더(%s)의 설정을 가져왔습니다.", old)
    except Exception as exc:  # pragma: no cover
        logging.info("예전 설정 가져오기 건너뜀: %s", exc)


def _start_scheduler(app: App, *, demo: bool):
    """Check Windows task ownership before the first automatic inspection."""
    from nc import wintask

    engine = app.engine
    task_lock = threading.Lock()
    if not demo and sys.platform == "win32":
        engine.set_schedule_pause("Windows 예약 작업 확인 중")
    engine.start_scheduler()

    def sync_background():
        if demo:
            return None

        def run() -> None:
            # Serialize saves and read the newest settings under the same lock.
            with task_lock:
                state = wintask.sync(engine.cfg.get()["schedule"])
                paused = state.get("paused_by_other_installation") or state.get("ownership_unknown")
                engine.set_schedule_pause(state["message"] if paused else "")
                app.background = state

        worker = threading.Thread(target=run, name="netcheck-wintask", daemon=True)
        worker.start()
        return worker

    return sync_background


def main(*, installed=False) -> int:
    ap = argparse.ArgumentParser(description="BB · MM · WLC 통합 자동 점검")
    ap.add_argument("--demo", action="store_true", help="장비 없이 데모 데이터로 실행")
    ap.add_argument("--port", type=int, default=0, help="내부 화면 포트(기본 8765, 데모 8766)")
    ap.add_argument("--browser", action="store_true", help="프로그램 창 대신 기본 웹 브라우저로 열기")
    ap.add_argument("--web", action="store_true",
                    help="웹 버전: 평소 쓰는 웹 브라우저로 열고, 브라우저를 닫아도 계속 실행(화면의 ‘프로그램 끄기’로 종료)")
    ap.add_argument("--minimized", action="store_true", help="창을 최소화한 상태로 시작(자동 시작용)")
    ap.add_argument("--no-browser", action="store_true", help="창을 열지 않고 화면 서버만 실행(테스트·원격용)")
    ap.add_argument("--check-once", action="store_true", help="한 번 점검하고 결과만 출력한 뒤 종료")
    ap.add_argument("--auto-check", action="store_true",
                    help="(Windows 작업 스케줄러용) 창 없이 1회 점검 → 엑셀 저장 → 알림. 프로그램 창이 켜져 있으면 그쪽이 점검하므로 바로 종료")
    if installed:
        mode = ap.add_mutually_exclusive_group()
        for action in ("install-probe", "prepare-update", "uninstall-review", "uninstall-keep"):
            mode.add_argument("--internal-" + action, action="store_const", const=action, dest="maintenance", help=argparse.SUPPRESS)
        mode.add_argument("--import-zip", type=Path, help="이전 버전을 압축 해제한 폴더 (최초 실행 전용)")
    args = ap.parse_args()
    if sys.stdout is None:  # pythonw / 창 없는 실행
        sys.stdout = sys.stderr = open(os.devnull, "w", encoding="utf-8")

    res_dir, run_dir = base_dirs()
    build = load_build_info(res_dir)
    if installed:
        from nc.desktop_runtime import installed_main
        return installed_main(args, res_dir, run_dir, build, _run, message_box)
    return _run(args, res_dir, run_dir, build)


def _run(args, res_dir, run_dir, build, desktop=None):
    version = os.environ.get("NC_VERSION_OVERRIDE") or build.get("version") or VERSION
    if desktop is not None:
        version = build["version"]
    data_dir = run_dir / ("data-demo" if args.demo else "data")
    data_dir.mkdir(parents=True, exist_ok=True)
    handler = RotatingFileHandler(data_dir / "netcheck.log", maxBytes=2_000_000, backupCount=3, encoding="utf-8")
    from nc.secure import KeyUnavailable, RedactLogFilter

    stream = logging.StreamHandler()
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    for h in (handler, stream):
        h.setFormatter(formatter)
        h.addFilter(RedactLogFilter(h.formatter))   # 예외·로그에도 접속 계정이 남지 않게
    logging.basicConfig(level=logging.INFO, handlers=[handler, stream],
                        format="%(asctime)s %(levelname)s %(message)s")
    if handler not in logging.getLogger().handlers:
        handler.close()
    mimetypes.add_type("application/javascript", ".js")
    mimetypes.add_type("text/css", ".css")

    if args.demo:
        from nc.demo import DEMO_CONFIG, DemoWorld, seed_history

        cfg_path = data_dir / "config.json"
        if not cfg_path.exists():
            cfg_path.write_text(json.dumps(DEMO_CONFIG, ensure_ascii=False, indent=2), encoding="utf-8")
        cfg = ConfigStore(cfg_path)
    else:
        cfg_path = run_dir / "config" / "config.json"
        if desktop is None:
            migrate_old_config(cfg_path)
        try:
            cfg = ConfigStore(cfg_path, backup=True)
        except BackupReadError as exc:
            msg = f"기존 설정을 복원하지 못해 시작을 중단합니다. {exc}"
            logging.error(msg)
            if not (args.auto_check or args.check_once or args.no_browser):
                message_box(msg)
            return 1
        warning = getattr(cfg, "backup_warning", "")
        if isinstance(warning, str) and warning:
            msg = f"현재 폴더의 설정을 사용합니다. 자동 백업은 일시 중단됩니다. {warning}"
            logging.warning(msg)
            if not (args.auto_check or args.check_once or args.no_browser):
                message_box(msg)

    # 이전 예약 작업이 남아 있어도 설정을 먼저 확인하고 계정과 DB에는 접근하지 않음.
    conf = cfg.get()
    if args.auto_check:
        from nc.instance import running_instance

        sched = conf["schedule"]
        if not sched["enabled"] or not sched.get("background", True):
            logging.info("[작업 스케줄러] 자동 점검이 꺼져 있어 점검하지 않습니다")
            return 0
        if not any(d.get("enabled", True) and d.get("host") for d in conf["devices"]):
            logging.info("[작업 스케줄러] 점검할 장비가 없어 점검하지 않습니다")
            return 0
        other = None if desktop else running_instance(demo=args.demo, data_dir=data_dir, config=conf, config_path=cfg.path)
        if other:
            logging.info("[작업 스케줄러] 프로그램 창(v%s)이 켜져 있어 그쪽 자동 점검에 맡깁니다", other.get("version", "?"))
            return 0
        if not args.demo:
            from nc import wintask

            blocked = wintask.automatic_check_blocker()
            if blocked:
                logging.warning("[작업 스케줄러] %s", blocked["message"])
                return 1 if blocked.get("ownership_unknown") else 0

    # 기존 평문 기록을 암호화할 때 저장된 계정도 가릴 수 있도록 DB를 열기 전에 로드.
    creds = CredentialStore(persistent=not args.demo)
    if args.demo:
        for p in CREDENTIAL_PROFILES:
            creds.set(p, Credential("nc-demo-user", "nc-demo-pass"), remember=False)
    else:
        creds.load_saved(list(CREDENTIAL_PROFILES))

    try:
        store = open_store(data_dir)
        if desktop:
            desktop.resources.callback(store.close)
    except KeyUnavailable as exc:
        msg = (f"점검 기록을 열 수 없어 실행을 중단합니다({exc}). 기존 파일은 그대로 보존했습니다. "
               "기록을 만든 PC와 Windows 사용자 계정에서 원래의 db.key와 점검 DB를 함께 복원하세요.")
        logging.error(msg)
        if not (args.auto_check or args.check_once or args.no_browser):
            message_box(msg)
        return 1

    if args.demo:
        driver = DemoWorld(speed=1.0)
        driver.devices_provider = lambda: cfg.get()["devices"]
    else:
        driver = NetmikoDriver()
    engine = Engine(cfg, store, creds, driver, demo=args.demo)
    # 점검이 끝나면 엑셀 자동 열기(설정에서 끌 수 있음). GitHub 빌드 서버(CI)·한 번 점검(--check-once)에서는 열지 않음
    engine.open_reports = not os.environ.get("CI") and not args.check_once
    engine.reports_dir = run_dir / "보고서"
    if desktop:
        desktop.prepare_schedule(cfg, args)

    if args.demo and not store.list_runs(1):
        logging.info("데모 이력(지난 24시간)을 만드는 중…")
        seed_history(engine, driver)

    if args.auto_check:
        # 작업 스케줄러에 예전 주기(예: 1시간)가 남아 있어도 설정한 주기(예: 4시간)보다 일찍이면 건너뜀
        last_auto = next((r["started"] for r in store.list_runs(50) if r["trigger"] == "auto"), None)
        gap = int(sched["interval_minutes"]) * 60
        if last_auto and time.time() - last_auto < gap - 300:
            logging.info("[작업 스케줄러] 설정한 주기(%s분)가 아직 안 돼 건너뜁니다(마지막 자동 점검 %s)",
                         sched["interval_minutes"], time.strftime("%H:%M", time.localtime(last_auto)))
            if not args.demo:
                from nc import wintask
                wintask.sync(sched)              # 작업 스케줄러 주기를 설정값으로 다시 맞춤
            return 0
        logging.info("[작업 스케줄러] 창이 닫혀 있어 백그라운드로 점검합니다")
        rid = engine.run_bounded("auto")
        # A persisted run remains valid even if its report/notification
        # failed or was interrupted. Do not label that task fully complete.
        if rid is not None and engine.last_error:
            logging.info("[작업 스케줄러] 점검 DB 저장 완료 · 후처리 미완료 (%s)", engine.last_error)
        else:
            logging.info("[작업 스케줄러] 점검 %s (%s)", "완료" if rid else "실패", engine.last_report or engine.last_error)
        logging.shutdown()
        return 0 if rid is not None and not engine.last_error else 1

    if args.check_once:
        rid = engine.run_bounded("manual")
        if rid is None:
            print("점검 실패")
            return 1
        run = store.get_run(rid)
        print(json.dumps(run["summary"], ensure_ascii=False, indent=2) if run else "점검 실패")
        return 0 if run else 1

    host = "127.0.0.1"
    port = args.port or (int(conf["server"].get("port", 8765)) + (1 if args.demo else 0))
    from nc.appwindow import WindowWatch, bring_to_front, find_browser, kill_tree, launch, minimize_when_shown

    app = App(engine, res_dir / "web", desktop=False, version=version, build_commit=build.get("commit", ""))
    app.web_mode = bool(args.web)
    # 구성도 장비 사진(직접 찍은 사진을 넣으면 그림 대신 사용). 폴더와 안내문을 처음 한 번 만들어 둠
    app.images_dir = run_dir / ("장비이미지-데모" if args.demo else "장비이미지")
    try:
        app.images_dir.mkdir(exist_ok=True)
        guide = app.images_dir / "넣는 방법.txt"
        if not guide.exists():
            guide.write_text("구성도에 실제 장비 사진을 쓰려면 이 폴더에 아래 이름으로 사진을 넣으세요(png/jpg/webp, 가로로 긴 앞모습 사진 권장).\n"
                             "넣은 뒤 화면을 새로고침하면 바로 바뀝니다. 이 폴더는 이 PC에만 있고 GitHub에는 올라가지 않습니다.\n\n"
                             "  백본.png   서초 백본(HPE Comware)\n  3810M.png  서울·태평·개발망 백본(Aruba 3810M)\n  MM.png     Mobility Master\n"
                             "  7240XM.png IN 컨트롤러(Aruba 7240XM)\n  7210.png   OUT 컨트롤러(Aruba 7210)\n  7220.png   개발망 OUT 컨트롤러(Aruba 7220)\n",
                             encoding="utf-8")
    except OSError:
        pass
    if desktop:
        return desktop.run_web(app, _start_scheduler, serve, args)
    from nc.instance import clear_instance, take_over, write_instance

    try:
        httpd = serve(app, host, port)
    except OSError:
        result = take_over(port, version, ask=ask_yes_no, say=lambda m: (print("[알림] " + m), message_box(m)),
                           demo=args.demo)
        if result != "ready":
            return 0 if result == "focused" else 2
        httpd = serve(app, host, port)
    write_instance(port, app.token, version, demo=args.demo, data_dir=data_dir, config=conf, config_path=cfg.path)
    sync_background = _start_scheduler(app, demo=args.demo)

    # 모바일·다른 PC에서 보기(설정에서 켰을 때만, 별도 포트)
    from nc.remote import RemoteAccess

    app.remote = RemoteAccess(app, data_dir / "remote_auth.json")
    app.remote.sync(conf)
    exit_evt = threading.Event()
    instance_lock = threading.Lock()

    def on_saved(conf_now: dict) -> None:
        with instance_lock:
            if exit_evt.is_set():
                return
            write_instance(port, app.token, version, demo=args.demo, data_dir=data_dir, config=cfg.get(), config_path=cfg.path)
        sync_background()
        if app.remote:
            app.remote.sync(conf_now)

    app.on_config_saved = on_saved
    sync_background()
    url = f"http://{host}:{port}/"
    logging.info("무선망 통합 점검 센터 v%s%s 시작 (%s)", version, " 데모" if args.demo else "", url)
    threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.5}, name="netcheck-http", daemon=True).start()

    app.on_quit = exit_evt.set
    proc = None
    watch = None
    if args.web:
        # 웹 버전: 브라우저 탭을 닫아도 계속 실행하며 자동 점검. 다시 실행하면 브라우저만 새로 엶.
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
        logging.info("웹 버전으로 실행합니다 (%s). 끄려면 화면의 ‘프로그램 끄기’", url)
    elif not args.no_browser:
        browser = None if args.browser else find_browser()
        if browser:
            # 프로그램 창(Edge 앱 모드): 설치 필요 없음, 창을 닫으면 프로그램 전체 종료
            proc = launch(browser, url, data_dir / "window")
            if args.minimized:
                minimize_when_shown()
            logging.info("프로그램 창을 열었습니다 (%s)", Path(browser).name)
        else:
            if not args.browser:
                message_box("이 PC에서 Microsoft Edge를 찾지 못해 기본 웹 브라우저로 엽니다.")
            threading.Timer(0.5, lambda: webbrowser.open(url)).start()
        watch = WindowWatch(proc, exit_evt.set)
        app.watch = watch
        watch.start()
    app.on_focus = (lambda: webbrowser.open(url)) if args.web else (lambda: bring_to_front() or (proc is None and webbrowser.open(url)))

    print(f"무선망 통합 점검 센터 v{version}{' (데모)' if args.demo else ''}")
    print(f"화면 주소: {url}")
    print("창을 닫거나 이 창에서 Ctrl+C 를 누르면 종료합니다.")
    try:
        while not exit_evt.wait(1):
            pass
    except KeyboardInterrupt:
        exit_evt.set()
    # 정리 후 프로세스를 확실히 끝냄(점검 중인 작업이 있어도 남지 않도록)
    logging.info("종료합니다")
    try:
        if watch:
            watch.stop()
        engine.stop()
        if app.remote:
            app.remote.stop()
        httpd.shutdown()
        # 새 버전이 같은 포트를 열기 전에 이전 실행 기록과 진행 중인 저장을 정리합니다.
        with instance_lock:
            clear_instance(demo=args.demo)
        httpd.server_close()
        kill_tree(proc)
        logging.shutdown()
    finally:
        os._exit(0)


def open_store(data_dir: Path) -> Store:
    """암호화된 점검 DB를 엽니다. 키 오류는 기존 파일을 보존하고 호출자에게 알립니다."""
    from nc.secure import load_or_create_key

    db = data_dir / "netcheck.sqlite3"
    key = data_dir / "db.key"
    cipher = load_or_create_key(key, database=db)
    store = Store(db, cipher)
    if store.migrated:
        logging.info("예전 점검 기록 %d건을 암호화했습니다(계정 흔적 가림)", store.migrated)
    if not cipher.protected:
        logging.warning("이 환경에서는 Windows DPAPI를 쓸 수 없어 DB 키가 파일에 그대로 있습니다(Windows에서는 자동 보호)")
    return store


def ask_yes_no(text: str) -> bool:
    """Windows 예/아니요 질문. 콘솔에서 실행 중이면(Windows 외) 그대로 진행."""
    import os

    if os.environ.get("NC_ASSUME_YES") or sys.platform != "win32":
        return True
    try:
        import ctypes

        return ctypes.windll.user32.MessageBoxW(None, text, "무선망 통합 점검", 0x04 | 0x20) == 6
    except Exception:
        return True


def message_box(text: str) -> None:
    """콘솔 없는 EXE에서도 보이도록 Windows 메시지 상자를 띄웁니다."""
    import os

    if sys.platform != "win32" or os.environ.get("NC_NO_DIALOG"):
        return
    try:
        import ctypes

        ctypes.windll.user32.MessageBoxW(None, text, "무선망 통합 점검", 0x40)
    except Exception:
        pass

if __name__ == "__main__":
    sys.exit(main())
