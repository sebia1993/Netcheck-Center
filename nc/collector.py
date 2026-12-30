"""SSH 수집기. 장비에는 조회(show/display) 명령만 보냅니다."""

from __future__ import annotations

import logging
import re
import socket
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Protocol

from .commands import ROLE_DEVICE_TYPE, CommandSpec, check_console_command
from .credentials import Credential
from .parsers import clean, looks_like_error

SECRET_RE = re.compile(r"(?i)(password|passwd|secret|community)\s*[:=]?\s*\S+")

log = logging.getLogger("netcheck.collector")


def safe_error(text: str) -> str:
    text = SECRET_RE.sub(r"\1 ****", str(text))
    text = " ".join(text.split())
    return text[:300]


@dataclass
class CmdResult:
    id: str
    label: str
    command: str
    output: str
    ok: bool
    error: str = ""
    duration: float = 0.0
    optional: bool = False


@dataclass
class DeviceCollection:
    device_id: str
    connected: bool
    error: str = ""
    error_kind: str = ""          # credential / auth / timeout / connection
    results: dict[str, CmdResult] = field(default_factory=dict)
    started: float = 0.0
    finished: float = 0.0
    batch_seconds: float = 0.0    # 명령을 한꺼번에 보낸 경우 걸린 시간(0이면 하나씩 실행)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        return d


class Session(Protocol):
    def run(self, command: str, timeout: int) -> str: ...
    def close(self) -> None: ...


class Driver(Protocol):
    def open(self, device: dict, cred: Credential, ssh: dict) -> Session: ...


class ConnectFailure(Exception):
    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind


class IncompleteOutput(TimeoutError):
    """A command deadline expired; retain evidence without treating it as complete."""

    def __init__(self, output: str, outputs: dict[str, str] | None = None) -> None:
        super().__init__("명령 응답 시간 초과: 출력이 끝나기 전에 수집이 중단되었습니다.")
        self.output = output
        self.outputs = outputs


# ------------------------------------------------------------------ Netmiko (실장비)

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
MORE_RE = re.compile(r"-{2,}\s*More\s*-{2,}|--\s*More\s*--|Press any key to continue", re.I)
TRAILING_PROMPT_RE = re.compile(
    r"^\s*(?:<[^<>\r\n]{1,80}>|\[(?!\s*(?:confirm|error|y(?:es)?\s*/\s*n(?:o)?|n(?:o)?\s*/\s*y(?:es)?)\s*\])[^\[\]\r\n]{1,80}\])\s*$",
    re.I,
)


class NetmikoSession:
    """timing=True: 기존 백본 상태 추적기와 같은 방식(send_command_timing).
    프롬프트 모양에 의존하지 않아 배너·프롬프트가 특이한 장비에서도 동작합니다."""

    def __init__(self, conn: Any, timing: bool = False) -> None:
        self.conn = conn
        self.timing = timing
        self._incomplete = False

    QUIET_END = 8.0   # 프롬프트를 못 알아보는 장비: 이만큼 조용하면 출력이 끝난 것으로 봄

    def run(self, command: str, timeout: int) -> str:
        if self._incomplete:
            raise IncompleteOutput("")
        if self.timing:
            return strip_echo_and_prompt(self._run_timing(command, timeout), command)
        return self._send(self.conn.send_command, command, read_timeout=timeout,
                          strip_prompt=True, strip_command=True)

    BATCH_QUIET_END = 15.0   # 한꺼번에 보낸 뒤: 프롬프트를 못 알아보면 이만큼 조용할 때 끝으로 봄

    def _partial(self, raw: str, outputs: dict[str, str] | None = None) -> IncompleteOutput:
        # Late output from this command must never become evidence for the next one.
        self._incomplete = True
        return IncompleteOutput(raw, outputs)

    @staticmethod
    def _read_failure(exc: Exception) -> bool:
        # Netmiko's ReadTimeout does not inherit Python's TimeoutError.
        return isinstance(exc, (TimeoutError, EOFError, OSError)) or any(
            cls.__name__ in {"ReadTimeout", "ReadException", "SSHException"} for cls in type(exc).__mro__)

    def _send(self, sender: Callable, *args, **kwargs) -> str:
        """Keep channel evidence that native Netmiko discards on ReadTimeout."""
        c = self.conn
        read = c.read_channel
        write = c.write_channel
        chunks: list[str] = []

        def capture() -> str:
            data = read()
            if data:
                chunks.append(data)
            return data

        def send(data: str) -> None:
            self._write(data, "".join(chunks), writer=write)

        c.read_channel = capture
        c.write_channel = send
        try:
            return sender(*args, **kwargs)
        except Exception as exc:
            if isinstance(exc, IncompleteOutput):
                raise
            if self._read_failure(exc):
                raise self._partial("".join(chunks)) from exc
            raise
        finally:
            c.read_channel = read
            c.write_channel = write

    def _write(self, data: str, raw: str = "", commands: list[str] | None = None,
               writer: Callable | None = None) -> None:
        try:
            (writer or self.conn.write_channel)(data)
        except Exception as exc:
            # sendall can fail after transmitting a prefix; completion is unknown.
            outputs = self._split_batch(raw, commands) if commands else None
            raise self._partial(raw, outputs) from exc

    def _read_more(self, raw: str, commands: list[str] | None = None) -> str:
        try:
            return self.conn.read_channel()
        except Exception as exc:
            if self._read_failure(exc):
                outputs = self._split_batch(raw, commands) if commands else None
                raise self._partial(raw, outputs) from exc
            raise

    def run_batch(self, commands: list[str], timeout: float) -> dict[str, str] | None:
        """점검 명령을 한꺼번에 붙여 넣듯 보내고(엑셀에서 명령을 긁어 한 번에 치는 것처럼), 출력을
        '프롬프트+명령' 줄 기준으로 명령별로 나눕니다. 나누지 못하면 None → 예전처럼 하나씩 실행."""
        c = self.conn
        if self._incomplete:
            raise IncompleteOutput("")
        if not commands:
            return {}
        try:
            c.read_channel()                       # 남은 출력 버리기
        except Exception:
            pass
        self._write("\n".join(commands) + "\n", commands=commands)
        raw, quiet = "", time.time()
        end = time.time() + timeout
        last = commands[-1]
        complete = False
        while time.time() < end:
            time.sleep(0.15)
            data = self._read_more(raw, commands)
            if data:
                raw += data
                quiet = time.time()
                tail = _last_line(raw)
                if MORE_RE.search(ANSI_RE.sub("", tail)):
                    self._write(" ", raw, commands)
                continue
            lines = _lines(raw)
            if lines and self._is_prompt(lines[-1]) and any(self._echo_of(l, last) for l in lines) \
                    and time.time() - quiet > 0.5:
                complete = True
                break
            if time.time() - quiet > self.BATCH_QUIET_END:
                if MORE_RE.search(ANSI_RE.sub("", _last_line(raw))):
                    raise self._partial(raw, self._split_batch(raw, commands))
                complete = True
                break
        if not complete:
            lines = _lines(raw)
            complete = bool(lines and self._is_prompt(lines[-1]) and any(self._echo_of(l, last) for l in lines))
        if not complete:
            raise self._partial(raw, self._split_batch(raw, commands))
        return self._split_batch(raw, commands)

    def _echo_of(self, line: str, command: str) -> bool:
        """'<BB-3>display version' / '(WLC-01) #show cpu' 처럼 프롬프트 뒤에 명령이 붙은 줄인지"""
        line = ANSI_RE.sub("", line).rstrip()
        if not line.endswith(command):
            return False
        head = line[: len(line) - len(command)].rstrip()
        return bool(head) and self._is_prompt(head)

    def _split_batch(self, raw: str, commands: list[str]) -> dict[str, str] | None:
        lines = _lines(raw, keep_blank=True)
        idx, pos = [], 0
        for n, cmd in enumerate(commands):
            # 첫 명령은 프롬프트가 이미 앞에 찍혀 있어 명령만 있는 줄로 올 수 있음
            match = (lambda l, c=cmd: self._echo_of(l, c) or ANSI_RE.sub("", l).strip() == c) if n == 0 else \
                (lambda l, c=cmd: self._echo_of(l, c))
            j = next((k for k in range(pos, len(lines)) if match(lines[k])), None)
            if j is None:
                log.info("한꺼번에 실행: '%s' 줄을 찾지 못해 하나씩 실행으로 바꿈", cmd)
                return None
            idx.append(j)
            pos = j + 1
        out: dict[str, str] = {}
        for n, cmd in enumerate(commands):  # noqa: B007
            stop = idx[n + 1] if n + 1 < len(commands) else len(lines)
            body = lines[idx[n] + 1: stop]
            while body and (not ANSI_RE.sub("", body[-1]).strip() or self._is_prompt(body[-1])):
                body.pop()
            out[cmd] = "\n".join(MORE_RE.sub("", ANSI_RE.sub("", l)).rstrip() for l in body)
        return out

    def _is_prompt(self, line: str) -> bool:
        line = ANSI_RE.sub("", line).strip()
        if TRAILING_PROMPT_RE.match(line):
            return True
        bp = (getattr(self.conn, "base_prompt", "") or "").strip()
        return bool(bp) and line.endswith((">", "]", "#")) and bp in line and len(line) <= len(bp) + 4

    def _run_timing(self, command: str, timeout: int) -> str:
        """Comware 백본: 시간 기준으로 보내되, 장비 프롬프트(<이름>)가 다시 나올 때까지 끝까지 읽음.
        - 앞 명령에서 남은 출력은 먼저 버림(다음 명령 결과에 섞이지 않게)
        - 출력 중간에 2초 넘게 멈춰도 계속 기다림
        - '---- More ----'(화면 나눔)이 나오면 스페이스를 보내 나머지를 받음"""
        c = self.conn
        try:
            c.read_channel()                       # 남은 출력 버리기
        except Exception:
            pass
        deadline = time.time() + timeout
        raw = self._send(c.send_command_timing, command_string=command, strip_prompt=False,
                         strip_command=False, cmd_verify=False, read_timeout=timeout)
        quiet = time.time()
        paging = False
        while time.time() < deadline:
            lines = [l for l in raw.replace("\r", "\n").split("\n") if ANSI_RE.sub("", l).strip()]
            tail = lines[-1] if lines else ""
            if self._is_prompt(tail):
                return raw
            if MORE_RE.search(ANSI_RE.sub("", tail)):
                paging = True
                raw = raw[: raw.rfind(tail)] + "\n"
                self._write(" ", raw)
                quiet = time.time()
                time.sleep(0.3)
            time.sleep(0.2)
            more = self._read_more(raw)
            if more:
                raw += more
                paging = False
                quiet = time.time()
            elif time.time() - quiet > self.QUIET_END:
                if paging or re.match(r"^\s*(?:clear|reset)\b", command, re.I):
                    # A quiet channel is not proof of a completed counter reset.
                    raise self._partial(raw)
                return raw
        if self._is_prompt(_last_line(raw)):
            return raw
        raise self._partial(raw)

    def close(self) -> None:
        try:
            self.conn.disconnect()
        except Exception:
            pass

    def abort(self) -> None:
        """응답 없이 멈춘 세션을 강제로 끊어 기다리던 명령이 바로 끝나게 합니다."""
        for name in ("remote_conn", "remote_conn_pre"):
            obj = getattr(self.conn, name, None)
            try:
                if obj is not None:
                    obj.close()
            except Exception:
                pass


def _lines(raw: str, keep_blank: bool = False) -> list[str]:
    ls = (raw or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")
    return ls if keep_blank else [l for l in ls if ANSI_RE.sub("", l).strip()]


def _last_line(raw: str) -> str:
    ls = _lines(raw)
    return ls[-1] if ls else ""


def strip_echo_and_prompt(raw: str, command: str) -> str:
    lines = ANSI_RE.sub("", raw or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")
    lines = [MORE_RE.sub("", l).rstrip() if MORE_RE.search(l) else l for l in lines]
    while lines and not lines[0].strip():
        lines.pop(0)
    cmd = command.strip()
    if lines and cmd and lines[0].rstrip().endswith(cmd):
        prefix = lines[0].rstrip()[:-len(cmd)].strip()
        if not prefix or TRAILING_PROMPT_RE.fullmatch(prefix):
            lines.pop(0)
    while lines and (not lines[-1].strip() or TRAILING_PROMPT_RE.match(lines[-1])):
        lines.pop()
    return "\n".join(lines)


def _aruba_class():
    from netmiko.aruba.aruba_os import ArubaOsSSH

    class SafeArubaOsSSH(ArubaOsSSH):
        """enable 비밀번호가 없을 때 enable을 강제로 시도하지 않는 Aruba 세션."""

        def session_preparation(self) -> None:
            self.ansi_escape_codes = True
            self._test_channel_read(pattern=r"[>#]")
            self.set_base_prompt()
            if not self.check_enable_mode() and self.secret:
                self.enable()
            try:
                self.disable_paging(command="no paging")
            except Exception:
                pass

    return SafeArubaOsSSH


def probe_connection(host: str, port: int, protocol: str, timeout: float = 8.0) -> tuple[str, str]:
    """접속 실패 시 원인을 좁힙니다: 포트 열림 → SSH 배너 → 암호 방식 협상.

    반환 (kind, 사람이 읽을 메시지). 원인을 특정하지 못하면 ("", "").
    """
    proto = "Telnet" if protocol == "telnet" else "SSH"
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except socket.timeout:
        return "timeout", (f"{host}:{port} 응답 없음({int(timeout)}초): 관리망 경로, 방화벽/ACL, "
                           f"장비의 {proto} 허용 대상(접속 PC IP)을 확인하세요.")
    except ConnectionRefusedError:
        other = "Telnet(23)" if proto == "SSH" else "SSH(22)"
        return "refused", (f"{host}:{port} 연결 거부: 장비에서 {proto}가 꺼져 있거나 포트가 다릅니다. "
                           f"설정에서 접속 방식을 {other}로 바꿔 보세요.")
    except OSError as exc:
        return "connection", f"{host}:{port} 접속 실패: {safe_error(exc)}"
    if protocol == "telnet":
        sock.close()
        return "", ""
    try:
        import paramiko

        t = paramiko.Transport(sock)
        t.banner_timeout = timeout
        try:
            t.start_client(timeout=timeout)
        except paramiko.SSHException as exc:
            text = str(exc)
            remote = getattr(t, "remote_version", "") or ""
            if any(k in text.lower() for k in ("incompatible", "no acceptable", "no matching", "kex")):
                return "ssh_algo", (f"SSH 암호 방식이 맞지 않습니다(장비: {remote or '알 수 없음'}). "
                                    "오래된 장비가 쓰는 SHA-1 방식을 지원하는 최신 버전으로 업데이트하거나, "
                                    "설정에서 접속 방식을 Telnet으로 바꿔 보세요. "
                                    f"상세: {safe_error(text)}")
            if "banner" in text.lower() or "eof" in text.lower():
                return "ssh_banner", (f"{host}:{port}에서 SSH 응답이 없습니다. 이 포트가 SSH가 아니거나 "
                                      "장비가 접속 PC를 차단했을 수 있습니다. 상세: " + safe_error(text))
            return "ssh", f"SSH 협상 실패: {safe_error(text)}"
        finally:
            t.close()
    except Exception as exc:  # pragma: no cover - 방어
        return "", f"진단 중 오류: {type(exc).__name__}"
    finally:
        sock.close()
    return "", ""


class NetmikoDriver:
    def open(self, device: dict, cred: Credential, ssh: dict) -> Session:
        try:
            from netmiko import ConnectHandler
            from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException
        except ImportError as exc:  # pragma: no cover
            raise ConnectFailure("connection", "netmiko가 설치되어 있지 않습니다. requirements.txt를 설치하세요.") from exc
        # 접속 대기 시간(설정 → 접속 대기 시간, 기본 60초)
        timeout = int(ssh.get("connect_timeout", 60))
        protocol = device.get("protocol", "ssh")
        from .commands import PLATFORM_DEVICE_TYPE
        default_type = (PLATFORM_DEVICE_TYPE.get(device.get("platform") or "comware") if device["role"] == "BB"
                        else ROLE_DEVICE_TYPE[device["role"]])
        device_type = (device.get("device_type") or "").strip() or default_type
        if protocol == "telnet" and not device_type.endswith("_telnet"):
            device_type += "_telnet"
        port = int(device.get("port", 23 if protocol == "telnet" else 22))
        params = dict(
            device_type=device_type,
            host=device["host"],
            port=port,
            username=cred.username,
            password=cred.password,
            conn_timeout=timeout,
            auth_timeout=timeout,
            banner_timeout=timeout,
            timeout=timeout,
            # 백본은 기존 백본 도구와 같이 천천히(fast_cli 끔), 컨트롤러는 netmiko 기본(빠름)
            fast_cli=device["role"] != "BB",
        )
        if cred.secret:
            params["secret"] = cred.secret
        try:
            if device["role"] in ("MM", "WLC") and protocol != "telnet" and device_type == "aruba_os":
                conn = _aruba_class()(**params)
            else:
                conn = ConnectHandler(**params)
        except NetmikoAuthenticationException as exc:
            raise ConnectFailure("auth", "로그인 실패: 계정 또는 비밀번호를 확인하세요. "
                                 "(백본·MM·WLC 모두 설정 → 접속 계정 하나를 씁니다)") from exc
        except Exception as exc:
            kind, msg = probe_connection(device["host"], port, protocol, min(timeout, 10))
            if kind:
                raise ConnectFailure(kind, msg) from exc
            if isinstance(exc, NetmikoTimeoutException):
                raise ConnectFailure("timeout", f"접속 시간 초과({timeout}초): {safe_error(exc)}") from exc
            raise ConnectFailure("connection", f"접속 실패: {type(exc).__name__} {safe_error(exc)}") from exc
        # 백본은 기존 백본 상태 추적기와 동일하게 시간 기준 명령 실행
        # Comware 백본만 시간 기준(send_command_timing). ArubaOS-Switch는 프롬프트 기준(netmiko 기본)
        return NetmikoSession(conn, timing=device["role"] == "BB" and "comware" in device_type)


# ------------------------------------------------------------------ 수집

# 한꺼번에 실행한 출력을 명령별로 나누지 못한 장비(프로그램이 켜져 있는 동안 하나씩 실행)
NO_BATCH: set[str] = set()


def collect_device(
    driver: Driver,
    device: dict,
    specs: list[CommandSpec],
    cred: Credential | None,
    ssh: dict,
    progress: Callable[[str], None] | None = None,
    deadline: float | None = None,
    holder: dict | None = None,
) -> DeviceCollection:
    """deadline(시각)을 넘기면 남은 명령은 실행하지 않고 '시간 초과로 생략'으로 남깁니다.
    holder가 있으면 열린 세션을 holder["session"]에 넣어 밖에서 강제 종료할 수 있게 합니다."""
    progress = progress or (lambda _m: None)
    from .config import ssh_for

    ssh = ssh_for(device, ssh)  # 백본 / 컨트롤러 대기 시간 분리
    dc = DeviceCollection(device_id=device["id"], connected=False, started=time.time())
    if cred is None:
        dc.error = "접속 계정이 입력되지 않았습니다. 설정 → 접속 계정에서 입력하세요."
        dc.error_kind = "credential"
        dc.finished = time.time()
        return dc
    # Capture the account used for this operation, independently of later account edits.
    from .secure import Redactor

    redactors = [Redactor(), Redactor()]
    redactors[0].set_account(cred.username, cred.password)
    redactors[1].set_account(None, cred.secret)

    def mask(text: str) -> str:
        for redactor in redactors:
            text = redactor(text)
        return text
    retries = int(ssh.get("retries", 1))
    session = None
    last: ConnectFailure | None = None
    for attempt in range(retries + 1):
        try:
            progress(f"{device['name']} 접속 중")
            session = driver.open(device, cred, ssh)
            if holder is not None:
                holder["session"] = session
            break
        except ConnectFailure as exc:
            last = exc
            if exc.kind == "auth":
                break  # 계정 잠금 방지: 인증 실패는 재시도하지 않음
            if deadline and time.time() > deadline:
                break
            time.sleep(min(2.0, 0.5 * (attempt + 1)))
    if session is None:
        dc.error = mask(str(last)) if last else "접속 실패"
        dc.error_kind = last.kind if last else "connection"
        dc.finished = time.time()
        return dc
    dc.connected = True
    try:
        pre: dict[str, str | IncompleteOutput] = {}
        batch = getattr(session, "run_batch", None)
        bkey = f"{device.get('host')}:{device.get('port')}"
        if batch and ssh.get("batch", True) and len(specs) > 1 and bkey not in NO_BATCH:
            firsts = list(dict.fromkeys(s.commands[0] for s in specs if not check_console_command(s.commands[0])))
            total = max(int(ssh.get("command_timeout", 60)), max((s.timeout or 0) for s in specs)) * 2
            if deadline:
                total = max(5, min(total, deadline - time.time()))
            progress(f"{device['name']} 명령 {len(firsts)}개 한꺼번에 실행")
            t0 = time.time()
            try:
                pre = batch(firsts, total) or {}
            except IncompleteOutput as exc:
                # Do not resend a timed-out batch and mix late output into another command.
                outputs = exc.outputs or {}
                for i, command in enumerate(firsts):
                    if exc.outputs is not None and i < len(firsts) - 1:
                        pre[command] = outputs.get(command, "")
                    else:
                        partial = outputs.get(command, exc.output if i == 0 else "")
                        pre[command] = IncompleteOutput(partial)
            except Exception as exc:
                log.info("%s 한꺼번에 실행 실패(하나씩 실행): %s", device["name"], mask(safe_error(exc)))
                pre = {}
            dc.batch_seconds = round(time.time() - t0, 2) if pre else 0.0
            if not pre:
                NO_BATCH.add(bkey)      # 이 장비는 한꺼번에 나누기가 안 됨 → 이후에는 처음부터 하나씩
        for spec in specs:
            if deadline and time.time() > deadline:
                dc.results[spec.id] = CmdResult(spec.id, spec.label, spec.commands[0], "", False,
                                                "시간 초과로 생략(장비 응답이 너무 느려 이 장비 점검 제한 시간을 넘김)",
                                                0.0, spec.optional)
            else:
                dc.results[spec.id] = run_spec(session, spec, ssh, pre)
            result = dc.results[spec.id]
            for name in ("output", "error", "command", "label"):
                setattr(result, name, mask(getattr(result, name)))
            progress(f"{device['name']} {spec.label}")
    finally:
        session.close()
    dc.finished = time.time()
    return dc


def run_spec(session: Session, spec: CommandSpec, ssh: dict,
             pre: dict[str, str | IncompleteOutput] | None = None) -> CmdResult:
    """대체 명령을 차례로 시도. 거부되거나(expect가 있을 때) 기대한 값이 없으면 다음 명령."""
    timeout = max(spec.timeout or 0, int(ssh.get("command_timeout", 60)))
    started = time.time()
    first_ok: tuple[str, str] | None = None
    output, error, used = "", "", spec.commands[0]
    for cmd in spec.commands:
        used = cmd
        reason = check_console_command(cmd)
        if reason:
            output, error = "", reason
            break
        try:
            if pre and cmd in pre:                       # 한꺼번에 실행한 결과
                if isinstance(pre[cmd], IncompleteOutput):
                    raise pre[cmd]
                output = clean(pre[cmd])
            else:
                output = clean(session.run(cmd, timeout))
        except IncompleteOutput as exc:
            output, error = clean(exc.output), str(exc)
            break
        except Exception as exc:
            output, error = "", f"명령 실패: {type(exc).__name__} {safe_error(exc)}"
            continue
        if looks_like_error(output):
            error = "장비가 명령을 지원하지 않거나 권한이 없습니다."
            continue
        if not output.strip():
            if "|" in cmd:   # include 같은 필터 결과가 비면 '해당 줄 없음'(정상)으로 봄
                error = ""
                break
            error = "빈 출력"
            continue
        if spec.expect and not re.search(spec.expect, output):
            first_ok = first_ok or (cmd, output)
            error = "기대한 값이 출력에 없습니다."
            continue
        error = ""
        break
    else:
        if first_ok:  # 해석 가능한 출력은 없지만 응답은 있었음 → 원본 확인용으로 남김
            used, output = first_ok
            error = ""
    ok = not error and (bool(output.strip()) or "|" in used)
    return CmdResult(spec.id, spec.label, used, output, ok, error, round(time.time() - started, 2), spec.optional)
