"""역할별 읽기 전용 점검 명령.

여러 명령이 적힌 항목은 앞의 명령이 '미지원'으로 거부되면 다음 명령을 시도합니다.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CommandSpec:
    id: str
    label: str
    commands: tuple[str, ...]
    optional: bool = False          # 실패해도 장비 상태를 '확인 불가'로 만들지 않음
    cluster: bool = False           # 클러스터 대표 WLC 1대에서만 실행
    timeout: int = 0                # 0이면 기본값 사용
    expect: str = ""                # 출력에 이 패턴이 없으면 다음 대체 명령을 시도(정규식)


IFNET_COMMAND = "show logbuffer reverse | inc IFNET"
IFNET_SPEC = CommandSpec("ifnet", "IFNET 변동", (IFNET_COMMAND,), optional=True, timeout=90)

BB_COMMANDS: tuple[CommandSpec, ...] = (
    CommandSpec("version", "버전·가동시간", ("display version",)),
    CommandSpec("cpu", "CPU", ("show cpu summary", "display cpu-usage summary", "display cpu-usage"),
                expect=r"\d+(?:\.\d+)?\s*%"),
    CommandSpec("memory", "메모리", ("show memory summary", "display memory summary", "display memory"),
                expect=r"(?i)free"),
    CommandSpec("device", "슬롯/IRF 멤버", ("display device",), optional=True),
    CommandSpec("power", "전원", ("display power",), optional=True),
    CommandSpec("fan", "팬", ("display fan",), optional=True),
    CommandSpec("interface", "인터페이스", ("display interface brief",), timeout=45),
    CommandSpec("lagg", "LACP(링크 집계)", ("display link-aggregation summary",), optional=True),
    CommandSpec("ospf", "OSPF 인접", ("display ospf peer",), optional=True),
    CommandSpec("vrrp", "VRRP", ("display vrrp", "show vrrp"), optional=True),
    CommandSpec("log", "로그(최근순)", ("show logbuffer reverse", "display logbuffer reverse"), optional=True, timeout=90),
    # 링크 CRC: 포트별 'N CRC' → 관리자 확인 이후 30개 이상 늘어난 링크를 관리자 확인 목록에
    CommandSpec("crc", "링크 CRC", ("display interface",), optional=True, timeout=90),
)

# ArubaOS-Switch 백본(예: 서울·태평 Aruba 3810M, KB.16.x). 판정 항목은 Comware 백본과 같게 맞춤.
# show system 한 번으로 버전·가동시간·메모리를 함께 읽음(명령 수를 줄여 빠르게).
AOSS_BB_COMMANDS: tuple[CommandSpec, ...] = (
    CommandSpec("version", "버전·가동시간·메모리", ("show system",), expect=r"(?i)memory"),
    CommandSpec("cpu", "CPU", ("show cpu",), expect=r"(?i)percent\s+busy"),
    CommandSpec("power", "전원", ("show system power-supply",), optional=True),
    CommandSpec("fan", "팬", ("show system fans",), optional=True),
    CommandSpec("interface", "인터페이스", ("show interfaces brief",), timeout=45),
    CommandSpec("lagg", "LACP(트렁크)", ("show lacp",), optional=True),
    CommandSpec("ospf", "OSPF 인접", ("show ip ospf neighbor",), optional=True),
    CommandSpec("vrrp", "VRRP", ("show vrrp",), optional=True),
    CommandSpec("log", "로그(최근순)", ("show logging -r",), optional=True, timeout=90),
    # 포트별 수신 에러(Errors Rx: CRC·FCS 등) — 관리자 확인에서 1개 이상인 포트만 지움
    CommandSpec("crc", "포트 수신 에러(Errors Rx)", ("show interfaces",), optional=True, timeout=60),
)

CTRL_CPU = CommandSpec("cpu", "CPU", ("show cpu", "show cpuload"), expect=r"(?i)user\s*[:=]?\s*\d")
CTRL_MEM = CommandSpec("memory", "메모리", ("show memory",), expect=r"(?i)used")
CTRL_CLOCK = CommandSpec("clock", "시간", ("show clock",), expect=r"\d{1,2}:\d{2}:\d{2}", optional=True)

MM_COMMANDS: tuple[CommandSpec, ...] = (
    CommandSpec("version", "버전·가동시간", ("show version",)),
    CTRL_CPU,
    CTRL_MEM,
    CTRL_CLOCK,
    CommandSpec("switches", "관리 컨트롤러 상태", ("show switches",), timeout=45),
)

WLC_COMMANDS: tuple[CommandSpec, ...] = (
    CommandSpec("version", "버전·가동시간", ("show version",)),
    CTRL_CPU,
    CTRL_MEM,
    CTRL_CLOCK,
    # 로그는 한 번만 받아서 CRIT / ALRT / EMERG / VRRP 상태 변경 / 13352 INFO 로 나눠 셈
    # (예전: show log all | include … 를 5번 실행 → 장비가 로그 전체를 5번 검색해 느림)
    CommandSpec("wlog", "로그(CRIT·ALRT·EM·VRRP·13352)", ("show log all",), optional=True, timeout=90),
    CommandSpec("vrrp", "VRRP", ("show vrrp",), optional=True),
    CommandSpec("port", "포트 링크 이벤트", ("show port link-event",), optional=True),
    CommandSpec("acl", "ACL", ("show acl acl-table | include Total",), optional=True),
    CommandSpec("radius", "RADIUS 인증 서버", ("show aaa authentication-server radius statistics",), optional=True),
    CommandSpec("ap", "am 모드 확인", ("show ap bss-table | include AP | include 5Ghz | include am",), optional=True),
)

CLUSTER_COMMANDS: tuple[CommandSpec, ...] = (
    CommandSpec("membership", "클러스터 멤버십", ("show lc-cluster group-membership",), cluster=True),
    CommandSpec("load", "Client 분배", ("show lc-cluster load distribution client",), cluster=True),
    CommandSpec("ap_load", "AP 분배", ("show lc-cluster load distribution ap",), cluster=True, optional=True),
)

ROLE_COMMANDS = {"BB": BB_COMMANDS, "MM": MM_COMMANDS, "WLC": WLC_COMMANDS}
ROLE_DEVICE_TYPE = {"BB": "hp_comware", "MM": "aruba_os", "WLC": "aruba_os"}
# 백본 OS: comware(서초 HPE 5940 등) / aos-s(ArubaOS-Switch: Aruba 3810M 등)
BB_PLATFORMS = {"comware": "HPE Comware", "aos-s": "ArubaOS-Switch (3810M 등)"}
PLATFORM_DEVICE_TYPE = {"comware": "hp_comware", "aos-s": "aruba_procurve"}
ROLE_LABEL = {"BB": "백본", "MM": "Mobility Master", "WLC": "WLC"}


def commands_for(role: str, extra: list[str] | None = None, platform: str = "") -> list[CommandSpec]:
    specs = list(AOSS_BB_COMMANDS if role == "BB" and platform == "aos-s" else ROLE_COMMANDS[role])
    if role=="BB" and platform=="comware":
        specs.append(IFNET_SPEC)
    for i, cmd in enumerate(extra or []):
        if cmd.strip():
            reason = check_console_command(cmd)
            if reason:
                raise ValueError(f"추가 명령: {reason}")
        cmd = cmd.strip()
        if cmd:
            specs.append(CommandSpec(f"extra{i + 1}", cmd, (cmd,), optional=True))
    return specs


# ------------------------------------------------------------------ 직접 확인(콘솔) 안전 검사

ALLOWED_PREFIXES = ("show ", "display ")
BLOCKED_WORDS = {
    "reload", "reboot", "reset", "delete", "erase", "format", "write", "save", "copy", "move",
    "rename", "configure", "config", "system-view", "undo", "debug", "debugging", "clear",
    "shutdown", "tech-support", "boot", "upgrade", "install", "commit", "apply", "terminal",
    "ping", "traceroute", "tracert", "telnet", "ssh", "start", "restart", "exit", "quit",
}


def check_console_command(command: str) -> str | None:
    """허용되지 않으면 이유 문자열, 허용되면 None."""
    cmd = " ".join(command.strip().split())
    if not cmd:
        return "명령을 입력하세요."
    if len(cmd) > 200:
        return "명령이 너무 깁니다(최대 200자)."
    if any(ch in command for ch in ";`$&<>") or not command.isprintable():
        return "여러 명령을 한 번에 실행할 수 없습니다."
    low = cmd.lower() + " "
    if not low.startswith(ALLOWED_PREFIXES):
        return "조회 명령(show / display)만 실행할 수 있습니다."
    words = set(low.replace("|", " ").split())
    hit = words & BLOCKED_WORDS
    if hit:
        return f"안전을 위해 '{sorted(hit)[0]}'가 포함된 명령은 실행하지 않습니다."
    return None
