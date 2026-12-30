"""장비 없이 화면과 판단 로직을 확인하는 데모 모드.

실제 장비 명령 출력과 같은 형식의 텍스트를 만들어 같은 파서·판단 로직을 거치게 합니다.
주소는 문서용 예약 대역(192.0.2.0/24, 198.51.100.0/24)만 사용합니다.
"""

from __future__ import annotations

import math
import random
import time
from datetime import datetime

from .collector import ConnectFailure

DEMO_CONFIG = {
    "site_name": "데모 사업장",
    # 사업장 구성: 서초 백본 4대(Comware), MM 2대, WLC 8대 + 다른 사업장 백본(서울·태평, Aruba 3810M)
    "devices": (
        [{"id": f"bb{i}", "name": f"백본 {i}호기", "role": "BB", "host": f"192.0.2.{i}", "site": "서초"} for i in range(1, 5)]
        + [{"id": f"mm{i}", "name": f"MM-0{i}", "role": "MM", "host": f"192.0.2.{9 + i}"} for i in range(1, 3)]
        # WLC: IN 클러스터 4대(7240XM) + OUT 클러스터 4대(7210)
        + [{"id": f"wlc{i}", "name": f"WLC-{'IN' if i <= 4 else 'OUT'}-0{(i - 1) % 4 + 1}", "role": "WLC",
            "host": f"198.51.100.{10 + i}", "cluster": "IN" if i <= 4 else "OUT", "cluster_primary": i in (1, 5)}
           for i in range(1, 9)]
        + [{"id": "snu-bb", "name": "서울 백본", "role": "BB", "host": "192.0.2.60", "site": "서울", "platform": "aos-s"},
           {"id": "tpr-bb", "name": "태평 백본", "role": "BB", "host": "192.0.2.70", "site": "태평", "platform": "aos-s"}]
        # 개발망(서초와 같이 운영): 백본 2대(3810M) + IN 컨트롤러 2대(7240XM) + OUT 컨트롤러 2대(7220)
        + [{"id": f"dev-bb{i}", "slot": f"dev-bb{i}", "name": f"개발망 백본 {i}호기", "role": "BB", "host": f"192.0.2.{80 + i}",
            "site": "개발망", "platform": "aos-s"} for i in (1, 2)]
        + [{"id": f"dev-{c.lower()}{i}", "slot": f"dev-{c.lower()}{i}", "name": f"개발망 {c} 컨트롤러 {i}호기", "role": "WLC",
            "host": f"198.51.100.{30 + i + (2 if c == 'OUT' else 0)}", "site": "개발망", "cluster": f"개발 {c}"}
           for c in ("IN", "OUT") for i in (1, 2)]
    ),
    "schedule": {"enabled": True, "interval_minutes": 60, "align_to_clock": True},
}

BACKFILL_RUNS = 24
VRRP_SWAP_AT = 18   # 이 회차부터 bb3 → bb4로 Vlan20 VRRP Master 절체(데모)
INCIDENT_AT = 20    # bb3 XGE1/0/2 Down → LACP·OSPF 영향, 2회 뒤 복구(데모)
BASE_UPTIME_DAYS = {"BB": 86, "MM": 41, "WLC": 25}


def _seed(dev_id: str) -> int:
    import zlib

    return zlib.crc32(dev_id.encode())


class DemoSession:
    def __init__(self, world: "DemoWorld", device: dict) -> None:
        self.world = world
        self.device = device

    def run(self, command: str, timeout: int) -> str:
        time.sleep(self.world.rng.uniform(0.05, 0.25) * self.world.speed)
        return self.world.output(self.device, command)

    def close(self) -> None:
        pass


class DemoWorld:
    """DemoDriver 역할도 함께 합니다(open/begin_run)."""

    def __init__(self, speed: float = 1.0) -> None:
        self.index = 0
        self.ts = time.time()
        self.speed = speed
        self.rng = random.Random(7)
        self.reboot_at: dict[str, float] = {}
        # 현재 설정의 장비 목록(데모 설정을 바꿔도 따라감). app.py가 지정, 기본은 DEMO_CONFIG
        self.devices_provider = lambda: DEMO_CONFIG["devices"]
        self.vrrp_ts: float | None = None
        self.crc_reset: dict[tuple[str, str], int] = {}
        self.radius_reset: dict[str, int] = {}   # RADIUS 통계를 지운 회차
        self.port_reset: dict[str, int] = {}     # 포트 링크 이벤트를 지운 회차
        self.port_err_reset: dict[tuple[str, str], int] = {}   # 3810M 포트 에러를 지운 회차   # 관리자가 지운(reset counters) 회차
        self.incident_ts: float | None = None
        self.recover_ts: float | None = None

    def _devs(self, role: str) -> list[dict]:
        return [d for d in self.devices_provider() if d["role"] == role and d.get("enabled", True)]

    def _model(self, dev: dict) -> str:
        if dev["role"] == "MM":
            return "ArubaMM-VA"
        c = dev.get("cluster") or ""
        return "Aruba7220" if c == "개발 OUT" else "Aruba7210" if c == "OUT" else "Aruba7240XM"

    def _same_cluster(self, dev: dict) -> list[dict]:
        return [w for w in self._devs("WLC") if w.get("cluster", "") == dev.get("cluster", "")]

    def _role(self, dev_id: str) -> str:
        return next((d["role"] for d in self.devices_provider() if d["id"] == dev_id),
                    "BB" if dev_id.startswith("bb") else "MM" if dev_id.startswith("mm") else "WLC")

    # Driver 인터페이스
    def begin_run(self, ts: float) -> None:
        self.ts = ts
        self.rng = random.Random(1000 + self.index)
        self.index += 1
        if self.i == INCIDENT_AT:
            self.incident_ts = ts - 187    # bb3 포트 Down(데모)
        if self.i == INCIDENT_AT + 2:
            self.recover_ts = ts - 1500    # 복구
        if self.i == VRRP_SWAP_AT:
            self.vrrp_ts = ts - 1260   # 점검 21분 전 VRRP 절체(데모)

    def open(self, device: dict, cred, ssh: dict) -> DemoSession:
        time.sleep(self.rng.uniform(0.1, 0.4) * self.speed)
        if device["id"] == "wlc2" and self.i in (14, 15):
            raise ConnectFailure("timeout", "접속 시간 초과(15초): 관리망 경로와 SSH 허용 여부를 확인하세요.")
        if cred is None:
            raise ConnectFailure("credential", "계정 없음")
        return DemoSession(self, device)

    @property
    def i(self) -> int:
        return self.index - 1

    # ------------------------------------------------------------- 상태
    def hour_factor(self) -> float:
        h = datetime.fromtimestamp(self.ts).hour + datetime.fromtimestamp(self.ts).minute / 60
        day = max(0.0, math.sin((h - 6) / 14 * math.pi)) if 6 <= h <= 20 else 0.0
        return 0.12 + 0.88 * day

    def cpu(self, dev_id: str) -> float:
        role = self._role(dev_id)
        base = {"BB": 8, "MM": 9, "WLC": 14}[role] + _seed(dev_id) % 6
        v = base + 10 * self.hour_factor() * (1 if role == "WLC" else 0.4) + self.rng.uniform(-3, 3)
        if dev_id == "bb4" and self.i >= 21:
            v = 52 + self.rng.uniform(0, 9)
        return round(max(1, v), 1)

    def mem(self, dev_id: str) -> float:
        base = {"BB": 40, "MM": 45, "WLC": 36}[self._role(dev_id)] + _seed(dev_id) % 4
        v = base + 4 * self.hour_factor() + self.rng.uniform(-1, 1)
        if dev_id == "mm2" and 30 <= self.i < 32:
            v = 74 + self.rng.uniform(0, 2)
        return round(v, 1)

    def uptime(self, dev_id: str) -> int:
        if dev_id == "wlc2" and self.i >= 16:
            return int((self.i - 16) * 3600 + 1500)
        return int(BASE_UPTIME_DAYS[self._role(dev_id)] * 86400 + _seed(dev_id) % 7200 + self.i * 3600)

    def wlc_down(self, dev_id: str) -> bool:
        return dev_id == "wlc2" and self.i in (14, 15)

    def clients(self, group: list[dict] | None = None) -> dict[str, tuple[int, int]]:
        f = self.hour_factor()
        out = {}
        for d in (group if group is not None else self._devs("WLC")):
            k, ip = d["id"], d["host"]
            if self.wlc_down(k):
                continue
            peak = 160 if d.get("cluster") == "OUT" else 410  # OUT(7210)은 수용량이 작음
            # 장비·회차마다 고정된 난수, 흔들림은 값에 비례(±6%): 새벽처럼 Client가 적은 시간에도
            # 실행 순서·시간대에 따라 우연히 'Client 낮음'이 생기지 않게
            r = random.Random(f"{k}-{self.index}")
            a = int(peak * f * (1 + r.uniform(-0.06, 0.06)))
            if k == "wlc3" and self.i >= 23:
                a = int(a * 0.08)
            s = int(peak * 0.97 * f * (1 + r.uniform(-0.06, 0.06)))
            out[ip] = (max(0, a), max(0, s))
        return out

    # ------------------------------------------------------------- 출력 생성
    def output(self, dev: dict, command: str) -> str:
        c = " ".join(command.lower().split())
        did = dev["id"]
        if dev["role"] == "BB":
            return self._aoss(did, dev, c) if dev.get("platform") == "aos-s" else self._comware(did, dev, c)
        return self._aruba(did, dev, c)

    def _aoss(self, did: str, dev: dict, c: str) -> str:
        """ArubaOS-Switch 백본(Aruba 3810M, KB.16.01.0009) 데모 출력. 태평는 12~13회차에 포트 3 Down."""
        model = "JL075A" if did == "snu-bb" else "JL074A"
        port_down = did == "tpr-bb" and self.i in (12, 13)
        stamp = lambda mins: datetime.fromtimestamp(self.ts - mins * 60).strftime("%m/%d/%y %H:%M:%S")
        if c == "clear statistics global":
            for n in range(1, 9):                        # 관리자 확인 지우기: 모든 포트 카운터 0부터
                self.port_err_reset[(did, str(n))] = self.i
            return ""
        if c == "show interfaces":
            # 포트 카운터 표. 태평 5번·개발망 백본 1호기 2번 포트에 수신 에러가 조금씩 쌓임
            errs = {("tpr-bb", "5"): 3, ("dev-bb1", "2"): 1}
            rows = []
            for n in range(1, 9):
                p = str(n)
                e = errs.get((did, p), 0)
                if (did, p) in self.port_err_reset:
                    e = 0
                rows.append(f"  {p:<12} {123456789 * n:>14,} {234567 * n:>14,} {e:>9} {0:>9} off  0")
            return ("\n Status and Counters - Port Counters\n\n"
                    "                                                                 Flow Bcast\n"
                    "  Port         Total Bytes    Total Frames   Errors Rx Drops Tx  Ctrl Limit\n"
                    "  ------------ -------------- -------------- --------- --------- ---- -----\n" + "\n".join(rows))
        if c == "show system":
            total = 1001840640
            free = int(total * (100 - self.mem(did)) / 100)
            days = 120 + _seed(did) % 30 + self.i // 24
            return ("\n Status and Counters - General System Information\n\n"
                    f"  System Name        : {dev['name']}\n  Software revision  : {'KB.16.10.0011' if dev.get('site') == '개발망' else 'KB.16.01.0009'}        Base MAC Addr      : 941882-0a0b0c\n"
                    f"  ROM Version        : KB.16.01.0008        Serial Number      : SG{_seed(did) % 100000000:08d}\n\n"
                    f"  Up Time            : {days} days             Memory   - Total   : {total:,}\n"
                    f"  CPU Util (%)       : {self.cpu(did):.0f}                               Free    : {free:,}\n\n"
                    "  IP Mgmt  - Pkts Rx : 1234567              Packet   - Total   : 6600\n"
                    "             Pkts Tx : 1234000              Buffers    Free    : 4345\n")
        if c == "show cpu":
            v = self.cpu(did)
            return (f"{v - 1:.0f} percent busy, from 300 sec ago\n1 sec ave: {v + 1:.0f} percent busy\n"
                    f"5 sec ave: {v:.0f} percent busy\n1 min ave: {v:.0f} percent busy")
        if c == "show interfaces brief":
            rows = [("1", "Up"), ("2", "Up"), ("3", "Down" if port_down else "Up"), ("4", "Up"), ("A1", "Up"), ("A2", "Up")]
            return ("\n Status and Counters - Port Status\n\n                         | Intrusion                           Flow  Bcast\n"
                    "  Port         Type      | Alert     Enabled Status Mode       Ctrl  Limit\n"
                    "  ------------ --------- + --------- ------- ------ ---------- ----- ------\n"
                    + "\n".join(f"  {p:<12} {'SFP+SR' if model == 'JL075A' else '100/1000T':<9} | No        Yes     {st:<6} "
                                f"{'10GigFD' if model == 'JL075A' else '1000FDx':<10} off   0" for p, st in rows))
        if c == "show lacp":
            return ("\n                           LACP\n\n   PORT   LACP      TRUNK     PORT      LACP      LACP\n"
                    "   NUMB   ENABLED   GROUP     STATUS    PARTNER   STATUS\n   ----   -------   -------   -------   -------   -------\n"
                    "   A1     Active    Trk1      Up        Yes       Success\n   A2     Active    Trk1      Up        Yes       Success")
        if c == "show ip ospf neighbor":
            peer = "192.0.2.1" if did == "snu-bb" else "192.0.2.2"
            return ("\n OSPF Neighbor Information\n\n  Router ID       Pri IP Address      NbIfState State    Rxmt QLen Events\n"
                    "  --------------- --- --------------- --------- -------- --------- ------\n"
                    f"  {peer:<15} 1   {peer:<15} DR        FULL     0         6")
        if c == "show vrrp":
            return ("\n VRRP Virtual Router Statistics Information\n\n  VLAN ID                            : 10\n"
                    "  Virtual Router ID                  : 1\n  Protocol                           : IPv4\n"
                    "  State                              : Master\n")
        if c == "show system power-supply":
            return ("\n Power Supply Status:\n\n  PS#   Model     Serial      State           AC/DC  + V        Wattage   Max\n"
                    "  ----- --------- ----------- --------------- ----------------- --------- ------\n"
                    "  1     JL085A    CN00000001  Powered         AC 120V/240V      62        250\n"
                    "  2     JL085A    CN00000002  Powered         AC 120V/240V      60        250")
        if c == "show system fans":
            return "\nFan Information\n  Num  | State       | Failures\n-------+-------------+----------\nSys-1  | Fan OK      | 0\nSys-2  | Fan OK      | 0"
        if c == "show logging -r":
            lines = [" Keys:   W=Warning   I=Information", "         M=Major     D=Debug  E=Error",
                     "----  Reverse event Log listing: Events Since Boot  ----"]
            if did == "tpr-bb" and self.i >= 12:
                down_at = (self.i - 12) * 60 + 7
                if self.i >= 14:
                    lines.append(f"I {stamp(down_at - 115)} 00076 ports: port 3 is now on-line")
                lines.append(f"W {stamp(down_at)} 00077 ports: port 3 is now off-line")
            lines += [f"I {stamp(30)} 00179 mgr: SME SSH from 192.0.2.50 - MANAGER Mode",
                      f"I {stamp(600)} 00076 ports: port A1 is now on-line"]
            return "\n".join(lines)
        return "Invalid input: " + c.split()[-1] if c else ""

    @staticmethod
    def _fmt_up_aruba(sec: int) -> str:
        d, r = divmod(sec, 86400)
        h, r = divmod(r, 3600)
        m, s = divmod(r, 60)
        return f"{d} days {h} hours {m} minutes {s} seconds"

    def _aruba(self, did: str, dev: dict, c: str) -> str:
        name = dev["name"]
        if c == "show version":
            model = self._model(dev)
            return (f"Aruba Operating System Software.\nArubaOS (MODEL: {model}), Version {'8.10.0.10' if dev.get('site') == '개발망' else '8.10.0.7'}\n"
                    "Compiled on 2023-09-05 at 11:51:01 UTC (build 88523) by p4build\n"
                    f"Switch uptime is {self._fmt_up_aruba(self.uptime(did))}\nReboot Cause: User reboot")
        if c in ("show cpuload", "show cpu"):
            v = self.cpu(did)
            u = round(v * 0.45, 1)
            return f"user {u}%, system {round(v - u, 1)}%, idle {round(100 - v, 1)}%"
        if c == "show clock":
            return datetime.fromtimestamp(self.ts).strftime("%a %b %d %H:%M:%S.123 KST %Y")
        if c == "show memory":
            total = 15995392 if dev["role"] == "MM" else 3949512
            used = int(total * self.mem(did) / 100)
            return f"Memory (Kb): total: {total}, used: {used}, free: {total - used}"
        if c == "show switches" and dev["role"] == "MM":
            lines = ["All Switches", "------------",
                     "IP Address      IPv6 Address  Name        Location   Type     Model        Version            Status  Configuration State  Config Sync Time (sec)  Config ID",
                     "----------      ------------  ----        --------   ----     -----        -------            ------  -------------------  ----------------------  ---------"]
            rows = [(m["host"], m["name"][:11], "master" if i == 0 else "standby", "ArubaMM-VA", "up", "UPDATE SUCCESSFUL")
                    for i, m in enumerate(self._devs("MM"))]
            for w in self._devs("WLC"):
                down = self.wlc_down(w["id"])
                rows.append((w["host"], w["name"][:11], "MD", self._model(w)[:12], "down" if down else "up",
                             "UPDATE REQUIRED" if down else "UPDATE SUCCESSFUL"))
            for ip, n, t, m, st, cs in rows:
                lines.append(f"{ip:<16}None          {n:<12}Building1  {t:<9}{m:<13}8.10.0.7_88523     {st:<8}{cs:<21}0                       215")
            lines += ["", f"Total Switches:{len(rows)}"]
            return "\n".join(lines)
        if c == "show lc-cluster group-membership":
            lines = ["Cluster Info Table", "------------------",
                     "Type IPv4 Address    Priority Connection-Type STATUS",
                     "---- --------------- -------- --------------- ------"]
            group = self._same_cluster(dev)
            leader = (group or [{"id": ""}])[0]["id"]
            for w in group:
                k, ip = w["id"], w["host"]
                if self.wlc_down(k):
                    lines.append(f"peer {ip:<15}      128    L2-Connected DISCONNECTED")
                    continue
                if k == leader:
                    lines.append(f"self {ip:<15}      128             N/A CONNECTED (Leader)")
                else:
                    ms = self.rng.randint(20, 90)
                    lines.append(f"peer {ip:<15}      128    L2-Connected CONNECTED (Member, last HBT_RSP {ms}ms ago, RTD = 0.{self.rng.randint(100, 499)} ms)")
            return "\n".join(lines)
        if c == "show lc-cluster load distribution client":
            lines = ["Cluster Load Distribution for Clients", "-------------------------------------",
                     "Type IPv4 Address    Active Clients Standby Clients",
                     "---- --------------- -------------- ---------------"]
            group = self._same_cluster(dev)
            cl = self.clients(group)
            for ip, (a, s) in cl.items():
                t = "self" if ip == dev["host"] else "peer"
                lines.append(f"{t} {ip:<15} {a:>14} {s:>15}")
            lines.append(f"Total: Active Clients {sum(a for a, _ in cl.values())} Standby Clients {sum(s for _, s in cl.values())}")
            return "\n".join(lines)
        if dev["role"] == "WLC":
            out = self._aruba_wlc_extra(did, dev, c)
            if out is not None:
                return out
        if c.startswith("show "):
            return f"Demo output for '{c}' on {name}.\n(데모 모드에서는 일부 명령만 실제와 같은 형식으로 응답합니다.)"
        return "% Invalid input detected at '^' marker."

    def _aruba_wlc_extra(self, did: str, dev: dict, c: str) -> str | None:
        """WLC 추가 점검 명령(데모): 로그, VRRP, 포트 링크 이벤트, ACL, RADIUS, AP 분배."""
        st = lambda mins: datetime.fromtimestamp(self.ts - mins * 60).strftime("%b %d %H:%M:%S")
        if c == "show log all":
            lines = [f"{st(5)}  stm[3528]: <501106> <NOTI> |stm|  Assoc success @ 10:52 AM: Station ab:cd:ef:00:11:22",
                     f"{st(18)}  authmgr[4120]: <13352> <INFO> |authmgr|  User authentication success: radius",
                     f"{st(95)}  sapd[1820]: <404003> <WARN> |AP AP-1F-03@198.51.100.201 sapd|  AM: Interfering AP detected",
                     f"{st(300)}  nanny[1102]: <303022> <CRIT> |nanny|  Process /mswitch/bin/dbstart restarted (old)"]
            if did == "wlc6" and self.i % 6 == 5:      # 가끔 CRIT
                lines.insert(0, f"{st(12)}  fpapps[2201]: <313293> <CRIT> |fpapps|  Port GE0/0/1 link flap detected")
            if did == "wlc1" and self.i == 22:          # 한 번 VRRP 상태 변경
                lines.insert(0, f"{st(25)}  vrrpd[2105]: <312210> <WARN> |vrrpd|  VRRP state transitioned from BACKUP to MASTER (vrid 10)")
            return "\n".join(lines)
        if c == "show vrrp" and did == "dev-in2":
            # 개발망 IN 2호기: Master 1개만 운영, 나머지 그룹은 일부러 내려 둠
            return ("Virtual Router 31:\n    Description \n    Admin State UP, VR State MASTER\n"
                    "    IP Address 198.51.100.131, MAC Address 00:00:5e:00:01:1f, vlan 31\n"
                    "    Priority 120, Advertisement 1 sec, Preemption Enable Delay 0\n    Auth type NONE ********\n    tracking is not enabled\n"
                    "Virtual Router 32:\n    Description \n    Admin State DOWN, VR State INIT\n"
                    "    IP Address 198.51.100.132, MAC Address 00:00:5e:00:01:20, vlan 32\n"
                    "    Priority 100, Advertisement 1 sec, Preemption Enable Delay 0\n    Auth type NONE ********\n    tracking is not enabled\n"
                    "Virtual Router 33:\n    Description \n    Admin State DOWN, VR State INIT\n"
                    "    IP Address 198.51.100.133, MAC Address 00:00:5e:00:01:21, vlan 33\n"
                    "    Priority 100, Advertisement 1 sec, Preemption Enable Delay 0\n    Auth type NONE ********\n    tracking is not enabled")
        if c == "show vrrp":
            group = self._same_cluster(dev)
            master = bool(group) and group[0]["id"] == did
            return (f"Virtual Router {10 if dev.get('cluster') != 'OUT' else 20}:\n    Description \n"
                    f"    Admin State UP, VR State {'MASTER' if master else 'BACKUP'}\n"
                    f"    IP Address 198.51.100.{100 if dev.get('cluster') != 'OUT' else 110}, MAC Address 00:00:5e:00:01:0a, "
                    f"vlan {10 if dev.get('cluster') != 'OUT' else 20}\n"
                    f"    Priority {120 if master else 100}, Advertisement 1 sec, Preemption Enable Delay 0\n"
                    "    Auth type NONE ********\n    tracking is not enabled")
        if c == "clear aaa authentication-server radius statistics":
            self.radius_reset[did] = self.i
            return ""
        if c == "clear port link-event":
            self.port_reset[did] = self.i
            return ""                                            # 관리자 확인 지우기: 데모도 카운터를 0부터 다시 셈
        if c == "show port link-event":
            f = lambda i: (2 if i >= 21 else 0) + (3 if i >= 22 else 0) if did == "wlc7" else 0   # WLC-OUT-03 포트 흔들림
            r0 = self.port_reset.get(did)                          # 지운 뒤에는 0부터 다시 셈
            flaps = f(self.i) - (f(r0) if r0 is not None else 0)
            base = 0 if r0 is not None else 1
            return ("Port Link Event Statistics\n--------------------------\n"
                    "Port     Link Up  Link Down  Last Change\n----     -------  ---------  -----------\n"
                    f"GE0/0/0  {base:<8} 0          25 days\nGE0/0/1  {base + flaps:<8} {flaps:<10} {'1 hours' if flaps else '25 days'}")
        if c == "show acl acl-table | include total":
            return "Total ACLs: 31"
        if c == "show aaa authentication-server radius statistics":
            # 실제 ArubaOS 형식(머리글 공백 1칸). WLC-OUT-02(wlc6): ISE-02(보조 서버)가 20회차부터 대답을 못 해
            # Tmout이 회차마다 20씩 늘어 Acc+Rej보다 커짐(22회차쯤부터 주의)
            bad = did == "wlc6" and self.i >= 20
            r0 = self.radius_reset.get(did)                     # 마지막으로 지운 회차(지운 뒤부터 다시 셈)
            n = self.i + 1 if r0 is None else self.i - r0
            t2 = 20 * (self.i - max(19, r0 if r0 is not None else 19)) if bad else 0
            srv = [("ISE-01", 260 * n, 6 * n, 0, 42), ("ISE-02", 3 * n, 0, t2, 380 if bad else 47)]
            cols = ["Server", "Acct Rq", "Raw Rq", "PAP Rq", "CHAP Rq", "MSCHAP Rq", "MSCHAPv2 Rq", "Mismatch Rsp", "Bad Auth",
                    "Acc", "Rej", "Acct Rsp", "Chal", "Ukn Rsp", "Tmout", "AvgRspTm", "Tot Rq", "Tot Rsp", "Rd Err", "Uptime", "SEQ"]
            rows = []
            for name, acc, rej, to, avg in srv:
                chal = acc * 6
                rq = acc + rej + chal + to
                rows.append([name, "0", str(rq), "0", "0", "0", "0", "0", "0", str(acc), str(rej), "0", str(chal), "0",
                             str(to), str(avg), str(rq), str(rq - to), "0", "12:3:20", "255/254"])
            w = [max(len(h), *(len(r[k]) for r in rows)) for k, h in enumerate(cols)]
            line = lambda v: " ".join(x.ljust(w[k]) for k, x in enumerate(v)).rstrip()
            return "\n".join(["RADIUS Server Statistics", "------------------------", "", line(cols),
                              line(["-" * len(h) for h in cols])] + [line(r) for r in rows])
        if c == "show lc-cluster load distribution ap":
            lines = ["Cluster Load Distribution for APs", "---------------------------------",
                     "Type IPv4 Address    Active APs Standby APs", "---- --------------- ---------- -----------"]
            for w in self._same_cluster(dev):
                t = "self" if w["id"] == did else "peer"
                lines.append(f"{t} {w['host']:<15} {60 if dev.get('cluster') != 'OUT' else 25:>10} {58 if dev.get('cluster') != 'OUT' else 24:>11}")
            return "\n".join(lines)
        return None

    def _crc(self, did: str, intf: str) -> int:
        """백본 2호기 XGE1/0/5: 8회차부터 회차마다 CRC 6개씩(관리자가 지서초 0부터 다시)."""
        if did != "bb2" or intf != "Ten-GigabitEthernet1/0/5" or self.i < 8:
            return 0
        start = max(8, self.crc_reset.get((did, intf), -1) + 1)
        return max(0, 6 * (self.i - start + 1))

    def _comware(self, did: str, dev: dict, c: str) -> str:
        if c.startswith("reset counters interface"):
            intf = c.split("interface", 1)[1].strip()
            for full in ("Ten-GigabitEthernet1/0/5",):
                if not intf or full.lower() == intf.lower():      # 인터페이스를 안 쓰면 전체 초기화
                    self.crc_reset[(did, full)] = self.i
            return ""
        if c == "display interface":
            blocks = []
            for n in range(1, 7):
                name = f"Ten-GigabitEthernet1/0/{n}"
                blocks.append(f"{name}\nCurrent state: UP\nLine protocol state: UP\n"
                              " Input (total):  12345678 packets, 987654321 bytes\n"
                              f" Input:  0 input errors, 0 runts, 0 giants, 0 throttles\n         {self._crc(did, name)} CRC, 0 frame, -  overruns, 0 aborts\n"
                              " Output: 0 output errors, -  underruns, 0 buffer failures")
            blocks.append("Vlan-interface10\nCurrent state: UP")
            return "\n".join(blocks)
        incident = did == "bb3" and self.i in (INCIDENT_AT, INCIDENT_AT + 1)
        if c == "display version":
            sec = self.uptime(did)
            w, r = divmod(sec, 604800)
            d, r = divmod(r, 86400)
            h, r = divmod(r, 3600)
            return ("HPE Comware Software, Version 7.1.070, Release 2609\n"
                    "Copyright (c) 2010-2020 Hewlett Packard Enterprise Development LP\n"
                    f"HPE FF 5940 48SFP+ 6QSFP28 Switch uptime is {w} weeks, {d} days, {h} hours, {r // 60} minutes\n"
                    "Last reboot reason : User reboot")
        if c in ("show cpu summary", "display cpu-usage summary"):
            v = self.cpu(did)
            return ("Slot CPU        Last 5 sec        Last 1 min        Last 5 min\n"
                    f"1    0          {v + self.rng.uniform(-2, 4):.0f}%{'':<15}{v:.0f}%{'':<15}{v - 1:.0f}%\n"
                    f"2    0          {max(1, v - 4):.0f}%{'':<15}{max(1, v - 5):.0f}%{'':<15}{max(1, v - 5):.0f}%")
        if c in ("show memory summary", "display memory summary"):
            used_pct = self.mem(did)
            total = 8018440
            u1 = int(total * used_pct / 100)
            u2 = int(total * (used_pct - 6) / 100)
            return ("Memory statistics are measured in KB:\n"
                    "Slot Total      Used       Free       Shared     Buffers    Cached     FreeRatio\n"
                    f"1    {total:<10} {u1:<10} {total - u1:<10} 0          2208       454056     {100 - used_pct:.1f}%\n"
                    f"2    {total:<10} {u2:<10} {total - u2:<10} 0          2208       454056     {100 - used_pct + 6:.1f}%")
        if c == "show logbuffer reverse | inc ifnet":
            return "\n".join(line for line in self.output(dev,"show logbuffer reverse").splitlines() if " IFNET/" in line)
        if c in ("show logbuffer reverse", "display logbuffer reverse"):
            base = datetime.fromtimestamp(self.ts)
            lines = ["Log buffer: Enabled", "Max buffer size: 1024", "Current messages: 6"]
            stamp = lambda mins: (base.replace(second=0, microsecond=0)).strftime("%b %d %H:%M") if False else \
                datetime.fromtimestamp(self.ts - mins * 60).strftime("%b %d %H:%M:%S:000 %Y")
            rest = []
            if did == "bb3" and self.incident_ts and self.i >= INCIDENT_AT:
                a = (self.ts - self.incident_ts) / 60
                rest += [(a, f"{dev['name']} IFNET/3/PHY_UPDOWN: Physical state on the interface Ten-GigabitEthernet1/0/2 changed to down."),
                         (a - 0.02, f"{dev['name']} LAGG/5/LAGG_INACTIVE_PHYSTATE: Member port XGE1/0/2 of aggregation group BAGG20 changed to the inactive state, because the physical state of the port is down."),
                         (a - 0.6, f"{dev['name']} OSPF/5/OSPF_NBR_CHG: OSPF 1 Neighbor 10.0.1.1(Vlan-interface101) changed from FULL to INIT.")]
                if self.recover_ts and self.i >= INCIDENT_AT + 2:
                    b = (self.ts - self.recover_ts) / 60
                    rest += [(b, f"{dev['name']} IFNET/3/PHY_UPDOWN: Physical state on the interface Ten-GigabitEthernet1/0/2 changed to up."),
                             (b - 0.7, f"{dev['name']} OSPF/5/OSPF_NBR_CHG: OSPF 1 Neighbor 10.0.1.1(Vlan-interface101) changed from LOADING to FULL.")]
            rest += [(14, f"{dev['name']} SHELL/5/SHELL_LOGIN: op logged in from 192.0.2.50."),
                    (75, f"{dev['name']} SSHS/6/SSHS_CONNECT: SSH user op (IP: 192.0.2.50) connected to the server successfully."),
                    (240, f"{dev['name']} LLDP/6/LLDP_CREATE_NEIGHBOR: Nearest bridge agent neighbor created on port Ten-GigabitEthernet1/0/49."),
                    (600, f"{dev['name']} DEV/4/FAN_RECOVERED: Fan 2 recovered.")]
            if self.vrrp_ts and self.i >= VRRP_SWAP_AT and did in ("bb3", "bb4"):
                ago = (self.ts - self.vrrp_ts) / 60
                if did == "bb3":
                    rest.append((ago, f"{dev['name']} VRRP4/6/VRRP_STATUS_CHANGE: The status of IPv4 virtual router 20 "
                                      "(configured on Vlan-interface20) changed from Master to Backup: "
                                      "Received a VRRP packet with higher priority."))
                else:
                    rest.append((ago, f"{dev['name']} VRRP4/6/VRRP_STATUS_CHANGE: The status of IPv4 virtual router 20 "
                                      "(configured on Vlan-interface20) changed from Backup to Master: "
                                      "Master_Down_Timer expired."))
            for mins, text in sorted(rest):
                lines.append(f"%{stamp(mins)} {text}")
            return "\n".join(lines)
        if c == "display cpu-usage":
            v = self.cpu(did)
            return "\n".join([
                "Slot 1 CPU 0 CPU usage:",
                f"      {v + self.rng.uniform(-2, 4):4.0f}% in last 5 seconds",
                f"      {v:4.0f}% in last 1 minute",
                f"      {v - 1:4.0f}% in last 5 minutes",
                "Slot 2 CPU 0 CPU usage:",
                f"      {max(1, v - 4):4.0f}% in last 5 seconds",
                f"      {max(1, v - 5):4.0f}% in last 1 minute",
                f"      {max(1, v - 5):4.0f}% in last 5 minutes"])
        if c == "display memory":
            used_pct = self.mem(did)
            total = 1001004
            used = int(total * used_pct / 100)
            return ("Memory statistics are measured in KB:\nSlot 1:\n"
                    "             Total      Used      Free    Shared   Buffers    Cached   FreeRatio\n"
                    f"Mem:       {total}    {used}    {total - used}         0      2196    136228       {100 - used_pct:.1f}%\n"
                    "-/+ Buffers/Cache:    404860    596144\nSwap:            0         0         0")
        if c == "display device":
            return ("Slot Type             State    Subslot  Soft Ver             Patch Ver\n"
                    "1    S5940-48SFP      Master   0        S5940-2609           None\n"
                    "2    S5940-48SFP      Standby  0        S5940-2609           None")
        if c == "display power":
            return (" Slot 1:\n PowerID State    Mode   Current(A)  Voltage(V)  Power(W)\n"
                    " 1       Normal   AC     --          --          --\n 2       Normal   AC     --          --          --\n"
                    " Slot 2:\n PowerID State    Mode   Current(A)  Voltage(V)  Power(W)\n"
                    " 1       Normal   AC     --          --          --\n 2       Normal   AC     --          --          --")
        if c == "display fan":
            return " Slot 1:\n Fan Frame 1 State: Normal\n Fan Frame 2 State: Normal\n Slot 2:\n Fan Frame 1 State: Normal\n Fan Frame 2 State: Normal"
        if c == "display interface brief":
            peer = "BB4" if did == "bb3" else "BB3"
            down2 = "DOWN auto    A   " if incident else "UP   10G(a)  F(a)"
            return ("Brief information on interfaces in route mode:\nLink: ADM - administratively down; Stby - standby\n"
                    "Interface            Link Protocol Primary IP      Description\n"
                    "Loop0                UP   UP(s)    10.255.0.3\nVlan10               UP   UP       10.0.10.2       WLAN-MGMT\n"
                    "Vlan100              UP   UP       10.0.0.1        TO-CORE\n\n"
                    "Brief information on interfaces in bridge mode:\n"
                    "Interface            Link Speed   Duplex Type PVID Description\n"
                    f"BAGG10               UP   20G(a)  F(a)   T    1    TO-{peer}\n"
                    f"BAGG20               UP   {'10G(a)' if incident else '20G(a)'}  F(a)   T    1    TO-WLC-AGG\n"
                    f"XGE1/0/49            UP   10G(a)  F(a)   T    1    TO-{peer}-1\n"
                    f"XGE1/0/50            UP   10G(a)  F(a)   T    1    TO-{peer}-2\n"
                    "XGE1/0/1             UP   10G(a)  F(a)   T    1    TO-WLC-AGG-1\n"
                    f"XGE1/0/2             {down2}   T    1    TO-WLC-AGG-2\n"
                    "XGE1/0/3             UP   10G(a)  F(a)   T    1    TO-MM-01\n"
                    "XGE1/0/4             UP   10G(a)  F(a)   T    1    TO-MM-02\n"
                    "XGE1/0/48            ADM  auto    A      A    1    SPARE")
        if c == "display link-aggregation summary":
            return ("Aggregation Interface Type:\nBAGG -- Bridge-Aggregation, RAGG -- Route-Aggregation\n"
                    "Actor System ID: 0x8000, 0cda-41b5-cf00\n\n"
                    "AGG        AGG   Partner ID              Selected  Unselected  Individual  Share\n"
                    "Interface  Mode                          Ports     Ports       Ports       Type\n"
                    "--------------------------------------------------------------------------------\n"
                    "BAGG10     D     0x8000, 0cda-41b5-d100  2         0           0           Shar\n"
                    f"BAGG20     D     0x8000, 0cda-41b5-e200  {1 if incident else 2}         {1 if incident else 0}           0           Shar")
        if c == "display ospf peer":
            st = "Init/DROther" if incident else "Full/DR"
            return ("\n         OSPF Process 1 with Router ID 10.255.0.3\n               Neighbor Brief Information\n\n"
                    " Area: 0.0.0.0\n Router ID       Address         Pri Dead-Time  State             Interface\n"
                    f" 10.255.0.{4 if did == 'bb3' else 3}      10.0.0.2        1   37         Full/BDR          Vlan100\n"
                    f" 10.255.0.1      10.0.1.1        1   33         {st:<17} Vlan101")
        if c == "display vrrp":
            master = did == "bb3"
            swapped = self.i >= VRRP_SWAP_AT
            master20 = did == ("bb4" if swapped else "bb3")
            return ("IPv4 Virtual Router Information:\n Running mode : Standard\n Total number of virtual routers : 2\n"
                    " Interface          VRID  State        Running  Adver   Auth     Virtual\n"
                    "                                       Pri      Timer   Type        IP\n"
                    " ---------------------------------------------------------------------\n"
                    f" Vlan10             10    {'Master' if master else 'Backup':<12} {120 if master else 100:<8} 100     None     10.0.10.1\n"
                    f" Vlan20             20    {'Master' if master20 else 'Backup':<12} {120 if master else 100:<8} 100     None     10.0.20.1")
        if c.startswith("display "):
            return f"Demo output for '{c}' on {dev['name']}.\n(데모 모드에서는 일부 명령만 실제와 같은 형식으로 응답합니다.)"
        return "              ^\n % Unrecognized command found at '^' position."


def seed_history(engine, world: DemoWorld, runs: int = BACKFILL_RUNS) -> None:
    """지난 24시간 동안 매시 점검한 것처럼 이력을 채웁니다."""
    now = time.time()
    top = now - (now % 3600)
    speed = world.speed
    world.speed = 0.0
    engine.demo_quiet = True  # 지난 24시간 데모 이력은 엑셀 저장·알림 없이
    for k in range(runs, 0, -1):
        ts = top - k * 3600 + 60
        engine.run_blocking("auto", now=ts)
    world.speed = speed
    engine.demo_quiet = False
