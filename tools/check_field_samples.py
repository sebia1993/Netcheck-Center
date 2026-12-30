"""Check explicitly supplied, sanitized text against current offline parsers.

No connections, accounts, application config, database or baseline writes.
Exit 0 means supplied formats were recognized with required coverage, not that
a device is healthy or that a firmware/SSH combination has been field-tested.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from nc import aoss as A
from nc import parsers as P
from nc.commands import AOSS_BB_COMMANDS, BB_COMMANDS, CLUSTER_COMMANDS, MM_COMMANDS, WLC_COMMANDS


PROFILES = {"comware": BB_COMMANDS, "aos-s": AOSS_BB_COMMANDS, "mm": MM_COMMANDS, "wlc": WLC_COMMANDS}
RECOGNIZED = {"recognized", "recognized-unused", "recognized-empty"}
SCOPE = "Offline sample compatibility only; no health verdict or live device validation."
PARSERS = {
    "comware": {"cpu": P.parse_cpu_comware, "memory": P.parse_mem_comware, "device": P.parse_device_slots,
                "power": P.parse_power, "fan": P.parse_fan, "interface": P.parse_interfaces,
                "lagg": P.parse_lagg, "ospf": P.parse_ospf, "vrrp": P.parse_vrrp,
                "log": P.parse_logbuffer, "crc": P.parse_crc_comware},
    "aos-s": {"cpu": A.parse_cpu, "power": A.parse_power, "fan": A.parse_fans,
              "interface": A.parse_interfaces, "lagg": A.parse_lacp, "ospf": A.parse_ospf,
              "vrrp": A.parse_vrrp, "log": P.parse_logbuffer, "crc": A.parse_port_errors},
    "mm": {"cpu": P.parse_cpu_aruba, "memory": P.parse_mem_aruba, "switches": P.parse_show_switches},
    "wlc": {"cpu": P.parse_cpu_aruba, "memory": P.parse_mem_aruba, "vrrp": P.parse_vrrp_aruba,
            "port": P.parse_port_link_events, "radius": P.parse_radius_stats,
            "membership": P.parse_membership, "load": P.parse_load_distribution, "ap_load": P.parse_load_distribution},
}


def percent(value):
    return isinstance(value, (int, float)) and 0 <= value <= 100


def sample_body(text, spec):
    """Remove prompt/command echoes without changing table spacing or field values."""
    lines = []
    for line in P.clean(text).splitlines():
        stripped = line.strip()
        if not stripped or P.PROMPT_RE.fullmatch(line):
            continue
        echoed = False
        for command in spec.commands:
            if stripped.endswith(command):
                prefix = stripped[:-len(command)].rstrip()
                if not prefix or prefix.endswith(("#", ">", "]")):
                    echoed = True
                    break
        if not echoed:
            lines.append(line)
    return "\n".join(lines)


def inspect_sample(profile, spec, text, empty_ok=False):
    if "\x00" in text or "\ufffd" in text or P.PAGER_RE.search(text):
        return "incomplete", "Binary/replacement characters or a paging marker remain; recapture the complete output."
    body = sample_body(text, spec)
    if not body:
        if empty_ok:
            return "recognized-empty", "Operator confirmed the optional filtered command completed with no matching lines."
        return "incomplete", "No output rows; command completion and format cannot be established."
    if P.looks_like_error(body):
        return "unrecognized", "The device rejected the command; capture a supported fallback from the command list."
    if spec.expect and not re.search(spec.expect, body):
        return "unrecognized", "The current command acceptance pattern was not found."

    key = spec.id
    if key == "version":
        info = A.parse_system(body) if profile == "aos-s" else P.parse_version(body)
        uptime = info.get("uptime") if profile == "aos-s" else P.parse_uptime(body)
        if not info.get("version") or uptime is None:
            return "incomplete", "Both software version and uptime are needed; one or both were not recognized."
        if profile == "aos-s" and not percent((info.get("mem") or {}).get("used_pct")):
            return "incomplete", "show system must also contain parseable total/free memory."
        return "recognized", "Software version and uptime" + (" plus memory" if profile == "aos-s" else "") + " were parsed."
    if key == "clock":
        return "recognized", "Clock time shape recognized; timezone and device clock accuracy are not validated."
    if key == "acl":
        if re.search(r"(?im)^\s*Total\b[^\n]*\b\d+\b", body):
            return "recognized", "A numeric Total line was found; ACL policy correctness is not evaluated."
        return "unrecognized", "No numeric Total line was recognized."
    if key == "ap":
        if any(all(re.search(pattern, line, re.I) for pattern in (r"\bAP", r"\b5Ghz\b", r"\bam\b"))
               for line in body.splitlines()):
            return "recognized", "Filtered AP/5Ghz/am text recognized; this command is displayed as raw text by the application."
        return "unrecognized", "The expected AP/5Ghz/am filtered row was not recognized."
    if key == "wlog":
        groups = P.parse_aruba_log_groups(body, since=None)
        stamped = re.findall(r"(?im)^\s*([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})[^\n]*<\d+>[^\n]*<[A-Za-z]+>", body)
        if not any(P.log_time_ts(stamp) is not None for stamp in stamped):
            return "unrecognized", "No timestamped Aruba log row was recognized; zero matching alert groups is not proof of valid input."
        return "recognized", f"Timestamped log rows recognized; {sum(g['total'] for g in groups.values())} alert-group matches (no previous-run comparison)."

    parsed = (P.parse_logbuffer(body, limit=len(body.splitlines()) + 1)
              if key == "log" else PARSERS[profile][key](body))
    if key == "log" and parsed:
        recognized = [row for row in parsed if row.get("time") and row.get("module") and row.get("severity") is not None]
        if not recognized:
            return "unrecognized", "Preserved raw log text has no parsed timestamp/module/severity; it is not a recognized log row."
        if len(recognized) != len(parsed):
            return "incomplete", "Some log records were preserved as raw text without recognized timestamp/module/severity."
    if key in ("load", "ap_load"):
        parsed = parsed["rows"]  # A synthesized total of zero is not a parsed table.
        if not parsed:
            return "incomplete", "No per-controller active/standby rows were parsed; a total alone is insufficient."
    if not parsed:
        if key in ("lagg", "ospf", "vrrp"):
            if P.feature_is_unused(body, key):
                return "recognized-unused", "An explicit unused/not-configured feature message was recognized."
            if P.feature_table_observed(body, key):
                return "incomplete", "A table header was recognized without rows; this does not prove an unused feature or a complete capture."
        return "unrecognized", "The current parser did not recognize any usable fields or rows."
    if key == "cpu" and not percent(parsed.get("1m")):
        return "incomplete", "The CPU value used by the application is missing or outside 0..100 percent."
    if key == "memory" and not percent(parsed.get("used_pct")):
        return "incomplete", "Memory utilization is missing or inconsistent with total/free memory."
    required_fields = {"membership": ("ip", "conn", "state"), "switches": ("ip", "status"),
                       "vrrp": ("vrid", "state")}
    if key in required_fields and any(not row.get(field) for row in parsed for field in required_fields[key]):
        return "incomplete", "At least one parsed table/block is missing fields needed by the application."
    if key == "radius" and any("timeouts" not in row or not any(field in row for field in ("accepts", "rejects", "responses")) for row in parsed):
        return "incomplete", "RADIUS timeout and response/accept/reject counters are needed; a server name alone is insufficient."
    if key in ("membership", "switches", "load", "ap_load", "ospf"):
        candidates = set(re.findall(r"(?im)^\s*(?:(?:self|peer)\s+)?((?:\d{1,3}\.){3}\d{1,3})\b", body))
        observed = set(parsed) if isinstance(parsed, dict) else {row["router_id" if key == "ospf" else "ip"] for row in parsed}
        if candidates - observed:
            return "incomplete", "One or more address-bearing table rows were not parsed; check missing columns and preserved spacing."
    count = len(parsed) if key not in ("cpu", "memory") else len(parsed.get("slots") or [parsed])
    return "recognized", f"Parsed {count} record(s); state/counter values are not a health verdict."


def check_samples(profile, specs, samples, empty_ok):
    rows = []
    for spec in specs:
        row = {"id": spec.id, "required": not spec.optional}
        path = samples.get(spec.id)
        if path is None:
            status = "not-supplied" if spec.optional else "incomplete"
            detail = "Optional sample not supplied; this command remains unvalidated." if spec.optional else "Required sample not supplied."
        else:
            try:
                if path.suffix.lower() != ".txt" or not path.is_file():
                    raise ValueError("not a local text file")
                text = path.read_text(encoding="utf-8-sig")
            except (OSError, UnicodeError, ValueError):
                status, detail = "incomplete", "Cannot read the supplied sample as a local UTF-8 .txt file."
            else:
                try:
                    status, detail = inspect_sample(profile, spec, text, spec.id in empty_ok)
                except (ValueError, TypeError, IndexError, KeyError, OverflowError):
                    status, detail = "incomplete", "The current parser could not safely process this sample."
        rows.append({**row, "status": status, "detail": detail})
    optional_missing = sum(row["status"] == "not-supplied" for row in rows)
    failed = any(row["status"] in ("incomplete", "unrecognized") for row in rows)
    report = {"scope": SCOPE, "profile": profile,
              "status": "incomplete" if failed else "partial" if optional_missing else "recognized",
              "coverage": {"required_recognized": sum(row["required"] and row["status"] in RECOGNIZED for row in rows),
                           "required_total": sum(row["required"] for row in rows), "supplied": len(samples),
                           "available": len(specs), "optional_not_supplied": optional_missing}, "commands": rows}
    return report, int(failed)


def main(argv=None):
    parser = argparse.ArgumentParser(description=SCOPE)
    parser.add_argument("--profile", required=True, choices=PROFILES)
    parser.add_argument("--sample", action="append", default=[], metavar="ID=FILE.txt",
                        help="explicit sanitized output file; repeat for each command ID")
    parser.add_argument("--cluster", action="store_true", help="WLC representative: require membership and load samples")
    parser.add_argument("--empty-ok", action="append", default=[], choices=("ap", "acl"),
                        help="operator confirms a supplied optional filtered command completed with no matching lines")
    parser.add_argument("--list-commands", action="store_true", help="list current commands and fallbacks without checking samples")
    parser.add_argument("--json", action="store_true", help="emit summary JSON to stdout without raw outputs or paths")
    args = parser.parse_args(argv)
    if args.cluster and args.profile != "wlc":
        parser.error("--cluster is only valid with the wlc profile")
    specs = list(PROFILES[args.profile]) + (list(CLUSTER_COMMANDS) if args.cluster else [])
    available = {spec.id for spec in specs}
    samples = {}
    for item in args.sample:
        key, separator, value = item.partition("=")
        if not separator or not value:
            parser.error("--sample requires a command ID and a file path separated by '='")
        if key not in available:
            parser.error("unknown command ID for this profile; see --list-commands")
        if key in samples:
            parser.error("duplicate sample ID; supply one successful command output per ID")
        samples[key] = Path(value)
    if any(key not in samples or key not in available for key in args.empty_ok):
        parser.error("--empty-ok requires the matching optional filtered sample in this profile")
    if args.list_commands:
        if samples or args.empty_ok:
            parser.error("--list-commands cannot be combined with sample inputs")
        report = {"scope": SCOPE, "profile": args.profile, "commands": [
            {"id": spec.id, "required": not spec.optional, "commands": list(spec.commands)} for spec in specs]}
        code = 0
    else:
        report, code = check_samples(args.profile, specs, samples, set(args.empty_ok))
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(SCOPE)
        print(f"Profile: {args.profile}" + (" + cluster" if args.cluster else ""))
        if "coverage" in report:
            coverage = report["coverage"]
            print(f"Coverage: required {coverage['required_recognized']}/{coverage['required_total']} recognized; "
                  f"supplied {coverage['supplied']}/{coverage['available']}; optional not supplied {coverage['optional_not_supplied']}")
            print(f"Sample status: {report['status']}")
        for row in report["commands"]:
            requirement = "required" if row["required"] else "optional"
            detail = " -> ".join(row["commands"]) if args.list_commands else row["status"] + ": " + row["detail"]
            print(f"{row['id']:12} {requirement:8} {detail}")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
