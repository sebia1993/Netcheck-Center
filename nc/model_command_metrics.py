"""Resource parser reuse with stricter evidence for a customized command."""
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal
from math import isfinite
import re

from . import aoss as A
from . import parsers as P
from .model_command_policy import checked_model_command,extra_item_parts

_INCOMPLETE = re.compile(r"--\s*more\s*--|\[(?:truncated|incomplete)\]|"
                         r"^\s*%?\s*(?:permission denied|invalid input|unknown command)",re.I|re.M)
_ARUBA_MEMORY_UNIT = re.compile(r"^\s*memory\s*\(\s*ki?b\s*\)\s*:",re.I|re.M)
_PERCENT = ("1s","5s","1m","5m","user","system","idle")
_TRANSPORT = {"auth_rejected","timeout","permission_denied","trust_required","connection_failed"}


def parse_resource(role, platform, item, output):
    """Existing default parser dispatch; legacy output interpretation unchanged."""
    aoss = role == "BB" and platform == "aos-s"
    if item == "cpu":
        return (A.parse_cpu if aoss else P.parse_cpu_comware if role == "BB" else P.parse_cpu_aruba)(output)
    if item == "memory":
        return (A.parse_mem if aoss else P.parse_mem_comware if role == "BB" else P.parse_mem_aruba)(output)
    return None


@dataclass(frozen=True, slots=True)
class CommandMetric:
    parsed: bool
    level: str
    value: float | None
    reason: str | None
    unit: str | None = None


_NUMBER = r"[+-]?(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)"
_DIRECTIONS = {"gte": "gte", "lt": "lt", "이상": "gte", "미만": "lt"}
_CRITERIA_KEYS = {"label", "unit", "direction", "warning", "critical"}


def _decimal(value):
    if type(value) not in (int, float, str, Decimal):
        raise ValueError("invalid numeric metric")
    raw = format(value, "f") if type(value) is Decimal and value.is_finite() and abs(value.adjusted())<=31 else str(value)
    if not 1 <= len(raw) <= 32 or not re.fullmatch(_NUMBER, raw):
        raise ValueError("invalid numeric metric")
    return Decimal(raw)


@dataclass(frozen=True, slots=True)
class Criteria:
    label: str
    unit: str
    direction: str
    warning: Decimal
    critical: Decimal

    def as_dict(self):
        return dict(label=self.label, unit=self.unit, direction=self.direction,
                    warning=format(self.warning, "f"), critical=format(self.critical, "f"))


def parse_criteria(mapping):
    """Validate an exact, JSON-safe custom criterion without a user-supplied pattern."""
    if not isinstance(mapping, Mapping) or mapping.keys() != _CRITERIA_KEYS:
        raise ValueError("invalid metric criteria schema")
    label, unit, direction = (mapping[k] for k in ("label", "unit", "direction"))
    if (type(label) is not str or not 1 <= len(label) <= 80 or label != label.strip()
            or not label.isprintable() or any(x in label for x in ":=")
            or type(unit) is not str or not re.fullmatch(r"[%°µμA-Za-z가-힣][%°µμA-Za-z가-힣0-9/·._-]{0,15}", unit)
            or type(direction) is not str or direction not in _DIRECTIONS):
        raise ValueError("invalid metric label, unit or direction")
    direction = _DIRECTIONS[direction]
    warning, critical = (_decimal(mapping[k]) for k in ("warning", "critical"))
    if unit == "%" and not all(0 <= value <= 100 for value in (warning, critical)):
        raise ValueError("percent criteria outside 0–100")
    if (direction == "gte" and warning >= critical) or (direction == "lt" and warning <= critical):
        raise ValueError("invalid metric threshold order")
    return Criteria(label, unit, direction, warning, critical)


def parse_measurement(output, *, label, unit):
    """One complete 'label: value unit' or 'label = value unit' line, exactly once."""
    if (type(output) is not str or not 0 < len(output) <= 65536
            or any(not ch.isprintable() and ch not in "\r\n\t" for ch in output)
            or _INCOMPLETE.search(output)):
        return None
    field = re.compile(r"[ \t]*" + re.escape(label) + r"[ \t]*[:=][ \t]*(.*)")
    lines = [match[1] for line in output.splitlines() if (match := field.fullmatch(line))]
    if len(lines) != 1:
        return None
    match = re.fullmatch(r"(" + _NUMBER + r")[ \t]*" + re.escape(unit) + r"[ \t]*", lines[0])
    if not match:
        return None
    try:
        value = _decimal(match[1])
    except ValueError:
        return None
    return value if unit != "%" or 0 <= value <= 100 else None


def evaluate_measurement(value, criteria):
    """Compare exact decimal values. Missing and malformed data never pass."""
    try:
        amount = _decimal(value)
    except ValueError:
        return "unknown"
    if criteria.unit == "%" and not 0 <= amount <= 100:
        return "unknown"
    reaches = (lambda bound: amount >= bound) if criteria.direction == "gte" else (lambda bound: amount < bound)
    return "crit" if reaches(criteria.critical) else "warn" if reaches(criteria.warning) else "ok"


def _pct(value):
    return type(value) in (int,float) and isfinite(value) and 0 <= value <= 100


def assess_model_command(key, item, command, output, thresholds, *, complete, transport_status, criteria=None):
    """Assess an independently scoped result; never retain raw output.

    The caller verifies transport success and response framing separately.
    One valid measurement may be a warning or alarm and still pass parsing.
    """
    checked_model_command(key,item,command)
    if type(transport_status) is not str or transport_status != "success":
        reason = transport_status if type(transport_status) is str and transport_status in _TRANSPORT else "unverified"
        return CommandMetric(False,"unknown",None,reason)
    if (complete is not True or type(output) is not str or not 0 < len(output) <= 65536
            or any(not ch.isprintable() and ch not in "\r\n\t" for ch in output)
            or _INCOMPLETE.search(output)):
        return CommandMetric(False,"unknown",None,"incomplete")
    if criteria is not None:
        try:
            criteria = parse_criteria(criteria.as_dict() if type(criteria) is Criteria else criteria)
        except ValueError:
            return CommandMetric(False, "unknown", None, "thresholds_unverified")
        from .collector import looks_like_error
        value = None if looks_like_error(output) else parse_measurement(output, label=criteria.label, unit=criteria.unit)
        level = evaluate_measurement(value, criteria)
        if level == "unknown":
            return CommandMetric(False, level, None, "unparsed")
        return CommandMetric(True, level, float(value), None, criteria.unit)
    if extra_item_parts(item):
        from .collector import looks_like_error
        if not output.strip() or looks_like_error(output):
            return CommandMetric(False,"unknown",None,"incomplete")
        return CommandMetric(True,"info",None,None)
    if item not in ("cpu","memory"):
        # Reuse existing structured production parsers. A recognized empty
        # table is evidence only when the corresponding parser explicitly
        # understands that empty format. Unrecognized text cannot approve it.
        from .collector import looks_like_error
        if not output.strip() or looks_like_error(output):
            return CommandMetric(False,"unknown",None,"incomplete")
        if key.role=="BB":
            aoss=key.platform=="aos-s"
            parsers={"device":P.parse_device_slots,"power":A.parse_power if aoss else P.parse_power,
                     "fan":A.parse_fans if aoss else P.parse_fan,
                     "interface":A.parse_interfaces if aoss else P.parse_interfaces,
                     "lagg":A.parse_lacp if aoss else P.parse_lagg,
                     "ospf":A.parse_ospf if aoss else P.parse_ospf,
                     "vrrp":A.parse_vrrp if aoss else P.parse_vrrp,
                     "crc":A.parse_port_errors if aoss else P.parse_crc_comware}
            parser=parsers.get(item)
            if parser:
                parsed=parser(output)
                okay=bool(parsed) or P.feature_table_observed(output,item)
                if item=="crc" and parsed and None in parsed.values():
                    okay=False
                return CommandMetric(okay,"info" if okay else "unknown",None,None if okay else "unparsed")
            if item=="log":
                # Legacy parser retains partially understood raw lines;
                # approval requires an actual timestamped log record stream.
                lines=[line for line in P.clean(output).splitlines() if line.strip()]
                records=[line for line in lines if P.LOG_LINE_RE.match(line) or P.AOSS_LOG_RE.match(line)]
                okay=bool(records) and all(P.LOG_LINE_RE.match(line) or P.AOSS_LOG_RE.match(line)
                    or re.match(r"^\s*(log buffer|max buffer|actual buffer|dropped|overwritten|current messages)\b",line,re.I)
                    for line in lines)
                return CommandMetric(okay,"info" if okay else "unknown",None,None if okay else "unparsed")
        else:
            parsers={"vrrp":P.parse_vrrp_aruba,"port":P.parse_port_link_events,"radius":P.parse_radius_stats}
            parser=parsers.get(item)
            if parser:
                parsed=parser(output)
                okay=bool(parsed) and (item!="port" or all(None not in row for row in parsed.values()))
                return CommandMetric(okay,"info" if okay else "unknown",None,None if okay else "unparsed")
            if item=="clock":
                okay=bool(re.search(r"\b\d{1,2}:\d{2}:\d{2}\b",output))
                return CommandMetric(okay,"info" if okay else "unknown",None,None if okay else "unparsed")
            # These are pre-existing raw-output checks (not resource
            # metrics); normal output remains subject to ordinary evaluation.
            if item=="wlog":
                # The ordinary evaluator calculates severity and counts, not
                # raw-info only; reject unparsable evidence before applying.
                lines=[line.strip() for line in P.clean(output).splitlines() if line.strip()]
                pattern=r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+[^\s:]+(?:\[\d+\])?:\s+<\d+>\s+<(?:EMERG|EM|ALRT|ALERT|CRIT|ERR|WARN|NOTI|INFO|DEBG|DEBUG)>"
                okay=bool(lines) and all(re.search(pattern,line) for line in lines)
                return CommandMetric(okay,"info" if okay else "unknown",None,None if okay else "unparsed")
            if item in ("acl","ap"):
                return CommandMetric(True,"info",None,None)
        return CommandMetric(False,"unknown",None,"unparsed")
    parsed = parse_resource(key.role,key.platform,item,output)
    if not isinstance(parsed,dict):
        return CommandMetric(False,"unknown",None,"unparsed")
    if item == "cpu":
        value=parsed.get("1m")
        if any(not _pct(parsed[k]) for k in _PERCENT if parsed.get(k) is not None):
            return CommandMetric(False,"unknown",None,"inconsistent")
        if key.platform=="aos8":
            # The older parser fills missing idle from user/system, appropriate
            # for legacy display but not evidence of complete trial output.
            if not re.search(r"\bidle\s*[:=]?\s*\d+(?:\.\d+)?\s*%",output,re.I):
                return CommandMetric(False,"unknown",None,"unparsed")
            if abs(sum(parsed[k] for k in ("user","system","idle"))-100)>1:
                return CommandMetric(False,"unknown",None,"inconsistent")
        threshold="cpu"
    else:
        value=parsed.get("used_pct")
        quantities=[parsed.get(k) for k in ("total_kb","used_kb","free_kb")]
        if key.platform=="aos8" and not _ARUBA_MEMORY_UNIT.search(output):
            return CommandMetric(False,"unknown",None,"unit_unverified")
        # Require a real coherent volume measure, not a lone free ratio.
        if (any(type(n) is not int for n in quantities)
                or not 0 < quantities[0] < 2**53 or any(q < 0 for q in quantities[1:])
                or quantities[1]+quantities[2]!=quantities[0]
                or not _pct(value) or abs(quantities[1]/quantities[0]*100-value)>1):
            return CommandMetric(False,"unknown",None,"inconsistent")
        threshold="mem"
    if not _pct(value):
        return CommandMetric(False,"unknown",None,"unparsed")
    warn,crit=thresholds.get(threshold+"_warn"),thresholds.get(threshold+"_crit")
    if not _pct(warn) or not _pct(crit) or not warn<=crit:
        return CommandMetric(False,"unknown",None,"thresholds_unverified")
    level="crit" if value>=crit else "warn" if value>=warn else "ok"
    return CommandMetric(True,level,value,None)
