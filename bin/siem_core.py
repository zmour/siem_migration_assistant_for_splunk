"""Reads the rules exported from another SIEM, looks for the same detection in Splunk, and translates simple ones."""
import json
import re

TABLES = {"SecurityEvent": 'sourcetype IN ("XmlWinEventLog*","WinEventLog*")', "WindowsEvent": 'sourcetype IN ("XmlWinEventLog*","WinEventLog*")', "SigninLogs": 'sourcetype="azure:monitor:aad" category="SignInLogs"', "AuditLogs": 'sourcetype="azure:monitor:aad" category="AuditLogs"',
          "AzureActivity": 'sourcetype="azure:monitor:activity"', "OfficeActivity": 'sourcetype="o365:management:activity"', "AWSCloudTrail": 'sourcetype="aws:cloudtrail"', "CommonSecurityLog": '(sourcetype="cef" OR tag=network)', "Syslog": 'sourcetype="syslog"',
          "DeviceProcessEvents": 'tag=process', "DeviceNetworkEvents": 'tag=network tag=communicate', "DeviceFileEvents": 'tag=filesystem', "DeviceLogonEvents": 'tag=authentication', "DnsEvents": 'tag=dns', "GCPAuditLogs": 'sourcetype="google:gcp:pubsub:audit*"'}
FIELDS = {"TimeGenerated": "_time", "Timestamp": "_time", "Account": "user", "Computer": "dest", "IpAddress": "src", "IPAddress": "src", "UserPrincipalName": "user", "EventID": "EventCode", "DeviceName": "dest", "AccountName": "user", "ProcessCommandLine": "process", "FileName": "process_name", "InitiatingProcessFileName": "parent_process_name",
          "RemoteIP": "dest_ip", "RemotePort": "dest_port", "SourceIP": "src_ip", "DestinationIP": "dest_ip", "DestinationPort": "dest_port", "SourceIpAddress": "sourceIPAddress", "EventName": "eventName", "ClientIP": "src", "UserId": "user", "TargetUserName": "user", "NewProcessName": "process_path"}
STOP = set("a an the of in to on for from by with and or via new using use detected detection possible potential suspicious rule threat activity event events multiple unusual".split())


def techniques(text):
    return sorted(set(re.findall(r"T\d{4}(?:\.\d{3})?", text or "")))


def parse(raw):
    """Yields rules from an export: Microsoft Sentinel (ARM template), Elastic (NDJSON), QRadar (API or list)."""
    raw = (raw or "").strip().lstrip("\ufeff")
    docs = []
    try:
        docs = [json.loads(raw)]
    except ValueError:
        for line in raw.splitlines():
            try:
                docs.append(json.loads(line))
            except ValueError:
                continue
    items = []
    for d in docs:
        items += d if isinstance(d, list) else d.get("resources") or d.get("value") or d.get("rules") or [d]
    for x in items:
        if not isinstance(x, dict):
            continue
        p = x.get("properties") if isinstance(x.get("properties"), dict) else x
        if p.get("displayName"):
            q = p.get("query") or ""
            yield {"platform": "Microsoft Sentinel", "name": p["displayName"], "query": q, "language": "kql", "severity": str(p.get("severity") or "").lower(), "technique": ", ".join(techniques(json.dumps([p.get("techniques"), p.get("subTechniques")]))), "enabled": "Yes" if p.get("enabled", True) else "No"}
        elif x.get("name") and ("rule_id" in x or "threat" in x or "risk_score" in x):
            yield {"platform": "Elastic", "name": x["name"], "query": x.get("query") or "", "language": x.get("language") or x.get("type") or "", "severity": str(x.get("severity") or "").lower(), "technique": ", ".join(techniques(json.dumps(x.get("threat")))), "enabled": "Yes" if x.get("enabled", True) else "No"}
        elif x.get("name") and ("identifier" in x or "origin" in x or x.get("type") in ("EVENT", "FLOW", "COMMON", "USER")):
            yield {"platform": "QRadar", "name": x["name"], "query": x.get("notes") or "", "language": "", "severity": "", "technique": ", ".join(techniques(json.dumps(x))), "enabled": "Yes" if x.get("enabled", True) else "No"}


def split_pipes(q):
    out, cur, quote, depth = [], "", "", 0
    for i, c in enumerate(q):
        if quote:
            quote = "" if c == quote and q[i - 1] != "\\" else quote
        elif c in "\"'":
            quote = c
        else:
            depth += (c in "([{") - (c in ")]}")
        if c == "|" and not quote and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += c
    return [x for x in out + [cur.strip()] if x]


def _field(f):
    f = FIELDS.get(f, f)
    return "'%s'" % f if "." in f else f


def _strings(t):
    t = re.sub(r"@'((?:[^'])*)'|@\"((?:[^\"])*)\"", lambda m: json.dumps(m[1] if m[1] is not None else m[2]), t)
    return re.sub(r"'((?:[^'\\]|\\.)*)'", lambda m: json.dumps(m[1]), t)


def condition(t, todo):
    """A KQL condition as an SPL where clause."""
    t = _strings(t)
    keep = []

    def hide(s):
        keep.append(s)
        return "\x00%d\x00" % (len(keep) - 1)

    F, S = r"([A-Za-z_][\w.]*)", r'("(?:[^"\\]|\\.)*")'
    rules = [(F + r"\s*(!?)(?:contains|has)(?:_cs)?\s*" + S, lambda m: "%slike(lower(%s),lower(%s))" % ("NOT " if m[2] else "", _field(m[1]), '"%' + m[3][1:-1] + '%"')),
             (F + r"\s*(!?)startswith(?:_cs)?\s*" + S, lambda m: "%slike(lower(%s),lower(%s))" % ("NOT " if m[2] else "", _field(m[1]), '"' + m[3][1:-1] + '%"')), (F + r"\s*(!?)endswith(?:_cs)?\s*" + S, lambda m: "%slike(lower(%s),lower(%s))" % ("NOT " if m[2] else "", _field(m[1]), '"%' + m[3][1:-1] + '"')),
             (F + r"\s+matches\s+regex\s+" + S, lambda m: "match(%s,%s)" % (_field(m[1]), m[2])), (F + r"\s*(!?)in(~?)\s*\(([^()]*)\)", lambda m: "%s%s IN (%s)" % ("NOT " if m[2] else "", "lower(%s)" % _field(m[1]) if m[3] else _field(m[1]), m[4].lower() if m[3] else m[4])),
             (F + r"\s+has_any\s*\(([^()]*)\)", lambda m: "(" + " OR ".join("like(lower(%s),lower(%s))" % (_field(m[1]), '"%' + s.strip()[1:-1] + '%"') for s in m[2].split(",")) + ")"),
             (F + r"\s*(=~|!~)\s*" + S, lambda m: "lower(%s)%slower(%s)" % (_field(m[1]), "=" if m[2] == "=~" else "!=", m[3])), (F + r"\s*[<>]=?\s*ago\(\s*(\d+)([smhd])\s*\)", lambda m: "_time>relative_time(now(),\"-%s%s\")" % (m[2], m[3])),
             (r"isnotempty\(\s*" + F + r"\s*\)", lambda m: '(isnotnull(%s) AND %s!="")' % (_field(m[1]), _field(m[1]))), (r"isempty\(\s*" + F + r"\s*\)", lambda m: '(isnull(%s) OR %s="")' % (_field(m[1]), _field(m[1]))),
             (F + r"\s*(==|!=|>=|<=|>|<)\s*(" + S[1:-1] + r"|-?\d+(?:\.\d+)?|true|false)", lambda m: "%s%s%s" % (_field(m[1]), "=" if m[2] == "==" else m[2], '"%s"' % m[3] if m[3] in ("true", "false") else m[3]))]
    for rx, f in rules:
        t = re.sub(rx, lambda m, f=f: hide(f(m)), t)
    rest = re.sub(r"\x00\d+\x00|\b(?:and|or|not)\b|[()\s]", "", t)
    if rest:
        todo.append("condition: " + rest[:80])
    t = re.sub(r"\band\b", "AND", t)
    t = re.sub(r"\bor\b", "OR", t)
    t = re.sub(r"\bnot\b\s*", "NOT ", t)
    while "\x00" in t:
        t = re.sub(r"\x00(\d+)\x00", lambda m: keep[int(m[1])], t)
    return re.sub(r"\s+", " ", t).strip()


def _expr(e, todo):
    e = _strings(e.strip())
    e = re.sub(r"\btolower\(", "lower(", e)
    e = re.sub(r"\btoupper\(", "upper(", e)
    e = re.sub(r"\bstrcat\(([^()]*)\)", lambda m: ".".join(x.strip() for x in m[1].split(",")), e)
    e = re.sub(r"\biff\(", "if(", e)
    names = re.sub(r'"(?:[^"\\]|\\.)*"', "", e)
    for f in re.findall(r"\b([a-z_]\w*)\(", names):
        if f not in ("lower", "upper", "if", "len", "round", "coalesce", "now", "substr"):
            todo.append("function " + f)
    return re.sub(r'"(?:[^"\\]|\\.)*"|\b[A-Za-z_][\w.]*\b(?!\()', lambda m: m[0] if m[0][0] == '"' else _field(m[0]), e)


def _comma(t):
    out, cur, d, q = [], "", 0, False
    for c in t:
        q ^= c == '"'
        if not q:
            d += (c in "([") - (c in ")]")
        if c == "," and d == 0 and not q:
            out.append(cur.strip())
            cur = ""
        else:
            cur += c
    return [x for x in out + [cur.strip()] if x]


AGG = {"count": "count", "dcount": "dc", "sum": "sum", "avg": "avg", "min": "min", "max": "max", "make_set": "values", "make_list": "list", "any": "first", "take_any": "first", "countif": "countif", "arg_max": "arg", "arg_min": "arg"}


def kql_to_spl(query):
    """(SPL, what is left to do by hand)"""
    todo = []
    q = re.sub(r"(?m)//.*$", "", query or "").strip()
    q = re.sub(r"\s+", " ", q)
    if not q:
        return "", ["the export has no query"]
    lets = dict(re.findall(r"\blet\s+(\w+)\s*=\s*(\"[^\"]*\"|\d+[smhd]?|dynamic\(\[[^\]]*\]\))\s*;", q))
    q = re.sub(r"\blet\s+\w+\s*=\s*(\"[^\"]*\"|\d+[smhd]?|dynamic\(\[[^\]]*\]\))\s*;", "", q).strip()
    for k, v in lets.items():
        q = re.sub(r"\b%s\b" % k, lambda m, v=v: re.sub(r"dynamic\(\[(.*)\]\)", r"\1", v), q)
    if re.match(r"let\b", q):
        todo.append("let with a sub-query")
    steps = split_pipes(q)
    table = steps[0].strip().rstrip(";")
    out = []
    if table in TABLES:
        out.append("index=* " + TABLES[table])
    else:
        out.append('index=* sourcetype="%s"' % re.sub(r"\W+", "_", table)[:40])
        todo.append("find the source type of " + table[:40])
    for s in steps[1:]:
        op, _, body = s.partition(" ")
        body = body.strip().rstrip(";")
        if op in ("where", "filter"):
            out.append("where " + condition(body, todo))
        elif op in ("project", "distinct"):
            cols, ev = [], []
            for c in _comma(body):
                if "=" in c and "==" not in c:
                    n, e = c.split("=", 1)
                    ev.append("%s=%s" % (n.strip(), _expr(e, todo)))
                    cols.append(n.strip())
                else:
                    cols.append(_field(c))
            if ev:
                out.append("eval " + ", ".join(ev))
            out.append(("table " if op == "project" else "stats count by ") + " ".join(c.strip("'") for c in cols))
        elif op == "project-away":
            out.append("fields - " + " ".join(_field(c).strip("'") for c in _comma(body)))
        elif op == "extend":
            out.append("eval " + ", ".join("%s=%s" % (c.split("=", 1)[0].strip(), _expr(c.split("=", 1)[1], todo)) for c in _comma(body) if "=" in c))
        elif op == "summarize":
            a, _, by = re.sub(r"\s+by\s+", "\x01", body, count=1).partition("\x01")
            fs, bys = [], []
            for c in _comma(by):
                m = re.match(r"(?:\w+\s*=\s*)?bin\(\s*\w+\s*,\s*(\d+)([mhd])\w*\s*\)", c)
                if m:
                    out.append("bin _time span=%s%s" % (m[1], m[2]))
                    bys.append("_time")
                else:
                    bys.append(_field(c).strip("'"))
            for c in _comma(a):
                m = re.match(r"(?:(\w+)\s*=\s*)?(\w+)\((.*)\)$", c)
                if not m or AGG.get(m[2], "arg") == "arg":
                    todo.append("aggregation " + c[:50])
                    continue
                f, arg = AGG[m[2]], m[3].strip()
                name = m[1] or ("count_" if f == "count" else m[2] + "_" + re.sub(r"\W", "", arg))
                fs.append("sum(eval(if(%s,1,0))) as %s" % (condition(arg, todo), name) if f == "countif" else "count as %s" % name if f == "count" else "%s(%s) as %s" % (f, _field(arg.split(",")[0]).strip("'"), name))
            out.append("stats " + (" ".join(fs) or "count") + (" by " + " ".join(bys) if bys else ""))
        elif op in ("top",):
            m = re.match(r"(\d+)\s+by\s+(\w+)\s*(asc|desc)?", body)
            out.append("sort %s %s %s" % (m[1], "+" if m[3] == "asc" else "-", _field(m[2]).strip("'"))) if m else todo.append("top " + body[:40])
        elif op in ("take", "limit"):
            out.append("head " + body)
        elif op in ("sort", "order"):
            out.append("sort 0 " + ", ".join(("+ " if c.endswith(" asc") else "- ") + _field(c.split()[0]).strip("'") for c in _comma(re.sub(r"^by\s+", "", body))))
        elif op == "count":
            out.append("stats count")
        else:
            todo.append("%s %s" % (op, body[:40]))
            out.append("``` to write by hand: %s ```" % re.sub(r"`", "", s)[:120])
    return "\n| ".join(out).replace("\n| ```", "\n```"), todo


def words(name):
    return {w for w in re.findall(r"[a-z0-9]{3,}", (name or "").lower()) if w not in STOP}


class Matcher:
    """Finds the Splunk detection that is closest to a rule: same technique, same words, same values."""

    def __init__(self, detections):
        self.d, self.by = [], {}
        for x in detections:
            i = {"name": x["name"], "on": x.get("on"), "tech": set(techniques(x.get("tech"))), "words": words(re.sub(r"^ESCU - | - Rule$", "", x["name"])), "text": (x.get("search") or "").lower()}
            self.d.append(i)
            for w in i["words"] | i["tech"]:
                self.by.setdefault(w, []).append(i)

    def best(self, rule):
        tech, w = set(techniques(rule["technique"])), words(rule["name"])
        lits = {s.lower() for s in re.findall(r"[\"']([\w.\\-]{5,})[\"']", rule["query"])}
        top, score = None, 0
        for i in {id(x): x for k in w | tech for x in self.by.get(k, [])}.values():
            common = w & i["words"]
            s = 60 * len(common) / max(1, len(w | i["words"])) + (25 if tech & i["tech"] else 10 if {t[:5] for t in tech} & {t[:5] for t in i["tech"]} else 0) + (15 if any(x in i["text"] for x in lits) else 0)
            if len(common) >= 2 and (s, i["name"]) > (score, top["name"] if top else ""):
                top, score = i, s
        return top, round(score)


def assess(rule, matcher):
    top, score = matcher.best(rule)
    spl, todo = kql_to_spl(rule["query"]) if rule["language"] == "kql" else ("", ["language %s: not translated" % (rule["language"] or "without query")])
    plan = "Use the Splunk detection" if score >= 45 else "Translated: test it" if spl and not todo else "Finish the translation" if spl else "Write by hand"
    return dict(rule, match=top["name"] if top and score >= 30 else "", match_score=score if top else 0, match_on="Yes" if top and top["on"] and score >= 30 else "No" if top and score >= 30 else "", spl=spl, to_do="; ".join(dict.fromkeys(todo)), plan=plan)
