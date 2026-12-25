"""| rulemigrate: reads exported rules in _raw, and returns one row for each rule. Read only."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import siem_core as core  # noqa: E402
from splunklib.searchcommands import Configuration, EventingCommand, dispatch  # noqa: E402

COLUMNS = ("platform", "name", "severity", "technique", "enabled", "language", "query", "match", "match_score", "match_on", "spl", "to_do", "plan")


@Configuration()
class RuleMigrate(EventingCommand):
    """
    ##Syntax
    rulemigrate
    ##Description
    Reads rules exported from Microsoft Sentinel, Elastic or QRadar in the field _raw. Finds the closest detection of this search head, and translates simple KQL into SPL.
    """

    def _detections(self):
        start = 0
        while True:
            r = self.service.get("saved/searches", owner="-", app="-", output_mode="json", count=500, offset=start, search="action.correlationsearch.enabled=1", f=["search", "disabled", "action.correlationsearch.annotations"])
            entries = json.loads(r.body.read())["entry"]
            for e in entries:
                c = e["content"]
                yield {"name": e["name"], "search": c.get("search"), "tech": c.get("action.correlationsearch.annotations"), "on": str(c.get("disabled")).lower() in ("0", "false")}
            start += 500
            if len(entries) < 500:
                return

    def transform(self, records):
        rules = [r for rec in records for r in core.parse(rec.get("_raw"))]
        if not rules:
            return
        m = core.Matcher(self._detections())
        for r in rules:
            x = core.assess(r, m)
            yield {c: x.get(c, "") for c in COLUMNS}


if __name__ == "__main__":
    dispatch(RuleMigrate, sys.argv, sys.stdin, sys.stdout, __name__)
