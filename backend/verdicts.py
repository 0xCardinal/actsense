"""Review verdicts on findings: true positive or false positive, kept per audit target.

Like dismissals, a verdict is stored against the target (``owner/repo`` or an
action reference) and the finding's fingerprint, so it carries over to every
later scan. A verdict does not hide a finding; it records the triage decision
so a team works down an "unreviewed" list instead of starting over each scan.
An AI validation (validation.py) is kept beside the human verdict, never in
place of it.
"""
import datetime
import json
import threading
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

TRUE_POSITIVE, FALSE_POSITIVE = "true_positive", "false_positive"
VERDICTS = (TRUE_POSITIVE, FALSE_POSITIVE)
_MAX_NOTE_LENGTH = 1000


def apply_verdicts(nodes: Iterable[Dict[str, Any]], records: Dict[str, Dict[str, Any]]) -> None:
    """Tag each issue with its ``verdict`` and ``ai_validation`` records (in place); issues need fingerprints."""
    for node in nodes:
        for issue in node.get("issues", []):
            record = records.get(issue.get("fingerprint", ""), {})
            for key in ("verdict", "ai_validation"):
                if record.get(key):
                    issue[key] = record[key]
                else:
                    issue.pop(key, None)


class VerdictStore:
    """Verdicts keyed by audit target, persisted as one JSON file."""

    def __init__(self, path: Optional[str] = None):
        self.path = Path(path) if path else Path(__file__).parent.parent / "data" / "verdicts.json"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def _read(self) -> Dict[str, Dict[str, Dict[str, Any]]]:
        if not self.path.exists():
            return {}
        with open(self.path, "r") as f:
            return json.load(f)

    def _write(self, data: Dict[str, Any]) -> None:
        tmp_path = self.path.with_suffix(".tmp")
        try:
            with open(tmp_path, "w") as f:
                json.dump(data, f, indent=2)
            tmp_path.replace(self.path)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise

    def get(self, target: Optional[str]) -> Dict[str, Dict[str, Any]]:
        if not target:
            return {}
        with self._lock:
            return self._read().get(target, {})

    def list(self, target: str) -> List[Dict[str, Any]]:
        return [{"fingerprint": fp, **record} for fp, record in self.get(target).items()]

    def _update(self, target: str, fingerprints: Iterable[str], key: str, value: Optional[Dict[str, Any]]) -> int:
        with self._lock:
            data = self._read()
            records = data.setdefault(target, {})
            changed = 0
            for fp in fingerprints:
                record = records.setdefault(fp, {})
                if value is None:
                    changed += int(record.pop(key, None) is not None)
                else:
                    record[key] = value
                    changed += 1
                if not record:
                    del records[fp]
            if not records:
                data.pop(target, None)
            self._write(data)
        return changed

    def set_verdict(self, target: str, fingerprints: Iterable[str], verdict: str, note: str = "") -> Dict[str, Any]:
        if verdict not in VERDICTS:
            raise ValueError(f"verdict must be one of {VERDICTS}")
        value = {"verdict": verdict, "note": note.strip()[:_MAX_NOTE_LENGTH],
                 "at": datetime.datetime.now(datetime.UTC).isoformat()}
        self._update(target, fingerprints, "verdict", value)
        return value

    def clear_verdict(self, target: str, fingerprints: Iterable[str]) -> int:
        return self._update(target, fingerprints, "verdict", None)

    def set_ai_validation(self, target: str, fingerprint: str, validation: Dict[str, Any]) -> None:
        self._update(target, [fingerprint], "ai_validation",
                     {**validation, "at": datetime.datetime.now(datetime.UTC).isoformat()})
