"""Storage for analysis results."""
import json
import logging
import os
import datetime
import threading
from typing import Dict, Any, List, Optional
from pathlib import Path
import uuid

logger = logging.getLogger(__name__)


class AnalysisStorage:
    """Store and retrieve analysis results.

    All write operations (save, delete) are protected by an in-process lock so
    concurrent audit requests cannot corrupt each other's JSON files.
    """

    def __init__(self, storage_dir: Optional[str] = None):
        """Initialize storage directory."""
        if storage_dir:
            self.storage_dir = Path(storage_dir)
        else:
            self.storage_dir = Path(__file__).parent.parent / "data" / "analyses"

        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def save_analysis(
        self,
        repository: Optional[str],
        action: Optional[str],
        graph_data: Dict[str, Any],
        statistics: Dict[str, Any],
        method: str = "api",
        extra: Optional[Dict[str, Any]] = None,
        analysis_id: Optional[str] = None,
        timestamp: Optional[str] = None,
    ) -> str:
        """Save an analysis and return its ID.

        ``extra`` adds top-level fields (``drift``, ``archived``, ``org_scan``).
        """
        analysis_id = analysis_id or str(uuid.uuid4())

        analysis = {
            "id": analysis_id,
            "timestamp": timestamp or datetime.datetime.now(datetime.UTC).isoformat(),
            "repository": repository,
            "action": action,
            "method": method,
            "graph": graph_data,
            "statistics": statistics,
            **(extra or {}),
        }

        file_path = self.storage_dir / f"{analysis_id}.json"
        with self._lock:
            # Write to a temp file first, then atomically rename so a partial
            # write never leaves a corrupted JSON file on disk.
            tmp_path = file_path.with_suffix(".tmp")
            try:
                with open(tmp_path, 'w') as f:
                    json.dump(analysis, f, indent=2)
                tmp_path.replace(file_path)
            except Exception:
                tmp_path.unlink(missing_ok=True)
                raise

        return analysis_id

    def get_analysis(self, analysis_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve an analysis by ID."""
        file_path = self.storage_dir / f"{analysis_id}.json"
        if not file_path.exists():
            return None

        with open(file_path, 'r') as f:
            return json.load(f)

    def list_analyses(
        self,
        limit: int = 50,
        repository: Optional[str] = None,
        action: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List all analyses, newest first, optionally filtered by repository or action."""
        analyses = []

        for file_path in sorted(
            self.storage_dir.glob("*.json"),
            key=lambda p: p.stat().st_mtime,
            reverse=True
        ):
            try:
                with open(file_path, 'r') as f:
                    analysis = json.load(f)

                # Filter by repository if specified
                if repository and analysis.get("repository") != repository:
                    continue
                if action and analysis.get("action") != action:
                    continue

                # Return only metadata, not full graph data
                analyses.append({
                    "id": analysis["id"],
                    "timestamp": analysis["timestamp"],
                    "repository": analysis.get("repository"),
                    "action": analysis.get("action"),
                    "method": analysis.get("method", "api"),
                    "statistics": analysis.get("statistics", {}),
                    "drift": (analysis.get("drift") or {}).get("counts"),
                })

                if len(analyses) >= limit:
                    break
            except Exception:
                logger.exception("Error reading analysis file %s", file_path)
                continue

        return analyses

    def latest_for(self, repository: Optional[str] = None, action: Optional[str] = None,
                   exclude: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """The most recent stored analysis of a repository or action, other than ``exclude``."""
        if not repository and not action:
            return None
        for meta in self.list_analyses(limit=1000, repository=repository, action=action):
            if meta["id"] != exclude:
                return self.get_analysis(meta["id"])
        return None

    def delete_analysis(self, analysis_id: str) -> bool:
        """Delete an analysis by ID."""
        file_path = self.storage_dir / f"{analysis_id}.json"
        with self._lock:
            if file_path.exists():
                file_path.unlink()
                return True
        return False
