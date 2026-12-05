"""Print a fresh, explicitly synthetic PostHog snapshot. No network or credentials."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

now = datetime.now(UTC)
print(
    json.dumps(
        {
            "schema_version": 1,
            "project_id": 17,
            "region": "eu",
            "fetched_at": now.isoformat(),
            "window_start": (now - timedelta(hours=24)).isoformat(),
            "window_end": now.isoformat(),
            "limit": 100,
            "capped": False,
            "signals": [
                {
                    "id": "00000000-0000-4000-8000-000000000001",
                    "run_id": "00000000-0000-4000-8000-000000000002",
                    "severity": "P1",
                    "emitted_at": (now - timedelta(hours=1)).isoformat(),
                }
            ],
        },
        indent=2,
        sort_keys=True,
    )
)
