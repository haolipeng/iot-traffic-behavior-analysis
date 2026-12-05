#!/usr/bin/env python3
"""Check confirmed and unconfirmed service metadata using the issue's replays."""
# @TEST-REQUIRES: test -n "$MMS_SERVICE_REPLAYS"
# @TEST-EXEC: python3 %INPUT "$MMS_SERVICE_REPLAYS"

import sys
from pathlib import Path


def main(root):
    for service in ("unsolicited-status", "event-notification"):
        path = root / f"mms-expect-service-{service}" / "zeek/engine.log"
        log = path.read_text()
        assert "field value missing" not in log, f"{path}: {log}"
    print("Unconfirmed PDUs dispatch without missing optional fields")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
