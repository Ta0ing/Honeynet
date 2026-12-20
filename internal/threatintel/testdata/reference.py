"""Offline oracle for the optional publisher integration test (SDK 1.0.2)."""
from contextlib import redirect_stdout
from hashlib import sha256
import io
import json
import sys

from intelligence_db import IntelligenceDB


def project(record):
    if record is None:
        return None
    values = {k.lower(): v for k, v in record.items()}
    return {"level": values.get("level", 0), "labels": values.get("labels") or [],
            "behaviors": values.get("behaviors") or []}


request = json.load(sys.stdin)
with redirect_stdout(io.StringIO()):
    database = IntelligenceDB(request["database"])
    stats = database.get_stats()
    matches = [project(database.query_item(ip)) for ip in request["queries"]]

# Even a sample without a published hit can be checked in its entirety. Only
# a digest of the sorted index and the queried records leave this process.
digest = sha256()
for key in sorted(database.data):
    row = project(database.data[key])
    digest.update(key.encode("ascii"))
    digest.update(bytes([row["level"]]))
    for field in ("labels", "behaviors"):
        digest.update(bytes([len(row[field])]))
        for label in row[field]:
            raw = label.encode("utf-8")
            digest.update(bytes([len(raw)]))
            digest.update(raw)
print(json.dumps({"stats": stats, "matches": matches, "digest": digest.hexdigest()}))
