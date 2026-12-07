"""Where the app writes its data (database, exports, keys, ledger, reports, captures).

Locally this is the project folder. Serverless hosts such as Vercel only allow
writing to /tmp, so there the data goes to /tmp/threat_hunter instead.
Override with the THREAT_HUNTER_DATA_DIR environment variable.
"""

import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATA_DIR = os.environ.get("THREAT_HUNTER_DATA_DIR") or (
    "/tmp/threat_hunter" if os.environ.get("VERCEL") else BASE_DIR)
os.makedirs(DATA_DIR, exist_ok=True)
