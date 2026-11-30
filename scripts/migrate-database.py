"""Back up/adopt or create the configured Aegis SQLite database."""
import json
from aegis.artifacts.paths import runtime_paths
from aegis.persistence.migrations import upgrade_database

if __name__ == "__main__":
    print(json.dumps(upgrade_database(runtime_paths()["data"] / "aegis.db"), indent=2))
