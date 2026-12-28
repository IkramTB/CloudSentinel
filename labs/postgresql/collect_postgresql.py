import subprocess
import shutil
import json
import time
import re
import fcntl

from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parent
STATE = ROOT / "collector-checkpoint.json"
LOCK = ROOT / "collector.lock"

POSTGRES = "cloudsentinel-postgresql"
WAZUH = "single-node-wazuh.manager-1"
TARGET = "/var/ossec/logs/cloudsentinel-postgresql.log"

DURATION = 120
INTERVAL = 5

PATTERN = re.compile(
    r'^\[.* UTC\] .*: FATAL:  password authentication failed for user ".*"$'
)

def check_storage():
    for disk, minimum in [
        ("/mnt/c", 15),
        ("/mnt/d", 30)
    ]:
        free = shutil.disk_usage(disk).free / 1024**3
        if free <= minimum:
            raise RuntimeError(
                f"STOP stockage : {disk} {free:.3f} Gio"
            )

def save_state(state):
    temp = STATE.with_suffix(".tmp")
    with temp.open("w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)
    temp.replace(STATE)

def docker(*args, input_text=None):
    return subprocess.run(
        ["docker", *args],
        input=input_text,
        capture_output=True,
        text=True,
        timeout=30,
        check=True
    )

def main():
    check_storage()

    if STATE.exists():
        state = json.loads(
            STATE.read_text(encoding="utf-8")
        )
    else:
        state = {
            "since": datetime.now(
                timezone.utc
            ).isoformat(),
            "transferred": 0
        }
        save_state(state)

    print("Checkpoint :", state["since"], flush=True)
    print("Surveillance : 120 secondes", flush=True)

    end = time.monotonic() + DURATION
    transferred = 0

    while time.monotonic() < end:
        check_storage()

        result = docker(
            "logs",
            "--timestamps",
            "--since", state["since"],
            POSTGRES
        )

        records = []

        for line in (
            result.stdout + "\n" + result.stderr
        ).splitlines():
            timestamp, sep, message = line.partition(" ")

            if not sep or timestamp <= state["since"]:
                continue

            records.append((timestamp, message))

        records.sort()

        for timestamp, message in records:
            if timestamp <= state["since"]:
                continue

            if PATTERN.fullmatch(message):
                check_storage()

                docker(
                    "exec", "-i", WAZUH,
                    "sh", "-c",
                    'cat >> "$1"', "sh", TARGET,
                    input_text=message + "\n"
                )

                transferred += 1
                state["transferred"] += 1

                print(
                    "Evenement transfere :", timestamp,
                    flush=True
                )

            state["since"] = timestamp
            save_state(state)

        time.sleep(INTERVAL)

    print("===== RESULTAT =====")
    print("Nouveaux transferts :", transferred)
    print("Total historique :", state["transferred"])
    print("Checkpoint :", state["since"])
    print("COLLECTEUR TERMINE")

if __name__ == "__main__":
    with LOCK.open("a") as lock:
        fcntl.flock(
            lock,
            fcntl.LOCK_EX | fcntl.LOCK_NB
        )
        main()
