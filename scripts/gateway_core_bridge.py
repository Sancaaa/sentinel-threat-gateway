"""Subprocess bridge for scripts/test_gateway_routing.js (NOT a pytest module; no test_ prefix on purpose).

Reuses the offline Core fixture but runs the real FastAPI ingest route and its
background pipeline. JSON arrives on stdin; only the result is written to stdout.
"""
from contextlib import redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
import sys

import pytest
from fastapi.testclient import TestClient

from test_status_contract import core as offline_core


def run(request):
    log = io.StringIO()
    with pytest.MonkeyPatch.context() as patch, redirect_stdout(log):
        core = offline_core.__wrapped__(patch, Path(request["fixture_root"]))
        report_before_agent = []
        result = deepcopy(core.run_hermes_agent.return_value)
        result["status"] = request.get("agent_status", "SAFE")

        # Tanda tangan HARUS sama dengan pemanggilan di main.py, yaitu
        # `run_hermes_agent(context, fallback_scan_json=...)`. Versi awal hanya
        # menerima `report`, jadi setiap pipeline crash (TypeError) di sini —
        # dan skenario SAFE ikut "lulus" karena crash juga menghasilkan 0 alert.
        def investigate(context, *args, fallback_scan_json=None, **kwargs):
            # Status scanner sebelum Hermes ada di laporan scan (fallback),
            # bukan di konteks agent (yang memakai `status_deterministik`).
            report_before_agent.append(deepcopy(fallback_scan_json or {}))
            return result

        core.run_hermes_agent.side_effect = investigate
        with TestClient(core.app) as client:
            response = client.post("/webhook/ingest", json=request["payload"],
                                   headers={"X-API-Key": "offline-test-key"})
        return {
            "status_code": response.status_code,
            "body": response.json(),
            "agent_calls": core.run_hermes_agent.call_count,
            "scanner_risks": [r["risk_level"] for r in report_before_agent],
            "alerts": [dict(zip(("sender_id", "platform", "message", "msg_id"), call.args))
                       for call in core.send_alert_to_user.call_args_list],
            "file_deleted": bool(request["payload"].get("file_path"))
                            and not Path(request["payload"]["file_path"]).exists(),
            # Pipeline menelan exception-nya sendiri (supaya worker tidak mati),
            # jadi crash hanya terlihat dari log. Dilaporkan eksplisit supaya
            # "0 alert karena crash" tidak pernah terbaca sebagai "0 alert karena SAFE".
            "pipeline_errors": [line for line in log.getvalue().splitlines()
                                if "[Pipeline Error]" in line],
        }


if __name__ == "__main__":
    print(json.dumps(run(json.load(sys.stdin))))
