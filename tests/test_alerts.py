from uuid import UUID

from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)


def test_alert_ingest() -> None:
    payload = {
        "source": "crowdstrike",
        "title": "Suspicious PowerShell Execution",
        "severity": "high",
        "hostname": "wkstn-07",
        "username": "analyst1",
        "process_name": "powershell.exe",
        "command_line": "powershell.exe -EncodedCommand ZXZpbA==",
        "indicators": ["10.10.10.5", "bad.example"],
    }

    response = client.post("/alerts/ingest", json=payload)

    assert response.status_code == 200
    body = response.json()
    assert body["message"] == "Alert ingested successfully."
    assert body["source"] == payload["source"]
    assert body["title"] == payload["title"]
    assert body["severity"] == payload["severity"]
    UUID(body["alert_id"])

