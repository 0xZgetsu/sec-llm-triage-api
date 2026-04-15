from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)


def test_triage() -> None:
    payload = {
        "source": "sentinelone",
        "title": "Potential Malicious Command Execution",
        "severity": "medium",
        "hostname": "srv-app-01",
        "username": "svc-backup",
        "process_name": "cmd.exe",
        "parent_process": "explorer.exe",
        "command_line": "cmd.exe /c powershell -EncodedCommand ZXZpbA==",
        "log_excerpt": "EncodedCommand flag observed in process tree.",
        "indicators": ["T1059", "198.51.100.24"],
    }

    response = client.post("/triage", json=payload)

    assert response.status_code == 200
    body = response.json()
    assert "summary" in body
    assert body["final_severity"] in {"MEDIUM", "HIGH", "CRITICAL"}
    assert isinstance(body["confidence"], float)
    assert isinstance(body["reasoning"], list)
    assert len(body["recommended_actions"]) >= 3
    assert len(body["citations"]) >= 1
    citation = body["citations"][0]
    assert {"source", "chunk_id", "excerpt"} <= set(citation)

