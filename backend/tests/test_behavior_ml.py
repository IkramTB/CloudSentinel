from datetime import datetime, timedelta, timezone
import pytest
from app.api import advanced
from app.services.detection_engine import behavior_ml as ml
from test_security import secured, add_user, sign_in

URL = "/api/detections/advanced/ml"


def events():
    start = datetime(2024, 1, 1, tzinfo=timezone.utc)
    return [dict(id=f"{h}-{i}", agent={"id": "001"}, rule={"id": "1", "level": 5},
                 timestamp=(start+timedelta(hours=h, milliseconds=i)).isoformat(),
                 data={"win": {"system": {"eventID": 4625}, "eventdata": {"targetUserName": "lab"}}})
            for h in range(30) for i in range(1+h%5)]


def test_no_leakage():
    data = events()
    r = ml.evaluate(data, "test")
    s = ml.evaluate(data + [dict(data[-1], id=str(i)) for i in range(80)], "test")
    assert (r["threshold"], r["median"], r["train"]) == (s["threshold"], s["median"], 21)
    assert r["windows"][:-1] == s["windows"][:-1]
    assert s["windows"][-1]["values"][:4] == [85, 85, 1, 85]
    assert r["windows"][0]["hour"] == r["split"]


def test_filter():
    data = events()
    assert len(list(ml.aggregate(data*2+[{}], True))) == 29
    with pytest.raises(ValueError):
        ml.evaluate([], "test")


def test_permissions_and_persistence(secured, monkeypatch):
    async def sample():
        return events(), False
    monkeypatch.setattr(advanced, "history", sample)
    c = secured
    assert c.get(URL).status_code == 401
    admin = sign_in(c)
    assert c.get(URL, headers=admin).json() == {"run": None}
    for role in ("observer", "analyst"):
        add_user(c, role, role+"-ml", admin)
        headers = sign_in(c, role+"-ml")
        assert c.post(URL, headers=headers).status_code == 403
        assert c.get(URL, headers=headers).status_code == (403 if role == "observer" else 200)
    response = c.post(URL, headers=admin)
    assert response.status_code == 200
    assert response.json()["run"]["analyzed"] == len(events())
    assert c.get(URL, headers=headers).json() == response.json()
    assert "targetUserName" not in response.text
