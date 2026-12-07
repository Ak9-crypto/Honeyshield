import pytest

from demo_app.app import create_app
from shield import ShieldConfig

TOKEN = "testtoken"


@pytest.fixture
def make():
    def _make(**kw):
        cfg = ShieldConfig(db_path=":memory:", admin_token=TOKEN, **kw)
        app = create_app(cfg)
        return app, app.extensions["honeyshield"], app.test_client()
    return _make


def get(client, path, ip="203.0.113.9", **kw):
    return client.get(path, environ_overrides={"REMOTE_ADDR": ip}, **kw)


def test_normal_pages_work(make):
    _, _, c = make()
    for p in ("/", "/about", "/search?q=hello", "/login"):
        assert get(c, p).status_code == 200


def test_attack_is_blocked_and_response_leaks_nothing(make):
    _, _, c = make()
    r = get(c, "/search?q=%27%20OR%201%3D1--")
    assert r.status_code == 403
    body = r.get_data(as_text=True)
    assert "SQLI" not in body and "sqli" not in body.lower().replace("honeyshield", "")


def test_output_is_escaped(make):
    _, _, c = make()
    r = get(c, "/search?q=%3Cb%3Ebold%3C/b%3E")
    assert "&lt;b&gt;" in r.get_data(as_text=True)


def test_login_bruteforce_is_banned(make):
    _, shield, c = make()
    codes = [c.post("/login", data={"username": "student", "password": f"x{i}"},
                    environ_overrides={"REMOTE_ADDR": "203.0.113.20"}).status_code for i in range(5)]
    assert codes == [401, 401, 401, 401, 403]
    assert get(c, "/", "203.0.113.20").status_code == 403
    assert get(c, "/", "203.0.113.21").status_code == 200        # other visitors are unaffected


def test_correct_login_works(make):
    _, _, c = make()
    r = c.post("/login", data={"username": "student", "password": "lab-password-123"},
               environ_overrides={"REMOTE_ADDR": "203.0.113.22"})
    assert r.status_code == 200 and "Signed in" in r.get_data(as_text=True)


def test_x_forwarded_for_is_ignored_by_default(make):
    _, shield, c = make()
    shield.ban("203.0.113.9", "test")
    # a banned attacker cannot escape by faking a header
    assert get(c, "/", "203.0.113.9", headers={"X-Forwarded-For": "198.51.100.77"}).status_code == 403
    # and an innocent client cannot get someone else banned by faking one
    get(c, "/search?q=%27%20OR%201%3D1--", "203.0.113.30", headers={"X-Forwarded-For": "198.51.100.88"})
    assert shield.is_banned("198.51.100.88") is None


def test_x_forwarded_for_is_used_only_when_trusted(make):
    _, shield, c = make(trust_proxy=True)
    get(c, "/search?q=%27%20OR%201%3D1--", "127.0.0.1", headers={"X-Forwarded-For": "198.51.100.88"})
    get(c, "/search?q=1%20UNION%20SELECT%20a%20FROM%20b", "127.0.0.1", headers={"X-Forwarded-For": "198.51.100.88"})
    assert shield.is_banned("198.51.100.88")


def test_admin_is_hidden_without_token_or_from_remote(make):
    _, shield, c = make()
    assert c.get("/_shield/").status_code == 404
    assert c.get("/_shield/?token=wrong").status_code == 404
    assert c.get(f"/_shield/?token={TOKEN}", environ_overrides={"REMOTE_ADDR": "203.0.113.9"}).status_code == 404
    assert c.get(f"/_shield/?token={TOKEN}").status_code == 200
    assert c.get("/_shield/api/status", headers={"X-Shield-Token": TOKEN}).status_code == 200


def test_admin_can_unban_and_page_escapes_evidence(make):
    _, shield, c = make()
    get(c, "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", "203.0.113.50")
    shield.ban("203.0.113.50", "test")
    html = c.get(f"/_shield/?token={TOKEN}").get_data(as_text=True)
    assert "<script>alert" not in html                           # attacker text can not run in the admin page
    assert "203.0.113.50" in html
    assert c.post("/_shield/unban", data={"ip": "203.0.113.50", "token": TOKEN}).status_code == 302
    assert shield.is_banned("203.0.113.50") is None
    assert c.post("/_shield/unban", data={"ip": "203.0.113.50"}).status_code == 404
