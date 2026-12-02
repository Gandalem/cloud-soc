"""Static dependencies of the logs, dashboard and investigation screens."""
from html.parser import HTMLParser
import re
from unittest.mock import Mock

import pytest

from cloud_soc.portal.app import create_app
from test_integration_security import login, session_portal as session_portal
from test_source_access import auth


COMMON = ("/soc-visuals.js", "/vendor/lucide.min.js")
DASHBOARD = ("/attack-graph.js", "/vendor/cytoscape.min.js", "/vendor/echarts.min.js",
             "/vendor/gridstack-all.js", "/vendor/gridstack.min.css")
UNLISTED = ("/vendor/NOTICE.txt", "/vendor/echarts.min.js.map", "/package.json")


def check_static(client, paths, status, headers=None):
    for path in paths:
        for method in ("GET", "HEAD"):
            with client.open(path, method=method, headers=headers) as response:
                assert response.status_code == status, (path, method)
                if method == "HEAD":
                    assert response.data == b""
                elif status == 200:
                    assert response.data and response.mimetype in (
                        "text/css", "text/javascript", "application/javascript")


@pytest.mark.parametrize("user", ["view", "investigate", "admin"])
def test_session_visual_assets(session_portal, user):
    app, *_ = session_portal
    client, _ = login(app, user)
    check_static(client, COMMON + DASHBOARD, 200)
    check_static(client, UNLISTED, 404 if user == "admin" else 403)
    check_static(client, ("/settings-rules.js",), 200 if user == "admin" else 403)


def test_basic_logs_and_anonymous_asset_boundaries(session_portal):
    app, monitor, settings, _ = session_portal
    check_static(app.test_client(), COMMON + DASHBOARD, 401)
    basic = create_app({**settings, "USERS_FILE": None}, issuer=Mock(), monitor=monitor).test_client()
    check_static(basic, COMMON + DASHBOARD, 401)
    for user in ("view", "investigate"):
        check_static(basic, COMMON, 200, auth(user))
        check_static(basic, DASHBOARD + ("/dashboard.html", "/settings-rules.js"), 403, auth(user))
    check_static(basic, COMMON + DASHBOARD, 200, auth("admin"))
    check_static(basic, UNLISTED, 404, auth("admin"))


class BuilderScript(HTMLParser):
    def __init__(self):
        super().__init__()
        self.nonces = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "script" and attrs.get("src") == "dashboard-builder.js":
            self.nonces.append(attrs.get("nonce"))


def test_dashboard_nonce_is_per_document_and_limited_to_styles(session_portal):
    app, *_ = session_portal
    client, _ = login(app, "view")
    baseline = client.get("/logs.html").headers["Content-Security-Policy"]
    assert "nonce-" not in baseline and "'unsafe-" not in baseline
    nonces = set()
    for method in ("GET", "GET", "HEAD"):
        response = client.open("/dashboard.html", method=method)
        assert response.status_code == 200 and response.cache_control.no_store
        policy = response.headers["Content-Security-Policy"]
        nonce, = re.findall(r"'nonce-([A-Za-z0-9_-]{43})'", policy)
        assert policy == baseline.replace("style-src 'self'", f"style-src 'self' 'nonce-{nonce}'")
        assert nonce not in nonces
        nonces.add(nonce)
        if method == "GET":
            parser = BuilderScript()
            parser.feed(response.get_data(as_text=True))
            assert parser.nonces == [nonce]
        else:
            assert response.data == b""
    for response in (client.get("/dashboard-builder.js"), client.get("/operations.html"),
                     app.test_client().get("/dashboard.html")):
        assert response.headers["Content-Security-Policy"] == baseline
        response.close()
