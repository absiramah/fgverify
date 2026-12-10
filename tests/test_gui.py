"""Graphical interface: API logic and the local-only guards."""
import json
import os
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from fgverify.gui import worker
from fgverify.gui.server import App, Handler


@pytest.fixture()
def app(tmp_path):
    return App(str(tmp_path / "ws"))


def test_generate_detect_evidence(app):
    meta = app.generate({"rules": 120, "seed": 4})
    d = app.ws.ds_dir(meta["id"])
    worker.detect(d, ["effective", "pairwise", "atomic"], 100_000, 2_000_000)
    res = app.results(meta["id"])
    assert res["methods"]["effective"]["metrics"]["all"]["recall"] == 1.0
    assert res["agreement_effective_atomic"]["agree"] == res["agreement_effective_atomic"]["compared"]
    covered = next(r for r in res["rows"] if set(r["effective"]["labels"]) & {"shadowing", "upward_redundancy"})
    det = app.rule_detail(meta["id"], covered["policy_id"])
    assert det["effective"]["empty"] is True and det["earlier"]
    live = next(r for r in res["rows"] if "downward_redundancy" in r["effective"]["labels"])
    w = app.rule_detail(meta["id"], live["policy_id"])["effective"]["witness"]
    assert w["with_rule"]["decision"] == w["without_rule"]["decision"]     # removing it changes nothing
    assert app.export_csv(meta["id"]).count("\n") == 121


def test_trace_matches_model(app):
    meta = app.sample()
    P = app.ws.policy(meta["id"])
    r = P.rules[0]
    b = r.inner[0]
    from fgverify.gui.server import ip_str
    from fgverify.model import decode_service
    proto, q = decode_service(b[4][0] if decode_service(b[4][0])[1] else b[4][0] + 1)
    t = app.trace(meta["id"], {"srcintf": P.interfaces[b[0][0]], "dstintf": P.interfaces[b[1][0]],
                               "src": ip_str(b[2][0]), "dst": ip_str(b[3][0]),
                               "protocol": {6: "tcp", 17: "udp", 1: "icmp"}.get(proto, "tcp"),
                               "port": q or 1, "icmptype": q // 256, "icmpcode": q % 256})
    assert t["policy"] in {x.policy_id for x in P.rules} | {"0"}


def test_anonymised_import_keeps_labels(app):
    g = app.generate({"rules": 80, "seed": 9})
    text = open(os.path.join(app.ws.ds_dir(g["id"]), "config.conf"), encoding="utf-8").read()
    a = app.import_config({"name": "prod", "text": text, "anonymise": True, "key": "secret-key-1"})
    for m in (g, a):
        worker.detect(app.ws.ds_dir(m["id"]), ["effective"], 100_000, 2_000_000)
    lab = lambda m: [r["effective"]["labels"] for r in app.results(m["id"])["rows"]]
    assert lab(g) == lab(a)
    assert "10.0." not in open(os.path.join(app.ws.ds_dir(a["id"]), "config.conf"), encoding="utf-8").read()


def test_http_guards(tmp_path):
    Handler.app = App(str(tmp_path / "ws"))
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    Handler.port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{Handler.port}"
    try:
        assert json.load(urllib.request.urlopen(base + "/api/info"))["version"]
        assert b"fgverify" in urllib.request.urlopen(base + "/").read()
        req = urllib.request.Request(base + "/api/datasets/sample", data=b"{}", method="POST")
        with pytest.raises(urllib.error.HTTPError) as e:            # no X-FGV header: refused
            urllib.request.urlopen(req)
        assert e.value.code == 403
        req = urllib.request.Request(base + "/api/info", headers={"Host": "evil.example"})
        with pytest.raises(urllib.error.HTTPError) as e:            # DNS-rebinding style host: refused
            urllib.request.urlopen(req)
        assert e.value.code == 403
        req = urllib.request.Request(base + "/api/file?path=../../etc/passwd")
        with pytest.raises(urllib.error.HTTPError) as e:            # outside the workspace: refused
            urllib.request.urlopen(req)
        assert e.value.code == 403
    finally:
        httpd.shutdown()
