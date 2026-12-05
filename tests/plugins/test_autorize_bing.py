import base64
import io
import json

import wfuzz

try:
    # Python >= 3.3
    from unittest import mock
except ImportError:
    # Python < 3.3
    import mock


def test_autorize(tmp_path):
    raw_req = "GET /admin?id=1 HTTP/1.1\nHost: www.example.com\n\n"
    b64_req = base64.b64encode(raw_req.encode("utf-8")).decode("ascii")
    # url, port, schema, request, response for the original, modified and
    # unauthenticated requests, then the two enforcement results
    fields = ["http://www.example.com/admin", "80", "http", "cmVxMQ==", "cmVzMQ=="]
    fields += ["http://www.example.com/admin", "80", "http", b64_req, "cmVzMg=="]
    fields += ["http://www.example.com/admin", "80", "http", "cmVxMw==", "cmVzMw=="]
    fields += ["Enforced!", "Enforced!"]
    state_file = tmp_path / "autorize.state"
    state_file.write_text("\t".join(fields) + "\n")

    results = list(
        wfuzz.payload(payloads=[("autorize", {"default": str(state_file)}, None)])
    )

    assert len(results) == 1
    request = results[0][0].history
    assert request.method == "GET"
    assert request.url == "http://www.example.com/admin?id=1"


def test_bing():
    response = {
        "d": {
            "results": [
                {
                    "WebTotal": "2",
                    "Web": [
                        {"Url": "http://www.example.com/a"},
                        {"Url": "http://www.example.com/b"},
                    ],
                }
            ]
        }
    }

    with mock.patch("wfuzz.plugin_api.payloadtools.build_opener") as build_opener:
        build_opener.return_value.open.return_value = io.BytesIO(
            json.dumps(response).encode("utf-8")
        )
        with mock.patch("wfuzz.plugin_api.payloadtools.Facade") as facade:
            facade.return_value.sett.get.return_value = "secret"
            results = list(
                wfuzz.payload(
                    payloads=[("bing", {"default": "site:example.com"}, None)]
                )
            )

    request = build_opener.return_value.open.call_args[0][0]
    assert request.get_header("Authorization") == "Basic %s" % base64.b64encode(
        b":secret"
    ).decode("ascii")
    assert [r[0] for r in results] == [
        "http://www.example.com/a",
        "http://www.example.com/b",
    ]
