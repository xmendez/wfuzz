import io
from types import SimpleNamespace

from wfuzz.plugins.printers.printers import html


PAYLOAD = '"><svg onload=alert(1)>'
ESCAPED = "&quot;&gt;&lt;svg onload=alert(1)&gt;"


def make_printer():
    printer = html.__new__(html)
    printer.f = io.StringIO()
    printer.verbose = False
    return printer


def make_result(method, url, description="", post_params=None):
    return SimpleNamespace(
        nres=1,
        code=200,
        lines=1,
        words=1,
        url=url,
        description=description,
        history=SimpleNamespace(
            method=method,
            params=SimpleNamespace(post=post_params or {}),
        ),
    )


def test_html_printer_escapes_header_url():
    printer = make_printer()

    printer.header(SimpleNamespace(url="http://example.test/" + PAYLOAD))

    output = printer.f.getvalue()
    assert PAYLOAD not in output
    assert ESCAPED in output


def test_html_printer_escapes_get_result_url():
    printer = make_printer()
    url = "http://example.test/" + PAYLOAD

    printer.result(make_result("GET", url))

    output = printer.f.getvalue()
    assert PAYLOAD not in output
    assert '<a href="http://example.test/%s">http://example.test/%s</a>' % (
        ESCAPED,
        ESCAPED,
    ) in output


def test_html_printer_escapes_post_result_fields():
    printer = make_printer()
    url = "http://example.test/" + PAYLOAD

    printer.result(
        make_result(
            "POST",
            url,
            description=PAYLOAD,
            post_params={"field" + PAYLOAD: "value" + PAYLOAD},
        )
    )

    output = printer.f.getvalue()
    assert PAYLOAD not in output
    assert output.count(ESCAPED) == 4
