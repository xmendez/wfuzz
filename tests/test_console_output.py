import sys
import types

import pytest

from wfuzz.ui.console import output


@pytest.mark.parametrize("system", ["Linux", "Darwin", "FreeBSD", "OpenBSD", "SunOS"])
def test_terminal_size_posix(monkeypatch, system):
    monkeypatch.setattr("platform.system", lambda: system)
    monkeypatch.setattr(output, "_getTerminalSize_linux", lambda: (132, 43))

    assert output.getTerminalSize() == (132, 43)


def test_terminal_size_default(monkeypatch, capsys):
    monkeypatch.setattr("platform.system", lambda: "FreeBSD")
    monkeypatch.setattr(output, "_getTerminalSize_linux", lambda: None)

    assert output.getTerminalSize() == (80, 25)
    assert capsys.readouterr().out == ""


@pytest.fixture
def no_tty(monkeypatch):
    # make every ioctl and ctermid() fail, as without a terminal
    def ioctl(*args):
        raise OSError("not a tty")

    monkeypatch.setitem(sys.modules, "fcntl", types.SimpleNamespace(ioctl=ioctl))
    monkeypatch.setitem(sys.modules, "termios", types.SimpleNamespace(TIOCGWINSZ=0))

    def ctermid():
        raise OSError("no controlling terminal")

    monkeypatch.setattr("os.ctermid", ctermid, raising=False)


@pytest.mark.parametrize(
    "lines, columns, expected",
    [
        ("40", "120", (120, 40)),
        (None, None, None),
        ("40", None, None),
        (None, "120", None),
    ],
)
def test_terminal_size_from_environment(monkeypatch, no_tty, lines, columns, expected):
    for name, value in (("LINES", lines), ("COLUMNS", columns)):
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)

    assert output._getTerminalSize_linux() == expected
