from __future__ import annotations

import base64
import importlib
import sys
import warnings
from collections.abc import Callable
from importlib.metadata import requires, version
from pathlib import Path
from typing import Any

import httpx
import pytest

import malpedia

with warnings.catch_warnings():
    warnings.simplefilter("ignore", DeprecationWarning)
    import malpediaclient
    from malpediaclient import Client

Handler = Callable[[httpx.Request], httpx.Response]


def make(handler: Handler, *args: str | None, **kwargs: str | None) -> Client:
    return Client(*args, transport=httpx.MockTransport(handler), **kwargs)


def ok(requests: list[httpx.Request], *, json: Any = None, text: str | None = None) -> Handler:
    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=json, text=text)

    return handle


def test_import_warns_every_fresh_import() -> None:
    for name in [m for m in sys.modules if m == "malpediaclient" or m.startswith("malpediaclient.")]:
        del sys.modules[name]
    with pytest.warns(DeprecationWarning, match=r"pip install malpedia.*from malpedia import Client"):
        importlib.import_module("malpediaclient")


def test_exports() -> None:
    from malpediaclient.Client import Client as Legacy

    assert issubclass(Legacy, malpedia.Client)
    assert malpediaclient.VERSION == malpediaclient.__version__ == "0.4.0"


def test_positional_username_and_password() -> None:
    requests: list[httpx.Request] = []
    with make(ok(requests, json={}), "user", "pass") as client:
        client.get_version()
    assert requests[0].headers["Authorization"] == "Basic " + base64.b64encode(b"user:pass").decode()


def test_apitoken_keyword() -> None:
    requests: list[httpx.Request] = []
    with make(ok(requests, json={}), apitoken="tok") as client:
        client.get_version()
    assert requests[0].headers["Authorization"] == "apitoken tok"


def test_authenticate_methods_switch_credentials() -> None:
    requests: list[httpx.Request] = []
    with make(ok(requests, json={})) as client:
        client.get_version()
        client.authenticate_by_token("tok")
        client.get_version()
        client.authenticate("user", "pass")
        client.get_version()
        client.authenticate("other", "pass")
        client.get_version()
    assert "Authorization" not in requests[0].headers
    assert requests[1].headers["Authorization"] == "apitoken tok"
    assert requests[2].headers["Authorization"].startswith("Basic ")
    assert requests[3].headers["Authorization"] == "Basic " + base64.b64encode(b"other:pass").decode()


def test_get_yara_aggregated_writes_the_rules(tmp_path: Path) -> None:
    requests: list[httpx.Request] = []
    out = tmp_path / "rules.yar"
    with make(ok(requests, text="rule a {}\n")) as client:
        client.get_yara_aggregated("tlp_white", out)
    assert requests[0].url.path == "/api/get/yara/tlp_white/raw"
    assert out.read_bytes() == b"rule a {}\n"


def test_get_yara_aggregated_writes_nothing_on_error(tmp_path: Path) -> None:
    out = tmp_path / "rules.yar"
    with (
        make(lambda request: httpx.Response(404, json={"detail": "nope"})) as client,
        pytest.raises(malpedia.NotFoundError),
    ):
        client.get_yara_aggregated("tlp_white", out)
    assert list(tmp_path.iterdir()) == []


def test_list_apiscout_csv(tmp_path: Path) -> None:
    requests: list[httpx.Request] = []
    out = tmp_path / "apiscout.csv"
    with make(ok(requests, text="a;b\n"), apitoken="tok") as client:
        assert client.list_apiscout_csv(out) is None
        assert client.list_apiscout_csv() == "a;b\n"
    assert out.read_bytes() == b"a;b\n"
    assert {r.url.path for r in requests} == {"/api/list/apiscout/csv"}


def test_scan_yara_reads_the_rule_file(tmp_path: Path) -> None:
    rule = tmp_path / "rule.yar"
    rule.write_bytes(b"rule a { condition: true }")
    requests: list[httpx.Request] = []
    with make(ok(requests, json={"detail": "Scan complete."}), apitoken="tok") as client:
        assert client.scan_yara(rule, "win.a") == {"detail": "Scan complete."}
    assert requests[0].method == "POST"
    assert requests[0].url.path == "/api/scan/yara/win.a"
    assert requests[0].content == b"rule a { condition: true }"


def test_scan_yara_without_family_names_the_replacement(tmp_path: Path) -> None:
    requests: list[httpx.Request] = []
    with make(ok(requests)) as client, pytest.raises(malpedia.InvalidArgumentError, match="family_id"):
        client.scan_yara(tmp_path / "rule.yar")
    assert requests == []


def test_scan_binary_names_the_replacement() -> None:
    requests: list[httpx.Request] = []
    with make(ok(requests)) as client, pytest.raises(NotImplementedError, match="scan_yara"):
        client.scan_binary("sample.exe")
    assert requests == []


def test_malpedia_version_matches_the_dependency_bound() -> None:
    bounds = [
        r.removeprefix("malpedia").split(",") for r in requires("malpediaclient") or [] if r.startswith("malpedia")
    ]
    assert [sorted(b) for b in bounds] == [["<2", ">=1.0.0"]]
    assert int(version("malpedia").split(".")[0]) == 1


@pytest.mark.parametrize(
    ("args", "kwargs", "expected"),
    [
        (("user", "pass", "tok"), {}, "Basic " + base64.b64encode(b"user:pass").decode()),
        (("user",), {}, None),
        ((), {"password": "pass"}, None),
        ((), {"apitoken": ""}, None),
    ],
    ids=["basic-wins", "username-only", "password-only", "empty-token"],
)
def test_credential_combinations_from_0_3_are_accepted(
    args: tuple[str, ...], kwargs: dict[str, str], expected: str | None
) -> None:
    requests: list[httpx.Request] = []
    with make(ok(requests, json={}), *args, **kwargs) as client:
        client.get_version()
    assert requests[0].headers.get("Authorization") == expected


@pytest.mark.parametrize(
    "call",
    [lambda c: c.authenticate("user", ""), lambda c: c.authenticate_by_token("")],
    ids=["empty-password", "empty-token"],
)
def test_empty_credentials_are_rejected_and_keep_the_old_ones(call: Callable[[Client], None]) -> None:
    requests: list[httpx.Request] = []
    with make(ok(requests, json={}), apitoken="tok") as client:
        with pytest.raises(malpedia.InvalidArgumentError, match="must not be empty"):
            call(client)
        client.get_version()
    assert requests[0].headers["Authorization"] == "apitoken tok"


def test_files_keep_the_server_bytes(tmp_path: Path) -> None:
    out = tmp_path / "rules.yar"

    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"rule \xe4 {}", headers={"Content-Type": "text/plain"})

    with make(handle) as client:
        client.get_yara_aggregated("white", out)
    assert out.read_bytes() == b"rule \xe4 {}"


@pytest.mark.parametrize("kind", ["raw", "zip"])
def test_sample_downloads_return_the_raw_response(kind: str) -> None:
    body = b'{"zipped": "UEs="}'
    requests: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, content=body)

    sha256 = "a" * 64
    with make(handle, apitoken="tok") as client:
        method = client.get_sample_raw if kind == "raw" else client.get_sample_zip
        assert method(sha256) == body
    assert requests[0].url.path == f"/api/get/sample/{sha256}/{kind}"


def test_new_style_scan_yara_call_names_the_difference() -> None:
    requests: list[httpx.Request] = []
    with make(ok(requests)) as client, pytest.raises(FileNotFoundError, match="takes the rule text"):
        client.scan_yara("win.a", "rule a { condition: true }")
    assert requests == []
