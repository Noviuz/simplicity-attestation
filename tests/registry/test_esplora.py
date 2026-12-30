"""A refusal by the network and a failing API are different things."""

import pytest
import requests

from dao_registry import Esplora, Rejected


class Response:
    def __init__(self, status, text):
        self.status_code, self.text, self.ok = status, text, status < 400

    def raise_for_status(self):
        if not self.ok:
            raise requests.HTTPError(self.text)


@pytest.mark.parametrize("status, error", [(400, Rejected), (502, requests.HTTPError), (429, requests.HTTPError)])
def test_send_errors(monkeypatch, status, error):
    monkeypatch.setattr(requests, "post", lambda *a, **k: Response(status, "bad-txns-inputs-missingorspent"))
    with pytest.raises(error, match="missingorspent"):
        Esplora().send("00")


def test_send(monkeypatch):
    monkeypatch.setattr(requests, "post", lambda *a, **k: Response(200, "ab" * 32 + "\n"))
    assert Esplora().send("00") == "ab" * 32
