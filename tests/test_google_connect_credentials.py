"""Google connects use their own OAuth client when one is set; login's pair is the fallback."""
from types import SimpleNamespace

import treg.oauth_providers as op


def _settings(**kw):
    base = dict(
        google_client_id="LOGIN-ID", google_client_secret="LOGIN-SECRET",
        google_connect_client_id="", google_connect_client_secret="",
        google_ads_client_id="ADS-ID", google_ads_client_secret="ADS-SECRET",
        oauth_host_apps={},  # upstream v1.1.1 reads this first in credentials(); empty keeps the pair order
    )
    base.update(kw)
    return SimpleNamespace(**base)


def _creds(monkeypatch, provider, **kw):
    monkeypatch.setattr(op, "get_settings", lambda: _settings(**kw))
    return op.credentials(provider)


def test_connect_pair_wins_when_set(monkeypatch):
    got = _creds(monkeypatch, op.GOOGLE_SEARCH_CONSOLE,
                 google_connect_client_id="CONNECT-ID", google_connect_client_secret="CONNECT-SECRET")
    assert got == ("CONNECT-ID", "CONNECT-SECRET")


def test_empty_connect_pair_falls_back_to_login(monkeypatch):
    assert _creds(monkeypatch, op.GOOGLE_SEARCH_CONSOLE) == ("LOGIN-ID", "LOGIN-SECRET")


def test_every_google_connect_uses_connect_pair(monkeypatch):
    for p in (op.GOOGLE_SEARCH_CONSOLE, op.GOOGLE_ANALYTICS, op.GOOGLE_BUSINESS_PROFILE,
              op.GOOGLE_TAG_MANAGER, op.YOUTUBE):
        assert p.connect_client_id_setting == "google_connect_client_id", p.service
        assert p.connect_client_secret_setting == "google_connect_client_secret", p.service


def test_google_ads_untouched(monkeypatch):
    assert op.GOOGLE_ADS.connect_client_id_setting == ""
    assert _creds(monkeypatch, op.GOOGLE_ADS,
                  google_connect_client_id="CONNECT-ID",
                  google_connect_client_secret="CONNECT-SECRET") == ("ADS-ID", "ADS-SECRET")
