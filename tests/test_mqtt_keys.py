"""Decryption keys stay out of the log."""

import base64
import logging

from meshview import mqtt_reader

SECRET = base64.b64encode(bytes(range(16))).decode()


def test_keys_are_not_logged(monkeypatch, caplog):
    too_short = base64.b64encode(b"short secret").decode()
    values = [SECRET, "not+base64=secret", "AA==", too_short]
    monkeypatch.setitem(mqtt_reader.CONFIG["mqtt"], "secondary_keys", ",".join(values))
    with caplog.at_level(logging.DEBUG):
        assert mqtt_reader._parse_secondary_keys() == [bytes(range(16))]
    assert len(caplog.records) == 3
    for value in values:
        assert value not in caplog.text
