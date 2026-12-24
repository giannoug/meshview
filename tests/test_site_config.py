"""The [site] options in the sample config take effect, under their old names too."""

import json

import pytest

from meshview.web_api import api


async def site_config(monkeypatch, **options):
    monkeypatch.setitem(api.CONFIG, "site", options)
    response = await api.api_config(None)
    return json.loads(response.text)["site"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("options", "shown"),
    [
        ({}, "true"),
        ({"conversations": "False"}, "false"),
        ({"chat": "False"}, "false"),
        ({"conversations": "True", "chat": "False"}, "true"),
        ({"conversations": "False", "chat": "True"}, "false"),
    ],
)
async def test_conversations_controls_the_chat_link(monkeypatch, options, shown):
    assert (await site_config(monkeypatch, **options))["chat"] == shown


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("options", "seconds"),
    [
        ({}, 3),
        ({"firehose_interval": "10"}, 10),
        ({"firehose_interal": "7"}, 7),
        ({"firehose_interval": "0", "firehose_interal": "7"}, 0),
        ({"firehose_interval": "-1"}, -1),
        ({"firehose_interval": "soon"}, 3),
    ],
)
async def test_firehose_interval(monkeypatch, options, seconds):
    assert (await site_config(monkeypatch, **options))["firehose_interval"] == seconds
