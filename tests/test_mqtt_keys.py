"""Decryption tries every key, keeps packets no key opens, and never logs a key."""

import asyncio
import base64
import logging
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from google.protobuf.message import DecodeError

from meshtastic.protobuf.mesh_pb2 import Data
from meshtastic.protobuf.mqtt_pb2 import ServiceEnvelope
from meshtastic.protobuf.portnums_pb2 import PortNum
from meshview import mqtt_reader

PRIVATE_KEY = bytes(range(32))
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


def encrypted_envelope(packet_id, key, text=b"hi"):
    env = ServiceEnvelope(channel_id="Private", gateway_id="!00000002")
    env.packet.id = packet_id
    setattr(env.packet, "from", 123)
    nonce = packet_id.to_bytes(8, "little") + (123).to_bytes(8, "little")
    encryptor = Cipher(algorithms.AES(key), modes.CTR(nonce)).encryptor()
    data = Data(portnum=PortNum.TEXT_MESSAGE_APP, payload=text).SerializeToString()
    env.packet.encrypted = encryptor.update(data) + encryptor.finalize()
    return env


def misleading_envelope(key):
    """A packet for `key` that the primary key turns into valid protobuf with no port number."""
    for packet_id in range(1, 100_000):
        env = encrypted_envelope(packet_id, key)
        nonce = packet_id.to_bytes(8, "little") + (123).to_bytes(8, "little")
        decryptor = Cipher(algorithms.AES(mqtt_reader.PRIMARY_KEY), modes.CTR(nonce)).decryptor()
        try:
            data = Data.FromString(decryptor.update(env.packet.encrypted) + decryptor.finalize())
        except DecodeError:
            continue
        if data.portnum == 0:
            return env
    raise AssertionError("no such packet found")


async def receive(monkeypatch, env, secondary_keys):
    """Pass one MQTT message through the real reader and return what it yields."""

    async def messages():
        yield SimpleNamespace(
            payload=env.SerializeToString(), topic=SimpleNamespace(value="msh/test")
        )

    class Client:
        def __init__(self, *args, **kwargs):
            self.messages = messages()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def subscribe(self, topic):
            pass

    monkeypatch.setattr(mqtt_reader.aiomqtt, "Client", Client)
    monkeypatch.setattr(mqtt_reader, "SECONDARY_KEYS", secondary_keys)
    envelopes = mqtt_reader.get_topic_envelopes("host", 1883, ["msh/#"], None, None)
    try:
        _, received = await asyncio.wait_for(anext(envelopes), 5)
    finally:
        await envelopes.aclose()
    return received


@pytest.mark.asyncio
async def test_next_key_is_tried_when_a_wrong_key_only_appears_to_work(monkeypatch):
    env = misleading_envelope(PRIVATE_KEY)
    received = await receive(monkeypatch, env, [PRIVATE_KEY])
    assert received.packet.decoded.portnum == PortNum.TEXT_MESSAGE_APP
    assert received.packet.decoded.payload == b"hi"


@pytest.mark.asyncio
async def test_packet_no_key_can_decrypt_is_kept_encrypted(monkeypatch):
    env = misleading_envelope(PRIVATE_KEY)
    received = await receive(monkeypatch, env, [])
    assert received == env
    assert received.packet.HasField("encrypted")
