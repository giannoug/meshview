import asyncio
import base64
import logging
import random
import time

import aiomqtt
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from google.protobuf.message import DecodeError

from meshtastic.protobuf.mesh_pb2 import Data
from meshtastic.protobuf.mqtt_pb2 import ServiceEnvelope
from meshview.config import CONFIG

# Meshtastic's well-known default PSK, i.e. the expansion of the single byte PSK index 1.
DEFAULT_PSK = base64.b64decode("1PG7OiApB1nwvP+rz05pAQ==")
PRIMARY_KEY = DEFAULT_PSK
VALID_KEY_LENGTHS = (16, 32)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(filename)s:%(lineno)d [pid:%(process)d] %(levelname)s - %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)

logger = logging.getLogger(__name__)


def _parse_skip_node_ids():
    mqtt_config = CONFIG.get("mqtt", {})
    raw_value = mqtt_config.get("skip_node_ids", "")
    if not raw_value:
        return set()

    if isinstance(raw_value, str):
        raw_value = raw_value.strip()
        if not raw_value:
            return set()
        values = [v.strip() for v in raw_value.split(",") if v.strip()]
    else:
        values = [raw_value]

    skip_ids = set()
    for value in values:
        try:
            skip_ids.add(int(value, 0))
        except (TypeError, ValueError):
            logger.warning("Invalid node id in mqtt.skip_node_ids: %s", value)
    return skip_ids


def _strip_quotes(value):
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def _expand_short_psk(index):
    return DEFAULT_PSK[:-1] + bytes([(DEFAULT_PSK[-1] + index - 1) % 256])


def _parse_secondary_keys():
    mqtt_config = CONFIG.get("mqtt", {})
    raw_value = mqtt_config.get("secondary_keys", "")
    if not raw_value:
        return []

    if isinstance(raw_value, str):
        raw_value = raw_value.strip()
        if not raw_value:
            return []
        values = [v.strip() for v in raw_value.split(",") if v.strip()]
    else:
        values = [raw_value]

    # Log a key's position, never the key itself.
    keys = []
    for position, value in enumerate(values, start=1):
        cleaned = _strip_quotes(str(value).strip())
        if not cleaned:
            continue

        try:
            key = base64.b64decode(cleaned)
        except (TypeError, ValueError):
            logger.warning("Invalid base64 key in mqtt.secondary_keys, at position %d", position)
            continue

        if len(key) == 1:
            if key[0] == 0:
                logger.warning(
                    "Skipping key %d in mqtt.secondary_keys: PSK index 0 means no encryption",
                    position,
                )
                continue
            key = _expand_short_psk(key[0])

        if len(key) not in VALID_KEY_LENGTHS:
            logger.error(
                "Skipping key %d in mqtt.secondary_keys: decoded to %d bytes, expected 16 or 32",
                position,
                len(key),
            )
            continue

        keys.append(key)
    return keys


SKIP_NODE_IDS = _parse_skip_node_ids()
SECONDARY_KEYS = _parse_secondary_keys()

logger.info("Primary key: Meshtastic default; secondary keys loaded: %d", len(SECONDARY_KEYS))


# Thank you to "Robert Grizzell" for the decryption code!
# https://github.com/rgrizzell
def decrypt(packet, key):
    if packet.HasField("decoded"):
        return True
    packet_id = packet.id.to_bytes(8, "little")
    from_node_id = getattr(packet, "from").to_bytes(8, "little")
    nonce = packet_id + from_node_id

    cipher = Cipher(algorithms.AES(key), modes.CTR(nonce))
    decryptor = cipher.decryptor()
    raw_proto = decryptor.update(packet.encrypted) + decryptor.finalize()
    try:
        data = Data()
        data.ParseFromString(raw_proto)
    except DecodeError:
        return False
    # AES-CTR has no authentication: a wrong key can still give valid protobuf with only
    # unknown fields. Leave the packet encrypted so the next key is tried.
    if data.portnum == 0:
        return False
    packet.decoded.CopyFrom(data)
    return True


async def get_topic_envelopes(mqtt_server, mqtt_port, topics, mqtt_user, mqtt_passwd):
    identifier = str(random.getrandbits(16))
    keyring = [PRIMARY_KEY, *SECONDARY_KEYS]
    msg_count = 0
    start_time = None
    while True:
        try:
            async with aiomqtt.Client(
                mqtt_server,
                port=mqtt_port,
                username=mqtt_user,
                password=mqtt_passwd,
                identifier=identifier,
            ) as client:
                logger.info(f"Connected to MQTT broker at {mqtt_server}:{mqtt_port}")
                for topic in topics:
                    logger.info(f"Subscribing to: {topic}")
                    await client.subscribe(topic)

                # Reset start time when connected
                if start_time is None:
                    start_time = time.time()

                async for msg in client.messages:
                    try:
                        envelope = ServiceEnvelope.FromString(msg.payload)
                    except DecodeError:
                        continue

                    for key in keyring:
                        if decrypt(envelope.packet, key):
                            break
                    # A packet that no key opens is still yielded, so it is stored and shown.

                    # Skip packets from configured node IDs
                    if getattr(envelope.packet, "from", None) in SKIP_NODE_IDS:
                        continue

                    msg_count += 1
                    # FIXME: make this interval configurable or time based
                    if (
                        msg_count % 10000 == 0
                    ):  # Log notice every 10000 messages (approx every hour at 3/sec)
                        elapsed_time = time.time() - start_time
                        msg_rate = msg_count / elapsed_time if elapsed_time > 0 else 0
                        logger.info(
                            f"Processed {msg_count} messages so far... ({msg_rate:.2f} msg/sec)"
                        )

                    yield msg.topic.value, envelope

        except aiomqtt.MqttError as e:
            logger.error(f"MQTT error: {e}, reconnecting in 1s...")
            await asyncio.sleep(1)
