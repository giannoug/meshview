import argparse
import configparser
import logging
from collections.abc import Mapping

logger = logging.getLogger(__name__)

# Parse command-line arguments
parser = argparse.ArgumentParser(description="MeshView Configuration Loader")
parser.add_argument(
    "--config", type=str, default="config.ini", help="Path to config.ini file (default: config.ini)"
)
args, _ = parser.parse_known_args()

# Initialize config parser
config_parser = configparser.ConfigParser()
if not config_parser.read(args.config):
    raise FileNotFoundError(f"Config file '{args.config}' not found! Ensure the file exists.")

CONFIG = {section: dict(config_parser.items(section)) for section in config_parser.sections()}


def stats_cache_seconds(server: Mapping[str, str]) -> int:
    """Read the lifetime of unfiltered packet totals in seconds."""
    try:
        seconds = int(server.get("stats_cache_seconds", "300"))
        if seconds > 0:
            return seconds
    except ValueError:
        pass
    logger.warning("Expected a positive integer for [server] stats_cache_seconds. Using 300.")
    return 300
