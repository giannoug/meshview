"""Load sample.config.ini for the tests, so they do not need or read a local config.ini."""

import pathlib
import sys

_argv = sys.argv
sys.argv = [
    _argv[0],
    "--config",
    str(pathlib.Path(__file__).parent.parent / "sample.config.ini"),
]
try:
    import meshview.config  # noqa: F401
finally:
    sys.argv = _argv
