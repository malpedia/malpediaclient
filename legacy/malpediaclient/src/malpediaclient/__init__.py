"""Deprecated name of the `malpedia` package, kept so existing code keeps working.

Run `pip install malpedia` and use `import malpedia` instead.
"""

import warnings
from importlib.metadata import PackageNotFoundError, version

from malpediaclient.Client import Client

warnings.warn(
    "malpediaclient is deprecated and receives no more updates. Run `pip install malpedia` and use "
    "`from malpedia import Client` instead.",
    DeprecationWarning,
    stacklevel=2,
)

try:
    __version__ = version("malpediaclient")
except PackageNotFoundError:
    __version__ = "0+unknown"
VERSION = __version__

__all__ = ["VERSION", "Client", "__version__"]
