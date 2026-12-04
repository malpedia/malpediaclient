"""The `malpediaclient` 0.3 client interface on top of `malpedia.Client`."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

import malpedia
from malpedia.client import normalize_hash


class Client(malpedia.Client):
    """`malpedia.Client` with the constructor and methods that `malpediaclient` 0.3 offered.

    Use `malpedia.Client` in new code. Methods not defined here behave like the ones of
    `malpedia.Client`. If both an API token and a username and password are set, the username
    and password are used, as in `malpediaclient` 0.3.

    Args:
        username: Account name for HTTP Basic authentication.
        password: Account password for HTTP Basic authentication.
        apitoken: API token from the Malpedia account settings.
        **options: Further keyword arguments for `malpedia.Client`, such as `timeout`.
    """

    def __init__(
        self,
        username: str | None = None,
        password: str | None = None,
        apitoken: str | None = None,
        **options: Any,
    ) -> None:
        self._options = options
        self._apitoken = apitoken or None
        self._basic = (username, password) if username and password else None
        self._connect()

    def _connect(self) -> None:
        if self._basic:
            super().__init__(username=self._basic[0], password=self._basic[1], **self._options)
        elif self._apitoken:
            super().__init__(self._apitoken, **self._options)
        else:
            super().__init__(**self._options)

    def _reconnect(self) -> None:
        old = self._http
        self._connect()
        if "transport" not in self._options:
            old.close()

    def authenticate_by_token(self, apitoken: str) -> None:
        """Authenticate further requests with an API token.

        Replaced by `malpedia.Client(apitoken)`.

        Args:
            apitoken: API token from the Malpedia account settings.

        Raises:
            malpedia.InvalidArgumentError: If the token is empty.
        """
        if not apitoken:
            raise malpedia.InvalidArgumentError("apitoken must not be empty")
        self._apitoken = apitoken
        self._reconnect()

    def authenticate(self, username: str, password: str) -> None:
        """Authenticate further requests with a username and password instead of a token.

        Replaced by `malpedia.Client(username=..., password=...)`.

        Args:
            username: Account name.
            password: Account password.

        Raises:
            malpedia.InvalidArgumentError: If the username or password is empty.
        """
        if not (username and password):
            raise malpedia.InvalidArgumentError("username and password must not be empty")
        self._basic = (username, password)
        self._reconnect()

    def get_yara_aggregated(self, tlp: str, destination: str | Path = "malpedia.yar") -> None:
        """Write all YARA rules of one TLP level to a single file.

        Replaced by `malpedia.Client.get_yara_tlp()`, which returns the rules.

        Args:
            tlp: TLP level, for example `tlp_white` or `white`.
            destination: Path of the file to write.
        """
        self._save("yara_tlp", destination, tlp)

    def list_apiscout_csv(self, destination: str | Path | None = None) -> str | None:  # ty: ignore[incompatible-method-override]
        """Write all non-zero ApiVector fingerprints as CSV to a file. Requires login.

        Replaced by `malpedia.Client.list_apiscout_csv()`, which returns the CSV.

        Args:
            destination: Path of the file to write. If None, the CSV is returned instead.

        Returns:
            The CSV if `destination` is None, else None.
        """
        if destination is None:
            return super().list_apiscout_csv()
        self._save("apiscout_csv", destination)
        return None

    def _save(self, kind: str, destination: str | Path, argument: str | None = None) -> None:
        target = Path(destination)
        with tempfile.NamedTemporaryFile(dir=target.parent, prefix=f".{target.name}.", delete=False) as fh:
            partial = Path(fh.name)
        try:
            with partial.open("wb") as fh:
                self.download(kind, fh, argument=argument)
            partial.replace(target)
        finally:
            partial.unlink(missing_ok=True)

    def get_sample_raw(self, sha256: str) -> bytes:  # ty: ignore[incompatible-method-override]
        """Return the raw JSON response with the base64-encoded sample files. Requires login.

        Replaced by `malpedia.Client.get_sample_raw()`, which returns the decoded files.

        Args:
            sha256: SHA256 or MD5 of the sample.
        """
        return self._bytes(f"get/sample/{normalize_hash(sha256)}/raw")

    def get_sample_zip(self, sha256: str) -> bytes:  # ty: ignore[lost-keyword-for-regular-parameter]
        """Return the raw JSON response with the base64-encoded ZIP archive. Requires login.

        Replaced by `malpedia.Client.get_sample_zip()`, which returns the decoded archive.

        Args:
            sha256: SHA256 or MD5 of the sample.
        """
        return self._bytes(f"get/sample/{normalize_hash(sha256)}/zip")

    def scan_yara(self, filepath: str | Path, family_id: str | None = None) -> dict[str, Any]:  # ty: ignore[incompatible-method-override]
        """Scan the samples of one family with the YARA rule in a file. Requires login.

        Replaced by `malpedia.Client.scan_yara(family_id, rule)`, which takes the rule text.

        Args:
            filepath: Path of the YARA rule file.
            family_id: Family ID whose samples are scanned.

        Raises:
            malpedia.InvalidArgumentError: If `family_id` is missing, since Malpedia cannot scan all
                families at once.
            FileNotFoundError: If there is no file at `filepath`.
        """
        if family_id is None:
            raise malpedia.InvalidArgumentError(
                "Malpedia only scans the samples of one family: pass family_id, "
                "or use malpedia.Client.scan_yara(family_id, rule)"
            )
        try:
            rule = Path(filepath).read_bytes()
        except FileNotFoundError as exc:
            message = (
                f"{exc.strerror}. malpediaclient's scan_yara(filepath, family_id) reads the rule from a file, "
                "while malpedia.Client.scan_yara(family_id, rule) takes the rule text"
            )
            raise FileNotFoundError(exc.errno, message, str(filepath)) from exc
        return super().scan_yara(family_id, rule)

    def scan_binary(self, filepath: str | Path) -> Any:
        """Removed: Malpedia no longer offers scanning a binary with all YARA rules.

        Raises:
            NotImplementedError: Always. Scan locally with the rules from `malpedia.Client.get_yara()`
                or `malpedia yara get`, or scan Malpedia's samples with `malpedia.Client.scan_yara()`.
        """
        raise NotImplementedError(
            "scan_binary was removed because Malpedia no longer offers binary scanning. Scan locally with "
            "YARA rules from malpedia.Client.get_yara() or `malpedia yara get`, or scan Malpedia's samples "
            "with malpedia.Client.scan_yara(family_id, rule)."
        )
