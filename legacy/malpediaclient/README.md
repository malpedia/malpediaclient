# malpediaclient (deprecated)

This package has moved to [malpedia](https://pypi.org/project/malpedia/):

```sh
pip install malpedia
```

```python
from malpedia import Client
```

`malpediaclient` 0.4.0 is the last release. It installs `malpedia` and keeps `from malpediaclient import Client`
working, with the constructor and methods of `malpediaclient` 0.3, so existing code runs while you migrate. Importing
it emits a `DeprecationWarning`.

- `Client(username, password, apitoken)`, `authenticate()` and `authenticate_by_token()` work as before. If a token
  and a username and password are both set, the username and password are used, as before. Empty credentials now
  raise an error instead of being sent.
- `get_sample_raw()` and `get_sample_zip()` still return the raw JSON response as bytes.
- `get_yara_aggregated(tlp, destination)` and `list_apiscout_csv(destination)` still write files.
- `scan_yara(filepath, family_id)` still reads the rule from a file. Malpedia only scans the samples of one family, so
  `family_id` is now required.
- `scan_binary()` raises `NotImplementedError`, because Malpedia no longer offers that endpoint.
- Every other method behaves like the one in `malpedia.Client`, and errors are raised as `malpedia.MalpediaError`
  subclasses.

The `malpediaclient` command is gone. Use the `malpedia` command instead, see `malpedia --help`.

To release it, publish `malpedia` 1.0.0 first, then build this package from the repository root with
`uv build --no-sources --package malpediaclient`, so the build does not use the local `malpedia` checkout, and upload
the files from `dist/`.
