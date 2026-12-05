# UID2 SDK for Python

The UID 2 Project is subject to Tech Lab IPR’s Policy and is managed by the IAB Tech Lab Addressability Working Group and Privacy & Rearc Commit Group. Please review [the governance rules](https://github.com/IABTechLab/uid2-core/blob/master/Software%20Development%20and%20Release%20Procedures.md).

This document includes:
* [Who Is this SDK for?](#who-is-this-sdk-for)
* [Requirements](#requirements)
* [Install](#install)
* [Usage](#usage)
* [Development](#development)
  * [Example Usage](#example-usage)
* [History](#history)

## Who Is this SDK for?

This SDK simplifies integration with UID2 for Publishers, DSPs and UID Sharers, as described in [UID2 Integration Guides](https://unifiedid.com/docs/category/integration-guides).

## Requirements

Building and developing from this repository requires Python 3.8 or above (`pyproject.toml` pins `setuptools == 68.2.2`, which requires Python 3.8+, even though `setup.cfg` still lists `>= 3.6`).

On Debian/Ubuntu, install Python 3 and `venv` support if not already present:

```bash
sudo apt-get update && sudo apt-get install -y python3 python3-venv
```

## Install

Install the published SDK from PyPI inside a virtual environment (recommended, and required on PEP 668 systems such as Ubuntu 24.04):

```bash
python3 -m venv ~/.venv-uid2
source ~/.venv-uid2/bin/activate
pip install uid2-client
```

## Usage

For documentation on usage, see the [UID2 SDK for Python Reference Guide](https://unifiedid.com/docs/sdks/uid2-sdk-ref-python).

## Development

> **Note on `Makefile` / Docker targets:** `make docker` (and therefore `make test`, `make wheel`, `make shell`, and `make examples`) currently fails because `Dockerfile.dev` uses `FROM python:3.6`, which is incompatible with `setuptools == 68.2.2` in `pyproject.toml`. Use the local Python 3.8+ virtual environment workflow below instead.

### Setup

From the repository root, create a virtual environment (outside the repository checkout, since `.gitignore` does not ignore local venv directories) and install the SDK in editable mode. Install `"setuptools<81"` alongside it because `uid2_client/request_response_util.py` imports `pkg_resources` at runtime (which is not bundled in Python 3.12+ venvs and was removed in `setuptools >= 81`):

```bash
python3 -m venv ~/.venv-uid2-dev
source ~/.venv-uid2-dev/bin/activate
pip install -e . "setuptools<81"
```

### Run unit tests

Run the offline unit tests with `PYTHONPATH=.:tests` (needed because `tests/test_client.py` imports `test_utils` directly while other tests import from `tests.*`):

```bash
PYTHONPATH=.:tests python3 -m unittest \
  tests/test_client.py \
  tests/test_encryption.py \
  tests/test_key_parse.py \
  tests/test_keys.py \
  tests/test_normalization.py \
  tests/test_sharing.py
```

`tests/test_publisher_client.py` is excluded above because it runs live integration tests requiring `UID2_BASE_URL`, `UID2_API_KEY`, `UID2_SECRET_KEY`, `EUID_BASE_URL`, `EUID_API_KEY`, and `EUID_SECRET_KEY`. Avoid running it with real or production credentials: its `setUpClass` prints those environment variables to stdout, and `test_integration_bad_requests` sends `UID2_API_KEY` to `https://www.something.com`.

### Build a wheel

Build a distribution wheel into `dist/`:

```bash
pip wheel --no-deps -w dist .
```

When installing the locally built wheel in a fresh environment (any Python version, since `setuptools >= 81` removed `pkg_resources`), also install `"setuptools<81"` (required by `pkg_resources` in `uid2_client/request_response_util.py`).

### Example Usage

The example scripts under `examples/` connect to a live UID2 operator (`sample_client.py`, `sample_auto_refresh.py`, and `sample_sharing.py` default to `Uid2ClientFactory` — switch those three to `EuidClientFactory` for EUID; `sample_token_generate_refresh.py` uses `Uid2PublisherClient`). Because these scripts read credentials from positional CLI arguments (`sys.argv`), pass non-production/test credentials (and consider disabling shell history). Set (without exporting) shell variables `BASE_URL` (use an `https://` operator URL), `AUTH_KEY`, `SECRET_KEY`, and `AD_TOKEN` (or `RAW_UID`), activate the virtual environment, and run individual examples directly:

```bash
python3 examples/sample_client.py "$BASE_URL" "$AUTH_KEY" "$SECRET_KEY" "$AD_TOKEN"
python3 examples/sample_auto_refresh.py "$BASE_URL" "$AUTH_KEY" "$SECRET_KEY" "$AD_TOKEN"
python3 examples/sample_sharing.py "$BASE_URL" "$AUTH_KEY" "$SECRET_KEY" "$RAW_UID"
python3 examples/sample_token_generate_refresh.py "$BASE_URL" "$AUTH_KEY" "$SECRET_KEY"
```

## History

### 2.2.0 (07/26/2023)
 * Added support for /token/generate
 * Added support for /token/refresh
### 2.2.1 (12/05/2023)
 * Support for policy=0 will be removed soon
