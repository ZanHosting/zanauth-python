# Contributing

Issues and pull requests are welcome. To install the dependency and run the test suite:

```sh
pip install cryptography
python3 -m unittest discover -s tests
```

- **Python version:** Use Python 3.11 or newer. The tests don't require network access or a ZanAuth account. ML-DSA tests are skipped when `cryptography` is older than version 47, though the package still supports version 46.
- **Dependencies:** `cryptography` is the only runtime dependency, and pull requests shouldn't add any others.
- **Generated API client:** `zanauth/_api_generated.py` is generated from ZanAuth's OpenAPI document. Fixes to it belong in the generator rather than in this file, so please open an issue and we'll update the generator.
- **Tests and error hygiene:** Any change that alters what the SDK sends, verifies, or seals must include a test. Errors must never contain a token, secret, or authorization code.
- **Cross-SDK consistency:** Keep the public API aligned with ZanAuth's other SDKs (`Client`, `sign_in`, `session`, `sign_out`, `tokens`, `request`, `machine`, and `account`).

By contributing, you agree that your contribution will be licensed under the Apache License 2.0, matching the rest of the project.
