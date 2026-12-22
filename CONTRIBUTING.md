# Contributing to Seralis

Thank you for your interest in contributing to **Seralis** (Apache-2.0).

## Rules Before Opening a Pull Request

1. Read `docs/ARCHITECTURE.md` and the rules `SG-01` to `SG-08` in the README.
2. **Never commit real configurations, secrets, or real public IP addresses**: use strictly **RFC 5737** (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) or **RFC 1918** addresses and synthetic hostnames.
3. **Dependencies**: use `uv add` exclusively; GPL/AGPL/SSPL/BUSL runtime dependencies are rejected by CI (`pip-licenses`).
4. **Run offline checks locally**:
   ```powershell
   uv run ruff check .
   uv run ruff format --check .
   uv run mypy --strict src tests
   uv run pytest -q
   ```

## Add a vendor

A vendor is one YAML file in `config/vendors`. No Python is needed.

1. Copy the closest existing file, for example `config/vendors/arista_eos.yaml`.
2. Change the detection patterns and the fields to extract.
3. Put a synthetic export in `tests/fixtures` and add a test next to the ones in `tests/parsers`.
4. Run `uv run seralis audit` on that export. Lines the parser does not understand are counted at the
   end of the output, so you can see what is still missing.
