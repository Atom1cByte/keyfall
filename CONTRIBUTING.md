# Contributing

Thanks for helping. The most valuable contributions, in order:

1. **Chip facts.** `src/keyfall/data/chips.yaml` says what each boot ROM can verify and how many key slots it can revoke. Every entry must cite vendor documentation (TRM section, datasheet page or official docs URL). Corrections with a citation are always welcome.
2. **Formats.** A parser for a boot or update format keyfall does not read yet (see `src/keyfall/formats/`). Each format module exposes `identify(data, path)` and `anchors(data, info)`; add it to the registry in `formats/__init__.py` and include a test that builds a sample with the vendor's own tool when one exists.
3. **Atlas records.** Findings for real device models and firmware versions (`keyfall atlas add`). Hashes and findings only, never vendor firmware or private keys. See [SECURITY.md](SECURITY.md) before submitting anything that is not yet disclosed.
4. **False positives / negatives.** Run keyfall on a public image and open an issue with the download URL, what keyfall said and what is actually there.

## Development

```
python -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest -q                                        # KEYFALL_SLOW=1 also runs the U-Boot twin (Linux/WSL, builds U-Boot)
```

Rules that keep verdicts trustworthy:

- A verdict that cannot be backed by evidence is `unknown`, never a guess.
- `rejects` / `forgeable` in `keyfall prove` require a positive marker from U-Boot's own output; anything else is `unknown`.
- Unpacking code must never follow links, write outside the work directory or exceed the byte budget. Add a test for any new container.
