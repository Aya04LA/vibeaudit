# Contributing

```bash
git clone https://github.com/Aya04LA/vibeaudit && cd vibeaudit
python3 -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev,site,api,ai]"
playwright install chromium                          # or point VIBEAUDIT_CHROMIUM at one you have
pytest && ruff check . && python -m bench --check
```

**Wrong result?** The most useful report is a small example: the line, and what you expected. Never
paste a real key: change its characters first.

**New check?** Add its wording to `vibeaudit/findings.py` (for someone who isn't a security expert: what
could happen, then what to do), and at least one example that must be reported and one that must not to
`bench/cases.py`. Then run `python -m bench --write`. False alarms cost more trust than misses.

**No key-shaped text in the repo**, not even a fake one: GitHub blocks the push. Build it while the test
runs, like `tests/conftest.py` does.

What each file does: [docs/SECURITY_DESIGN.md](docs/SECURITY_DESIGN.md#layout).
