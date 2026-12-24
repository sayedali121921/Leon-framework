# Contributing

Use Python 3.11, 3.12, or 3.13. Install the development dependencies and run
the test suite before submitting changes:

```powershell
python -m pip install -e ".[dev]"
python -m pytest -q
python -m compileall -q framework ui tests
```

Use a short, professional, imperative commit subject that describes the
change. Do not include real targets, credentials, or personal paths in commits.
