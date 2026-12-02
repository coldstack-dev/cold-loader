# Contributing

Bug reports and pull requests are welcome.

1. Open an issue first for anything larger than a small fix, so we can agree on the change.
2. Keep changes small and focused, with a test for every behavior change.
3. Run the tests before opening a pull request:

   ```sh
   python -m pip install -e . -r requirements-test.txt
   python -m pytest -q
   ```

4. Never commit private keys, model files, real cartridges or machine-specific paths. Tests build their
   fixtures in temporary directories.

By contributing, you agree that your contribution is licensed under the Apache License 2.0.
