# Contributing

Thanks for your interest in CA Manager! Bug reports, ideas and pull requests are welcome.

- **Bugs and ideas:** open an [issue](https://github.com/Smyksche/ca-manager/issues). For bugs, include the version (`ca-manager version`), what you
  did, what you expected and the relevant log lines. Remove secrets, tokens and private keys first.
- **Vulnerabilities:** please do not open an issue; follow [SECURITY.md](SECURITY.md).
- **Larger changes:** open an issue before you start, so we can agree on scope and approach. The project deliberately stays small;
  [AGENTS.md](AGENTS.md) lists what is out of scope.

## Pull requests

1. Set up your environment as described in the [wiki](https://github.com/Smyksche/ca-manager/wiki/Development). The architecture and all test
   commands are in [AGENTS.md](AGENTS.md).
2. Keep a pull request to one topic and add tests for changed behavior.
3. Before pushing, run:

   ```sh
   (cd web && npm ci && npm run build)
   cargo fmt --all --check
   cargo clippy --workspace --all-targets --locked -- -D warnings
   cargo test --workspace --locked
   ```

4. Describe what changes and why. If users notice the change, add a line under "Unreleased" in [CHANGELOG.md](CHANGELOG.md).

Everything in the repository is in English: code, comments, messages and commits.

By contributing, you agree that your contribution is licensed under the [Apache License 2.0](LICENSE).
