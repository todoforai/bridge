# Contributing to TODOforAI Bridge

Thanks for your interest in improving TODOforAI Bridge. Bug reports, documentation fixes, tests, and focused pull requests are welcome.

## Before you start

- Search existing issues and pull requests.
- For a security vulnerability, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.
- By participating, you agree to follow our [Code of Conduct](CODE_OF_CONDUCT.md).

## Development

Requires a C compiler and make. Zig is only needed for static and cross-compilation targets.

```sh
git clone https://github.com/todoforai/bridge.git
cd bridge
make
./build/todoforai-bridge --help
```

Run the fast unit tests:

```sh
make test-json test-policy
```

## Pull requests

1. Keep the change focused and explain the problem it solves.
2. Include the commands you ran and their results.
3. Update documentation and examples when behavior changes.
4. Avoid unrelated formatting or refactoring.
5. Be responsive to review feedback.

## License

By contributing, you agree that your contributions will be licensed under the repository's [MIT License](LICENSE).
