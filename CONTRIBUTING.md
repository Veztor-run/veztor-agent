# Contributing

Thanks for taking a look. Bug reports, questions and small fixes are welcome as issues and pull requests.

For anything larger, such as a new collector or a new kind of data sent to the server, please open an issue first.
The agent stays small, read-only and sends as little as possible on purpose, so some good ideas won't fit.

## Before you open a pull request

```bash
make lint
make test
```

- Keep new dependencies out unless there is no reasonable way around them.
- If you change what is sent to the server, update [DATA.md](DATA.md) in the same pull request.
- Security problems go through [SECURITY.md](SECURITY.md), not a public issue or pull request.

By contributing you agree that your contribution is licensed under the [Apache License 2.0](LICENSE).
