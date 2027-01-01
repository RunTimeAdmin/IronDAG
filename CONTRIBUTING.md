# Contributing to IronDAG

Thank you for your interest in contributing to IronDAG Protocol!

## Code of Conduct

By participating in this project, you agree to abide by our Code of Conduct:
- Be respectful and inclusive
- Welcome newcomers and help them learn
- Focus on constructive feedback
- Respect different viewpoints and experiences

## How to Contribute

### Reporting Bugs

1. **Check existing issues** to see if the bug has already been reported
2. **Create a new issue** with:
   - Clear description of the bug
   - Steps to reproduce
   - Expected vs. actual behavior
   - Environment details (OS, Rust version, etc.)
   - Relevant logs or error messages

### Suggesting Features

1. **Check existing issues** for similar suggestions
2. **Create a feature request** with:
   - Clear description of the feature
   - Use case and motivation
   - Proposed implementation (if you have ideas)
   - Potential impact

### Pull Requests

1. **Fork the repository**
2. **Create a feature branch**: `git checkout -b feature/your-feature-name`
3. **Make your changes**:
   - Follow Rust style guidelines
   - Add tests for new features
   - Update documentation
   - Add copyright notice to new files
4. **Commit your changes**: `git commit -m "Add: Description of changes"`
5. **Push to your fork**: `git push origin feature/your-feature-name`
6. **Create a Pull Request** with:
   - Clear description of changes
   - Reference to related issues
   - Test results
   - Documentation updates

### Code Style

- Follow Rust standard formatting: `cargo fmt`
- Run clippy: `cargo clippy`
- Ensure tests pass: `cargo test`
- Document public APIs

### Development Setup

See [README.md](README.md) for the prerequisites.

After cloning, run the setup script to enable the git hooks (the pre-commit hook blocks IP addresses in staged Markdown files):

```bash
# Linux/macOS
bash scripts/setup-dev.sh

# Windows (PowerShell)
.\scripts\setup-dev.ps1
```

### Testing

- Write unit tests for new features
- Add integration tests for complex functionality
- Ensure all tests pass before submitting PR

### Documentation

- Update relevant documentation
- Add code comments for complex logic
- Update README if needed

## How this code is written

Most of IronDAG's code and documentation is written with an AI coding assistant, Claude Code (Anthropic), working under the maintainer's direction. Of the 202 non-merge commits on `main` up to 9 December 2026, 192 carry a `Co-Authored-By: Claude ...` trailer naming the model that helped. Every AI-assisted commit keeps that trailer.

What that means for anyone relying on the code:

- **One maintainer.** One person chooses each change and merges every pull request. A second maintainer is a roadmap item (4.6) and not in place yet.
- **Tests, not trust.** AI-written code can be wrong in confident ways. The rule for consensus, cryptography and networking changes is a test that pins the new behaviour, and CI runs formatting, clippy and the test suite on every pull request.
- **No outside audit yet.** Treat the node as unaudited testnet software. Report problems as described in [SECURITY.md](SECURITY.md).

## Contributor License Agreement

By contributing to IronDAG, you agree that:
- Your contributions will be licensed under the MIT License
- You have the right to submit the code
- You grant IronDAG Protocol the right to use your contributions

## Questions?

- **[GitHub Issues](https://github.com/RunTimeAdmin/IronDAG/issues)**: For bug reports, feature requests and questions

---

**Thank you for contributing to IronDAG!** 💎

---

Copyright (c) 2026 IronDAG Protocol  
Licensed under the MIT License
