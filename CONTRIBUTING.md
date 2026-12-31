# Contributing to SkillGuard

1. Fork the repository and create a feature branch.
2. Install development dependencies: `pip install -e ".[dev]"`.
3. Follow modular boundaries: keep scanner adapters separate from the policy engine.
4. Add unit and security tests for any new rule, source adapter, or installer adapter.
5. Run `pytest`, `ruff check .`, and `mypy skillguard` before submitting a pull request.
6. Never commit secrets, real credentials, or unredacted scan artifacts containing sensitive data.
