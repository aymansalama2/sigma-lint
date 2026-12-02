# Sigma Lint

Dependency-free linter for a practical JSON representation of Sigma rules. It helps catch incomplete metadata and malformed detection blocks before a rule is reviewed by a SOC team.

## Run

~~~powershell
python -m unittest discover -s .
python sigma_lint.py rule.json
~~~

The linter is intentionally conservative: it validates structure and obvious quality issues, but it does not pretend to compile every backend dialect. JSON is used so the project has no third-party parser dependency.

## License

MIT
