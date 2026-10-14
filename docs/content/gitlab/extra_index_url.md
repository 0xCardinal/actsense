# pip Extra Index URL

## Description

pip is configured with `--extra-index-url` (or `PIP_EXTRA_INDEX_URL`). pip then looks up every package on both indexes and installs the highest version it finds, so anyone who publishes a package to PyPI with the name of your internal package and a higher version gets their code installed. This is dependency confusion.

## Vulnerable Instance

- A script passes `--extra-index-url`, or the job's variables set `PIP_EXTRA_INDEX_URL`.

```yaml
test:
  script:
    - pip install internal-lib --extra-index-url "https://gitlab.example.com/api/v4/projects/42/packages/pypi/simple"
```

## Mitigation Strategies

1. **Use a single index**
   Point `--index-url` at one index that proxies PyPI, such as a group-level package registry or an internal mirror.

2. **Pin with hashes**
   Pin internal packages exactly and install with `--require-hashes`.

3. **Reserve your names**
   Register placeholder packages for internal names on PyPI.

### Secure Version

```diff
 test:
   script:
-    - pip install internal-lib --extra-index-url "https://gitlab.example.com/api/v4/projects/42/packages/pypi/simple"
+    - pip install internal-lib==2.4.1 --index-url "https://pypi-mirror.example.com/simple"
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Attackers actively register internal package names. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Attacker code runs at install time. |
| Blast radius | ![Moderate](https://img.shields.io/badge/-Moderate-yellow?style=flat-square) | Every job that installs the package. |

## References

- pip documentation, "pip install --extra-index-url", https://pip.pypa.io/en/stable/cli/pip_install/#cmdoption-extra-index-url
- GitLab Docs, "PyPI packages in the package registry", https://docs.gitlab.com/user/packages/pypi_repository/
- OWASP, "Top 10 CI/CD Security Risks", https://owasp.org/www-project-top-10-ci-cd-security-risks/

Catalogue: SC-25 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
