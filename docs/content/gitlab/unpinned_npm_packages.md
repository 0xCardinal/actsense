# Unpinned npm Packages

## Description

A job installs npm packages by name without an exact version (`npm install lodash`). Each run can resolve a different release, and npm runs package install scripts with the job's variables and tokens, so a compromised or typosquatted release executes in the pipeline. Local paths, tarballs and URLs are not reported.

## Vulnerable Instance

- A script runs `npm install`/`npm i`/`npm add` with a package name that has no `@version`, or `@latest`.

```yaml
lint:
  script:
    - npm install eslint prettier
    - npx eslint .
```

## Mitigation Strategies

1. **Use a lockfile**
   Commit `package-lock.json` and install with `npm ci`.

2. **Pin one-off tools**
   Install exact versions: `npm install eslint@9.9.0`.

3. **Disable install scripts where possible**
   Use `--ignore-scripts` for tools that do not need them.

### Secure Version

```diff
 lint:
   script:
-    - npm install eslint prettier
+    - npm ci
     - npx eslint .
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Malicious package releases are a recurring supply-chain attack. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Install scripts run with the job's credentials. |
| Blast radius | ![Moderate](https://img.shields.io/badge/-Moderate-yellow?style=flat-square) | The job and anything it builds or publishes. |

## References

- npm Docs, "npm ci", https://docs.npmjs.com/cli/commands/npm-ci
- OWASP, "Top 10 CI/CD Security Risks", https://owasp.org/www-project-top-10-ci-cd-security-risks/

Catalogue: SC-12 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
