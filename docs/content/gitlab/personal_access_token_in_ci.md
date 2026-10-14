# Personal Access Token in CI

## Description

A job calls the GitLab API or clones repositories with a long-lived token, either a personal access token or a stored project or group token, sent in a `PRIVATE-TOKEN` header or an `oauth2:` clone URL. The token outlives the job and carries its owner's access to every project they can reach. For most API calls and clones, `CI_JOB_TOKEN` works instead: it is issued per job and expires when the job ends.

## Vulnerable Instance

- A script sends a `PRIVATE-TOKEN:` header that is not the job token.
- Or a script or the job's variables use `GITLAB_TOKEN`, `GL_TOKEN`, `*PERSONAL_ACCESS_TOKEN*` or `*_PAT`.
- Or a clone URL uses `oauth2:$TOKEN` with a variable other than `CI_JOB_TOKEN`.

```yaml
release:
  script:
    - 'curl --header "PRIVATE-TOKEN: $GITLAB_TOKEN" "$CI_API_V4_URL/projects/$CI_PROJECT_ID/releases"'
    - git clone https://oauth2:${GITLAB_TOKEN}@gitlab.example.com/group/tools.git
```

## Mitigation Strategies

1. **Use the job token**
   Send `JOB-TOKEN: $CI_JOB_TOKEN`, and clone with `https://gitlab-ci-token:${CI_JOB_TOKEN}@...`.

2. **Allowlist the caller**
   Add this project to the target project's job token allowlist and grant fine-grained permissions.

3. **If a stored token is needed**
   Use a project or group access token with the smallest role, scopes and expiry, never a person's token.

### Secure Version

```diff
 release:
   script:
-    - 'curl --header "PRIVATE-TOKEN: $GITLAB_TOKEN" "$CI_API_V4_URL/projects/$CI_PROJECT_ID/releases"'
-    - git clone https://oauth2:${GITLAB_TOKEN}@gitlab.example.com/group/tools.git
+    - 'curl --header "JOB-TOKEN: $CI_JOB_TOKEN" "$CI_API_V4_URL/projects/$CI_PROJECT_ID/releases"'
+    - git clone https://gitlab-ci-token:${CI_JOB_TOKEN}@gitlab.example.com/group/tools.git
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Stored tokens leak through logs, artifacts and compromised jobs. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Lasting access with a person's or a broad bot's permissions. |
| Blast radius | ![Organisation-wide](https://img.shields.io/badge/-Organisation--wide-red?style=flat-square) | Every project the token's owner can access. |

## References

- GitLab Docs, "GitLab CI/CD job token", https://docs.gitlab.com/ci/jobs/ci_job_token/
- GitLab Docs, "Personal access tokens", https://docs.gitlab.com/user/profile/personal_access_tokens/
- GitLab Docs, "Project access tokens", https://docs.gitlab.com/user/project/settings/project_access_tokens/

Catalogue: SEC-16, TOK-06 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
