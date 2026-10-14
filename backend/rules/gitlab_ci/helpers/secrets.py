"""Recognise secrets by variable name and by known token formats."""
import re

# Variable names that hold credentials (but not their usernames, URLs or ids).
SECRET_NAME = re.compile(r'(passw(or)?d|secret|token|api[_-]?key|apikey|private[_-]?key|access[_-]?key|credential)', re.IGNORECASE)
NOT_SECRET_SUFFIX = re.compile(r'_(URL|URI|USER|USERNAME|ID|NAME|HOST|ENDPOINT|PATH|FILE_PATH|EXPIRES_AT|TYPE)$', re.IGNORECASE)
# Predefined GitLab variables that are credentials.
PREDEFINED_SECRETS = {"CI_JOB_TOKEN", "CI_REGISTRY_PASSWORD", "CI_DEPLOY_PASSWORD", "CI_JOB_JWT", "CI_JOB_JWT_V2",
                      "CI_DEPENDENCY_PROXY_PASSWORD", "KUBECONFIG"}

# Token formats that are credentials wherever they appear.
TOKEN_FORMATS = [
    (re.compile(r'\bglpat-[0-9A-Za-z_-]{20,}'), "GitLab personal access token"),
    (re.compile(r'\bglptt-[0-9a-f]{40}\b'), "GitLab pipeline trigger token"),
    (re.compile(r'\bgldt-[0-9A-Za-z_-]{20,}'), "GitLab deploy token"),
    (re.compile(r'\bglrt-[0-9A-Za-z_-]{20,}'), "GitLab runner authentication token"),
    (re.compile(r'\bgh[pousr]_[0-9A-Za-z]{36,}'), "GitHub token"),
    (re.compile(r'\bgithub_pat_[0-9A-Za-z_]{40,}'), "GitHub fine-grained token"),
    (re.compile(r'\bxox[abposr]-[0-9A-Za-z-]{10,}'), "Slack token"),
    (re.compile(r'\bsk_live_[0-9A-Za-z]{20,}'), "Stripe live key"),
    (re.compile(r'\bAIza[0-9A-Za-z_-]{35}\b'), "Google API key"),
    (re.compile(r'\bnpm_[0-9A-Za-z]{36}\b'), "npm token"),
    (re.compile(r'-----BEGIN ((RSA|EC|DSA|OPENSSH|PGP) )?PRIVATE KEY( BLOCK)?-----'), "private key"),
]


def is_secret_name(name: str) -> bool:
    return name in PREDEFINED_SECRETS or bool(SECRET_NAME.search(name) and not NOT_SECRET_SUFFIX.search(name))


def token_format(text: str):
    """The kind of credential ``text`` contains, or None."""
    return next((kind for pattern, kind in TOKEN_FORMATS if pattern.search(text)), None)


VARIABLE_REFERENCE = re.compile(r'\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?')


def referenced_variables(text: str):
    """Names of the ``$VAR`` / ``${VAR}`` references in ``text``."""
    return VARIABLE_REFERENCE.findall(text)
