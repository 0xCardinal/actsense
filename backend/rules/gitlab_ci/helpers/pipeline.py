"""Read a GitLab CI/CD configuration (``.gitlab-ci.yml``) without crashing on malformed YAML.

Jobs are returned the way GitLab runs them: ``extends`` and ``!reference`` are
resolved and ``default:`` (or the deprecated top-level ``image``/``services``/
``before_script``/``after_script``/``cache``) fills in what a job does not set.
Includes are not fetched; only what is in this file is analysed.
"""
import copy
import re
from typing import Any, Dict, Iterator, List, Optional, Tuple

import yaml

# Top-level keys that are not jobs.
GLOBAL_KEYWORDS = {
    "default", "include", "stages", "variables", "workflow", "spec",
    "image", "services", "before_script", "after_script", "cache", "types",
}
DEFAULT_KEYWORDS = (
    "image", "services", "before_script", "after_script", "cache", "artifacts",
    "tags", "id_tokens", "hooks", "retry", "timeout", "interruptible",
)
LEGACY_GLOBAL_DEFAULTS = ("image", "services", "before_script", "after_script", "cache")


class Reference(list):
    """The path of a ``!reference [job, key, ...]`` tag, resolved after loading."""


class _Loader(yaml.SafeLoader):
    pass


_Loader.add_constructor("!reference", lambda loader, node: Reference(loader.construct_sequence(node, deep=True)))


def load_pipeline(text: str) -> Dict[str, Any]:
    """Parse ``.gitlab-ci.yml`` text, including a ``spec:`` header document and ``!reference`` tags."""
    try:
        documents = [d for d in yaml.load_all(text, Loader=_Loader) if d is not None]
    except yaml.YAMLError:
        return {}
    if not documents:
        return {}
    pipeline: Dict[str, Any] = {}
    if len(documents) > 1 and isinstance(documents[0], dict) and set(documents[0]) == {"spec"}:
        pipeline["spec"] = documents[0]["spec"]
        documents = documents[1:]
    if isinstance(documents[0], dict):
        pipeline.update(documents[0])
    return _resolve_references(pipeline, pipeline)


def _resolve_references(value: Any, pipeline: Dict[str, Any], depth: int = 0) -> Any:
    if depth > 20:
        return value
    if isinstance(value, Reference):
        target: Any = pipeline
        for key in value:
            target = target.get(key) if isinstance(target, dict) else None
        return _resolve_references(copy.deepcopy(target), pipeline, depth + 1)
    if isinstance(value, dict):
        return {k: _resolve_references(v, pipeline, depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve_references(v, pipeline, depth + 1) for v in value]
    return value


def _merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    """GitLab's ``extends`` merge: hashes merge recursively, everything else is replaced."""
    out = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = value
    return out


def _extended(name: str, pipeline: Dict[str, Any], seen: Tuple[str, ...] = ()) -> Dict[str, Any]:
    job = pipeline.get(name)
    if not isinstance(job, dict) or name in seen or len(seen) > 10:
        return {}
    parents = job.get("extends", [])
    parents = [parents] if isinstance(parents, str) else parents if isinstance(parents, list) else []
    merged: Dict[str, Any] = {}
    for parent in parents:
        if isinstance(parent, str):
            merged = _merge(merged, _extended(parent, pipeline, seen + (name,)))
    return _merge(merged, {k: v for k, v in job.items() if k != "extends"})


def _defaults(pipeline: Dict[str, Any]) -> Dict[str, Any]:
    defaults = {k: pipeline[k] for k in LEGACY_GLOBAL_DEFAULTS if k in pipeline}
    if isinstance(pipeline.get("default"), dict):
        defaults.update({k: v for k, v in pipeline["default"].items() if k in DEFAULT_KEYWORDS})
    return defaults


def _inherits(job: Dict[str, Any], what: str, key: str) -> bool:
    inherit = job.get("inherit")
    setting = inherit.get(what, True) if isinstance(inherit, dict) else True
    return key in setting if isinstance(setting, list) else setting is not False


def iter_jobs(pipeline: Dict[str, Any]) -> Iterator[Tuple[str, Dict[str, Any]]]:
    """Yield (job_name, job) for every job, with extends and (except for trigger jobs) defaults applied."""
    if not isinstance(pipeline, dict):
        return
    defaults = _defaults(pipeline)
    for name, value in pipeline.items():
        if not isinstance(name, str) or name in GLOBAL_KEYWORDS or name.startswith(".") or not isinstance(value, dict):
            continue
        job = _extended(name, pipeline)
        # Trigger jobs start another pipeline; they run no image or script.
        for key, default in ({} if "trigger" in job else defaults).items():
            if key not in job and _inherits(job, "default", key):
                job[key] = copy.deepcopy(default)
        yield name, job


def _flatten(value: Any) -> List[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [line for item in value for line in _flatten(item)]
    return []


def job_script(job: Dict[str, Any]) -> List[str]:
    """Every command of a job: before_script, script and after_script, in order."""
    return [line for key in ("before_script", "script", "after_script") for line in _flatten(job.get(key))]


def iter_script_lines(pipeline: Dict[str, Any]) -> Iterator[Tuple[str, str]]:
    """Yield (job_name, command) for every command of every job."""
    for job_name, job in iter_jobs(pipeline):
        for command in job_script(job):
            yield job_name, command


def _variable_values(variables: Any) -> Dict[str, str]:
    if not isinstance(variables, dict):
        return {}
    out = {}
    for name, value in variables.items():
        if isinstance(value, dict):
            value = value.get("value", "")
        if value is not None and not isinstance(value, (dict, list)):
            out[str(name)] = str(value)
    return out


def global_variables(pipeline: Dict[str, Any]) -> Dict[str, str]:
    return _variable_values(pipeline.get("variables")) if isinstance(pipeline, dict) else {}


def job_variables(pipeline: Dict[str, Any], job: Dict[str, Any]) -> Dict[str, str]:
    """The variables a job sees from this file: top-level ones it inherits, then its own."""
    inherited = {k: v for k, v in global_variables(pipeline).items() if _inherits(job, "variables", k)}
    return {**inherited, **_variable_values(job.get("variables"))}


def iter_variable_blocks(pipeline: Dict[str, Any]) -> Iterator[Tuple[Optional[str], Dict[str, str]]]:
    """Yield (job_name or None for top level, {name: value}) for every ``variables:`` block."""
    yield None, global_variables(pipeline)
    for job_name, job in iter_jobs(pipeline):
        yield job_name, _variable_values(job.get("variables"))


def _image(value: Any) -> Tuple[str, Dict[str, Any]]:
    if isinstance(value, str):
        return value, {}
    if isinstance(value, dict) and isinstance(value.get("name"), str):
        return value["name"], value
    return "", {}


def iter_images(job: Dict[str, Any]) -> Iterator[Tuple[str, Dict[str, Any], str]]:
    """Yield (image, settings, "image" or "service") for a job's image and services."""
    name, settings = _image(job.get("image"))
    if name:
        yield name, settings, "image"
    for service in job.get("services") or [] if isinstance(job.get("services"), list) else []:
        name, settings = _image(service)
        if name:
            yield name, settings, "service"


def iter_includes(pipeline: Dict[str, Any]) -> Iterator[Dict[str, Any]]:
    """Yield every ``include`` entry as a mapping (``"path"`` strings become local or remote)."""
    include = pipeline.get("include") if isinstance(pipeline, dict) else None
    for entry in include if isinstance(include, list) else [include] if include else []:
        if isinstance(entry, str):
            yield {"remote": entry} if re.match(r"^https?://", entry) else {"local": entry}
        elif isinstance(entry, dict):
            yield entry


def environment(job: Dict[str, Any]) -> Dict[str, Any]:
    """A job's ``environment`` as a mapping ({} when it has none)."""
    env = job.get("environment")
    if isinstance(env, str):
        return {"name": env}
    return env if isinstance(env, dict) and isinstance(env.get("name"), str) else {}


def deploys(job: Dict[str, Any]) -> bool:
    """Whether the job deploys to an environment (rather than stopping or only preparing it)."""
    env = environment(job)
    return bool(env) and env.get("action", "start") == "start"


def is_production(job: Dict[str, Any]) -> bool:
    env = environment(job)
    name = str(env.get("name", "")).lower()
    return env.get("deployment_tier") == "production" or bool(re.search(r"\b(prod|production|live)\b", name))


def is_critical_job(job_name: str, job: Dict[str, Any]) -> bool:
    """Deploy, release and security-scanning jobs, whose failure must stop the pipeline."""
    words = ("deploy", "release", "publish", "sign", "sast", "secret_detection", "secret-detection",
             "dependency_scanning", "container_scanning", "dast", "security", "audit", "verify")
    return deploys(job) or any(word in job_name.lower() for word in words) or str(job.get("stage", "")).lower() in ("deploy", "release")


# Conditions that only hold for code that has been reviewed and merged.
TRUSTED_REF_MARKERS = ("$CI_DEFAULT_BRANCH", "$CI_COMMIT_TAG", "$CI_COMMIT_REF_PROTECTED")
TRUSTED_BRANCH_NAMES = ("main", "master", "tags", "/^release", "/^v")


def _rule_list(job: Dict[str, Any]) -> List[Dict[str, Any]]:
    rules = job.get("rules")
    return [r for r in rules if isinstance(r, dict)] if isinstance(rules, list) else []


def runs_in_merge_requests(job: Dict[str, Any]) -> bool:
    """Whether the job's own rules let it run in merge request pipelines."""
    only = job.get("only")
    only_refs = only.get("refs", []) if isinstance(only, dict) else only if isinstance(only, list) else []
    if "merge_requests" in only_refs:
        return True
    return any(
        rule.get("when", "on_success") != "never"
        and ("merge_request_event" in str(rule.get("if", "")) or "$CI_MERGE_REQUEST_" in str(rule.get("if", "")))
        for rule in _rule_list(job)
    )


def restricted_to_trusted_refs(job: Dict[str, Any]) -> bool:
    """Whether the job only runs for the default branch, tags or protected refs.

    True when every rule that can add the job checks one of those refs, or when
    ``only:`` lists nothing else. A job with neither runs for every pipeline.
    """
    rules = _rule_list(job)
    if rules:
        allowing = [r for r in rules if r.get("when", "on_success") != "never"]
        return bool(allowing) and all(
            any(marker in str(rule.get("if", "")) for marker in TRUSTED_REF_MARKERS) for rule in allowing
        )
    only = job.get("only")
    refs = only.get("refs") if isinstance(only, dict) else only
    if isinstance(refs, str):
        refs = [refs]
    return isinstance(refs, list) and bool(refs) and all(
        any(str(ref).startswith(name) for name in TRUSTED_BRANCH_NAMES) for ref in refs
    )


def split_image(image: str) -> Tuple[str, Optional[str], Optional[str]]:
    """(name, tag, digest) of an image reference; tag and digest are None when absent."""
    image = image.strip()
    digest = None
    if "@" in image:
        image, digest = image.split("@", 1)
    head, _, last = image.rpartition("/")
    tag = None
    if ":" in last:
        last, tag = last.split(":", 1)
    return (f"{head}/{last}" if head else last), tag, digest


def is_full_sha(ref: Any) -> bool:
    return isinstance(ref, str) and bool(re.fullmatch(r"[0-9a-f]{40}", ref))


def find_include_line(content: str, source: str, ref: Any = None) -> Optional[int]:
    """The line of an include's ``ref`` (or of its project/component/remote when it has none)."""
    if not content or not source:
        return None
    lines = content.split("\n")
    for i, line in enumerate(lines):
        if source in line:
            if ref:
                for j in range(i, min(i + 6, len(lines))):
                    if "ref" in lines[j] and str(ref) in lines[j]:
                        return j + 1
            return i + 1
    return None


def find_image_line(content: str, job_name: Optional[str], image: str) -> Optional[int]:
    """The line that declares ``image``: in the job's own block, else anywhere (its default), else the job's line."""
    if not content:
        return None
    lines = content.split("\n")
    declaration = re.compile(r'^(-\s*)?((image|name)\s*:\s*)?["\']?' + re.escape(image) + r'["\']?\s*(#.*)?$')
    job_start = next((i for i, line in enumerate(lines) if job_name and line.startswith(f"{job_name}:")), None)
    if job_start is not None:
        for i in range(job_start + 1, len(lines)):
            if lines[i] and not lines[i][0].isspace() and not lines[i].startswith("#"):
                break
            if declaration.search(lines[i].strip()):
                return i + 1
    for i, line in enumerate(lines):
        if declaration.search(line.strip()):
            return i + 1
    return job_start + 1 if job_start is not None else None
