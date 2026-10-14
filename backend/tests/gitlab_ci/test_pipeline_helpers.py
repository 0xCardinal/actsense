"""How the GitLab helpers read a configuration: extends, defaults, !reference and spec."""
from rules.gitlab_ci.helpers.pipeline import (
    environment, iter_includes, iter_jobs, job_script, job_variables, load_pipeline,
    restricted_to_trusted_refs, runs_in_merge_requests, split_image,
)

CONFIG = """spec:
  inputs:
    env: {}
---
variables:
  GLOBAL: g
default:
  image: node:20
  before_script: [npm ci]
.base:
  script: [make]
  variables:
    FROM_BASE: b
.extra:
  after_script: [cleanup]
build:
  extends: [.base, .extra]
  variables:
    OWN: o
test:
  script: !reference [.base, script]
  inherit:
    default: false
    variables: false
downstream:
  trigger:
    project: g/p
include:
  - local: /ci/a.yml
  - https://example.com/b.yml
  - project: g/c
    ref: main
"""


def test_spec_header_is_kept():
    assert load_pipeline(CONFIG)["spec"] == {"inputs": {"env": {}}}


def test_extends_defaults_and_references():
    jobs = dict(iter_jobs(load_pipeline(CONFIG)))
    assert set(jobs) == {"build", "test", "downstream"}
    assert jobs["build"]["image"] == "node:20"
    assert job_script(jobs["build"]) == ["npm ci", "make", "cleanup"]
    assert job_script(jobs["test"]) == ["make"] and "image" not in jobs["test"]
    assert "image" not in jobs["downstream"]


def test_variables_respect_inherit():
    pipeline = load_pipeline(CONFIG)
    jobs = dict(iter_jobs(pipeline))
    assert job_variables(pipeline, jobs["build"]) == {"GLOBAL": "g", "FROM_BASE": "b", "OWN": "o"}
    assert job_variables(pipeline, jobs["test"]) == {}


def test_includes_are_normalised():
    assert list(iter_includes(load_pipeline(CONFIG))) == [
        {"local": "/ci/a.yml"}, {"remote": "https://example.com/b.yml"}, {"project": "g/c", "ref": "main"}]


def test_environment_and_ref_rules():
    assert environment({"environment": "prod"}) == {"name": "prod"}
    assert runs_in_merge_requests({"rules": [{"if": '$CI_PIPELINE_SOURCE == "merge_request_event"'}]})
    assert not runs_in_merge_requests({"rules": [{"if": '$CI_PIPELINE_SOURCE == "merge_request_event"', "when": "never"}]})
    assert restricted_to_trusted_refs({"rules": [{"if": "$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH"}, {"when": "never"}]})
    assert not restricted_to_trusted_refs({"rules": [{"if": "$CI_COMMIT_BRANCH"}]})
    assert restricted_to_trusted_refs({"only": ["main", "tags"]})
    assert not restricted_to_trusted_refs({})


def test_split_image():
    assert split_image("node") == ("node", None, None)
    assert split_image("registry.example.com:5000/team/app:1.2@sha256:ab") == ("registry.example.com:5000/team/app", "1.2", "sha256:ab")
