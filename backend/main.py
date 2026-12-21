"""FastAPI backend for actsense, the workflow security auditor (GitHub Actions today)."""
from fastapi import FastAPI, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, PlainTextResponse, Response, StreamingResponse
from pydantic import BaseModel
from typing import Optional, List, Dict, Any, Set, Callable, Tuple, Awaitable, Literal
import asyncio
import inspect
import json
import os
import re
import logging
import uvicorn
import uuid
import yaml
from urllib.parse import urlparse
from github_client import GitHubClient, RATE_LIMIT_DETAIL
from workflow_parser import WorkflowParser
from security_auditor import SecurityAuditor
from graph_builder import GraphBuilder
from repo_cloner import RepoCloner, CloneError
from local_repository import LocalRepository, LocalRepositoryClient
from analysis_storage import AnalysisStorage
from dismissals import DismissalStore, apply_dismissals
from drift import carry_archive, compare as compare_scans
from exploitability import enrich
from verdicts import VERDICTS, VerdictStore, apply_verdicts
import datetime
import exporters
import reports
import remediation
from involved_lines import involved_lines
from file_fix import file_fix
from related_files import related_files
import pin_client
import validation
from findings import iter_findings
import org_scan

app = FastAPI(
    title="actsense - Workflow Security Auditor",
    version="1.0.0",
)

# CORS middleware — origins configurable via CORS_ORIGINS env var (comma-separated).
# Defaults to localhost dev origins when the variable is not set.
_cors_origins_env = os.environ.get("CORS_ORIGINS", "")
_cors_origins: list[str] = (
    [o.strip() for o in _cors_origins_env.split(",") if o.strip()]
    if _cors_origins_env
    else ["http://localhost:3000", "http://localhost:5173"]
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

parser = WorkflowParser()
auditor = SecurityAuditor()
cloner = RepoCloner()
storage = AnalysisStorage()
dismissals = DismissalStore()
verdicts = VerdictStore()
logger = logging.getLogger(__name__)

# Serve frontend static files if they exist (for production builds)
# This must be added AFTER API routes
FRONTEND_BUILD_PATH = os.path.join(os.path.dirname(__file__), "..", "frontend", "dist")
if os.path.exists(FRONTEND_BUILD_PATH):
    app.mount("/static", StaticFiles(directory=os.path.join(FRONTEND_BUILD_PATH, "assets")), name="static")

# How many levels of nested actions / reusable workflows to follow below a
# workflow. GitHub itself caps reusable-workflow nesting at 10 levels.
DEFAULT_MAX_DEPTH = 10

# JavaScript action runtimes GitHub has shipped (node12/16 are deprecated but
# still found in the wild).
JS_RUNTIMES = ("node12", "node16", "node20", "node24")


class AuditRequest(BaseModel):
    repository: Optional[str] = None
    action: Optional[str] = None
    github_token: Optional[str] = None
    use_clone: bool = False  # New option to use clone instead of API
    # Files of a repository on the user's machine, audited instead of fetching one.
    local: Optional[LocalRepository] = None


class VerdictRequest(BaseModel):
    fingerprints: List[str]
    # "true_positive", "false_positive", or None to clear the verdict.
    verdict: Optional[str] = None
    note: str = ""


class RecheckRequest(BaseModel):
    github_token: Optional[str] = None
    # The folder's current files; required to recheck a local analysis.
    local: Optional[LocalRepository] = None


class ValidateRequest(BaseModel):
    fingerprints: List[str]
    github_token: Optional[str] = None
    # Optional; otherwise the Anthropic SDK reads ANTHROPIC_API_KEY (or a saved `ant auth login` profile).
    anthropic_api_key: Optional[str] = None


class OrgScanRequest(BaseModel):
    org: str
    repositories: List[str]
    github_token: Optional[str] = None
    use_clone: bool = False
    # From the repository listing; only used to label the scan.
    owner_type: Optional[Literal["organization", "user"]] = None


class DismissRequest(BaseModel):
    fingerprint: str
    reason: str = ""


class AuditYAMLRequest(BaseModel):
    yaml_content: str
    github_token: Optional[str] = None


async def _close_client(client: Any) -> None:
    """Close a GitHubClient's pooled connection (tolerates test doubles)."""
    close = getattr(client, "aclose", None)
    if close is None:
        return
    try:
        result = close()
        if inspect.isawaitable(result):
            await result
    except Exception:
        pass


def _image_ref(ref: str) -> str:
    return ref[len("docker://"):] if ref.startswith("docker://") else ref


def _image_node_id(ref: str) -> str:
    """One node per image, however it is used (step, job container, base...)."""
    return f"image://{_image_ref(ref)}"


def _add_image_node(graph: GraphBuilder, ref: str, role: str, **usage: Any) -> str:
    """Add (or extend) the single node for an image and record how it is used.

    ``metadata.roles`` lists the distinct roles ("Step image", "Job container",
    "Service", "Action image", "Dockerfile base"); ``metadata.usages`` keeps
    each use with its job / service / action for the details panel.
    """
    image = _image_ref(ref)
    node_id = _image_node_id(ref)
    graph.add_node(node_id, image, "image", {"image": image, "roles": [], "usages": []})
    metadata = graph.nodes[node_id]["metadata"]
    if role not in metadata.setdefault("roles", []):
        metadata["roles"].append(role)
    entry = {"role": role, **{k: v for k, v in usage.items() if v}}
    if entry not in metadata.setdefault("usages", []):
        metadata["usages"].append(entry)
    return node_id


def _is_reusable_workflow_path(subdir: Optional[str]) -> bool:
    return bool(subdir) and (".github/workflows" in subdir or subdir.endswith((".yml", ".yaml")))


def _localize_reference(local_ref: str, owner: str, repo: str, ref: str) -> str:
    """Turn ``./path`` into the equivalent remote reference ``owner/repo/path@ref``.

    A canonical remote-style id lets local actions and local reusable workflows
    be resolved (fetched at the right ref, audited, recursed into) by exactly the
    same code path as remote ones, and de-duplicated with them in the graph.
    """
    path = local_ref[2:].strip("/")
    return f"{owner}/{repo}/{path}@{ref}" if path else f"{owner}/{repo}@{ref}"


async def _resolve_children(
    client: GitHubClient,
    parent_id: str,
    child_refs: List[str],
    graph: GraphBuilder,
    visited: Set[str],
    depth: int,
    max_depth: int,
    log_fn: Optional[Callable[[str], None]],
    labels: Optional[Dict[str, str]] = None,
    image_role: str = "Step image",
) -> None:
    """Add parent -> child edges and resolve all children concurrently."""
    labels = labels or {}
    for child in child_refs:
        if child.startswith("docker://"):
            # Record the role here, before de-duplication, so an image used in
            # several places keeps every role on its single node.
            graph.add_edge(parent_id, _add_image_node(graph, child, image_role, used_by=parent_id))
        else:
            graph.add_edge(parent_id, child)
    await asyncio.gather(*(
        resolve_action_dependencies(
            client, child, graph, visited, depth + 1, max_depth, log_fn,
            label=labels.get(child),
        )
        for child in child_refs
    ))


async def resolve_action_dependencies(
    client: GitHubClient,
    action_ref: str,
    graph: GraphBuilder,
    visited: Set[str],
    depth: int = 0,
    max_depth: int = DEFAULT_MAX_DEPTH,
    log_fn: Optional[Callable[[str], None]] = None,
    label: Optional[str] = None,
):
    """Recursively resolve an action / reusable workflow and everything it pulls in.

    Follows, at the ref actually pinned:
      * composite action steps (``runs.steps[*].uses``)
      * reusable workflows (every ``uses`` in the called workflow, including its
        own local ``./.github/workflows/*`` calls, resolved in the called repo)
      * Docker actions' registry image (``runs.image: docker://...``) and the
        base images of their Dockerfile
    """
    if depth > max_depth or action_ref in visited:
        return

    _log = log_fn or (lambda _: None)
    visited.add(action_ref)
    _log(f"Resolving {action_ref}")

    # Images referenced as docker://...: audit the reference; the node itself
    # (with its role) is created by the caller in _resolve_children.
    if action_ref.startswith("docker://"):
        node_id = _image_node_id(action_ref)
        graph.add_node(node_id, _image_ref(action_ref), "image",
                       {"image": _image_ref(action_ref), "roles": [], "usages": []})
        graph.add_issues_to_node(node_id, auditor.audit_action(action_ref, None, None, None))
        return

    owner, repo, ref, subdir = client.parse_action_reference(action_ref)
    if not owner or not repo:
        return

    is_local = label is not None and label.startswith("./")

    # Reusable workflows
    if _is_reusable_workflow_path(subdir):
        display_name = label or f"{owner}/{repo}/{subdir}@{ref}"
        graph.add_node(action_ref, display_name, "reusable_workflow",
                       {"owner": owner, "repo": repo, "ref": ref, "subdir": subdir, "local": is_local})
        try:
            workflow_content = await client.get_file_content(owner, repo, subdir, ref=ref)
        except Exception as exc:
            _log(f"  Could not fetch reusable workflow {action_ref}: {exc}")
            return
        workflow = parser.parse_workflow(workflow_content)
        if not isinstance(workflow, dict) or "error" in workflow:
            return
        workflow_issues = await auditor.audit_workflow(workflow, content=workflow_content, client=client)
        graph.add_issues_to_node(action_ref, workflow_issues)
        _add_package_dependency_nodes(graph, action_ref, workflow_issues)
        _add_workflow_container_image_nodes(graph, workflow, action_ref, workflow_issues)

        children = parser.extract_actions(workflow)
        labels: Dict[str, str] = {}
        # Nested local reusable-workflow calls resolve against the called
        # workflow's own repository and commit. Local *actions* inside it refer
        # to whatever the job checked out, which cannot be known statically.
        for local_ref in parser.extract_local_references(workflow):
            if _is_reusable_workflow_path(local_ref[2:]):
                canonical = _localize_reference(local_ref, owner, repo, ref)
                labels[canonical] = local_ref
                children.append(canonical)
        await _resolve_children(client, action_ref, children, graph, visited, depth, max_depth, log_fn, labels)
        return

    display_name = f"{owner}/{repo}"
    if subdir:
        display_name = f"{display_name}/{subdir}"
    display_name = label or f"{display_name}@{ref}"
    graph.add_node(
        action_ref,
        display_name,
        "action",
        {"owner": owner, "repo": repo, "ref": ref, "subdir": subdir, "local": is_local}
    )

    # Local actions live in the audited repository, which we know exists.
    if not is_local:
        repo_key = f"{owner}/{repo}"
        try:
            repo_exists = (await client.get_repository_info(owner, repo)) is not None
        except Exception:
            # Rate limit / network error: existence is unknown, not "missing".
            # Keep going; the metadata fetch below may still succeed.
            repo_exists = None

        if repo_exists is False:
            graph.add_issues_to_node(action_ref, [{
                "type": "missing_action_repository",
                "severity": "critical",
                "message": f"Action '{action_ref}' references repository '{repo_key}' that does not exist or is not accessible. This will cause workflow failures at runtime.",
                "action": action_ref,
                "evidence": {
                    "action": action_ref,
                    "repository": repo_key,
                    "exists": False,
                    "vulnerability": "For detailed information about this vulnerability, visit: https://actsense.dev/vulnerabilities/missing_action_repository"
                },
                "recommendation": f"Verify the action reference '{action_ref}' is correct. The repository '{repo_key}' may have been deleted, moved, made private, or the reference may contain a typo. Update the workflow to use a valid action reference."
            }])
            return

    action_yml = None
    js_action_code = None
    dockerfile_content = None
    base_dir = subdir.rstrip("/") if subdir else ""

    def _join(path: str) -> str:
        if path.startswith("./"):
            path = path[2:]
        return f"{base_dir}/{path}" if base_dir else path

    try:
        action_metadata = await client.get_action_metadata(owner, repo, ref, subdir)
    except Exception as exc:
        _log(f"  Could not fetch action metadata for {action_ref}: {exc}")
        action_metadata = None

    if action_metadata:
        action_yml = parser.parse_action_yml(action_metadata["content"])
        runs = action_yml.get("runs") if isinstance(action_yml.get("runs"), dict) else {}
        using = str(runs.get("using", "")).lower()

        if using in JS_RUNTIMES:
            main_file = runs.get("main") or "index.js"
            for candidate in dict.fromkeys([_join(main_file), _join("dist/index.js")]):
                try:
                    js_action_code = await client.get_file_content(owner, repo, candidate, ref=ref)
                    break
                except Exception:
                    continue

        elif using == "docker":
            image = runs.get("image", "")
            if isinstance(image, str) and image and not image.startswith("docker://"):
                for candidate in dict.fromkeys([_join(image), _join("Dockerfile")]):
                    try:
                        dockerfile_content = await client.get_file_content(owner, repo, candidate, ref=ref)
                        break
                    except Exception:
                        continue

    issues = auditor.audit_action(action_ref, action_yml, js_action_code, dockerfile_content)
    graph.add_issues_to_node(action_ref, issues)
    _add_package_dependency_nodes(graph, action_ref, issues)

    if not action_yml:
        return

    runs = action_yml.get("runs") if isinstance(action_yml.get("runs"), dict) else {}
    using = str(runs.get("using", "")).lower()

    if using == "docker":
        image = runs.get("image", "")
        if isinstance(image, str) and image.startswith("docker://"):
            await _resolve_children(client, action_ref, [image], graph, visited, depth, max_depth, log_fn,
                                    image_role="Action image")
        elif dockerfile_content:
            for base_image in parser.extract_dockerfile_base_images(dockerfile_content):
                image_id = _add_image_node(graph, base_image, "Dockerfile base", action=action_ref)
                graph.add_edge(action_ref, image_id)
                pinned = "@sha256:" in base_image
                if not pinned:
                    graph.add_issues_to_node(image_id, [{
                        "type": "unpinned_container_image",
                        "severity": "medium",
                        "message": f"Docker action '{action_ref}' builds from base image '{base_image}', which is not pinned to a digest. The image behind a mutable tag can change without the action's ref changing.",
                        "action": action_ref,
                        "evidence": {
                            "image": base_image,
                            "source": "dockerfile",
                            "action": action_ref,
                            "vulnerability": "For detailed information about this vulnerability, visit: https://actsense.dev/vulnerabilities/unpinned_container_image"
                        },
                        "recommendation": "For mitigation steps, visit: https://actsense.dev/vulnerabilities/unpinned_container_image"
                    }])
        return

    # Composite actions: follow sub-action references. A ``./path`` inside a
    # composite action resolves against the caller's workspace, not the action's
    # repository, so it cannot be followed statically.
    dependencies = [
        dep for dep in parser.extract_action_dependencies(action_yml)
        if not dep.startswith("./")
    ]
    await _resolve_children(client, action_ref, dependencies, graph, visited, depth, max_depth, log_fn)


def _add_workflow_container_image_nodes(
    graph: GraphBuilder,
    workflow: Dict[str, Any],
    workflow_node_id: str,
    workflow_issues: List[Dict[str, Any]],
) -> None:
    """Add image nodes for job containers and services, and mirror their
    unpinned-image findings onto them for UI clarity."""
    for img_info in parser.extract_container_images(workflow):
        img = img_info.get("image")
        if not img or img.startswith("${{"):
            continue
        role = "Service" if img_info.get("source") == "service" else "Job container"
        img_node_id = _add_image_node(
            graph, img, role, job=img_info.get("job"), service=img_info.get("service_name"),
        )
        graph.add_edge(workflow_node_id, img_node_id)
        related = [
            i
            for i in workflow_issues
            if i.get("type") == "unpinned_container_image"
            and (i.get("evidence") or {}).get("image") == img
            and i.get("job") == img_info.get("job")
        ]
        if related:
            graph.add_issues_to_node(img_node_id, related)


def _add_package_dependency_nodes(
    graph: GraphBuilder,
    parent_node_id: str,
    issues: List[Dict[str, Any]],
) -> None:
    """Add package nodes from package-install findings so the graph shows runtime deps."""
    package_issue_ecosystems = {
        "unpinned_npm_packages": "npm",
        "unpinned_python_packages": "pypi",
    }

    for issue in issues:
        issue_type = issue.get("type")
        ecosystem = package_issue_ecosystems.get(issue_type)
        if not ecosystem:
            continue

        packages = (issue.get("evidence") or {}).get("packages") or []
        if not isinstance(packages, list):
            continue

        for package in packages:
            if not isinstance(package, str) or not package:
                continue
            package_node_id = f"package://{ecosystem}/{package}"
            graph.add_node(
                package_node_id,
                package,
                "package",
                {
                    "ecosystem": ecosystem,
                    "package": package,
                    "source_issue_type": issue_type,
                },
            )
            graph.add_edge(parent_node_id, package_node_id)
            graph.add_issues_to_node(package_node_id, [issue])


async def _audit_single_workflow(
    client: GitHubClient,
    graph: GraphBuilder,
    repo_node_id: str,
    owner: str,
    repo: str,
    default_branch: str,
    workflow_file: Dict[str, Any],
    content: str,
    visited: Set[str],
    is_public_repo: bool,
    log_fn: Optional[Callable[[str], None]],
) -> Optional[Dict[str, Any]]:
    """Audit one workflow file of the repository and resolve everything it uses."""
    _log = log_fn or (lambda _: None)
    _log(f"Parsing {workflow_file['name']}")
    workflow = parser.parse_workflow(content)
    if not isinstance(workflow, dict) or "error" in workflow:
        return None

    _log(f"Auditing {workflow_file['name']}")
    workflow_issues = await auditor.audit_workflow(
        workflow, content=content, client=client, current_repo=f"{owner}/{repo}",
        is_public_repo=is_public_repo, log_fn=log_fn,
    )
    workflow_node_id = f"{repo_node_id}:{workflow_file['name']}"
    # The source is kept so a finding's attack walkthrough can quote its lines.
    graph.add_node(workflow_node_id, workflow_file["name"], "workflow", {"path": workflow_file["path"], "content": content})
    graph.add_edge(repo_node_id, workflow_node_id, "contains")
    graph.add_issues_to_node(workflow_node_id, workflow_issues)
    _add_package_dependency_nodes(graph, workflow_node_id, workflow_issues)
    _add_workflow_container_image_nodes(graph, workflow, workflow_node_id, workflow_issues)

    actions = parser.extract_actions(workflow)
    children = list(actions)
    labels: Dict[str, str] = {}
    # Local actions (./.github/actions/x) and local reusable workflows
    # (./.github/workflows/x.yml) live in this repository. Resolve them at the
    # default branch -- the ref the audited workflow files were read from.
    for local_ref in parser.extract_local_references(workflow):
        canonical = _localize_reference(local_ref, owner, repo, default_branch)
        labels[canonical] = local_ref
        children.append(canonical)

    await _resolve_children(client, workflow_node_id, children, graph, visited, -1, DEFAULT_MAX_DEPTH, log_fn, labels)

    return {
        "workflow_name": workflow_file["name"],
        "workflow_path": workflow_file["path"],
        "workflow": workflow,
        "actions": actions,
        "uses_lines": org_scan.find_uses_lines(content),
    }


async def audit_repository(
    client: GitHubClient,
    owner: str,
    repo: str,
    graph: GraphBuilder,
    use_clone: bool = False,
    token: Optional[str] = None,
    log_fn: Optional[Callable[[str], None]] = None
) -> List[Dict[str, Any]]:
    """Audit a repository's workflows.

    Returns each parsed workflow's name, path and action references.
    """
    _log = log_fn or (lambda _: None)

    repo_node_id = f"{owner}/{repo}"
    # default_branch is used for GitHub web URLs (e.g. /blob/<branch>/<path>#L<line>)
    # and as the ref for local actions. `HEAD` is *not* a valid branch name for
    # /blob/ paths in the GitHub UI, so use the real default branch when known.
    default_branch = "main"
    is_public_repo = False
    _log(f"Checking repository metadata for {owner}/{repo}")
    try:
        repo_info = await client.get_repository_info(owner, repo)
        if repo_info:
            is_public_repo = not repo_info.get("private", True)
            if repo_info.get("default_branch"):
                default_branch = str(repo_info["default_branch"])
            _log(
                f"Repository is {'public' if is_public_repo else 'private'} "
                f"(default branch: {default_branch})"
            )
    except Exception:
        # If the repo is missing/private, or GitHub is unavailable, we still continue with a
        # best-effort default branch for URL construction.
        pass

    metadata = {"owner": owner, "repo": repo, "default_branch": default_branch}
    is_local = isinstance(client, LocalRepositoryClient)
    if is_local:
        # The files may not be on GitHub (or not in this state), so nothing links there.
        metadata["source"] = "local"
    graph.add_node(repo_node_id, repo_node_id, "repository", metadata)

    clone_path = None
    visited: Set[str] = set()

    try:
        if use_clone:
            _log(f"Cloning {owner}/{repo}...")
            clone_path, _ = await asyncio.to_thread(cloner.clone_repository, owner, repo, token)
            workflows = cloner.get_workflow_files(clone_path)

            async def load(workflow_file):
                return cloner.get_file_content(clone_path, workflow_file["path"])
        else:
            _log("Reading local workflows..." if is_local else "Fetching workflows via API...")
            workflows = await client.get_workflows(owner, repo)

            async def load(workflow_file):
                return await client.get_file_content(owner, repo, workflow_file["path"])
        _log(f"Found {len(workflows)} workflow(s)")

        async def process(workflow_file):
            try:
                content = await load(workflow_file)
                return await _audit_single_workflow(
                    client, graph, repo_node_id, owner, repo, default_branch,
                    workflow_file, content, visited, is_public_repo, log_fn,
                )
            except Exception as e:
                _log(f"Error processing {workflow_file['name']}: {e}")
                graph.add_issues_to_node(repo_node_id, [{
                    "type": "workflow_processing_error",
                    "severity": "low",
                    "message": f"Failed to process workflow '{workflow_file['name']}': {e}",
                    "evidence": {"workflow": workflow_file["name"], "error": str(e)},
                    "recommendation": "Check if the workflow file is valid YAML and accessible."
                }])
                return None

        results = await asyncio.gather(*(process(wf) for wf in workflows))
        workflow_actions_data = [r for r in results if r]

        _log("Checking version consistency across workflows")
        if len(workflow_actions_data) > 1:
            inconsistency_issues = auditor.audit_repository(workflow_actions_data)
            if inconsistency_issues:
                graph.add_issues_to_node(repo_node_id, inconsistency_issues)
        return workflow_actions_data
    finally:
        if clone_path:
            cloner.cleanup(clone_path)


def _parse_repository_input(repo_str: str) -> Tuple[str, str]:
    """Accept 'owner/repo' or a github.com URL; return (owner, repo)."""
    repo_str = repo_str.strip()
    parsed_url = urlparse(repo_str)
    if parsed_url.scheme and parsed_url.netloc:
        if parsed_url.netloc not in ("github.com", "www.github.com"):
            raise HTTPException(status_code=400, detail="Only github.com repository URLs are supported")
        path_parts = parsed_url.path.strip("/").split("/")
        if len(path_parts) < 2 or not path_parts[0] or not path_parts[1]:
            raise HTTPException(status_code=400, detail="Invalid repository URL")
        repo_name = path_parts[1][:-4] if path_parts[1].endswith(".git") else path_parts[1]
        return path_parts[0], repo_name
    parts = repo_str.split("/")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise HTTPException(status_code=400, detail="Invalid repository format. Use 'owner/repo'")
    return parts[0], parts[1]


def _finalize_graph(graph: GraphBuilder, target: Optional[str]) -> None:
    """Score findings the rules runner did not see, then apply the target's dismissals and verdicts.

    Workflow, action and repository findings already carry gates, exploit
    path and CVSS (SecurityAuditor adds them); this covers the issues main.py
    raises itself and analyses stored before scoring existed.
    """
    for node in graph.nodes.values():
        for issue in node.get("issues", []):
            enrich(issue)
    apply_dismissals(graph.nodes.values(), dismissals.get(target))
    apply_verdicts(graph.nodes.values(), verdicts.get(target))


def _store_audit(graph: GraphBuilder, repository: Optional[str], action: Optional[str], method: str,
                 previous_id: Optional[str] = None) -> Dict[str, Any]:
    """Score, dismiss and verdict a finished graph, compare it with the previous scan, and store it.

    The result is compared with ``previous_id``, or else with the target's
    latest stored analysis: each finding is tagged new / persistent /
    severity_changed, and findings that disappeared join the ``archived`` list.
    Single audits, rechecks and each repository of an org scan all go through here.
    """
    _finalize_graph(graph, repository or action)
    graph_data = graph.get_graph_data()
    statistics = graph.get_statistics()

    previous = storage.get_analysis(previous_id) if previous_id else storage.latest_for(
        repository, action, local=method == "local")
    current = {
        "id": str(uuid.uuid4()),
        "timestamp": datetime.datetime.now(datetime.UTC).isoformat(),
        "repository": repository,
        "action": action,
        "graph": graph_data,
    }
    drift = compare_scans(previous, current)
    archived = carry_archive(previous, current, drift)
    analysis_id = storage.save_analysis(
        repository=repository,
        action=action,
        graph_data=graph_data,
        statistics=statistics,
        method=method,
        extra={"drift": drift, "archived": archived},
        analysis_id=current["id"],
        timestamp=current["timestamp"],
    )
    return {
        "id": analysis_id,
        "timestamp": current["timestamp"],
        "repository": repository,
        "action": action,
        "method": method,
        "graph": graph_data,
        "statistics": statistics,
        "drift": drift,
        "archived": archived,
    }


async def _run_audit(request: AuditRequest, log_fn: Optional[Callable[[str], None]] = None,
                     previous_id: Optional[str] = None) -> Dict[str, Any]:
    """Run a repository or action audit, persist it, and return the result payload (see _store_audit)."""
    client = (LocalRepositoryClient(request.local, token=request.github_token) if request.local
              else GitHubClient(token=request.github_token))
    method = "local" if request.local else "clone" if request.use_clone else "api"
    graph = GraphBuilder()
    try:
        repository = None
        action = None
        if request.local:
            repository = f"{client.owner}/{client.repo}"
            await audit_repository(client, client.owner, client.repo, graph, log_fn=log_fn)
        elif request.repository:
            owner, repo = _parse_repository_input(request.repository)
            repository = f"{owner}/{repo}"
            await audit_repository(client, owner, repo, graph, request.use_clone, request.github_token, log_fn=log_fn)
        elif request.action:
            action = request.action.strip()
            await resolve_action_dependencies(client, action, graph, set(), log_fn=log_fn)
        else:
            raise HTTPException(status_code=400, detail="Either repository, action or local must be provided")

        if log_fn:
            log_fn("Building final graph...")
        return _store_audit(graph, repository, action, method, previous_id)
    finally:
        await _close_client(client)


@app.post("/api/audit")
async def audit(request: AuditRequest):
    """Audit a repository or action."""
    try:
        return await _run_audit(request)
    except HTTPException:
        raise
    except CloneError as e:
        raise HTTPException(status_code=400, detail=e.detail)
    except Exception:
        logger.exception("Unexpected error during repository audit")
        raise HTTPException(status_code=500, detail="Internal server error")


def _sse_response(run: Callable[[Callable[[Any], None]], Awaitable[Dict[str, Any]]]) -> StreamingResponse:
    """Stream ``run(emit)`` as Server-Sent Events.

    ``emit(str)`` sends a ``log`` event and ``emit(("progress", dict))`` a
    ``progress`` event; the returned dict is sent as the final ``result``.
    """
    queue: asyncio.Queue = asyncio.Queue()

    async def runner():
        try:
            result = await run(queue.put_nowait)
            queue.put_nowait(("__RESULT__", result))
        except HTTPException as exc:
            queue.put_nowait(("__ERROR__", exc.detail))
        except CloneError as e:
            queue.put_nowait(("__ERROR__", e.detail))
        except Exception:
            logger.exception("Unexpected error during streaming audit")
            queue.put_nowait(("__ERROR__", "Internal server error"))

    async def event_generator():
        task = asyncio.create_task(runner())
        try:
            while True:
                msg = await queue.get()
                if msg is None:
                    break
                if isinstance(msg, tuple):
                    kind, payload = msg
                    if kind == "__RESULT__":
                        yield f"event: result\ndata: {json.dumps(payload)}\n\n"
                        break
                    elif kind == "__ERROR__":
                        yield f"event: error\ndata: {json.dumps({'detail': payload})}\n\n"
                        break
                    elif kind == "progress":
                        yield f"event: progress\ndata: {json.dumps(payload)}\n\n"
                else:
                    yield f"event: log\ndata: {json.dumps({'message': msg})}\n\n"
        finally:
            if not task.done():
                task.cancel()

    return StreamingResponse(event_generator(), media_type="text/event-stream")


@app.post("/api/audit/stream")
async def audit_stream(request: AuditRequest):
    """Audit with Server-Sent Events for real-time progress."""
    return _sse_response(lambda emit: _run_audit(request, log_fn=emit))


@app.get("/api/orgs/{owner}/repos")
async def list_org_repositories(owner: str, x_github_token: Optional[str] = Header(default=None)):
    """Repositories of an organization (or user) to choose from for an org scan.

    The token travels in the X-GitHub-Token header so it never lands in URLs or logs.
    """
    login = org_scan.parse_owner(owner)
    if not login:
        raise HTTPException(status_code=400, detail="Invalid organization or user name")
    client = GitHubClient(token=x_github_token or None)
    try:
        listing = await client.list_owner_repositories(login)
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to list repositories for %s", login)
        raise HTTPException(status_code=502, detail="Failed to list repositories from GitHub")
    finally:
        await _close_client(client)
    if listing is None:
        raise HTTPException(status_code=404, detail=f"No GitHub organization or user named '{login}'")
    return {"org": login, **listing, "max_selectable": org_scan.MAX_ORG_SCAN_REPOS}


def _repo_result(repository: str, status: str, **extra: Any) -> Dict[str, Any]:
    return {"repository": repository, "status": status, "analysis_id": None, "error": None,
            "workflows": 0, "statistics": {}, "drift": None, **extra}


async def _run_org_scan(
    request: OrgScanRequest,
    log_fn: Optional[Callable[[Any], None]] = None,
) -> Dict[str, Any]:
    """Audit each selected repository of an org, store each, and store a summary."""
    emit = log_fn or (lambda _: None)
    owner = org_scan.parse_owner(request.org)
    if not owner:
        raise HTTPException(status_code=400, detail="Invalid organization or user name")
    names, rejected = org_scan.normalize_repositories(owner, request.repositories)
    if rejected:
        raise HTTPException(status_code=400, detail=f"Not repositories of {owner}: {', '.join(rejected[:5])}")
    if not names:
        raise HTTPException(status_code=400, detail="Select at least one repository")
    if len(names) > org_scan.MAX_ORG_SCAN_REPOS:
        raise HTTPException(
            status_code=400,
            detail=f"Select at most {org_scan.MAX_ORG_SCAN_REPOS} repositories per scan",
        )

    client = GitHubClient(token=request.github_token)
    semaphore = asyncio.Semaphore(org_scan.ORG_SCAN_CONCURRENCY)
    rate_limited = asyncio.Event()
    workflow_data: Dict[str, List[Dict[str, Any]]] = {}
    branches: Dict[str, str] = {}
    done = 0
    total = len(names)

    async def scan_one(name: str) -> Dict[str, Any]:
        nonlocal done
        repository = f"{owner}/{name}"
        async with semaphore:
            if rate_limited.is_set():
                result = _repo_result(repository, "skipped", error="Skipped: GitHub API rate limit reached")
            else:
                emit(f"{repository}: auditing")
                result = await _scan_org_repository(
                    client, owner, name, request, emit, rate_limited, workflow_data, branches,
                )
        done += 1
        emit(("progress", {"completed": done, "total": total, "result": result}))
        status = result["status"] if result["status"] != "ok" else f"{result['statistics'].get('total_issues', 0)} issue(s)"
        emit(f"[{done}/{total}] {repository}: {status}")
        return result

    try:
        emit(f"Scanning {total} repositories of {owner}")
        results = await asyncio.gather(*(scan_one(n) for n in names))
    finally:
        await _close_client(client)

    emit("Building organization summary...")
    scan = {
        "org": owner,
        "owner_type": request.owner_type,
        "method": "clone" if request.use_clone else "api",
        "repositories": list(results),
        "statistics": org_scan.summarize(list(results)),
        "action_inventory": org_scan.build_action_inventory(workflow_data, branches, owner),
        "rate_limited": rate_limited.is_set(),
    }
    scan_id = storage.save_org_scan(scan)
    return {"id": scan_id, **scan}


async def _scan_org_repository(
    client: GitHubClient,
    owner: str,
    name: str,
    request: OrgScanRequest,
    emit: Callable[[Any], None],
    rate_limited: asyncio.Event,
    workflow_data: Dict[str, List[Dict[str, Any]]],
    branches: Dict[str, str],
) -> Dict[str, Any]:
    """Audit and store one repository of an org scan; failures become a result, not an exception."""
    repository = f"{owner}/{name}"
    graph = GraphBuilder()
    try:
        workflows = await audit_repository(
            client, owner, name, graph, request.use_clone, request.github_token,
            log_fn=lambda m: emit(f"{repository}: {m}") if isinstance(m, str) else None,
        )
    except HTTPException as exc:
        if exc.detail == RATE_LIMIT_DETAIL:
            rate_limited.set()
        return _repo_result(repository, "error", error=str(exc.detail))
    except CloneError as exc:
        return _repo_result(repository, "error", error=exc.detail)
    except Exception:
        logger.exception("Unexpected error auditing %s in org scan", repository)
        return _repo_result(repository, "error", error="Internal error while auditing this repository")

    workflow_data[repository] = workflows or []
    branches[repository] = (graph.nodes.get(repository, {}).get("metadata") or {}).get("default_branch") or "main"
    stored = _store_audit(graph, repository, None, "clone" if request.use_clone else "api")
    graph_data, statistics = stored["graph"], stored["statistics"]
    workflow_count = sum(1 for n in graph_data.get("nodes", []) if n.get("type") == "workflow")
    # audit_repository records a workflow it could not fetch or parse as a
    # finding rather than raising, so read those back to report the repo honestly.
    failures = [
        i for i in graph.issues.get(repository, []) if i.get("type") == "workflow_processing_error"
    ]
    if any(RATE_LIMIT_DETAIL in i.get("message", "") for i in failures):
        rate_limited.set()
    error = None
    if failures:
        error = f"{len(failures)} workflow(s) could not be processed: {failures[0].get('message', '')}"
    if workflow_count:
        status = "ok"
    else:
        status = "error" if failures else "no_workflows"
    return _repo_result(
        repository, status, analysis_id=stored["id"], workflows=workflow_count,
        statistics=statistics, drift=org_scan.drift_counts(stored["drift"]), error=error,
    )


@app.post("/api/audit/org/stream")
async def audit_org_stream(request: OrgScanRequest):
    """Scan selected repositories of an organization, streaming per-repository progress."""
    return _sse_response(lambda emit: _run_org_scan(request, log_fn=emit))


@app.post("/api/audit/org")
async def audit_org(request: OrgScanRequest):
    """Scan selected repositories of an organization."""
    try:
        return await _run_org_scan(request)
    except HTTPException:
        raise
    except Exception:
        logger.exception("Unexpected error during org scan")
        raise HTTPException(status_code=500, detail="Internal server error")


@app.post("/api/audit/fix")
async def audit_fix(request: AuditYAMLRequest):
    """Audit YAML and return issues with concrete auto-fix suggestions."""
    try:
        parsed_yaml = yaml.safe_load(request.yaml_content)
        if parsed_yaml is None:
            raise HTTPException(status_code=400, detail="YAML file is empty")
    except yaml.YAMLError as e:
        line_num = e.problem_mark.line + 1 if hasattr(e, 'problem_mark') and e.problem_mark else None
        msg = f"YAML syntax error at line {line_num}" if line_num else "YAML syntax error"
        raise HTTPException(status_code=400, detail=msg)

    workflow = parser.parse_workflow(request.yaml_content)
    if not isinstance(workflow, dict) or "error" in workflow:
        raise HTTPException(status_code=400, detail="Invalid workflow YAML")

    client = GitHubClient(token=request.github_token)
    try:
        issues = await auditor.audit_workflow(workflow, content=request.yaml_content, client=client)
        return await _build_fixes(request, client, issues)
    finally:
        await _close_client(client)


def _replace_fetch_depth_zero(line: str) -> Optional[str]:
    """Return a shallow-checkout replacement for a literal fetch-depth of zero."""
    key = "fetch-depth:"
    stripped = line.lstrip()
    if not stripped.startswith(key):
        return None

    key_index = len(line) - len(stripped)
    value_start = key_index + len(key)
    comment_start = line.find("#", value_start)
    value_end = len(line) if comment_start < 0 else comment_start
    raw_value = line[value_start:value_end]
    value = raw_value.strip()
    if value not in {"0", "'0'", '"0"'}:
        return None

    zero_index = line.find("0", value_start, value_end)
    return f"{line[:zero_index]}1{line[zero_index + 1:]}"


async def _build_fixes(request: AuditYAMLRequest, client: GitHubClient, issues: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Turn audit findings into concrete line-level fix suggestions."""

    lines = request.yaml_content.split('\n')
    fixes = []
    seen_fixes = set()

    rate_limited = False

    for issue in issues:
        issue_type = issue.get("type", "")
        line_num = issue.get("line_number")

        if issue_type in ("no_hash_pinning", "unpinned_version"):
            action_ref = issue.get("action", "")
            if not action_ref or "@" not in action_ref:
                continue
            action_name, tag = action_ref.rsplit("@", 1)
            if len(tag) >= 7 and re.match(r'^[a-f0-9]+$', tag):
                continue
            fix_key = f"pin:{action_ref}"
            if fix_key in seen_fixes:
                continue
            seen_fixes.add(fix_key)

            # pin.actsense.dev first (no token needed), then the GitHub API.
            sha = None
            resolved_by = None
            pinned = await pin_client.resolve(pin_client.action_query(action_ref) or "")
            if pinned and pinned["kind"] == "commit-sha":
                sha, resolved_by = pinned["hash"], "pin.actsense.dev"
            owner, repo_name, _, _ = client.parse_action_reference(action_ref)
            if not sha and owner and repo_name and not rate_limited:
                try:
                    sha = await client.resolve_tag_to_sha(owner, repo_name, tag)
                    resolved_by = "github" if sha else None
                except HTTPException:
                    rate_limited = True

            fix_line = None
            original = None
            for i, l in enumerate(lines):
                if action_ref in l:
                    fix_line = i + 1
                    original = l
                    break
            if original is None:
                continue

            if sha:
                replacement = original.replace(action_ref, f"{action_name}@{sha} # {tag}")
                fixes.append({
                    "line": fix_line or line_num,
                    "original": original,
                    "replacement": replacement,
                    "issue_type": issue_type,
                    "severity": issue.get("severity", "medium"),
                    "description": f"Pin {action_name}@{tag} to commit SHA {sha[:12]}...",
                    "resolved_by": resolved_by,
                })
            else:
                desc = f"Pin {action_name}@{tag} to a full commit SHA (could not be resolved automatically; replace <SHA> by hand)"
                fixes.append({
                    "line": fix_line or line_num,
                    "original": original,
                    "replacement": original.replace(action_ref, f"{action_name}@<SHA> # {tag}"),
                    "issue_type": issue_type,
                    "severity": issue.get("severity", "medium"),
                    "description": desc,
                    # A placeholder would break the workflow if applied blindly.
                    "manual": True,
                })

        elif issue_type == "unpinned_container_image":
            image = issue.get("evidence", {}).get("image", "")
            if not image:
                continue
            fix_key = f"container:{image}"
            if fix_key in seen_fixes:
                continue
            seen_fixes.add(fix_key)

            fix_line = None
            original = None
            for i, l in enumerate(lines):
                if image in l:
                    fix_line = i + 1
                    original = l
                    break
            if original is None:
                continue
            bare = image[len("docker://"):] if image.startswith("docker://") else image
            last = bare.rsplit("/", 1)[-1]
            tag_part = last.split(":", 1)[1] if ":" in last else "latest"
            name = bare[: len(bare) - len(tag_part) - 1] if ":" in last else bare
            prefix = "docker://" if image.startswith("docker://") else ""
            pinned = await pin_client.resolve(pin_client.image_query(image) or "")
            if pinned and pinned["kind"] == "oci-digest":
                fixes.append({
                    "line": fix_line or line_num,
                    "original": original,
                    "replacement": original.replace(image, f"{prefix}{name}@{pinned['hash']} # {tag_part}"),
                    "issue_type": issue_type,
                    "severity": issue.get("severity", "medium"),
                    "description": f"Pin container image '{image}' to digest {pinned['hash'][:19]}...",
                    "resolved_by": "pin.actsense.dev",
                })
            else:
                fixes.append({
                    "line": fix_line or line_num,
                    "original": original,
                    "replacement": original.replace(image, f"{prefix}{name}@sha256:<digest> # {tag_part}"),
                    "issue_type": issue_type,
                    "severity": issue.get("severity", "medium"),
                    "description": f"Pin container image '{image}' to a digest (could not be resolved automatically). Run: docker inspect --format='{{{{index .RepoDigests 0}}}}' {bare}",
                    "manual": True,
                })

        elif issue_type in ("overly_permissive", "github_token_write_all", "github_token_write_permissions"):
            fix_key = f"perms:{issue_type}"
            if fix_key in seen_fixes:
                continue
            seen_fixes.add(fix_key)

            has_top_level_perms = False
            for i, l in enumerate(lines):
                stripped = l.strip()
                if stripped.startswith("permissions:") and not l.startswith(" "):
                    has_top_level_perms = True
                    # Capture the full permissions block (this line + indented children)
                    block_lines = [l]
                    for j in range(i + 1, len(lines)):
                        child = lines[j]
                        if child.strip() == '' or child.startswith(' ') or child.startswith('\t'):
                            block_lines.append(child)
                        else:
                            break
                    # Strip trailing blank lines from the block
                    while block_lines and block_lines[-1].strip() == '':
                        block_lines.pop()
                    original_block = '\n'.join(block_lines)
                    fixes.append({
                        "line": i + 1,
                        "original": original_block,
                        "replacement": "permissions: read-all",
                        "issue_type": issue_type,
                        "severity": issue.get("severity", "high"),
                        "description": "Restrict workflow-level permissions to read-only"
                    })
                    break
            if not has_top_level_perms:
                for i, l in enumerate(lines):
                    stripped = l.strip()
                    if stripped.startswith("on:") or stripped.startswith("'on':") or stripped.startswith('"on":'):
                        fixes.append({
                            "line": i + 1,
                            "original": l,
                            "replacement": l + "\n\npermissions: read-all",
                            "issue_type": issue_type,
                            "severity": issue.get("severity", "high"),
                            "description": "Add least-privilege permissions (read-all) to the workflow"
                        })
                        break

        elif issue_type == "artifact_exposure_risk" and "retention-days" in issue.get("message", ""):
            job_name = issue.get("job", "")
            fix_key = f"retention:{job_name}"
            if fix_key in seen_fixes:
                continue
            seen_fixes.add(fix_key)
            for i, l in enumerate(lines):
                if "upload-artifact" in l:
                    # Find the `with:` block under this step
                    indent = len(l) - len(l.lstrip())
                    with_idx = None
                    insert_idx = i + 1
                    for j in range(i + 1, min(i + 10, len(lines))):
                        if lines[j].strip().startswith("with:"):
                            with_idx = j
                            insert_idx = j + 1
                            break
                        if lines[j].strip() and not lines[j].startswith(" " * (indent + 1)):
                            break
                    if with_idx is not None:
                        # Check if retention-days already exists
                        already_has = False
                        for j in range(with_idx + 1, min(with_idx + 10, len(lines))):
                            if "retention-days" in lines[j]:
                                already_has = True
                                break
                            if lines[j].strip() and not lines[j].startswith(" " * (indent + 2)):
                                break
                        if not already_has:
                            with_line = lines[with_idx]
                            child_indent = " " * (indent + 6)
                            fixes.append({
                                "line": with_idx + 1,
                                "original": with_line,
                                "replacement": with_line + f"\n{child_indent}retention-days: 7",
                                "issue_type": issue_type,
                                "severity": issue.get("severity", "low"),
                                "description": f"Add explicit retention-days to artifact upload in job '{job_name}'"
                            })
                    break

        elif issue_type == "unsafe_checkout":
            job_name = issue.get("job", "")
            fix_key = f"checkout:{job_name}"
            if fix_key in seen_fixes:
                continue
            seen_fixes.add(fix_key)
            for i, l in enumerate(lines):
                if "actions/checkout" not in l:
                    continue
                indent = len(l) - len(l.lstrip(" -"))
                block_end = i + 1
                while block_end < len(lines) and (not lines[block_end].strip() or len(lines[block_end]) - len(lines[block_end].lstrip()) >= indent):
                    if lines[block_end].lstrip().startswith("- "):
                        break
                    block_end += 1
                block = lines[i + 1:block_end]
                persist_idx = next((j for j, bl in enumerate(block) if "persist-credentials" in bl), None)
                if persist_idx is not None:
                    target = block[persist_idx]
                    if "false" in target.lower():
                        continue  # this checkout is already safe; look at the next one
                    fixes.append({
                        "line": i + 2 + persist_idx,
                        "original": target,
                        "replacement": re.sub(r'(persist-credentials:\s*)\S+', r'\1false', target),
                        "issue_type": issue_type,
                        "severity": issue.get("severity", "high"),
                        "description": f"Disable persist-credentials on checkout in job '{job_name}'"
                    })
                    break
                with_idx = next((j for j, bl in enumerate(block) if bl.strip().startswith("with:")), None)
                if with_idx is not None:
                    with_line = block[with_idx]
                    child_indent = " " * (len(with_line) - len(with_line.lstrip()) + 2)
                    fixes.append({
                        "line": i + 2 + with_idx,
                        "original": with_line,
                        "replacement": with_line + f"\n{child_indent}persist-credentials: false",
                        "issue_type": issue_type,
                        "severity": issue.get("severity", "high"),
                        "description": f"Disable persist-credentials on checkout in job '{job_name}'"
                    })
                else:
                    child_indent = " " * indent
                    fixes.append({
                        "line": i + 1,
                        "original": l,
                        "replacement": l + f"\n{child_indent}with:\n{child_indent}  persist-credentials: false",
                        "issue_type": issue_type,
                        "severity": issue.get("severity", "high"),
                        "description": f"Add persist-credentials: false to checkout in job '{job_name}'"
                    })
                break

        elif issue_type == "unsafe_shell":
            job_name = issue.get("job", "")
            for i, l in enumerate(lines):
                if "shell:" in l and re.search(r'\bbash\b', l) and "{0}" in l and not re.search(r'\s-[a-z]*e', l):
                    fix_key = f"shell:{i}"
                    if fix_key in seen_fixes:
                        continue
                    seen_fixes.add(fix_key)
                    fixes.append({
                        "line": i + 1,
                        "original": l,
                        "replacement": re.sub(r'\bbash\b', 'bash -e', l, count=1),
                        "issue_type": issue_type,
                        "severity": issue.get("severity", "medium"),
                        "description": f"Add -e flag to bash shell in job '{job_name}' to fail on errors"
                    })
                    break

        elif issue_type == "long_artifact_retention":
            job_name = issue.get("job", "")
            fix_key = f"long_retention:{job_name}"
            if fix_key in seen_fixes:
                continue
            seen_fixes.add(fix_key)
            for i, l in enumerate(lines):
                if "retention-days" in l:
                    try:
                        val = int(l.split("retention-days")[-1].strip().lstrip(":").strip())
                        if val > 30:
                            fixes.append({
                                "line": i + 1,
                                "original": l,
                                "replacement": l.replace(str(val), "7"),
                                "issue_type": issue_type,
                                "severity": issue.get("severity", "low"),
                                "description": f"Reduce artifact retention from {val} to 7 days in job '{job_name}'"
                            })
                            break
                    except (ValueError, IndexError):
                        pass

        elif issue_type == "checkout_full_history":
            job_name = issue.get("job", "")
            fix_key = f"full_history:{job_name}"
            if fix_key in seen_fixes:
                continue
            seen_fixes.add(fix_key)
            for i, l in enumerate(lines):
                replacement = _replace_fetch_depth_zero(l)
                if replacement is not None:
                    fixes.append({
                        "line": i + 1,
                        "original": l,
                        "replacement": replacement,
                        "issue_type": issue_type,
                        "severity": issue.get("severity", "low"),
                        "description": f"Change fetch-depth from 0 (full history) to 1 (shallow) in job '{job_name}'"
                    })
                    break

        elif issue_type == "continue_on_error_critical_job":
            job_name = issue.get("job", "")
            fix_key = f"continue_error:{job_name}"
            if fix_key in seen_fixes:
                continue
            seen_fixes.add(fix_key)
            for i, l in enumerate(lines):
                if "continue-on-error" in l and "true" in l.lower():
                    fixes.append({
                        "line": i + 1,
                        "original": l,
                        "replacement": l.replace("true", "false").replace("True", "false"),
                        "issue_type": issue_type,
                        "severity": issue.get("severity", "medium"),
                        "description": f"Set continue-on-error to false for critical job '{job_name}'"
                    })
                    break

        elif issue_type == "excessive_write_permissions":
            job_name = issue.get("job", "")
            fix_key = f"excessive_write:{job_name}"
            if fix_key in seen_fixes:
                continue
            seen_fixes.add(fix_key)
            for i, l in enumerate(lines):
                if "permissions:" in l and l.startswith(" "):
                    # Job-level permissions block
                    block_start = i
                    block_lines_list = [l]
                    perm_indent = len(l) - len(l.lstrip())
                    for j in range(i + 1, len(lines)):
                        child = lines[j]
                        if child.strip() == '' or (child.startswith(" " * (perm_indent + 1)) and child.strip()):
                            block_lines_list.append(child)
                        else:
                            break
                    while block_lines_list and block_lines_list[-1].strip() == '':
                        block_lines_list.pop()
                    original_block = '\n'.join(block_lines_list)
                    replacement_block = " " * perm_indent + "permissions: read-all"
                    fixes.append({
                        "line": block_start + 1,
                        "original": original_block,
                        "replacement": replacement_block,
                        "issue_type": issue_type,
                        "severity": issue.get("severity", "medium"),
                        "description": f"Restrict job '{job_name}' permissions to read-only"
                    })
                    break

        elif issue_type == "insecure_pull_request_target":
            fix_key = "insecure_prt"
            if fix_key in seen_fixes:
                continue
            seen_fixes.add(fix_key)
            for i, l in enumerate(lines):
                if "pull_request_target" in l:
                    fixes.append({
                        "line": i + 1,
                        "original": l,
                        "replacement": l.replace("pull_request_target", "pull_request"),
                        "issue_type": issue_type,
                        "severity": issue.get("severity", "critical"),
                        "description": "Replace pull_request_target with pull_request to avoid running untrusted code with write access"
                    })
                    break

        elif issue_type == "secret_in_environment":
            job_name = issue.get("job", "")
            fix_key = f"secret_env:{job_name}:{issue.get('message', '')[:40]}"
            if fix_key in seen_fixes:
                continue
            seen_fixes.add(fix_key)
            env_var = issue.get("evidence", {}).get("env_var", "")
            if env_var:
                for i, l in enumerate(lines):
                    if env_var in l and "secrets." in l:
                        fixes.append({
                            "line": i + 1,
                            "original": l,
                            "replacement": f"# {l.strip()}  # REVIEW: consider using environment protection rules",
                            "issue_type": issue_type,
                            "severity": issue.get("severity", "medium"),
                            "description": f"Review secret '{env_var}' passed via environment variable -- use environment protection rules"
                        })
                        break

        elif issue_type == "potential_hardcoded_secret":
            # Find the line with the hardcoded secret and replace value with secrets reference
            evidence_path = issue.get("path", "")
            fix_key = f"secret:{evidence_path}"
            if fix_key in seen_fixes:
                continue
            seen_fixes.add(fix_key)
            if line_num and 0 < line_num <= len(lines):
                original_line = lines[line_num - 1]
                # Replace the hardcoded value with a secrets reference
                match = re.search(r'(:\s*)["\']?([a-zA-Z0-9_\-]{20,})["\']?\s*$', original_line)
                if match:
                    secret_name = evidence_path.split(".")[-1].upper() if evidence_path else "SECRET_VALUE"
                    replacement_line = original_line[:match.start(2)] + "${{ secrets." + secret_name + " }}" + original_line[match.end(2):]
                    fixes.append({
                        "line": line_num,
                        "original": original_line,
                        "replacement": replacement_line,
                        "issue_type": issue_type,
                        "severity": "critical",
                        "description": f"Replace hardcoded secret with ${{{{ secrets.{secret_name} }}}} reference"
                    })

        elif issue_type == "malicious_curl_pipe_bash":
            job_name = issue.get("job", "")
            fix_key = f"curl_pipe:{job_name}:{line_num}"
            if fix_key in seen_fixes:
                continue
            seen_fixes.add(fix_key)
            if line_num and 0 < line_num <= len(lines):
                original_line = lines[line_num - 1]
                fixes.append({
                    "line": line_num,
                    "original": original_line,
                    "replacement": f"# REMOVED: {original_line.strip()}  # CRITICAL: curl piped to shell is unsafe, download and verify first",
                    "issue_type": issue_type,
                    "severity": "critical",
                    "description": f"Remove curl-pipe-to-bash pattern in job '{job_name}'. Download the script, inspect it, then execute."
                })

        elif issue_type == "malicious_base64_decode":
            job_name = issue.get("job", "")
            fix_key = f"base64:{job_name}:{line_num}"
            if fix_key in seen_fixes:
                continue
            seen_fixes.add(fix_key)
            if line_num and 0 < line_num <= len(lines):
                original_line = lines[line_num - 1]
                fixes.append({
                    "line": line_num,
                    "original": original_line,
                    "replacement": f"# REMOVED: {original_line.strip()}  # CRITICAL: base64 decode execution is suspicious",
                    "issue_type": issue_type,
                    "severity": "critical",
                    "description": f"Remove base64-decode-and-execute pattern in job '{job_name}'. This is a common obfuscation technique."
                })

        elif issue_type in ("shell_injection", "script_injection", "code_injection_via_input", "risky_context_usage", "github_env_injection", "github_output_injection"):
            job_name = issue.get("job", "")
            fix_key = f"injection:{job_name}:{line_num}:{issue_type}"
            if fix_key in seen_fixes:
                continue
            seen_fixes.add(fix_key)
            if line_num and 0 < line_num <= len(lines):
                original_line = lines[line_num - 1]
                # Find the first ${{ ... }} expression using index lookups (avoid regex backtracking)
                expr_start = original_line.find("${{")
                expr_end = original_line.find("}}", expr_start + 3) if expr_start != -1 else -1
                if expr_start != -1 and expr_end != -1:
                    expr = original_line[expr_start:expr_end + 2]
                    # Extract a reasonable env var name
                    inner = expr.strip("${ }")
                    env_name = re.sub(r'[^a-zA-Z0-9]', '_', inner).upper()
                    if len(env_name) > 30:
                        env_name = env_name[:30]
                    indent = " " * (len(original_line) - len(original_line.lstrip()))
                    fixes.append({
                        "line": line_num,
                        "original": original_line,
                        "replacement": original_line.replace(expr, f"${env_name}"),
                        "issue_type": issue_type,
                        "severity": "critical",
                        "description": f"Move '{expr}' to an environment variable to prevent injection. Add `env: {env_name}: {expr}` to the step."
                    })

        elif issue_type == "secrets_in_matrix":
            job_name = issue.get("job", "")
            fix_key = f"secrets_matrix:{job_name}"
            if fix_key in seen_fixes:
                continue
            seen_fixes.add(fix_key)
            for i, l in enumerate(lines):
                if "matrix" in l and "secrets" in str(lines[max(0,i):min(len(lines),i+10)]):
                    fixes.append({
                        "line": i + 1,
                        "original": l,
                        "replacement": f"{l}  # CRITICAL: remove secrets from matrix strategy",
                        "issue_type": issue_type,
                        "severity": "critical",
                        "description": f"Secrets in matrix strategy of job '{job_name}' are logged in plaintext. Move secrets to environment variables."
                    })
                    break

        elif issue_type in ("self_hosted_runner_pr_exposure", "public_repo_self_hosted_secrets"):
            job_name = issue.get("job", "")
            fix_key = f"runner:{issue_type}:{job_name}"
            if fix_key in seen_fixes:
                continue
            seen_fixes.add(fix_key)
            for i, l in enumerate(lines):
                if "self-hosted" in l:
                    fixes.append({
                        "line": i + 1,
                        "original": l,
                        "replacement": l.replace("self-hosted", "ubuntu-latest"),
                        "issue_type": issue_type,
                        "severity": "critical",
                        "description": f"Replace self-hosted runner with GitHub-hosted runner in job '{job_name}' to avoid exposure to untrusted code"
                    })
                    break

    return {"issues": issues, "fixes": fixes, "rate_limited": rate_limited}


async def _audit_yaml_body(request: AuditYAMLRequest) -> Dict[str, Any]:
    """Core YAML audit logic; raises HTTPException on client errors."""
    # Validate YAML syntax first
    try:
        parsed_yaml = yaml.safe_load(request.yaml_content)
        if parsed_yaml is None:
            raise HTTPException(status_code=400, detail="YAML file is empty or contains no valid content")
    except yaml.YAMLError as e:
        if hasattr(e, "problem_mark") and e.problem_mark:
            line_num = e.problem_mark.line + 1
            error_msg = f"YAML syntax error at line {line_num}"
        else:
            error_msg = "YAML syntax error"
        raise HTTPException(status_code=400, detail=f"Invalid YAML syntax: {error_msg}")

    workflow = parser.parse_workflow(request.yaml_content)

    if "error" in workflow:
        raise HTTPException(status_code=400, detail="Invalid workflow YAML")

    if not isinstance(workflow, dict):
        raise HTTPException(status_code=400, detail="Invalid workflow format: Expected a dictionary")

    if not workflow.get("jobs") and not workflow.get("on"):
        raise HTTPException(status_code=400, detail="Invalid workflow: Missing required 'jobs' or 'on' fields")

    graph = GraphBuilder()
    client = GitHubClient(token=request.github_token)
    try:
        return await _audit_inline_workflow(request, workflow, graph, client)
    finally:
        await _close_client(client)


async def _audit_inline_workflow(request: AuditYAMLRequest, workflow: Dict[str, Any], graph: GraphBuilder, client: GitHubClient) -> Dict[str, Any]:
    workflow_node_id = "workflow:inline"
    graph.add_node(
        workflow_node_id,
        "Inline Workflow",
        "workflow",
        # The source is kept so AI validation can read it later; there is no repository to fetch it from.
        {"path": "inline", "is_inline": True, "content": request.yaml_content}
    )

    workflow_issues = await auditor.audit_workflow(
        workflow,
        content=request.yaml_content,
        client=client
    )

    graph.add_issues_to_node(workflow_node_id, workflow_issues)
    _add_package_dependency_nodes(graph, workflow_node_id, workflow_issues)

    actions = parser.extract_actions(workflow)
    visited = set()

    await _resolve_children(client, workflow_node_id, actions, graph, visited, -1, DEFAULT_MAX_DEPTH, None)

    _add_workflow_container_image_nodes(graph, workflow, workflow_node_id, workflow_issues)

    # An inline workflow has no target to remember dismissals or verdicts
    # against; this only scores its findings and gives them fingerprints.
    _finalize_graph(graph, None)
    graph_data = graph.get_graph_data()
    statistics = graph.get_statistics()

    analysis_id = storage.save_analysis(
        repository=None,
        action=None,
        graph_data=graph_data,
        statistics=statistics,
        method="yaml"
    )

    return {
        "id": analysis_id,
        "graph": graph_data,
        "statistics": statistics
    }


@app.post("/api/audit/yaml")
async def audit_yaml(request: AuditYAMLRequest):
    """Audit a raw YAML workflow file."""
    try:
        return await _audit_yaml_body(request)
    except HTTPException:
        raise
    except yaml.YAMLError as e:
        if hasattr(e, "problem_mark") and e.problem_mark:
            line_num = e.problem_mark.line + 1
            raise HTTPException(status_code=400, detail=f"YAML syntax error at line {line_num}")
        raise HTTPException(status_code=400, detail="YAML syntax error")
    except Exception:
        logger.exception("Unexpected error during YAML audit")
        raise HTTPException(status_code=500, detail="Internal server error")


@app.get("/api/health")
async def health():
    """Health check endpoint."""
    return {"status": "ok"}


@app.get("/api/analyses")
async def list_analyses(repository: Optional[str] = None, limit: int = 50):
    """List all saved analyses."""
    return storage.list_analyses(limit=limit, repository=repository)


def _analysis_target(analysis: Dict[str, Any]) -> Optional[str]:
    return analysis.get("repository") or analysis.get("action")


def _load_analysis(analysis_id: str) -> Dict[str, Any]:
    """A stored analysis with the target's current dismissals and verdicts applied.

    Dismissals live apart from analyses, so one made on any run of a target
    shows on every run of it, including ones stored before it was made.
    """
    analysis = storage.get_analysis(analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")
    graph = GraphBuilder.from_graph_data(analysis.get("graph", {}))
    _finalize_graph(graph, _analysis_target(analysis))
    analysis["graph"] = graph.get_graph_data()
    analysis["statistics"] = graph.get_statistics()
    return analysis


@app.get("/api/analyses/{analysis_id}")
async def get_analysis(analysis_id: str):
    """Get a specific analysis by ID."""
    return _load_analysis(analysis_id)


@app.post("/api/analyses/{analysis_id}/dismissals")
async def dismiss_issue(analysis_id: str, request: DismissRequest):
    """Dismiss a finding for this analysis's target; returns the updated analysis."""
    analysis = _load_analysis(analysis_id)
    target = _analysis_target(analysis)
    if not target:
        raise HTTPException(status_code=400, detail="Only repository and action audits can dismiss findings")
    for node in analysis["graph"]["nodes"]:
        issue = next((i for i in node.get("issues", []) if i.get("fingerprint") == request.fingerprint), None)
        if issue:
            dismissals.add(target, request.fingerprint, issue, node["id"], request.reason)
            return _load_analysis(analysis_id)
    raise HTTPException(status_code=404, detail="Finding not found in this analysis")


@app.delete("/api/analyses/{analysis_id}/dismissals/{fingerprint}")
async def restore_issue(analysis_id: str, fingerprint: str):
    """Undo a dismissal; returns the updated analysis."""
    analysis = _load_analysis(analysis_id)
    target = _analysis_target(analysis)
    if not target or not dismissals.remove(target, fingerprint):
        raise HTTPException(status_code=404, detail="Dismissal not found")
    return _load_analysis(analysis_id)


@app.get("/api/dismissals")
async def list_dismissals(target: str):
    """Dismissed findings for a repository or action."""
    return dismissals.list(target)


@app.get("/api/analyses/{analysis_id}/export")
async def export_analysis(analysis_id: str, format: str = "sarif"):
    """Download an analysis as SARIF 2.1.0, CSV, LLM-triage JSON, a verdict database or raw JSON."""
    if format not in exporters.FORMATS:
        raise HTTPException(status_code=400, detail=f"Unknown format; choose from {sorted(exporters.FORMATS)}")
    analysis = _load_analysis(analysis_id)
    media_type, extension = exporters.FORMATS[format]
    target = (_analysis_target(analysis) or "inline").replace("/", "_").replace("@", "_")
    return Response(
        content=exporters.export(analysis, format),
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="actsense-{target}.{extension}"'},
    )


@app.get("/api/analyses/{analysis_id}/report")
async def analysis_report(analysis_id: str, fingerprint: Optional[str] = None, include_dismissed: bool = False):
    """A Markdown report of the analysis, or a submission-ready report of one finding."""
    analysis = _load_analysis(analysis_id)
    try:
        text = reports.analysis_markdown(analysis, fingerprint=fingerprint, include_dismissed=include_dismissed)
    except KeyError:
        raise HTTPException(status_code=404, detail="Finding not found in this analysis")
    return PlainTextResponse(text, media_type="text/markdown")


@app.get("/api/analyses/{analysis_id}/findings/{fingerprint}")
async def finding_detail(analysis_id: str, fingerprint: str):
    """One finding with what its page shows: location, docs description, proof of concept, fix and references."""
    analysis = _load_analysis(analysis_id)
    findings = list(iter_findings(analysis))
    match = next((f for f in findings if f["issue"].get("fingerprint") == fingerprint), None)
    if not match:
        raise HTTPException(status_code=404, detail="Finding not found in this analysis")
    issue = match["issue"]
    snippet = remediation.fix_snippet(str(issue.get("type", "")))
    return {
        "analysis_id": analysis_id,
        "target": _analysis_target(analysis),
        "issue": issue,
        "node": {k: match["node"].get(k) for k in ("id", "label", "type")},
        "file": match.get("file"),
        "github_url": reports._github_url(match, analysis),
        "description": remediation.description(str(issue.get("type", ""))),
        "proof_of_concept": remediation.proof_of_concept(issue),
        "fix": {"language": snippet[0], "text": snippet[1]} if snippet else None,
        "references": remediation.references(str(issue.get("type", ""))),
        "rotation_url": remediation.rotation_url(issue),
        # The workflow file and the lines this finding involves, for the side-by-side fix view.
        "source": (match["node"].get("metadata") or {}).get("content"),
        "involved": involved_lines(issue, (match["node"].get("metadata") or {}).get("content")),
        # The fix written against this file, when actsense knows how; else the docs example in "fix".
        "file_fix": file_fix(issue, (match["node"].get("metadata") or {}).get("content")),
        # Other workflow files in the analysis this finding depends on (callers, triggers, users of an action).
        "chain": related_files(analysis, match["node"], issue),
        "related": [
            {"fingerprint": f["issue"].get("fingerprint"), "node": f["node"].get("label") or f["node"].get("id"),
             "job": f["issue"].get("job"), "line_number": f["issue"].get("line_number"),
             "severity": f["issue"].get("severity"), "cvss": (f["issue"].get("cvss") or {}).get("score")}
            for f in findings
            if f["issue"].get("type") == issue.get("type") and f["issue"].get("fingerprint") != fingerprint
        ],
    }


@app.post("/api/analyses/{analysis_id}/verdicts")
async def set_verdicts(analysis_id: str, request: VerdictRequest):
    """Mark findings true or false positive (or clear their verdict), in bulk; returns the updated analysis."""
    analysis = _load_analysis(analysis_id)
    target = _analysis_target(analysis)
    if not target:
        raise HTTPException(status_code=400, detail="Only repository and action audits can record verdicts")
    if request.verdict is not None and request.verdict not in VERDICTS:
        raise HTTPException(status_code=400, detail=f"verdict must be one of {list(VERDICTS)} or null")
    present = {i.get("fingerprint") for n in analysis["graph"]["nodes"] for i in n.get("issues", [])}
    unknown = [fp for fp in request.fingerprints if fp not in present]
    if unknown or not request.fingerprints:
        raise HTTPException(status_code=404, detail=f"Findings not in this analysis: {unknown}")
    if request.verdict is None:
        verdicts.clear_verdict(target, request.fingerprints)
    else:
        verdicts.set_verdict(target, request.fingerprints, request.verdict, request.note)
    return _load_analysis(analysis_id)


@app.get("/api/verdicts")
async def list_verdicts(target: str):
    """Recorded verdicts and AI validations for a repository or action."""
    return verdicts.list(target)


@app.get("/api/analyses/{analysis_id}/drift")
async def analysis_drift(analysis_id: str, against: Optional[str] = None):
    """What changed between this analysis and ``against`` (default: the one stored with it)."""
    analysis = _load_analysis(analysis_id)
    if against is None:
        return analysis.get("drift") or compare_scans(None, analysis)
    previous = storage.get_analysis(against)
    if not previous:
        raise HTTPException(status_code=404, detail="Analysis to compare against not found")
    if _analysis_target(previous) != _analysis_target(analysis):
        raise HTTPException(status_code=400, detail="Both analyses must be of the same repository or action")
    return compare_scans(previous, analysis)


@app.post("/api/analyses/{analysis_id}/recheck")
async def recheck_analysis(analysis_id: str, request: RecheckRequest):
    """Re-audit the analysis's target at its current HEAD and compare with this analysis.

    Findings gone from the new scan are archived as ``fixed`` (the file is
    still there) or ``deleted`` (the file or component is gone). Returns the
    new analysis.
    """
    analysis = storage.get_analysis(analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")
    if not _analysis_target(analysis):
        raise HTTPException(status_code=400, detail="Inline workflow analyses cannot be rechecked")
    audit_request = AuditRequest(repository=analysis.get("repository"), action=analysis.get("action"),
                                 github_token=request.github_token, use_clone=analysis.get("method") == "clone")
    if analysis.get("method") == "local":
        if not request.local:
            raise HTTPException(status_code=400, detail="Choose the local repository folder again to recheck it")
        picked = LocalRepositoryClient(request.local)
        if f"{picked.owner}/{picked.repo}" != analysis.get("repository"):
            raise HTTPException(status_code=400, detail=(
                f"That folder is {picked.owner}/{picked.repo}, but this analysis is of {analysis.get('repository')}"))
        audit_request.local = request.local
    try:
        return await _run_audit(audit_request, previous_id=analysis_id)
    except HTTPException:
        raise
    except CloneError as e:
        raise HTTPException(status_code=400, detail=e.detail)
    except Exception:
        logger.exception("Unexpected error during recheck")
        raise HTTPException(status_code=500, detail="Internal server error")


async def _workflow_source(finding: Dict[str, Any], client: GitHubClient) -> Optional[str]:
    """The file a finding sits in, for the validator: inline source, or fetched from the repository."""
    node = finding["node"]
    metadata = node.get("metadata") or {}
    if metadata.get("content"):
        return metadata["content"]
    repository, path = finding.get("repository"), finding.get("file")
    if node.get("type") != "workflow" or not repository or not path:
        return None
    owner, repo = repository.split("/", 1)
    try:
        return await client.get_file_content(owner, repo, path)
    except Exception:
        logger.warning("Could not fetch %s from %s for validation", path, repository)
        return None


_NO_ANTHROPIC_CREDENTIALS = (
    "AI review needs Anthropic credentials: set ANTHROPIC_API_KEY on the server "
    "(or pass anthropic_api_key in the request)"
)


@app.post("/api/analyses/{analysis_id}/validate")
async def validate_findings(analysis_id: str, request: ValidateRequest):
    """Ask Claude whether each finding is exploitable; stores and returns its verdicts.

    Each result is ``{verdict: confirmed|false_positive|severity_changed, severity,
    cvss_vector, cvss, reasoning, gates_checked, exploit_steps}`` or ``{error}``.
    """
    if not request.fingerprints or len(request.fingerprints) > validation.MAX_FINDINGS_PER_REQUEST:
        raise HTTPException(status_code=400,
                            detail=f"Send 1 to {validation.MAX_FINDINGS_PER_REQUEST} fingerprints per request")
    analysis = _load_analysis(analysis_id)
    target = _analysis_target(analysis)
    by_fp = {f["issue"].get("fingerprint"): f for f in iter_findings(analysis)}
    unknown = [fp for fp in request.fingerprints if fp not in by_fp]
    if unknown:
        raise HTTPException(status_code=404, detail=f"Findings not in this analysis: {unknown}")

    github = GitHubClient(token=request.github_token)
    claude = None
    results: Dict[str, Any] = {}
    try:
        claude = validation.make_client(request.anthropic_api_key)

        async def run(fp: str) -> None:
            finding = by_fp[fp]
            location = finding.get("file") or finding["node"].get("id")
            try:
                verdict = await validation.validate_finding(finding["issue"], location,
                                                            await _workflow_source(finding, github), claude)
            except validation.ValidationError as exc:
                results[fp] = {"error": str(exc)}
                return
            results[fp] = verdict
            if target:
                verdicts.set_ai_validation(target, fp, verdict)
            else:
                finding["issue"]["ai_validation"] = verdict  # an inline workflow has no target to store it under

        await asyncio.gather(*(run(fp) for fp in dict.fromkeys(request.fingerprints)))
    except (validation.anthropic.AuthenticationError, validation.anthropic.CredentialsError):
        raise HTTPException(status_code=400, detail=_NO_ANTHROPIC_CREDENTIALS)
    except TypeError as exc:
        # The SDK raises this before sending anything when it finds no credentials at all.
        if "authentication" not in str(exc).lower():
            raise
        raise HTTPException(status_code=400, detail=_NO_ANTHROPIC_CREDENTIALS)
    except validation.anthropic.RateLimitError:
        raise HTTPException(status_code=429, detail="Anthropic API rate limit reached; try fewer findings or retry later")
    except validation.anthropic.APIConnectionError:
        raise HTTPException(status_code=502, detail="Could not reach the Anthropic API")
    except validation.anthropic.APIStatusError as exc:
        logger.warning("Anthropic API error during validation: %s", exc)
        raise HTTPException(status_code=502, detail=f"Anthropic API error ({exc.status_code})")
    finally:
        await _close_client(github)
        if claude is not None:
            await claude.close()
    return {"results": results, "analysis": _load_analysis(analysis_id) if target else analysis}


@app.get("/api/org-scans")
async def list_org_scans(org: Optional[str] = None, limit: int = 50):
    """List saved org scans."""
    return storage.list_org_scans(limit=limit, org=org)


@app.get("/api/org-scans/{scan_id}")
async def get_org_scan(scan_id: str):
    """An org scan, with each repository's counts and drift refreshed from its stored analysis.

    Refreshing picks up findings dismissed, and verdicts recorded, after the scan ran.
    """
    scan = storage.get_org_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Org scan not found")
    for result in scan.get("repositories", []):
        if not result.get("analysis_id"):
            continue
        try:
            analysis = _load_analysis(result["analysis_id"])
        except HTTPException:
            result["analysis_id"] = None
            result["error"] = "The stored analysis for this repository was deleted"
            continue
        result["statistics"] = analysis["statistics"]
        result["drift"] = org_scan.drift_counts(analysis.get("drift"))
    scan["statistics"] = {**scan.get("statistics", {}), **org_scan.summarize(scan.get("repositories", []))}
    return scan


@app.get("/api/org-scans/{scan_id}/findings")
async def get_org_scan_findings(scan_id: str):
    """Every finding and workflow file across an org scan's repositories, with links to where each lives.

    Read from the stored per-repository analyses, so current dismissals apply.
    """
    scan = storage.get_org_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Org scan not found")
    findings: List[Dict[str, Any]] = []
    workflows: List[Dict[str, Any]] = []
    for result in scan.get("repositories", []):
        if not result.get("analysis_id"):
            continue
        try:
            analysis = _load_analysis(result["analysis_id"])
        except HTTPException:
            continue
        graph = analysis.get("graph", {})
        repo_findings = org_scan.collect_findings(result["repository"], graph)
        findings.extend(repo_findings)
        workflows.extend(org_scan.collect_workflows(result["repository"], graph, repo_findings))
    return {"org": scan.get("org"), "findings": findings, "workflows": workflows}


@app.get("/api/org-scans/{scan_id}/export")
async def export_org_scan(scan_id: str, format: str = "sarif"):
    """Download every repository's findings of an org scan as one SARIF log (a run per repository) or CSV."""
    if format not in exporters.ORG_FORMATS:
        raise HTTPException(status_code=400, detail=f"Unknown format; choose from {sorted(exporters.ORG_FORMATS)}")
    scan = storage.get_org_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Org scan not found")
    analyses = []
    for result in scan.get("repositories", []):
        if not result.get("analysis_id"):
            continue
        try:
            analyses.append(_load_analysis(result["analysis_id"]))
        except HTTPException:
            continue
    media_type, extension = exporters.ORG_FORMATS[format]
    return Response(
        content=exporters.export_org(analyses, format),
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="actsense-org-{scan.get("org") or "scan"}.{extension}"'},
    )


@app.delete("/api/org-scans/{scan_id}")
async def delete_org_scan(scan_id: str):
    """Delete an org scan summary (per-repository analyses are kept)."""
    if storage.delete_org_scan(scan_id):
        return {"status": "deleted"}
    raise HTTPException(status_code=404, detail="Org scan not found")


@app.delete("/api/analyses/{analysis_id}")
async def delete_analysis(analysis_id: str):
    """Delete an analysis by ID."""
    if storage.delete_analysis(analysis_id):
        return {"status": "deleted"}
    raise HTTPException(status_code=404, detail="Analysis not found")


# Serve frontend for all non-API routes (must be last)
if os.path.exists(FRONTEND_BUILD_PATH):
    @app.get("/{full_path:path}")
    async def serve_frontend(full_path: str):
        """Serve frontend for all non-API routes."""
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="Not found")
        
        # Normalize and check the path is within FRONTEND_BUILD_PATH
        abs_frontend_root = os.path.abspath(FRONTEND_BUILD_PATH)
        file_path = os.path.normpath(os.path.join(FRONTEND_BUILD_PATH, full_path))
        abs_file_path = os.path.abspath(file_path)
        if abs_file_path.startswith(abs_frontend_root) and os.path.exists(abs_file_path) and os.path.isfile(abs_file_path):
            return FileResponse(abs_file_path)
        # Serve index.html for SPA routing
        return FileResponse(os.path.join(FRONTEND_BUILD_PATH, "index.html"))


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
