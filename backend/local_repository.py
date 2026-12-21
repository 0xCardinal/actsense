"""Audit a repository from files the browser read out of a folder on the user's machine.

The server never opens a path: the client sends the few files an audit reads
(workflows, the local actions they use, those actions' Dockerfiles and entry
points) and ``LocalRepositoryClient`` serves them where ``GitHubClient`` would
have fetched them. Everything outside that repository still comes from GitHub.
"""
import posixpath
import re
from typing import Any, Dict, Optional

from fastapi import HTTPException
from pydantic import BaseModel, Field

from github_client import GitHubClient

# Owner shown for a folder that has no GitHub remote.
LOCAL_OWNER = "local"
MAX_FILES = 2000
MAX_TOTAL_CHARS = 30_000_000

_SLUG = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}")
_WORKFLOW = re.compile(r"\.github/workflows/[^/]+\.ya?ml")


class LocalRepository(BaseModel):
    """A repository read from disk by the client."""

    name: str = Field(description="Folder name; names the target when there is no GitHub remote.")
    repository: Optional[str] = Field(default=None, description="`owner/repo` of the folder's GitHub remote, if any.")
    default_branch: Optional[str] = Field(default=None, description="Default branch, used when GitHub cannot be asked.")
    files: Dict[str, str] = Field(description="File contents by path relative to the repository root.")


def _normalize(path: str) -> str:
    return posixpath.normpath(path.replace("\\", "/")).lstrip("/")


class LocalRepositoryClient(GitHubClient):
    """A GitHubClient that answers for one repository from memory."""

    def __init__(self, local: LocalRepository, token: Optional[str] = None):
        super().__init__(token=token)
        if len(local.files) > MAX_FILES or sum(map(len, local.files.values())) > MAX_TOTAL_CHARS:
            raise HTTPException(status_code=413, detail="The local repository has too many workflow files to audit")
        self.files = {_normalize(path): content for path, content in local.files.items()}
        if not any(_WORKFLOW.fullmatch(path) for path in self.files):
            raise HTTPException(status_code=400, detail=f"No workflows found in {local.name}/.github/workflows")

        self.on_github = bool(local.repository)
        if local.repository:
            if not _SLUG.fullmatch(local.repository):
                raise HTTPException(status_code=400, detail="Invalid repository format. Use 'owner/repo'")
            self.owner, self.repo = local.repository.split("/")
        else:
            self.owner = LOCAL_OWNER
            self.repo = re.sub(r"[^A-Za-z0-9_.-]+", "-", local.name).strip("-.")[:100] or "repository"
        # The ref that stands for the working tree. References to any other ref
        # of this repository (owner/repo/action@v1) mean the published version.
        self.ref = local.default_branch or "main"

    def _is_this(self, owner: str, repo: str) -> bool:
        return (owner.lower(), repo.lower()) == (self.owner.lower(), self.repo.lower())

    async def get_repository_info(self, owner: str, repo: str) -> Optional[Dict[str, Any]]:
        if not self._is_this(owner, repo):
            return await super().get_repository_info(owner, repo)
        info = None
        if self.on_github:
            try:
                info = await super().get_repository_info(owner, repo)
            except HTTPException:
                pass  # offline or rate limited: the files are all here anyway
        info = dict(info or {"private": True})
        self.ref = info["default_branch"] = info.get("default_branch") or self.ref
        return info

    async def get_file_content(self, owner: str, repo: str, path: str, ref: Optional[str] = None) -> str:
        if not self._is_this(owner, repo) or (self.on_github and ref not in (None, self.ref)):
            return await super().get_file_content(owner, repo, path, ref=ref)
        content = self.files.get(_normalize(path))
        if content is None:
            raise HTTPException(status_code=404, detail=f"{path} is not in the local repository")
        return content

    async def get_workflows(self, owner: str, repo: str) -> list:
        if not self._is_this(owner, repo):
            return await super().get_workflows(owner, repo)
        return [{"name": posixpath.basename(path), "path": path}
                for path in sorted(self.files) if _WORKFLOW.fullmatch(path)]
