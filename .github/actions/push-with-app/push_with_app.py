#!/usr/bin/env -S uv run --quiet --script
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///

"""Publish working-tree changes as a GitHub-signed commit through the Git Database API."""

import base64
import json
import os
from pathlib import Path
import subprocess
import sys
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen


def git(directory: Path, *arguments: str) -> bytes:
    """Run Git without a shell, preserving binary output and propagating failures."""
    return subprocess.run(
        ["git", *arguments], cwd=directory, check=True, capture_output=True
    ).stdout


class GitHubAPIError(RuntimeError):
    """Sanitized API failure retaining its HTTP status code."""

    def __init__(self, message: str, status_code: int):
        super().__init__(message)
        self.status_code = status_code


class GitHubAPI:
    """Minimal authenticated GitHub REST client."""

    def __init__(self, token: str, api_url: str):
        if not token:
            raise ValueError("A GitHub App installation token is required")
        if not api_url.startswith("https://"):
            raise ValueError("The GitHub API URL must use HTTPS")
        self.token = token
        self.api_url = api_url.rstrip("/")

    def request(self, method: str, resource: str, payload: dict | None = None) -> dict:
        """Send a JSON API request without exposing authentication in error messages."""
        request = Request(
            f"{self.api_url}{resource}",
            data=json.dumps(payload).encode() if payload is not None else None,
            method=method,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/vnd.github+json",
                "Content-Type": "application/json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        try:
            with urlopen(request, timeout=60) as response:
                return json.load(response)
        except HTTPError as error:
            try:
                details = error.read().decode("utf-8", errors="replace")
            except OSError:
                details = ""
            details = " ".join(details.replace(self.token, "[REDACTED]").split())
            if len(details) > 2048:
                details = details[:2048] + "... [truncated]"
            details = details or "check token permissions, branch rules, and concurrent branch updates"
            raise GitHubAPIError(
                f"GitHub API {method} {resource} failed with HTTP {error.code}; {details}",
                error.code,
            ) from None


def push_changes(
    api: GitHubAPI, repository: str, directory: Path, branch: str, message: str,
    create_branch: bool = False,
) -> tuple[bool, str]:
    """Publish a verified commit without force, optionally creating a missing branch."""
    if len(repository.split("/")) != 2 or not all(repository.split("/")):
        raise ValueError("Repository must be in owner/repo format")
    if not branch or not message.strip():
        raise ValueError("Branch and commit message are required")
    directory = directory.resolve()
    root = Path(os.fsdecode(git(directory, "rev-parse", "--show-toplevel").removesuffix(b"\n")))
    if directory != root.resolve():
        raise ValueError("Working directory must be the root of the target checkout")
    git(directory, "check-ref-format", f"refs/heads/{branch}")
    parent = git(directory, "rev-parse", "HEAD").decode().strip()
    git(directory, "add", "--all")
    changes = git(
        directory, "diff", "--cached", "--raw", "--no-abbrev", "--no-renames", "-z", "HEAD", "--"
    )
    if not changes:
        return False, parent

    endpoint = f"/repos/{quote(repository, safe='/')}/git"
    branch_path = quote(branch, safe="/")
    try:
        remote = api.request("GET", f"{endpoint}/ref/heads/{branch_path}")
    except GitHubAPIError as error:
        if not create_branch or error.status_code != 404:
            raise
        remote = None
    if remote is not None and remote["object"]["sha"] != parent:
        raise RuntimeError("Local HEAD does not match the target branch; refresh the checkout and retry")

    entries = []
    records = changes.rstrip(b"\0").split(b"\0")
    for offset in range(0, len(records), 2):
        previous_mode, mode, _previous_sha, blob_sha, status = records[offset].decode().split()
        entry = {"path": records[offset + 1].decode(), "mode": mode}
        if status == "D":
            entry.update(mode=previous_mode.lstrip(":"), sha=None)
        elif mode == "160000":
            entry["sha"] = blob_sha
        else:
            content = git(directory, "cat-file", "blob", blob_sha)
            blob = api.request("POST", f"{endpoint}/blobs", {
                "content": base64.b64encode(content).decode(), "encoding": "base64"
            })
            entry["sha"] = blob["sha"]
        entry["type"] = "commit" if entry["mode"] == "160000" else "blob"
        entries.append(entry)

    tree = api.request("POST", f"{endpoint}/trees", {
        "base_tree": git(directory, "rev-parse", "HEAD^{tree}").decode().strip(),
        "tree": entries,
    })
    if tree["sha"] != git(directory, "write-tree").decode().strip():
        raise RuntimeError("GitHub tree does not match the staged changes; refusing to create a commit")
    commit = api.request("POST", f"{endpoint}/commits", {
        "message": message, "tree": tree["sha"], "parents": [parent]
    })
    if commit.get("verification", {}).get("verified") is not True:
        raise RuntimeError("GitHub did not verify the commit signature; target branch was not updated")
    if remote is None:
        api.request("POST", f"{endpoint}/refs", {
            "ref": f"refs/heads/{branch}", "sha": commit["sha"]
        })
    else:
        api.request("PATCH", f"{endpoint}/refs/heads/{branch_path}", {
            "sha": commit["sha"], "force": False
        })
    return True, commit["sha"]


def main() -> int:
    """Run the action using inputs passed through environment variables."""
    try:
        api = GitHubAPI(os.environ["GITHUB_TOKEN"], os.environ.get("GITHUB_API_URL", "https://api.github.com"))
        pushed, commit_sha = push_changes(
            api, os.environ["TARGET_REPOSITORY"], Path(os.environ["WORKING_DIRECTORY"]),
            os.environ["TARGET_BRANCH"], os.environ["COMMIT_MESSAGE"],
            create_branch=os.environ.get("CREATE_BRANCH", "false").lower() == "true",
        )
        if output := os.environ.get("GITHUB_OUTPUT"):
            with open(output, "a") as output_file:
                output_file.write(f"changes_pushed={str(pushed).lower()}\ncommit_sha={commit_sha}\n")
        print(f"Published verified commit {commit_sha}" if pushed else "No changes to push")
        return 0
    except (KeyError, OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
