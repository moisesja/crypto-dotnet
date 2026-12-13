"""Require the release checkout to have passed the main-branch build workflow."""
import json
import os
import subprocess
import sys


def main():
    commit = subprocess.check_output(
        ["git", "rev-parse", "--verify", "HEAD^{commit}"], text=True
    ).strip()
    ancestry = subprocess.run(
        ["git", "merge-base", "--is-ancestor", commit, "refs/remotes/origin/main"],
        check=False,
    )
    if ancestry.returncode == 1:
        sys.exit(f"Release commit {commit} is not on origin/main")
    if ancestry.returncode != 0:
        sys.exit("Could not verify release commit ancestry against refs/remotes/origin/main")

    repository = os.environ["GITHUB_REPOSITORY"]
    response = subprocess.check_output(
        [
            "gh", "api", "--method", "GET",
            f"repos/{repository}/actions/workflows/build.yml/runs",
            "-f", "branch=main",
            "-f", "event=push",
            "-f", f"head_sha={commit}",
            "-f", "status=success",
        ],
        text=True,
    )
    for run in json.loads(response)["workflow_runs"]:
        if (
            run["head_sha"] == commit
            and run["head_branch"] == "main"
            and run["event"] == "push"
            and run["status"] == "completed"
            and run["conclusion"] == "success"
        ):
            print(f"Release commit {commit} passed main build CI (run {run['id']}).")
            return
    sys.exit(f"Release commit {commit} has no successful build.yml push run on main")


if __name__ == "__main__":
    main()
