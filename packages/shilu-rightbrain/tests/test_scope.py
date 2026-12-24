"""Synthetic remotes only. Git never contacts a server."""

import subprocess

import pytest

from shilu_rightbrain.config import RightBrainConfig
from shilu_rightbrain.scope import (
    ScopeFirewallError,
    allowed_card_scopes,
    is_public_oss_remote,
    normalize_remote,
    resolve_scope,
)

PRIVATE = "github.com/team/private"
PUBLIC = "github.com/team/public"
POLICY = RightBrainConfig(private_remotes=(PRIVATE,), public_oss_remotes=("github.com/*/*",))


def git(path, *args):
    subprocess.run(["git", "-C", path, *args], check=True, capture_output=True)


@pytest.mark.parametrize("remote", [
    "HTTPS://user:placeholder@GitHub.COM:443/Team/Public.GIT/?q=ignored#fragment",
    "ssh://deploy@ssh.github.com:443/team/public.git",
    "git@github.com:team/public.git",
    "git@github.com:/team/public.git",
    "git://GITHUB.COM./team/public",
    "https://user@github.com/team/public.git",
])
def test_public_upstream_without_origin_and_no_userinfo(tmp_path, remote):
    assert normalize_remote(remote) == PUBLIC
    assert is_public_oss_remote(remote, POLICY)
    git(tmp_path, "init", "-q")
    git(tmp_path, "remote", "add", "upstream", remote)
    result = resolve_scope(tmp_path, POLICY)
    assert result["is_public_oss"] is True
    assert result["remote"] == PUBLIC and result["scope"] == "eng:" + PUBLIC
    with pytest.raises(ScopeFirewallError):
        allowed_card_scopes(["work:test", "person:bob"], result["is_public_oss"], POLICY)


@pytest.mark.parametrize("source", ["upstream", "push"])
def test_any_public_fetch_or_push_blocks_private_origin(tmp_path, source):
    git(tmp_path, "init", "-q")
    git(tmp_path, "remote", "add", "origin", "git@github.com:team/private.git")
    result = resolve_scope(tmp_path, POLICY)
    assert result["remote"] == PRIVATE and not result["is_public_oss"]
    if source == "push":
        git(tmp_path, "remote", "set-url", "--push", "origin", "https://" + PUBLIC)
    else:
        git(tmp_path, "remote", "add", "upstream", "https://" + PUBLIC)
    mixed = resolve_scope(tmp_path, POLICY)
    assert mixed["is_public_oss"] and not mixed["remote"]


@pytest.mark.parametrize("remote", [
    "https://user:placeholder@github.com:invalid/team/private",
    "ssh://user@[invalid/team/private",
    "file:///local/team/private",
    "github.com/team/private",
    "/local/team/private",
])
def test_invalid_or_local_remote_cannot_attest_a_private_workspace(tmp_path, remote):
    git(tmp_path, "init", "-q")
    git(tmp_path, "remote", "add", "origin", remote)
    result = resolve_scope(tmp_path, POLICY)
    assert not result["remote"] and result["scope"] == "eng:" + result["repo_root_id"]
