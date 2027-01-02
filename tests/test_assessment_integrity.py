"""Production invariants across scanner coverage, scores and provenance."""

import pytest

from oss_assess.coverage import rule_matrix, rules
from oss_assess.scanners.provenance import matches_distribution
from oss_assess.security import validate_github_url


def test_rule_inventory():
    matrix, version = rule_matrix()
    counts, actual = rules()
    assert actual == version and len(matrix) == 9
    assert counts["python"] == sum("python" in langs for langs in matrix.values())
    assert all(matrix.values())


@pytest.mark.parametrize(
    "asset",
    [
        "app-darwin-x64.zip",
        "app-linux-arm64.zip",
        "app-linux-x64.tar.gz",
        "app-linux-windows-amd64.zip",
        "app-linuxish-x64.zip",
    ],
)
def test_distribution_requires_exact_tokens(asset):
    repo = validate_github_url("https://github.com/org/pkg").model_copy(
        update=dict(target_platform="linux", target_arch="amd64", target_format="zip")
    )
    assert not matches_distribution(asset, repo)
    assert matches_distribution("app-linux-x86_64.zip", repo)
