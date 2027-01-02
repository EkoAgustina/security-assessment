"""Paired, offline static verification on new directories, never Git refs."""

import hashlib
import json
import re
import tempfile
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from oss_assess.coverage import freshness
from oss_assess.scanners.integrity import incomplete
from oss_assess.scanners.osv_scanner import parse_osv_json
from oss_assess.scanners.syft import parse_syft_cyclonedx_json
from oss_assess.scanners.zizmor import parse_zizmor_json
from oss_assess.security import sanitize_env
from oss_assess.subprocess_runner import SafeSubprocessRunner, resolve_binary

from .findings import counts, sensitive, skipped
from .planner import pins, plan, source, trust
from .service import candidate
from .workspace import Unsafe, digest, identity, publish, read_tree, remove, require

UNAVAILABLE = "VALIDATION_UNAVAILABLE"
FAIL = "SCANNER_FAILED"
VERSIONS = {"syft": "1.58.0", "zizmor": "1.34.0", "osv-scanner": "2.8.1"}


def stamp(files):
    return digest(json.dumps(identity(files), sort_keys=True).encode())


def file_hash(path):
    require(
        path.is_file() and not path.is_symlink() and not path.stat().st_mode & 0o022, UNAVAILABLE
    )
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def toolchain(names, settings):
    result = {}
    for name in sorted(names):
        path = resolve_binary(name)
        require(path and Path(path).is_absolute(), UNAVAILABLE)
        result[name] = file_hash(Path(path))
    if "osv-scanner" in names:
        db = settings.osv_db_dir
        require(db.is_dir() and not db.is_symlink(), UNAVAILABLE)
        require(freshness(db, datetime.now(UTC), 7, "PyPI")["state"] == "RECENT", UNAVAILABLE)
        hashes = {}
        for path in db.rglob("*"):
            require(not path.is_symlink(), UNAVAILABLE)
            if not path.is_dir():
                hashes[str(path.relative_to(db))] = file_hash(path)
        require(hashes, UNAVAILABLE)
        result["database"] = digest(json.dumps(hashes, sort_keys=True).encode())
    return result


def normalized(name, stdout, root, files):
    payload = json.loads(stdout)
    require(
        (not incomplete(name, payload))
        if name == "zizmor"
        else (isinstance(payload, dict) and not payload.get("errors")),
        FAIL,
    )
    if name == "zizmor":
        require(
            all(
                x.get("locations") and x.get("determinations", {}).get("severity") for x in payload
            ),
            FAIL,
        )
        found = parse_zizmor_json(stdout, repo_dir=root, workflows_dir=root / ".github/workflows")
    else:
        # Require affirmative inventory, even when the new version has zero advisories.
        seen = {}
        for result in payload["results"]:
            for item in result["packages"]:
                pkg = item["package"]
                require(
                    pkg["ecosystem"] == "PyPI"
                    and all(v.get("id") for v in item.get("vulnerabilities", [])),
                    FAIL,
                )
                seen[re.sub("[-_.]+", "-", pkg["name"]).lower()] = pkg["version"]
        expected = {
            k: match[2] for k, (_, match) in pins(source(files["requirements.txt"])[0]).items()
        }
        require(expected and seen == expected, "COVERAGE_LOSS")
        found = parse_osv_json(stdout, repo_dir=root, scoped=True)
    rows = [f.model_dump(mode="json") for f in found]
    require(all(f["file_path"] in files for f in rows), "COVERAGE_LOSS")
    if name == "osv-scanner":
        require(all(f["file_path"] == "requirements.txt" for f in rows), "COVERAGE_LOSS")
    return rows


def scan(name, root, files, settings, runner, home):
    binary = resolve_binary(name)
    require(binary and Path(binary).is_absolute(), UNAVAILABLE)
    env = sanitize_env(cache_dir=home, base_env={}, osv_db_dir=settings.osv_db_dir)
    require(runner.get_version(binary, env=env, timeout=5) == VERSIONS[name], UNAVAILABLE)
    if name == "zizmor":
        paths = sorted(
            str(root / p) for p in files if re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", p)
        )
        require(0 < len(paths) <= 100, "COVERAGE_LOSS")
        args = [
            binary,
            "--offline",
            "--no-exit-codes",
            "--no-config",
            "--no-progress",
            "--strict-collection",
            "--no-ignores",
            "--quiet",
            "--format",
            "json",
            "--",
            *paths,
        ]
    else:
        require(not any(p.lower().endswith("osv-scanner.toml") for p in files), UNAVAILABLE)
        args = [
            binary,
            "scan",
            "source",
            "--offline",
            "--no-resolve",
            "--all-packages",
            "--format=json",
            "--verbosity=error",
            "--lockfile",
            str(root / "requirements.txt"),
        ]
    result = runner.run(args, cwd=home, env=env, timeout=min(45, settings.scanner_timeout_seconds))
    require(
        not (result.timed_out or result.truncated or result.error_message or result.stderr.strip())
        and result.returncode in ((0,) if name == "zizmor" else (0, 1)),
        FAIL,
    )
    rows = normalized(name, result.stdout, root, files)
    require(not result.returncode or rows, FAIL)
    return rows


def logical(f):
    m = f["metadata"]
    if f["scanner"] == "zizmor":
        # Never match a moved finding by line or fingerprint alone.
        return (
            "zizmor",
            m["ident"],
            f["file_path"],
            m.get("feature", "") if m["ident"] == "unpinned-uses" else "",
        )
    return ("osv-scanner", m["vuln_id"], f["file_path"], m["ecosystem"], m["package_name"].lower())


def compare(report, approved, before, after):
    raw = [report["findings"][n] for p in approved for n in p["occurrences"]]
    base = Counter((logical(f), f["severity"]) for f in before)
    new = Counter((logical(f), f["severity"]) for f in after)
    require(not new - base, "NEW_OR_CHANGED_FINDING")
    require(
        all(
            base[key] >= qty
            for key, qty in Counter((logical(f), f["severity"]) for f in raw).items()
        ),
        "AMBIGUOUS_MULTIPLICITY",
    )
    targets = {logical(f) for f in raw}
    for f in raw:
        key = logical(f)
        require(base[key, f["severity"]] > 0, "BASELINE_MISMATCH")
        require(not any(logical(other) == key for other in after), "PERSISTING")
        if f["scanner"] == "osv-scanner":
            ids = {f["metadata"]["vuln_id"], *f["metadata"].get("aliases", [])}
            require(
                not any(
                    other["scanner"] == "osv-scanner"
                    and ids.intersection(
                        {other["metadata"]["vuln_id"], *other["metadata"].get("aliases", [])}
                    )
                    for other in after
                ),
                "PERSISTING",
            )
    require(all(k in targets for k, _ in (base - new)), "UNEXPECTED_DISAPPEARANCE")
    return dict(RESOLVED=sum((base - new).values()), PERSISTING=sum(new.values()), NEW=0)


def sbom(root, files, runner, home):
    binary = resolve_binary("syft")
    env = sanitize_env(cache_dir=home, base_env={}, extra={"SYFT_CHECK_FOR_APP_UPDATE": "false"})
    require(
        binary and runner.get_version(binary, env=env, timeout=5) == VERSIONS["syft"], UNAVAILABLE
    )
    result = runner.run(
        [
            binary,
            "scan",
            "-o",
            "cyclonedx-json",
            "--exclude",
            "**/.git/**",
            "--quiet",
            "--",
            "dir:" + str(root),
        ],
        env=env,
        cwd=home,
        timeout=45,
    )
    require(
        result.returncode == 0
        and not result.truncated
        and not result.timed_out
        and not result.stderr.strip(),
        FAIL,
    )
    parse_syft_cyclonedx_json(result.stdout)
    components = json.loads(result.stdout)["components"]
    deps = Counter((c["name"].lower(), c.get("version", "")) for c in components)
    if "requirements.txt" in files:
        for package, (_, match) in pins(source(files["requirements.txt"])[0]).items():
            require(deps[package, match[2]], "STALE_SBOM")
    return deps


def verify(vault, item, report):
    original, edited, diff = candidate(vault, item, report)
    approved = [p for p in item["payload"]["patches"] if p["review"] == "APPROVED"]
    names = {report["findings"][n]["scanner"] for p in approved for n in p["occurrences"]}
    gaps = []
    for run in report["scanner_runs"]:
        name = run["scanner_name"]
        if run["status"] == "NOT_SELECTED":
            continue
        if name == "osv-scanner":
            require(
                "requirements.txt" in original
                and all(
                    not p.endswith(
                        (
                            ".lock",
                            "package.json",
                            "go.mod",
                            "pom.xml",
                            "Cargo.toml",
                            "Gemfile",
                            "pyproject.toml",
                        )
                    )
                    for p in original
                ),
                "COVERAGE_LOSS",
            )
        if name in VERSIONS:
            names.add(name)
            require(
                run["status"] in {"PASS", "FINDINGS"}
                and not run.get("truncated_output")
                and not run.get("details", {}).get("partial"),
                UNAVAILABLE,
            )
        else:
            gaps.append(name)
            # Never silently drop a successful source scan including SBOM analysis.
            if (
                name not in {"gitleaks", "malcontent-diff"}
                and run["phase"] == "SCAN"
                and run["status"] in {"PASS", "FINDINGS"}
            ):
                raise Unsafe("COVERAGE_LOSS")
    require(names <= VERSIONS.keys(), UNAVAILABLE)
    require(
        all(
            any(
                r["scanner_name"] == n and r["status"] in {"PASS", "FINDINGS"}
                for r in report["scanner_runs"]
            )
            for n in names
        ),
        UNAVAILABLE,
    )
    require(
        set(original) == set(edited)
        and {p["path"] for p in approved} == {n for n in edited if edited[n] != original[n]},
        "STALE",
    )
    policy, _ = trust(vault.settings)
    remaining = plan(report, edited, policy)[0]["patches"]
    require(
        not {p["path"] for p in approved}.intersection(p["path"] for p in remaining),
        "NOT_IDEMPOTENT",
    )
    tools = toolchain(names, vault.settings)
    runner = SafeSubprocessRunner(max_output_bytes=vault.settings.max_output_bytes)
    scans = []
    inventories = []
    with tempfile.TemporaryDirectory(dir=vault.folder(item["id"]), prefix="working-") as temp:
        for label, files in (("baseline", original), ("candidate", edited)):
            root = Path(temp) / label
            publish(root, files, vault.limit)
            results = []
            for name in sorted(names):
                require(
                    vault.load(item["id"], item["owner"])["version"] == item["version"], "CANCELLED"
                )
                with tempfile.TemporaryDirectory(dir=temp) as home:
                    if name == "syft":
                        inventories.append(sbom(root, files, runner, Path(home)))
                    else:
                        results.extend(scan(name, root, files, vault.settings, runner, Path(home)))
            require(read_tree(root, vault.limit) == files, "STALE")
            scans.append(results)
    require(toolchain(names, vault.settings) == tools, "STALE")
    require(candidate(vault, item, report) == (original, edited, diff), "STALE")
    if inventories:
        old, new = inventories
        if original.get("requirements.txt") != edited.get("requirements.txt"):
            for files, inventory in ((original, old), (edited, new)):
                for name, (_, match) in pins(source(files["requirements.txt"])[0]).items():
                    inventory[name, match[2]] -= 1
        require(old == new, "SBOM_DRIFT")
    delta = compare(report, approved, *scans)
    return dict(
        **delta,
        sbom="Regenerated on both trees" if inventories else "Not selected",
        scope="Paired static checks only. No history, release or adoption verdict.",
        scanners=[f"{n} {VERSIONS[n]}" for n in sorted(names)],
        gaps=gaps,
        candidate=stamp(edited),
        patch=digest(diff.encode()),
        tools=digest(json.dumps(tools).encode()),
        original=stamp(original),
        syntax="Passed",
        INDETERMINATE=len(gaps),
    )


def mark(item, status, reason=""):
    data = item["payload"]
    approved = {p["id"] for p in data["patches"] if p["review"] == "APPROVED"}
    for row in data["rows"]:
        if row.get("patch") in approved:
            for k in ("error", "skip_reason_code", "reason", "next_action"):
                row.pop(k, None)
            if status == "SKIPPED":
                skipped(row, reason, "AUTO_FIXABLE")
            else:
                row["status"] = status
                if reason:
                    row["error"] = reason
    data["counts"] = counts(data["rows"])


def run_validation(vault, item, report):
    try:
        item["payload"]["validation"] = verify(vault, item, report)
        mark(item, "VERIFIED")
        state = "VALIDATED"
    except Exception as exc:
        code = str(exc) if isinstance(exc, Unsafe) else FAIL
        item["payload"]["validation"] = {"blocked": code, "comparison": "INDETERMINATE"}
        mark(item, "SKIPPED" if code in {UNAVAILABLE, "CANCELLED"} else "FAILED", code)
        state = "FAILED"
    try:
        vault.save(item, state, "validation " + state)
    except Unsafe:
        # A cancellation advanced the revision while this worker was scanning.
        return


def export(vault, item, report, action):
    data = item["payload"]
    require(item["state"] == "VALIDATED" and data["counts"].get("VERIFIED"), "NOT_VALIDATED")
    checks = data["validation"]
    files, edited, diff = candidate(vault, item, report)
    tools = toolchain({s.split()[0] for s in checks["scanners"]}, vault.settings)
    require(
        stamp(files) == checks["original"]
        and stamp(edited) == checks["candidate"]
        and digest(diff.encode()) == checks["patch"]
        and digest(json.dumps(tools).encode()) == checks["tools"],
        "STALE",
    )
    if action == "copy":
        require(
            not any(r["scanner"] == "gitleaks" for r in report["findings"]), "SENSITIVE_CONTENT"
        )
        for name, raw in edited.items():
            require(not name.endswith((".key", ".pem", ".p12", ".pfx")), "SENSITIVE_CONTENT")
            require(
                not sensitive(name)
                and not name.split("/")[-1].startswith((".env", ".netrc", ".npmrc", ".pypirc"))
                and b"\x00" not in raw
                and not sensitive(raw.decode()),
                "SENSITIVE_CONTENT",
            )
        content = edited
        status = "COPY_CREATED"
    else:
        content = {"reviewed.patch": diff.encode()}
        status = "PATCH_EXPORTED"
    folder = vault.folder(item["id"]) / f"{action}-{item['version']}"
    require(
        sum(1 for p in folder.parent.iterdir() if p.name.startswith(("copy-", "export-"))) < 4,
        "LIMIT_EXCEEDED",
    )
    vault.save(item, "PUBLISHING", "confirmed " + action)
    created = False
    try:
        publish(folder, content, vault.limit)
        created = True
        data.update(
            publication=status, destination=str(folder.relative_to(vault.settings.data_dir))
        )
        vault.save(item, "VALIDATED", status)
    except Exception:
        if created:
            remove(folder)
        data.update(publication="NOT_EXPORTED")
        vault.save(item, "FAILED", "output failed")
        raise
