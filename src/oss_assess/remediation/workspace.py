"""Private snapshots. Only server-generated keys can address a workspace."""

import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import tempfile
import time
import unicodedata
from contextlib import contextmanager
from pathlib import Path


class Unsafe(ValueError):
    pass


def digest(data):
    return hashlib.sha256(data).hexdigest()


def identity(files):
    return {name: digest(data) for name, data in sorted(files.items())}


def require(ok, code="UNSAFE_PATH"):
    if not ok:
        raise Unsafe(code)


def safe_name(name):
    require(isinstance(name, str) and 0 < len(name) <= 240 and "\\" not in name and ":" not in name)
    require(not any(unicodedata.category(c).startswith("C") for c in name))
    require(len(name.split("/")) <= 24)
    for part in name.split("/"):
        require(part not in ("", ".", "..") and not part.endswith((" ", ".")))
        require(
            part.lower() != ".git"
            and not re.fullmatch(r"(?i)(con|prn|aux|nul|com\d|lpt\d)(\..*)?", part)
        )
    return name


def read_tree(root, limit, *, checkout=False):
    """Refuse non-regular inputs. Never dereference links in the checkout."""
    require(os.name == "posix" and hasattr(os, "O_NOFOLLOW"))
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    files = {}
    seen = set()
    start = time.monotonic()
    size = 0

    def walk(fd, prefix):
        nonlocal size
        with os.scandir(fd) as entries:
            for ent in entries:
                if checkout and not prefix and ent.name == ".git":
                    require(ent.is_dir(follow_symlinks=False))
                    continue
                name = safe_name(prefix + ent.name)
                key = unicodedata.normalize("NFC", name).casefold()
                require(key not in seen)
                seen.add(key)
                require(len(seen) <= 5000 and time.monotonic() - start < 15, "LIMIT_EXCEEDED")
                before = os.stat(ent.name, dir_fd=fd, follow_symlinks=False)
                directory = stat.S_ISDIR(before.st_mode)
                require(directory or (stat.S_ISREG(before.st_mode) and before.st_nlink == 1))
                child = os.open(ent.name, flags | (os.O_DIRECTORY if directory else 0), dir_fd=fd)
                try:
                    require(os.fstat(child) == before)
                    if directory:
                        walk(child, name + "/")
                    else:
                        size += before.st_size
                        require(
                            size <= limit and before.st_size <= 2 * 1024 * 1024, "LIMIT_EXCEEDED"
                        )
                        with os.fdopen(child, "rb", closefd=False) as stream:
                            data = stream.read(before.st_size + 1)
                        require(len(data) == before.st_size, "STALE")
                        files[name] = data
                    require(os.stat(ent.name, dir_fd=fd, follow_symlinks=False) == before, "STALE")
                finally:
                    os.close(child)

    fd = os.open(root, flags | os.O_DIRECTORY)
    try:
        walk(fd, "")
    finally:
        os.close(fd)
    return files


def publish(folder, files, limit):
    """Publish only complete trees. No in-place edits or writes through existing paths."""
    require(not os.path.lexists(folder))
    with tempfile.TemporaryDirectory(dir=folder.parent, prefix=".stage-") as tmp:
        stage = Path(tmp)
        out = stage / "tree"
        out.mkdir(0o700)
        for name, data in files.items():
            path = out / safe_name(name)
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                os.fchmod(stream.fileno(), 0o400)
                stream.write(data)
        require(read_tree(out, limit) == files, "STALE")
        require(not os.path.lexists(folder))
        out.rename(folder)


def permitted_input(snapshot, name):
    """Do not let a checkout configure tools in retained-snapshot mode."""
    if not snapshot:
        return False
    markers = {
        "osv-scanner": ("osv-scanner.toml",),
        "gitleaks": (".gitleaks",),
        "trivy": ("trivy.yaml", "trivy.yml", ".trivy", "trivy-secret"),
        "syft": (".syft",),
        "grype": (".grype", ".syft"),
        "actionlint": ("actionlint.", ".actionlint"),
        "opengrep": (".semgrep", ".opengrep"),
    }
    prefixes = markers.get(name, ())
    return not any(
        part.lower().startswith(prefixes)
        for filename in snapshot["manifest"]["files"]
        for part in filename.split("/")
    )


def private(path):
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077)
    return path


def remove(folder):
    require(shutil.rmtree.avoids_symlink_attacks and not folder.is_symlink())
    if folder.exists():
        shutil.rmtree(folder)


class Vault:
    def __init__(self, settings):
        require(
            settings.remediation and os.name == "posix" and shutil.rmtree.avoids_symlink_attacks
        )
        data = settings.data_dir
        require(data.resolve() == data and not data.stat().st_mode & 0o022)
        require(not any((p / ".git").exists() for p in [data, *data.parents]))
        self.root = private(private(data / "remediation") / settings.db_path.stem)
        self.settings = settings
        self.limit = settings.snapshot_bytes
        with self.transaction() as db:
            require(db.execute("PRAGMA user_version").fetchone()[0] in (0, 1), "UNSUPPORTED_SCHEMA")
            db.execute("""CREATE TABLE IF NOT EXISTS jobs(
                id TEXT PRIMARY KEY,owner TEXT,created INTEGER,version INTEGER,state TEXT,
                manifest TEXT,payload TEXT)""")
            db.execute("""CREATE TABLE IF NOT EXISTS links(
                job TEXT REFERENCES jobs ON DELETE CASCADE, occurrence INTEGER, patch TEXT,
                PRIMARY KEY(job,occurrence,patch))""")
            db.execute("""CREATE TABLE IF NOT EXISTS events(
                job TEXT REFERENCES jobs ON DELETE CASCADE,at INTEGER,version INTEGER,
                action TEXT,PRIMARY KEY(job,version))""")
            db.execute("PRAGMA user_version=1")

    @contextmanager
    def transaction(self):
        path = self.root / "jobs.db"
        if os.path.lexists(path):
            info = path.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
        db = sqlite3.connect(path, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            with db:
                db.execute("PRAGMA foreign_keys=ON")
                db.execute("BEGIN IMMEDIATE")
                yield db
        finally:
            db.close()

    def folder(self, key):
        require(re.fullmatch("[a-f0-9]{32}", key))
        folder = self.root / key
        require(not folder.is_symlink() and folder.resolve() == folder)
        return folder

    def recover(self):
        """Single-process application startup, before starting the assessment queue."""
        with self.transaction() as db:
            for row in db.execute(
                "SELECT * FROM jobs WHERE state IN ('CAPTURING','RUNNING','PUBLISHING')"
            ).fetchall():
                folder = self.folder(row["id"])
                if folder.exists():
                    for child in folder.iterdir():
                        if child.name.startswith(("working-", ".stage-")):
                            remove(child)
                        if row["state"] == "PUBLISHING" and child.name in {
                            f"copy-{row['version'] - 1}",
                            f"export-{row['version'] - 1}",
                        }:
                            remove(child)
                next_version = row["version"] + 1
                # Drop stale approval and verification state after an unclean shutdown.
                state = "UNAVAILABLE" if row["state"] == "CAPTURING" else "READY"
                db.execute(
                    "UPDATE jobs SET state=?,version=?,payload='{}' WHERE id=?",
                    (state, next_version, row["id"]),
                )
                db.execute("DELETE FROM links WHERE job=?", (row["id"],))
                db.execute(
                    "INSERT INTO events VALUES(?,?,?,?)",
                    (row["id"], int(time.time()), next_version, "interrupted, review again"),
                )
        self.sweep()

    def sweep(self, now=None):
        cutoff = (now or time.time()) - self.settings.retention_hours * 3600
        with self.transaction() as db:
            for row in db.execute(
                "SELECT id FROM jobs WHERE created<? "
                "AND state NOT IN ('RUNNING','CAPTURING','PUBLISHING')",
                (cutoff,),
            ).fetchall():
                remove(self.folder(row[0]))
                db.execute("DELETE FROM jobs WHERE id=?", (row[0],))

    def reserve(self, key, owner, manifest, state="CAPTURING"):
        self.sweep()
        folder = self.folder(key)
        require(not folder.exists(), "STALE")
        with self.transaction() as db:
            require(
                db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0] < self.settings.max_jobs,
                "LIMIT_EXCEEDED",
            )
            db.execute(
                "INSERT INTO jobs VALUES(?,?,?,0,?,?,?)",
                (key, owner, int(time.time()), state, json.dumps(manifest), "{}"),
            )
            folder.mkdir(mode=0o700)

    def load(self, key, owner):
        with self.transaction() as db:
            item = db.execute("SELECT * FROM jobs WHERE id=? AND owner=?", (key, owner)).fetchone()
            require(item, "NOT_FOUND")
            result = dict(item)
            result["events"] = [
                dict(r)
                for r in db.execute(
                    "SELECT at,action,version FROM events WHERE job=? "
                    "ORDER BY version DESC LIMIT 100",
                    (key,),
                )
            ]
        for field in ("manifest", "payload"):
            result[field] = json.loads(result[field])
        return result

    def save(self, item, state, action):
        key = item["id"]
        version = item["version"] + 1
        with self.transaction() as db:
            changed = db.execute(
                """UPDATE jobs SET state=?,version=?,payload=?,manifest=?
                WHERE id=? AND version=? AND owner=?""",
                (
                    state,
                    version,
                    json.dumps(item["payload"]),
                    json.dumps(item["manifest"]),
                    key,
                    version - 1,
                    item["owner"],
                ),
            )
            require(changed.rowcount == 1, "STALE")
            db.execute("DELETE FROM links WHERE job=?", (key,))
            for patch in item["payload"].get("patches", []):
                db.executemany(
                    "INSERT INTO links VALUES(?,?,?)",
                    [(key, n, patch["id"]) for n in patch["occurrences"]],
                )
            db.execute(
                "INSERT INTO events VALUES(?,?,?,?)", (key, int(time.time()), version, action)
            )
        item.update(version=version, state=state)

    def discard(self, item):
        with self.transaction() as db:
            row = db.execute(
                "SELECT state FROM jobs WHERE id=? AND owner=? AND version=?",
                (item["id"], item["owner"], item["version"]),
            ).fetchone()
            require(row and row[0] not in ("CAPTURING", "RUNNING", "PUBLISHING"), "STALE")
            remove(self.folder(item["id"]))
            db.execute("DELETE FROM jobs WHERE id=?", (item["id"],))

    def capture(self, key, repo, head, root):
        require(re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", head or ""), "SNAPSHOT_UNAVAILABLE")
        files = read_tree(root, self.limit, checkout=True)
        require(
            ".gitmodules" not in files
            and not any(
                v.startswith(b"version https://git-lfs.github.com/spec/") for v in files.values()
            ),
            "SNAPSHOT_UNAVAILABLE",
        )
        manifest = dict(
            schema=1,
            head=head,
            repo=repo.display_url,
            profile=repo.model_dump(),
            files=identity(files),
        )
        self.reserve(key, repo.snapshot_owner, manifest)
        item = self.load(key, repo.snapshot_owner)
        try:
            publish(self.folder(key) / "original", files, self.limit)
        except Exception:
            self.save(item, "UNAVAILABLE", "capture failed")
            raise
        return item

    def confirm(self, item, root, head):
        try:
            require(
                head == item["manifest"]["head"]
                and identity(read_tree(root, self.limit, checkout=True))
                == item["manifest"]["files"],
                "STALE",
            )
        except Exception:
            self.save(item, "UNAVAILABLE", "snapshot changed")
            raise
        self.save(item, "READY", "snapshot sealed")

    def original(self, item):
        files = read_tree(self.folder(item["id"]) / "original", self.limit)
        require(identity(files) == item["manifest"]["files"], "STALE")
        return files
