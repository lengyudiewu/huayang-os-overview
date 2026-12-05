"""Project-local skills and the selected project's bounded installation transaction."""

from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import stat
import subprocess
from uuid import uuid4

from .codex import CodexConnectionError


SKILL_NAMES = ("huayang-research", "huayang-knowledge", "huayang-improve")
SKILL_NOTE = (
    "This reports project-local skill paths only. It does not prove desktop discovery; "
    "trust the project and verify in a new Codex chat."
)


def _same_path(left, right):
    try:
        return os.path.samefile(left, right)
    except (OSError, ValueError):
        return os.path.normcase(os.path.realpath(left)) == os.path.normcase(os.path.realpath(right))


def _reparse_point(path):
    if path.is_symlink():
        return True
    if os.name != "nt":
        return False
    try:
        attributes = path.lstat().st_file_attributes
    except OSError:
        return False
    return bool(attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


def _identity(path):
    value = path.lstat()
    return (value.st_dev, value.st_ino)


class _InstallationTransaction:
    def __init__(self, project_root):
        self.project_root = project_root
        self.active = True

    def require(self, project_root):
        if not self.active or self.project_root != project_root:
            raise CodexConnectionError("安装事务已结束或不属于所选项目")


@contextmanager
def project_installation(project_root):
    """Serialize preflight, links, MCP and recovery, including same-root installs."""
    root = Path(project_root).resolve()
    if not root.is_dir():
        raise CodexConnectionError("所选项目根不存在，未修改")
    lock = root / ".huayang-os-install.lock"
    try:
        stream = lock.open("xb")
    except FileExistsError:
        raise CodexConnectionError("另一个项目安装正在进行，请核对结果后重试") from None
    transaction = _InstallationTransaction(root)
    try:
        with stream:
            stream.write(str(os.getpid()).encode("ascii"))
            stream.flush()
            yield transaction
    finally:
        transaction.active = False
        lock.unlink()


class ProjectSkills:
    """Expose canonical skill directories without copying authoritative files."""

    def __init__(self, framework_root, project_root):
        self.framework_root = Path(framework_root).resolve()
        self.project_root = Path(project_root).resolve()
        self.source_skills = self.framework_root / ".agents" / "skills"
        self.target_agents = self.project_root / ".agents"
        self.target_skills = self.target_agents / "skills"
        self.same_root = _same_path(self.framework_root, self.project_root)
        self._owned_links = {}
        self._owned_directories = {}

    def _validate_roots(self):
        if not self.framework_root.is_dir() or not self.project_root.is_dir():
            raise CodexConnectionError("framework 或所选项目根不存在，未修改技能")
        if not self.source_skills.is_dir() or _reparse_point(self.source_skills):
            raise CodexConnectionError("framework 技能源目录不存在或被重定向，未修改技能")
        for name in SKILL_NAMES:
            source = self.source_skills / name
            if not source.is_dir() or _reparse_point(source) or not (source / "SKILL.md").is_file():
                raise CodexConnectionError("framework 中有技能源目录不完整或被重定向，未修改技能")
        if not self.same_root:
            for path in (self.target_agents, self.target_skills):
                if os.path.lexists(path) and (not path.is_dir() or _reparse_point(path)):
                    raise CodexConnectionError("所选项目的 .agents 目录不是普通目录，拒绝重定向")

    def _entries(self):
        return [(name, self.source_skills / name, self.target_skills / name) for name in SKILL_NAMES]

    def _matches(self, destination, source):
        return (os.path.lexists(destination) and destination.is_dir()
                and _reparse_point(destination) and _same_path(destination, source))

    def plan(self):
        self._validate_roots()
        modes = {}
        for name, source, destination in self._entries():
            if self.same_root:
                modes[name] = "source"
            elif os.path.lexists(destination):
                if not self._matches(destination, source):
                    raise CodexConnectionError(f"所选项目的技能目录 {name} 已被其他内容占用；未覆盖")
                modes[name] = "symlink" if destination.is_symlink() else "junction"
            else:
                modes[name] = "pending"
        active = set(modes.values())
        kind = next(iter(active)) if len(active) == 1 and "pending" not in active else "directory_link" if active == {"pending"} else "mixed"
        return {
            "project_root": str(self.project_root),
            "skills_directory": str(self.target_skills),
            "skills": list(SKILL_NAMES),
            "registration_kind": kind,
            "link_modes": modes,
            "skills_match": "pending" not in active,
            "changed": False,
            "connection_tested": False,
            "note": SKILL_NOTE,
        }

    def _create_junction(self, source, destination):
        powershell = shutil.which("powershell.exe") or shutil.which("powershell")
        if not powershell:
            raise CodexConnectionError("Windows 不允许普通符号链接且找不到 PowerShell junction 支持，未安装技能")
        environment = os.environ.copy()
        environment["HUAYANG_SKILL_LINK_PATH"] = str(destination)
        environment["HUAYANG_SKILL_LINK_TARGET"] = str(source)
        command = (
            "$link = [Environment]::GetEnvironmentVariable('HUAYANG_SKILL_LINK_PATH'); "
            "$target = [Environment]::GetEnvironmentVariable('HUAYANG_SKILL_LINK_TARGET'); "
            "$literal = [WildcardPattern]::Escape($link); "
            "New-Item -ItemType Junction -Path $literal -Target $target -ErrorAction Stop | Out-Null"
        )
        try:
            # run() kills and waits for this child on TimeoutExpired before
            # returning control. New-Item is in-process: no background creator.
            result = subprocess.run(
                [powershell, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command],
                env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=15, check=False, shell=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise CodexConnectionError("技能链接创建结果未完成；核对本次暂存路径后回收") from None
        if result.returncode != 0 or not self._matches(destination, source):
            raise CodexConnectionError("技能链接创建失败；核对本次暂存路径后回收")

    def _remove_link(self, destination):
        if os.name == "nt" and _reparse_point(destination) and not destination.is_symlink():
            os.rmdir(destination)
        else:
            destination.unlink()

    def _recover_staging(self, staging, source):
        if not os.path.lexists(staging):
            return
        if not self._matches(staging, source):
            raise CodexConnectionError(f"暂存路径归属不明，保留并停止：{staging}")
        try:
            self._remove_link(staging)
        except OSError:
            raise CodexConnectionError(f"本次技能链接暂存路径回收失败，请核对：{staging}") from None

    def _create_link(self, source, destination):
        # A unique initially absent slot makes an uncertain child result
        # attributable to this invocation without touching the public skill name.
        staging = destination.parent / (".huayang-skill-" + uuid4().hex)
        if os.path.lexists(staging) or os.path.lexists(destination):
            raise CodexConnectionError("技能槽位在预检后被占用，未覆盖")
        try:
            try:
                os.symlink(str(source), str(staging), target_is_directory=True)
                mode = "symlink"
            except OSError as error:
                if os.name != "nt" or getattr(error, "winerror", None) != 1314:
                    raise CodexConnectionError("无法创建技能目录链接，未覆盖用户文件") from None
                self._create_junction(source, staging)
                mode = "junction"
            if not self._matches(staging, source):
                raise CodexConnectionError("暂存技能链接目标不匹配，停止安装")
            if os.path.lexists(destination):
                raise CodexConnectionError("技能槽位在预检后被占用，未覆盖")
            # Record ownership before publish, including errors after the rename.
            self._owned_links[destination.name] = _identity(staging)
            staging.rename(destination)
            return mode
        except Exception:
            self._recover_staging(staging, source)
            raise

    def rollback_created(self, names, directories=(), *, transaction=None):
        if transaction is None:
            with project_installation(self.project_root) as selected:
                return self.rollback_created(names, directories, transaction=selected)
        transaction.require(self.project_root)
        unresolved = []
        for name, source, destination in reversed(self._entries()):
            if name not in names or name not in self._owned_links:
                continue
            if not os.path.lexists(destination):
                continue
            # An externally replaced link may point to exactly the same source.
            # Compare the link itself, not just its target, before removing it.
            if not self._matches(destination, source) or _identity(destination) != self._owned_links[name]:
                unresolved.append(str(destination) + "（已替换，未删除）")
                continue
            try:
                self._remove_link(destination)
            except OSError:
                unresolved.append(str(destination))
        for relative in reversed(tuple(directories)):
            path = self.project_root / relative
            owned = self._owned_directories.get(relative)
            if owned is None or not os.path.lexists(path):
                continue
            if _reparse_point(path) or _identity(path) != owned:
                unresolved.append(str(path) + "（已替换，未删除）")
                continue
            try:
                path.rmdir()
            except OSError:
                # A nonempty directory contains retained user content or an
                # explicitly reported unresolved slot and must be preserved.
                if not any(path.iterdir()):
                    unresolved.append(str(path))
        if unresolved:
            raise CodexConnectionError("安装未完成；回收需人工核对：" + "；".join(unresolved))

    def install(self, *, transaction=None):
        if transaction is None:
            with project_installation(self.project_root) as selected:
                return self.install(transaction=selected)
        transaction.require(self.project_root)
        initial = self.plan()
        if self.same_root:
            return initial
        # Preserve compatibility with an existing independent skill install lock.
        lock = self.project_root / ".huayang-os-skills.install.lock"
        try:
            stream = lock.open("xb")
        except FileExistsError:
            raise CodexConnectionError("另一个技能安装正在进行，请检查后重试") from None
        self._owned_links = {}
        self._owned_directories = {}
        try:
            with stream:
                self.plan()
                for path in (self.target_agents, self.target_skills):
                    if not path.exists():
                        path.mkdir()
                        relative = path.relative_to(self.project_root).as_posix()
                        self._owned_directories[relative] = _identity(path)
                for name, source, destination in self._entries():
                    self._validate_roots()
                    if self._matches(destination, source):
                        continue
                    self._create_link(source, destination)
                result = self.plan()
                result["changed"] = bool(self._owned_links)
                result["links_created"] = list(self._owned_links)
                result["_created_directories"] = list(self._owned_directories)
                return result
        except Exception:
            self.rollback_created(list(self._owned_links), list(self._owned_directories), transaction=transaction)
            raise
        finally:
            lock.unlink()

    def check(self):
        return self.plan()

    def preview(self):
        return self.plan()
