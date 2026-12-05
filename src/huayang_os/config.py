"""One non-secret instance configuration for host tools and deployment inputs.

Relative paths are resolved against the framework root, never the caller's cwd.
The optional override is selected once: an explicit file, HUAYANG_INSTANCE_FILE,
or config/instance.json beneath the default work root. Moving work_root does not
recursively discover a second override. Credentials and resource IDs stay in
their existing stores; a stale local knowledge.json URL is not authoritative.
"""

import argparse
from copy import deepcopy
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit


class ConfigError(ValueError):
    pass


def _json_object(path):
    try:
        value = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        raise ConfigError("Cannot read a valid instance configuration object.") from None
    if not isinstance(value, dict):
        raise ConfigError("Instance configuration must be a JSON object.")
    return value


def _merge(base, override):
    if not isinstance(override, dict) or set(override) - set(base):
        raise ConfigError("Instance configuration contains unknown fields.")
    result = deepcopy(base)
    for key, value in override.items():
        result[key] = _merge(base[key], value) if isinstance(base[key], dict) else value
    return result


def _host(value):
    if not isinstance(value, str) or not value or value != value.strip():
        raise ConfigError("An instance host must be an IP address or DNS name.")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if (len(value) > 253 or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", value)
                or any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
                       for label in value.split("."))):
            raise ConfigError("An instance host must be an IP address or DNS name.") from None
        return value.lower()


def _origin(value):
    try:
        if not isinstance(value, str) or any(character.isspace() for character in value):
            raise ValueError
        parsed = urlsplit(value)
        port = parsed.port
        if (parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None
                or parsed.password is not None or parsed.path or parsed.query or parsed.fragment
                or "?" in value or "#" in value or "\\" in value):
            raise ValueError
        host = _host(parsed.hostname)
        if port is not None and not 1 <= port <= 65535:
            raise ValueError
        if parsed.scheme == "http" and not _loopback(host):
            raise ValueError
    except (ValueError, TypeError):
        raise ConfigError("Knowledge URL must be a loopback HTTP or HTTPS origin without credentials or a path.") from None
    return value


def _loopback(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class RuntimeConfig:
    docker_host = "npipe:////./pipe/dockerDesktopLinuxEngine"

    def __init__(self, root, values, instance_file=None):
        self.root = Path(root).resolve()
        self.instance_file = instance_file
        if type(values.get("schema_version")) is not int or values["schema_version"] != 1:
            raise ConfigError("Unsupported instance configuration version.")
        raw_work = values.get("work_root")
        if not isinstance(raw_work, str) or not raw_work.strip():
            raise ConfigError("work_root must be an explicit path.")
        self.work_root = (self.root / raw_work).resolve()
        self.bind_host = _host(values["bind_host"])
        # Docker publishes to an IP, while the browser may use a separate DNS name.
        try:
            ipaddress.ip_address(self.bind_host)
        except ValueError:
            raise ConfigError("bind_host must be an IP address.") from None
        self.public_host = _host(values["public_host"])
        self.public_scheme = values["public_scheme"]
        if self.public_scheme not in ("http", "https"):
            raise ConfigError("public_scheme must be http or https.")
        self.ports = dict(values["ports"])
        if any(type(port) is not int or not 1 <= port <= 65535 for port in self.ports.values()):
            raise ConfigError("Public ports must be integers between 1 and 65535.")
        if len(set(self.ports.values())) != len(self.ports):
            raise ConfigError("Public service ports must be distinct.")
        self.remote_base_url = values["knowledge"]["remote_base_url"]
        if self.remote_base_url is not None:
            self.remote_base_url = _origin(self.remote_base_url)

    @classmethod
    def load(cls, root, *, instance_file=None, environ=None):
        root = Path(root).resolve()
        environment = os.environ if environ is None else environ
        defaults = _json_object(root / "deploy/instance.example.json")
        explicit = instance_file if instance_file is not None else environment.get("HUAYANG_INSTANCE_FILE")
        if explicit is not None:
            if not str(explicit).strip():
                raise ConfigError("HUAYANG_INSTANCE_FILE must identify an existing file.")
            selected = (root / explicit).resolve()
            values = _merge(defaults, _json_object(selected))
        else:
            selected = (root / defaults["work_root"] / "config/instance.json").resolve()
            if selected.exists():
                values = _merge(defaults, _json_object(selected))
            else:
                selected, values = None, defaults
        return cls(root, values, selected)

    def url(self, service):
        """Public origin; container-only URLs remain deployment transport settings."""
        if service not in self.ports:
            raise ConfigError("Unknown public service.")
        host = f"[{self.public_host}]" if ":" in self.public_host else self.public_host
        port = self.ports[service]
        suffix = "" if (self.public_scheme, port) in (("http", 80), ("https", 443)) else f":{port}"
        return f"{self.public_scheme}://{host}{suffix}"

    @property
    def origins(self):
        return (self.url("frontend"), self.url("workbench"))

    def knowledge_config(self):
        result = _json_object(self.work_root / "config/knowledge.json")
        legacy = result.pop("base_url", None)
        if self.remote_base_url is not None:
            result["base_url"] = self.remote_base_url
        else:
            if legacy is not None:
                _origin(legacy)
                if not _loopback(urlsplit(legacy).hostname):
                    raise ConfigError("Move the remote knowledge URL to instance knowledge.remote_base_url.")
            result["base_url"] = self.url("frontend")
        return result

    def vault(self):
        from .credentials import Vault
        return Vault(self.work_root / "credentials", self.work_root / "config/credentials.key")

    def compose_environment(self):
        """Derived, non-secret Compose inputs; never write an additional config."""
        agents = Path(os.environ.get('CODEX_HOME', str(Path.home() / '.codex'))) / 'AGENTS.md'
        if agents.is_symlink():
            if __package__:
                from .global_agents import linked_global_agents
            else:
                from global_agents import linked_global_agents
            agents = linked_global_agents(agents)
        return {
            "HUAYANG_WORK_ROOT": self.work_root.as_posix(),
            "HUAYANG_LOCAL_SKILLS_ROOT": (Path.home() / '.agents/skills').as_posix(),
            "HUAYANG_GLOBAL_AGENTS_PATH": agents.as_posix(),
            "HUAYANG_ENV_FILE": (self.work_root / "config/weknora.env").as_posix(),
            "HUAYANG_BIND_HOST": f"[{self.bind_host}]" if ":" in self.bind_host else self.bind_host,
            **{"HUAYANG_" + name.upper() + "_PORT": str(port) for name, port in self.ports.items()},
            "HUAYANG_PUBLIC_ORIGINS": json.dumps(self.origins),
            "HUAYANG_FRONTEND_URL": self.url("frontend"),
            "HUAYANG_GATEWAY_URL": self.url("gateway"),
        }

    def docker_environment(self, environ=None):
        environment = dict(os.environ if environ is None else environ)
        for name in ("DOCKER_CONTEXT", "DOCKER_HOST", "DOCKER_TLS", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"):
            environment.pop(name, None)
        return environment


def main():
    parser = argparse.ArgumentParser(description="Validate and emit non-secret Compose inputs.")
    parser.add_argument("--root", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(RuntimeConfig.load(args.root).compose_environment(), ensure_ascii=False))
    except ConfigError as error:
        print(str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
