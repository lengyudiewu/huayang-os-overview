"""Public, bounded WeKnora release discovery and metadata-only target freezing.

No Docker commands, image layers, credentials, model calls or service changes.
The frozen metadata is an input to review, never a compatibility approval.
"""
from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import stat
import uuid
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit, parse_qs
from urllib.request import Request, build_opener, HTTPRedirectHandler


API = "https://api.github.com/repos/Tencent/WeKnora"
RAW = "https://raw.githubusercontent.com/Tencent/WeKnora"
VERSION = re.compile(r"v?(\d+)\.(\d+)\.(\d+)(?:[-.]([0-9A-Za-z.-]+))?\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
IMAGE = re.compile(r"(?:docker.io/)?([a-z0-9_-]+(?:/[a-z0-9_.-]+)?):([A-Za-z0-9_.-]+)\Z")
ROLES = {"app": "app", "frontend": "frontend", "docreader": "docreader", "postgres": "postgres"}


class ReleaseError(RuntimeError):
    """Only safe, fixed codes; no HTTP error bodies, tokens or secret headers."""


def require(value, code):
    if not value:
        raise ReleaseError(code)


def now():
    return datetime.now(timezone.utc).isoformat()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def no_links(path):
    path = Path(path).absolute()
    for part in (path, *path.parents):
        if part.exists():
            info = part.lstat()
            require(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400,
                    "linked_path_forbidden")
    return path


def atomic_json(path, value):
    path = no_links(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    with temp.open("xb") as stream:
        stream.write(canonical(value) + b"\n")
    temp.replace(path)


def validate_url(url):
    part = urlsplit(url)
    require(part.scheme == "https" and not part.username and not part.password and
            part.port in (None, 443) and not part.fragment, "public_url_forbidden")
    host = part.hostname
    if host == "api.github.com":
        if part.path == '/search/issues':
            query = parse_qs(part.query, keep_blank_values=True)
            require(set(query) == {'q', 'per_page', 'page', 'sort', 'order'}
                    and all(len(values) == 1 for values in query.values()), 'public_url_forbidden')
            search = query['q'][0]
            require(search.startswith('repo:Tencent/WeKnora is:issue ')
                    and len(search) <= 2048 and not any(ord(char) < 32 for char in search)
                    and len(re.findall(r'(?i)\brepo:', search)) == 1
                    and len(re.findall(r'(?i)\bis:', search)) == 1
                    and not re.search(r'https?://|[\\\x00]', search)
                    and query['per_page'][0].isdigit() and 1 <= int(query['per_page'][0]) <= 100
                    and query['page'][0].isdigit() and 1 <= int(query['page'][0]) <= 10
                    and query['sort'] == ['updated'] and query['order'] == ['desc'], 'public_url_forbidden')
        else:
            require(part.path.startswith("/repos/Tencent/WeKnora/"), "public_url_forbidden")
    elif host == "raw.githubusercontent.com":
        require(part.path.startswith("/Tencent/WeKnora/"), "public_url_forbidden")
    elif host == "registry-1.docker.io":
        require(re.fullmatch(r"/v2/[a-z0-9_./-]+/(?:manifests|blobs)/[A-Za-z0-9_.:-]+", part.path),
                "public_url_forbidden")
    elif host == "auth.docker.io":
        query = parse_qs(part.query)
        require(part.path == "/token" and query.get("service") == ["registry.docker.io"] and
                re.fullmatch(r"repository:[a-z0-9_./-]+:pull", query.get("scope", [""])[0]),
                "public_url_forbidden")
    else:
        raise ReleaseError("public_url_forbidden")


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ReleaseError("redirect_forbidden")


@dataclass(frozen=True)
class PublicResponse:
    body: bytes
    evidence: dict

    def json(self):
        try:
            return json.loads(self.body)
        except (UnicodeError, ValueError):
            raise ReleaseError("invalid_public_json") from None


class PublicFetcher:
    def __init__(self, cache_dir, *, timeout=15, max_bytes=4 * 1024 * 1024, opener=None):
        require(1 <= timeout <= 30 and 1024 <= max_bytes <= 8 * 1024 * 1024, "invalid_fetch_limits")
        self.cache_dir = no_links(cache_dir)
        self.timeout, self.max_bytes = timeout, max_bytes
        self.opener = opener or build_opener(NoRedirects())

    def _cached(self, path, url):
        try:
            require(path.stat().st_size <= self.max_bytes * 2, "invalid_cache")
            value = json.loads(path.read_text(encoding="utf-8"))
            body = base64.b64decode(value["body"], validate=True)
            require(value["url"] == url and len(body) <= self.max_bytes and
                    sha256(body) == value["sha256"], "invalid_cache")
            require(isinstance(value["checked_at"], str), "invalid_cache")
            etag = value.get("etag")
            require(etag is None or (isinstance(etag, str) and len(etag) <= 512 and
                                    "\r" not in etag and "\n" not in etag), "invalid_cache")
            return value, body
        except (OSError, ValueError, KeyError, TypeError, ReleaseError):
            return None

    def get(self, url, *, allow_stale=False, headers=None, cache=True):
        validate_url(url)
        # A token response must never enter cache, receipts, logs or evidence.
        require(urlsplit(url).hostname != "auth.docker.io" or not cache, "token_cache_forbidden")
        path = no_links(self.cache_dir / (sha256(url.encode()) + ".json"))
        stored = self._cached(path, url) if cache else None
        request_headers = {"User-Agent": "HuayangOS-release-metadata/1", "Accept": "application/vnd.github+json"}
        request_headers.update(headers or {})
        if stored and stored[0].get("etag"):
            request_headers["If-None-Match"] = stored[0]["etag"]
        try:
            try:
                with self.opener.open(Request(url, headers=request_headers), timeout=self.timeout) as response:
                    length = response.headers.get("Content-Length")
                    require(not length or (length.isdigit() and int(length) <= self.max_bytes), "response_too_large")
                    body = response.read(self.max_bytes + 1)
                    require(len(body) <= self.max_bytes, "response_too_large")
                    etag = response.headers.get("ETag")
                    received_digest = response.headers.get("Docker-Content-Digest")
                freshness = "live"
            except HTTPError as exc:
                if exc.code == 304 and stored:
                    body, etag = stored[1], stored[0].get("etag")
                    received_digest = stored[0].get("registry_digest")
                    freshness = "revalidated"
                else:
                    raise ReleaseError("http_" + str(exc.code)) from None
        except (URLError, TimeoutError, OSError, ReleaseError) as exc:
            # Oversized/redirected/invalid responses are never silently treated as offline.
            reason = str(exc) if isinstance(exc, ReleaseError) else "network_unavailable"
            if allow_stale and stored and (reason == "network_unavailable" or reason.startswith("http_")):
                return PublicResponse(stored[1], {"url": url, "sha256": stored[0]["sha256"],
                                      "checked_at": stored[0]["checked_at"], "freshness": "stale", "error": reason})
            raise ReleaseError(reason) from None
        checked_at = now()
        evidence = {"url": url, "sha256": sha256(body), "checked_at": checked_at, "freshness": freshness}
        if received_digest:
            require(DIGEST.fullmatch(received_digest) and received_digest == "sha256:" + sha256(body),
                    "registry_digest_mismatch")
            evidence["registry_digest"] = received_digest
        if cache:
            atomic_json(path, dict(evidence, etag=etag, body=base64.b64encode(body).decode("ascii")))
        return PublicResponse(body, evidence)


def version_key(version):
    match = VERSION.fullmatch(version)
    require(match, "invalid_version")
    return tuple(int(x) for x in match.groups()[:3]) + (match[4] is None, match[4] or "")


class ReleaseCatalog:
    def __init__(self, fetcher, *, max_pages=3, per_page=30):
        require(1 <= max_pages <= 10 and 1 <= per_page <= 100, "invalid_pagination_limits")
        self.fetcher, self.max_pages, self.per_page = fetcher, max_pages, per_page

    def discover(self, *, include_prerelease=False, version=None, allow_stale=False):
        if version:
            version_key(version)
        sources, releases, tags, truncated = [], {}, {}, []
        for endpoint, records in (("releases", releases), ("tags", tags)):
            for page in range(1, self.max_pages + 1):
                response = self.fetcher.get(f"{API}/{endpoint}?per_page={self.per_page}&page={page}",
                                            allow_stale=allow_stale)
                sources.append(response.evidence)
                entries = response.json()
                require(isinstance(entries, list) and len(entries) <= self.per_page, "invalid_catalog_page")
                for entry in entries:
                    require(isinstance(entry, dict), "invalid_catalog_entry")
                    name = entry.get("tag_name") if endpoint == "releases" else entry.get("name")
                    if isinstance(name, str) and VERSION.fullmatch(name):
                        records[name] = entry
                if len(entries) < self.per_page:
                    break
                if page == self.max_pages:
                    truncated.append(endpoint)
        # Explicit selection remains possible even when beyond the bounded listing.
        if version and version not in releases:
            response = self.fetcher.get(f"{API}/releases/tags/{quote(version, safe='')}", allow_stale=allow_stale)
            sources.append(response.evidence)
            selected = response.json()
            require(isinstance(selected, dict) and selected.get("tag_name") == version, "invalid_selected_release")
            releases[version] = selected
        candidates = []
        for name in set(releases) | set(tags):
            item = releases.get(name)
            if item and item.get("draft"):
                continue
            prerelease = bool(item and item.get("prerelease")) or VERSION.fullmatch(name)[4] is not None
            if prerelease and not include_prerelease and name != version:
                continue
            if version and name != version:
                continue
            commit_info = tags.get(name, {}).get("commit", {})
            require(isinstance(commit_info, dict), "invalid_tag_commit")
            tag_commit = commit_info.get("sha")
            candidates.append({"version": name, "release_page": item.get("html_url") if item else None,
                               "published_at": item.get("published_at") if item else None,
                               "prerelease": prerelease, "status": "release" if item else "tag_only",
                               "tag_list_commit": tag_commit if isinstance(tag_commit, str) and COMMIT.fullmatch(tag_commit) else None})
        candidates.sort(key=lambda item: version_key(item["version"]), reverse=True)
        return {"schema_version": 1, "status": "stale" if any(s["freshness"] == "stale" for s in sources) else "current",
                "checked_at": now(), "candidates": candidates, "sources": sources,
                "bounded_listing": {"per_page": self.per_page, "max_pages": self.max_pages,
                                    "possibly_more": truncated}, "compatibility": "not_assessed"}

    def _commit(self, version, sources):
        response = self.fetcher.get(f"{API}/git/ref/tags/{quote(version, safe='')}")
        sources.append(response.evidence)
        document = response.json()
        require(isinstance(document, dict), "invalid_tag_object")
        value = document.get("object", {})
        for _ in range(4):
            require(isinstance(value, dict) and isinstance(value.get("sha"), str) and COMMIT.fullmatch(value["sha"]), "invalid_tag_object")
            if value.get("type") == "commit":
                return value["sha"]
            require(value.get("type") == "tag", "unsupported_tag_object")
            response = self.fetcher.get(f"{API}/git/tags/{value['sha']}")
            sources.append(response.evidence)
            document = response.json()
            require(isinstance(document, dict), "invalid_tag_object")
            value = document.get("object", {})
        raise ReleaseError("tag_dereference_limit")

    def _tree(self, commit, sources):
        require(isinstance(commit, str) and COMMIT.fullmatch(commit), "invalid_commit")
        response = self.fetcher.get(f"{API}/git/trees/{commit}?recursive=1")
        sources.append(response.evidence)
        tree = response.json()
        require(isinstance(tree, dict) and tree.get("truncated") is False and isinstance(tree.get("tree"), list), "incomplete_source_tree")
        items = {}
        for item in tree["tree"]:
            require(isinstance(item, dict), "invalid_source_tree_entry")
            path = item.get("path", "")
            require(isinstance(path, str) and not path.startswith("/") and ".." not in path.split("/"), "invalid_source_path")
            if item.get("type") == "blob":
                require(COMMIT.fullmatch(item.get("sha", "")), "invalid_blob_hash")
                require(path not in items, "duplicate_source_path")
                items[path] = item["sha"]
        return items

    def _source(self, commit, path, blob, sources):
        response = self.fetcher.get(f"{API}/git/blobs/{blob}")
        document = response.json()
        require(isinstance(document, dict) and document.get("sha") == blob and
                document.get("encoding") == "base64", "invalid_source_blob")
        try:
            body = base64.b64decode(document.get("content", "").replace("\n", ""), validate=True)
        except (ValueError, TypeError):
            raise ReleaseError("invalid_source_blob") from None
        require(document.get("size") == len(body), "source_blob_size_mismatch")
        actual = hashlib.sha1(b"blob " + str(len(body)).encode() + b"\0" + body).hexdigest()
        require(actual == blob, "git_blob_hash_mismatch")
        sources.append(response.evidence)
        return PublicResponse(body, dict(response.evidence, content_sha256=sha256(body)))

    def freeze(self, version, *, baseline_commit=None):
        version_key(version)
        sources, blocked = [], []
        result = {"schema_version": 1, "status": "blocked", "requested_version": version,
                  "checked_at": now(), "platform": "linux/amd64", "sources": sources, "blocked": blocked,
                  "compatibility": "not_assessed", "images": {}, "migrations": []}
        try:
            response = self.fetcher.get(f"{API}/releases/tags/{quote(version, safe='')}")
            sources.append(response.evidence)
            release = response.json()
            require(isinstance(release, dict) and release.get("tag_name") == version and not release.get("draft"), "invalid_release")
            page = "https://github.com/Tencent/WeKnora/releases/tag/" + version
            require(release.get("html_url") == page, "release_page_mismatch")
            commit = self._commit(version, sources)
            result["target"] = {"release": version, "release_page": page, "commit": commit,
                                "prerelease": bool(release.get("prerelease")), "published_at": release.get("published_at")}
            tree = self._tree(commit, sources)
        except ReleaseError as exc:
            blocked.append({"field": "release_source", "reason": str(exc)})
            return result
        try:
            require("docker-compose.yml" in tree, "compose_not_found")
            compose = self._source(commit, "docker-compose.yml", tree["docker-compose.yml"], sources)
            result["compose"] = {"path": "docker-compose.yml", "sha256": sha256(compose.body),
                                 "git_blob_sha1": tree["docker-compose.yml"], "source_url": compose.evidence["url"]}
            images = compose_images(compose.body.decode("utf-8"), version)
            def image(reference):
                local = []
                return resolve_image(self.fetcher, reference, local), local
            with ThreadPoolExecutor(max_workers=4) as pool:
                futures = [(role, pool.submit(image, reference)) for role, reference in images.items()]
                for role, future in futures:
                    try:
                        entry, local = future.result()
                        result["images"][role] = entry
                        sources.extend(local)
                    except ReleaseError as exc:
                        blocked.append({"field": "images." + role, "reason": str(exc)})
        except (ReleaseError, UnicodeError) as exc:
            blocked.append({"field": "compose_images", "reason": str(exc) if isinstance(exc, ReleaseError) else "invalid_compose_utf8"})
        paths = sorted(path for path in tree if path.startswith("migrations/versioned/") and path.endswith(".sql"))
        if not paths or len(paths) > 600:
            blocked.append({"field": "migrations", "reason": "invalid_migration_count"})
        else:
            result["migrations"] = [{"path": path, "git_blob_sha1": tree[path],
                                     "source_url": f"{API}/git/blobs/{tree[path]}"} for path in paths]
            result["migration_hash_algorithm"] = "git-blob-sha1 (complete official fixed-commit tree; SQL bytes not downloaded)"
        if baseline_commit:
            try:
                baseline = self._tree(baseline_commit, sources)
                old = {p: h for p, h in baseline.items() if p.startswith("migrations/versioned/") and p.endswith(".sql")}
                new = {p: tree[p] for p in paths}
                result["diff"] = {"baseline_commit": baseline_commit,
                                  "added_migrations": sorted(new.keys() - old.keys()),
                                  "removed_migrations": sorted(old.keys() - new.keys()),
                                  "changed_migrations": sorted(p for p in old.keys() & new.keys() if old[p] != new[p]),
                                  "compose_changed": baseline.get("docker-compose.yml") != tree.get("docker-compose.yml"),
                                  "compatibility": "review_required"}
            except ReleaseError as exc:
                blocked.append({"field": "baseline_diff", "reason": str(exc)})
        if not blocked:
            require(all(source.get("freshness") in ("live", "revalidated") for source in sources), "freeze_sources_stale")
            result["status"] = "frozen"
            result["manifest_sha256"] = sha256(canonical(result))
        return result

    def migration_source(self, frozen, path, *, expected_manifest_sha256=None):
        """Read one SQL original selected by an already reviewed frozen receipt.

        Returns bytes and public provenance; never executes SQL or downloads all
        migrations. The caller owns persistence and authorization to use bytes.
        """
        validate_frozen(frozen, expected_sha256=expected_manifest_sha256)
        entries = [item for item in frozen["migrations"] if item["path"] == path]
        require(len(entries) == 1, "migration_not_in_frozen_target")
        sources = []
        return self._source(frozen["target"]["commit"], path, entries[0]["git_blob_sha1"], sources)


def compose_images(text, version):
    """Conservative scanner for the official simple block-style image fields.

    Fail closed for unknown layouts, duplicate keys, aliases or unresolved vars;
    this is deliberately not a general YAML interpreter or Compose executor.
    """
    images, service, in_services, seen_services = {}, None, False, set()
    for line in text.splitlines():
        if line.startswith("services:"):
            require(line.strip() == "services:", "unsupported_compose_layout")
            in_services = True
            continue
        if in_services and line and not line[0].isspace() and not line.startswith("#"):
            in_services, service = False, None
        if not in_services:
            continue
        match = re.fullmatch(r"  ([a-zA-Z0-9_-]+):\s*(?:#.*)?", line)
        if match:
            service = match[1]
            require(service not in seen_services, "duplicate_compose_service")
            seen_services.add(service)
        match = re.fullmatch(r"    image:\s*(.*?)\s*(?:#.*)?", line)
        if match and service in ROLES:
            require(service not in images, "duplicate_compose_image")
            reference = match[1].strip("\"'")
            reference = re.sub(r"\$\{WEKNORA_VERSION:-[^}]+\}", version, reference)
            # Standard defaults are metadata, not the user's environment.
            reference = re.sub(r"\$\{[A-Z0-9_]+:-([A-Za-z0-9_./:-]+)\}", r"\1", reference)
            require(IMAGE.fullmatch(reference), "unsupported_compose_image")
            images[service] = reference
    require(set(images) == set(ROLES), "required_compose_images_missing")
    return images


def resolve_image(fetcher, reference, sources):
    match = IMAGE.fullmatch(reference)
    require(match, "unsupported_image_reference")
    repository, tag = match.groups()
    if "/" not in repository:
        repository = "library/" + repository
    token_url = "https://auth.docker.io/token?service=registry.docker.io&scope=repository:" + repository + ":pull"
    token_result = fetcher.get(token_url, cache=False).json()
    require(isinstance(token_result, dict), "invalid_registry_token_response")
    token = token_result.get("token") or token_result.get("access_token")
    require(isinstance(token, str) and token and "\n" not in token and "\r" not in token, "registry_token_unavailable")
    headers = {"Authorization": "Bearer " + token,
               "Accept": "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"}
    base = "https://registry-1.docker.io/v2/" + repository
    response = fetcher.get(base + "/manifests/" + tag, headers=headers)
    sources.append(response.evidence)
    document = response.json()
    require(isinstance(document, dict), "invalid_registry_manifest")
    index_digest = "sha256:" + sha256(response.body)
    entries = document.get("manifests")
    if entries is not None:
        require(isinstance(entries, list) and all(isinstance(item, dict) and
                isinstance(item.get("platform", {}), dict) for item in entries), "invalid_registry_index")
        selected = [item for item in entries if item.get("platform", {}).get("os") == "linux" and
                    item.get("platform", {}).get("architecture") == "amd64" and
                    not item.get("platform", {}).get("variant")]
        require(len(selected) == 1 and DIGEST.fullmatch(selected[0].get("digest", "")), "amd64_manifest_not_unique")
        digest = selected[0]["digest"]
        response = fetcher.get(base + "/manifests/" + digest, headers=headers)
        sources.append(response.evidence)
        require("sha256:" + sha256(response.body) == digest, "registry_digest_mismatch")
        document = response.json()
    else:
        digest = index_digest
    require(isinstance(document, dict) and document.get("schemaVersion") == 2 and
            isinstance(document.get("layers"), list) and isinstance(document.get("config"), dict), "invalid_image_manifest")
    config = document["config"].get("digest", "")
    require(DIGEST.fullmatch(config), "invalid_image_config_digest")
    if entries is None:
        config_response = fetcher.get(base + "/blobs/" + config, headers=headers)
        sources.append(config_response.evidence)
        require("sha256:" + sha256(config_response.body) == config, "image_config_digest_mismatch")
        config_doc = config_response.json()
        require(isinstance(config_doc, dict) and config_doc.get("os") == "linux" and
                config_doc.get("architecture") == "amd64", "image_config_platform_mismatch")
    return {"reference": reference, "immutable_reference": repository + ":" + tag + "@" + digest,
            "platform": "linux/amd64", "digest": digest, "index_digest": index_digest,
            "manifest_url": base + "/manifests/" + digest, "config_digest": config,
            "platform_evidence": "index_descriptor" if entries is not None else "config_blob"}


def validate_frozen(value, *, expected_sha256=None):
    """Verify a reviewed receipt before reuse; this grants no execution permission."""
    require(isinstance(value, dict) and value.get("schema_version") == 1 and
            value.get("status") == "frozen" and value.get("blocked") == [], "target_not_frozen")
    payload = {key: item for key, item in value.items() if key != "manifest_sha256"}
    require(value.get("manifest_sha256") == sha256(canonical(payload)), "frozen_manifest_hash_mismatch")
    if expected_sha256 is not None:
        require(value["manifest_sha256"] == expected_sha256, "frozen_review_identity_changed")
    target = value.get("target")
    require(isinstance(target, dict) and isinstance(target.get("release"), str) and
            VERSION.fullmatch(target["release"]) and isinstance(target.get("commit"), str) and
            COMMIT.fullmatch(target["commit"]) and value.get("requested_version") == target["release"], "frozen_target_invalid")
    compose = value.get("compose")
    require(isinstance(compose, dict) and isinstance(compose.get("sha256"), str) and
            re.fullmatch(r"[0-9a-f]{64}", compose["sha256"]), "frozen_compose_missing")
    require(value.get("platform") == "linux/amd64" and isinstance(value.get("images"), dict) and
            set(value["images"]) == set(ROLES), "frozen_image_roles_missing")
    for role, image in value["images"].items():
        require(isinstance(image, dict) and isinstance(image.get("digest"), str) and DIGEST.fullmatch(image["digest"]) and
                isinstance(image.get("immutable_reference"), str) and
                image.get("immutable_reference", "").endswith("@" + image["digest"]) and
                image.get("platform") == "linux/amd64", "frozen_image_invalid")
    require(isinstance(value.get("sources"), list) and value["sources"] and
            all(isinstance(source, dict) and source.get("freshness") in ("live", "revalidated")
                for source in value["sources"]), "frozen_sources_stale")
    require(isinstance(value.get("migrations"), list) and value["migrations"] and
            all(isinstance(item, dict) and isinstance(item.get("path"), str) and
                item["path"].startswith("migrations/versioned/") and item["path"].endswith(".sql") and
                isinstance(item.get("git_blob_sha1"), str) and COMMIT.fullmatch(item["git_blob_sha1"])
            for item in value["migrations"]), "frozen_migrations_missing")
    return value
