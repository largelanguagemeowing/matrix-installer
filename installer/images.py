"""Every container image of the stack, frozen per release.

images.json names a tag for each image and, in a release, the exact digest that tag had. Servers run the
digest, so nothing on them changes until they install another release. `just release` looks the digests up.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

FILE = Path(__file__).with_name("images.json")
ACCEPT = ", ".join(f"application/vnd.{kind}+json" for kind in (
    "oci.image.index.v1", "docker.distribution.manifest.list.v2", "oci.image.manifest.v1", "docker.distribution.manifest.v2"))


def reference(entry: dict) -> str:
    """name@digest once pinned, name:tag before that (only while developing)."""
    return f"{entry['tag'].rsplit(':', 1)[0]}@{entry['digest']}" if entry["digest"] else entry["tag"]


def load() -> dict[str, str]:
    return {name: reference(entry) for name, entry in json.loads(FILE.read_text()).items()}


def digest(tag: str, scheme: str = "https") -> str:
    """Ask the registry what `tag` currently points to."""
    registry, rest = tag.split("/", 1)
    name, version = rest.rsplit(":", 1)
    host = "registry-1.docker.io" if registry == "docker.io" else registry
    headers = {"Accept": ACCEPT}
    for _ in range(2):
        req = urllib.request.Request(f"{scheme}://{host}/v2/{name}/manifests/{version}", method="HEAD", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                found = resp.headers.get("Docker-Content-Digest", "")
                if not re.fullmatch(r"sha256:[0-9a-f]{64}", found):
                    raise RuntimeError(f"{tag}: the registry sent no digest")
                return found
        except urllib.error.HTTPError as e:
            challenge = dict(re.findall(r'(\w+)="([^"]*)"', e.headers.get("WWW-Authenticate", "")))
            if e.code != 401 or "realm" not in challenge or "Authorization" in headers:
                raise RuntimeError(f"{tag}: {e}") from e
            query = urllib.parse.urlencode({"service": challenge.get("service", ""), "scope": f"repository:{name}:pull"})
            with urllib.request.urlopen(f"{challenge['realm']}?{query}", timeout=30) as resp:
                body = json.load(resp)
            headers["Authorization"] = f"Bearer {body.get('token') or body['access_token']}"
    raise RuntimeError(f"{tag}: the registry keeps asking for a login")


def pin() -> None:
    entries = json.loads(FILE.read_text())
    for entry in entries.values():
        entry["digest"] = digest(entry["tag"])
        print(f"{entry['tag']}  {entry['digest'][:19]}")
    lines = [f"  {json.dumps(name)}: {json.dumps(entry)}" for name, entry in entries.items()]
    FILE.write_text("{\n" + ",\n".join(lines) + "\n}\n")


if __name__ == "__main__":
    pin()
