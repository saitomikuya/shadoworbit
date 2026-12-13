"""Stage immutable multi-platform images, then promote only tested digests.

Uses the Docker credential store via crane. No passwords pass through the
command line or job outputs. Re-running a release reuses its original index.
"""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

IMAGES = ("shadoworbit", "shadoworbit-agent")
ARCHES = ("amd64", "arm64")


def crane(*args, optional=False):
    result = subprocess.run(["crane", *args], text=True, capture_output=True)
    if result.returncode == 0:
        return result.stdout.strip()
    if optional and "MANIFEST_UNKNOWN" in result.stderr:
        return None
    # Avoid copying registry response bodies or signed URLs into public logs.
    raise RuntimeError(f"crane {args[0]} failed for {args[1]} (exit {result.returncode})")


def digest(ref, optional=False):
    value = crane("digest", ref, optional=optional)
    if value is not None and not re.fullmatch(r"sha256:[a-f0-9]{64}", value):
        raise RuntimeError("invalid manifest digest for " + ref)
    return value


def require_digest(ref, expected):
    if digest(ref) != expected:
        raise RuntimeError(f"unexpected digest for {ref}, expected {expected}")


def verify_index(repo, index, version, commit):
    manifest = json.loads(crane("manifest", repo + "@" + index))
    variants = {}
    for entry in manifest.get("manifests", []):
        platform = entry["platform"]
        arch = platform["architecture"]
        if platform["os"] == "unknown" and arch == "unknown":
            continue  # BuildKit attestations
        if platform["os"] != "linux" or arch not in ARCHES or arch in variants:
            raise RuntimeError("unexpected image platform in " + repo)
        variants[arch] = entry["digest"]
    if set(variants) != set(ARCHES):
        raise RuntimeError("incomplete image index for " + repo)
    for arch, child in variants.items():
        data = json.loads(crane("config", f"{repo}@{child}"))
        labels = data["config"].get("Labels") or {}
        if (data["os"] != "linux" or data["architecture"] != arch or
                labels.get("org.opencontainers.image.version") != version or
                labels.get("org.opencontainers.image.revision") != commit):
            raise RuntimeError(f"mismatched {repo} linux/{arch} labels")
    return variants


def tag_fixed(repo, label, index):
    ref = repo + ":" + label
    old = digest(ref, optional=True)
    if old and old != index:
        raise RuntimeError("refusing to replace existing tag " + ref)
    if not old:
        crane("tag", repo + "@" + index, label)
    require_digest(ref, index)


def stage(roots, version, commit):
    release = version != "main"
    sha_tag = ("sha-" if release else "main-") + commit
    indices = {}
    for image in IMAGES:
        src = roots[0] + "/" + image
        fixed = src + ":" + (version if release else sha_tag)
        # A retry may have built newer layers. Pin all subsequent steps to
        # the original release if it already exists, checking both labels.
        index = digest(fixed, optional=True)
        if not index:
            index = digest(src + ":" + os.environ["CANDIDATE"])
        variants = verify_index(src, index, version, commit)
        for root in roots:
            repo = root + "/" + image
            if repo != src and digest(repo + ":" + sha_tag, optional=True) is None:
                crane("copy", src + "@" + index, repo + ":" + sha_tag)
            tag_fixed(repo, sha_tag, index)
            if release:
                tag_fixed(repo, version, index)
            if repo != src and verify_index(repo, index, version, commit) != variants:
                raise RuntimeError("registry manifests differ")
        indices[image] = index
        print(image, index, variants)
    return indices


def verify(roots, version, commit, indices):
    label = version if version != "main" else "main-" + commit
    for image in IMAGES:
        for root in roots:
            repo = root + "/" + image
            require_digest(repo + ":" + label, indices[image])
            verify_index(repo, indices[image], version, commit)


def promote(roots, version, indices):
    label = "latest" if version != "main" else "main"
    old = {}
    for root in roots:
        for name in IMAGES:
            repo = root + "/" + name
            old[repo] = digest(repo + ":" + label, optional=True)
    print("Previous digests", json.dumps(old, sort_keys=True), flush=True)
    changed = []
    try:
        for repo, previous in old.items():
            target = indices[repo.rsplit("/", 1)[1]]
            ref = repo + ":" + label
            if digest(ref, optional=True) != previous:
                raise RuntimeError("concurrent tag change detected for " + ref)
            if target != previous:
                changed.append((repo, previous, target))
                crane("tag", repo + "@" + target, label)
            require_digest(ref, target)
            print(ref, target)
    except BaseException:
        for repo, previous, target in reversed(changed):
            ref = repo + ":" + label
            try:
                current = digest(ref, optional=True)
                if current == previous:
                    continue
                if not previous or current != target:
                    print("::warning::Review manually, no safe previous tag for " + ref)
                    continue
                crane("tag", repo + "@" + previous, label)
                require_digest(ref, previous)
                print("Restored", ref, previous)
            except Exception:
                print(f"::error::Restore {ref} to {previous} manually")
        raise


def main():
    action = sys.argv[1]
    version, commit = os.environ["VERSION"], os.environ["GITHUB_SHA"]
    if not re.fullmatch(r"main|v\d+\.\d+\.\d+", version) or not re.fullmatch("[a-f0-9]{40}", commit):
        raise ValueError("invalid release identity")
    roots = ["ghcr.io/" + os.environ["GITHUB_REPOSITORY_OWNER"].lower()]
    if os.environ.get("HUB_ENABLED") == "true" and version != "main":
        username = os.environ["HUB_USER"]
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{1,63}", username):
            raise ValueError("invalid Docker Hub namespace")
        roots.append("docker.io/" + username)

    if action == "stage":
        indices = stage(roots, version, commit)
        with Path(os.environ["GITHUB_OUTPUT"]).open("a") as out:
            print("indices=" + json.dumps(indices, separators=(",", ":")), file=out)
        return
    indices = json.loads(os.environ["INDICES"])
    verify(roots, version, commit, indices)
    if action == "smoke":
        arch = os.environ["ARCH"]
        if arch not in ARCHES:
            raise ValueError("unknown target architecture")
        platform = "linux/" + arch
        for root in roots:
            refs = [root + "/" + name + "@" + indices[name] for name in IMAGES]
            for ref in refs:
                subprocess.run(["docker", "pull", "--platform", platform, ref], check=True)
            subprocess.run(["bash", "tests/images/run.sh", *refs, platform, version, commit], check=True)
    elif action == "promote":
        promote(roots, version, indices)
        with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a") as out:
            print("## " + version + "\n\n" + commit + "\n", file=out)
            for root in roots:
                for name in IMAGES:
                    print(f"- `{root}/{name}@{indices[name]}`", file=out)
    else:
        raise ValueError("unrecognized command")


if __name__ == "__main__":
    main()
