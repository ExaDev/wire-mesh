#!/usr/bin/env python3
"""Checks publishable workspace crates against [workspace.package].version and lists crates for packaging or crates.io publishing.

A workspace crate is publishable when its manifest does not set `publish = false` (reported by `cargo metadata` as `"publish": []`). All publishable crates share `[workspace.package].version` and require each sibling path dependency at that version so `cargo package`, `cargo publish` and `cargo-deny`'s `wildcards = "deny"` succeed cleanly.

Usage:
  crate-versions.py check        fails when publishable crates disagree with `[workspace.package].version` or any sibling path dependency uses another requirement
  crate-versions.py published    prints `-p` and `<crate>` lines in topological dependency order for `cargo package --list` and `cargo publish --dry-run`
  crate-versions.py unpublished  prints `-p` and `<crate>` lines in dependency order for publishable crates whose version is not yet on crates.io, failing if any crate has never been published

Requires Python 3.9+ standard library only; `check` and `published` also invoke `cargo metadata` inside `rust/`.
"""
from __future__ import annotations

import heapq
import json
import re
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
RUST = ROOT / "rust"
# The sparse index serves one JSON-lines file per crate without API rate limits.
INDEX = "https://index.crates.io"
USER_AGENT = "wire-mesh-release (https://github.com/ExaDev/wire-mesh)"


@dataclass(frozen=True)
class Crate:
    """A publishable workspace crate and its sibling path dependencies."""

    name: str
    version: str
    manifest: Path
    # Sibling path dependencies from publishable crates targeting this crate: `(dependant, req)`.
    required_at: tuple[tuple[str, str], ...]
    # Non-dev path dependencies of this crate onto unpublished workspace crates.
    unpublished_deps: tuple[str, ...]


def read_metadata() -> dict[str, object]:
    """Reads `cargo metadata --locked --no-deps --format-version 1` inside `rust/`."""
    output = subprocess.run(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
        cwd=RUST,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    loaded: object = json.loads(output)
    if not isinstance(loaded, dict):
        raise SystemExit("cargo metadata did not print an object")
    return loaded


def workspace_package_version(manifest_path: Path | None = None) -> str:
    """Reads `[workspace.package].version` from `rust/Cargo.toml`."""
    path = manifest_path or (RUST / "Cargo.toml")
    in_section = False
    for raw_line in path.read_text().splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("["):
            in_section = line == "[workspace.package]"
            continue
        if in_section:
            match = re.fullmatch(r'version\s*=\s*"([^"]+)"', line)
            if match:
                return match.group(1)
    raise SystemExit(f"{path} does not set [workspace.package].version")


def topological_order(publishable_entries: dict[str, dict[str, object]]) -> list[str]:
    """Returns publishable crate names ordered so dependencies come before dependants."""
    names = set(publishable_entries)
    deps_of: dict[str, set[str]] = {name: set() for name in names}
    dependents_of: dict[str, list[str]] = {name: [] for name in names}
    for name, entry in publishable_entries.items():
        dependencies = entry.get("dependencies", [])
        if not isinstance(dependencies, list):
            continue
        for dependency in dependencies:
            if not isinstance(dependency, dict):
                continue
            target = dependency.get("name")
            if not isinstance(target, str) or target not in names or target == name:
                continue
            if dependency.get("path") is None or dependency.get("kind") == "dev":
                continue
            if target not in deps_of[name]:
                deps_of[name].add(target)
                dependents_of[target].append(name)

    in_degree = {name: len(deps) for name, deps in deps_of.items()}
    ready = [name for name, degree in in_degree.items() if degree == 0]
    heapq.heapify(ready)
    order: list[str] = []
    while ready:
        current = heapq.heappop(ready)
        order.append(current)
        for dependent in sorted(dependents_of[current]):
            in_degree[dependent] -= 1
            if in_degree[dependent] == 0:
                heapq.heappush(ready, dependent)

    if len(order) != len(names):
        raise SystemExit("cycle detected across publishable workspace crate dependencies")
    return order


def published_crates(metadata: dict[str, object]) -> list[Crate]:
    """Every workspace crate whose manifest allows publishing, in topological dependency order."""
    packages = metadata.get("packages")
    if not isinstance(packages, list):
        raise SystemExit("cargo metadata has no packages list")
    entries = [entry for entry in packages if isinstance(entry, dict)]
    by_name = {str(entry["name"]): entry for entry in entries}
    # `publish = false` is reported as an empty list of registries; an omitted setting is null.
    publishable_entries = {name: entry for name, entry in by_name.items() if entry.get("publish") != []}
    unpublished_names = set(by_name) - set(publishable_entries)

    crates: list[Crate] = []
    for name in topological_order(publishable_entries):
        entry = publishable_entries[name]
        required_at: list[tuple[str, str]] = []
        for other_name, other in publishable_entries.items():
            other_deps = other.get("dependencies", [])
            if not isinstance(other_deps, list):
                continue
            for dependency in other_deps:
                if isinstance(dependency, dict) and dependency.get("name") == name and dependency.get("path") is not None:
                    required_at.append((other_name, str(dependency.get("req"))))

        unpublished_deps: list[str] = []
        own_deps = entry.get("dependencies", [])
        if isinstance(own_deps, list):
            for dependency in own_deps:
                if not isinstance(dependency, dict):
                    continue
                target = dependency.get("name")
                if isinstance(target, str) and target in unpublished_names and dependency.get("path") is not None and dependency.get("kind") != "dev":
                    unpublished_deps.append(target)

        crates.append(
            Crate(
                name=name,
                version=str(entry["version"]),
                manifest=Path(str(entry["manifest_path"])),
                required_at=tuple(sorted(set(required_at))),
                unpublished_deps=tuple(sorted(set(unpublished_deps))),
            )
        )
    return crates


def problems_in(crates: list[Crate], expected: str) -> list[str]:
    """Returns inconsistencies between publishable crates, `[workspace.package].version` and sibling path requirements."""
    problems: list[str] = []
    if not crates:
        problems.append("the workspace publishes no crate")
        return problems

    allowed_reqs = (f"^{expected}", f"={expected}", expected)
    for crate in crates:
        if crate.version != expected:
            problems.append(f"{crate.name}: version {crate.version}, expected {expected} from [workspace.package].version")
        for target in crate.unpublished_deps:
            problems.append(f"{crate.name}: depends on unpublished workspace crate {target}")
        for dependant, requirement in crate.required_at:
            if requirement not in allowed_reqs:
                problems.append(f"{dependant} requires {crate.name} at {requirement}, expected ^{expected}, ={expected} or {expected}")
    return problems


def index_path(name: str) -> str:
    """The path of a crate's entry in the crates.io sparse index, sharded by name length and leading characters."""
    lowered = name.lower()
    if len(lowered) <= 2:
        return f"{len(lowered)}/{lowered}"
    if len(lowered) == 3:
        return f"3/{lowered[0]}/{lowered}"
    return f"{lowered[:2]}/{lowered[2:4]}/{lowered}"


def indexed_versions(name: str) -> set[str] | None:
    """Returns every version crates.io holds for `name`, or None if crates.io has never held it."""
    request = urllib.request.Request(f"{INDEX}/{index_path(name)}", headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            body = response.read().decode()
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise
    return {str(json.loads(line)["vers"]) for line in body.splitlines() if line.strip()}


def unpublished(crates: list[Crate], lookup: Callable[[str], set[str] | None]) -> tuple[list[Crate], list[Crate]]:
    """Splits crates into those whose current version is missing from crates.io and those crates.io has never held."""
    missing: list[Crate] = []
    never: list[Crate] = []
    for crate in crates:
        held = lookup(crate.name)
        if held is None:
            never.append(crate)
        elif crate.version not in held:
            missing.append(crate)
    return missing, never


def arguments(crates: list[Crate]) -> str:
    """Formats `-p <crate>` pairs one token per line for `mapfile -t` and `read -a`."""
    return "".join(f"-p\n{crate.name}\n" for crate in crates)


def main(argv: list[str]) -> int:
    command = argv[1] if len(argv) > 1 else ""
    if command == "check" and len(argv) == 2:
        problems = problems_in(published_crates(read_metadata()), workspace_package_version())
        for problem in problems:
            print(problem, file=sys.stderr)
        return 1 if problems else 0
    if command == "published" and len(argv) == 2:
        sys.stdout.write(arguments(published_crates(read_metadata())))
        return 0
    if command == "unpublished" and len(argv) == 2:
        missing, never = unpublished(published_crates(read_metadata()), indexed_versions)
        if never:
            names = " ".join(crate.name for crate in never)
            print(
                f"crates.io has never held {names}. Trusted publishing configures a crate that already exists on crates.io, so publish each crate's initial release with an API token (or register a pending publisher) and configure its trusted publisher for this repository before running this job.",
                file=sys.stderr,
            )
            return 1
        sys.stdout.write(arguments(missing))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
