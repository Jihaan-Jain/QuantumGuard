"""Project inventory: the packages a repository *publishes* and the packages it *declares as dependencies*.

The platform joins these across repositories to build a dependency graph (repo A depends on repo B when A
declares a package B publishes), which feeds blast-radius risk. Identities are package URLs without versions,
because the graph links packages, not releases.

Only build files in MAIN context count: a test-fixture pom does not make a repo publish anything.
Unresolvable coordinates (`${...}` with no matching property) are skipped, never guessed.
"""
from __future__ import annotations

import re
import tomllib
import xml.etree.ElementTree as ET

from .models import CodeContext
from .repo import RepoFile, classify_context
from .scanners.dependencies import _GRADLE, _REQ

MAX_ENTRIES = 5000
_GRADLE_TEST_CONF = re.compile(r"^\s*test\w*\s*[(\s'\"]", re.I)   # testImplementation, testRuntimeOnly ...
_DEV_GROUP = re.compile(r"test|dev|doc|lint|type|bench", re.I)   # python extras / requirement files not shipped
_MAVEN_PART = re.compile(r"^[A-Za-z0-9_.\-]{1,200}$")


def maven_purl(group: str, artifact: str) -> str | None:
    if _MAVEN_PART.match(group or "") and _MAVEN_PART.match(artifact or ""):
        return f"pkg:maven/{group}/{artifact}"
    return None


def pypi_purl(name: str) -> str | None:
    norm = re.sub(r"[-_.]+", "-", (name or "").strip()).lower()   # PEP 503 normalisation
    return f"pkg:pypi/{norm}" if re.fullmatch(r"[a-z0-9][a-z0-9\-]{0,199}", norm) else None


def _strip_ns(root: ET.Element) -> ET.Element:
    for el in root.iter():
        if "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    return root


def _pom(text: str) -> tuple[set[str], set[str]]:
    try:
        root = _strip_ns(ET.fromstring(text))       # expat: no external entities
    except ET.ParseError:
        return set(), set()
    props = {p.tag: (p.text or "").strip() for p in root.findall("./properties/*")}
    group = (root.findtext("groupId") or root.findtext("parent/groupId") or "").strip()
    artifact = (root.findtext("artifactId") or "").strip()
    props.update({"project.groupId": group, "project.artifactId": artifact, "groupId": group})

    def resolve(v: str) -> str:
        return re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m.group(1), m.group(0)), (v or "").strip())

    comps = {p for p in [maven_purl(group, artifact)] if p}
    deps = set()
    # <dependencyManagement> only pins versions; it is not a dependency
    managed = {id(d) for d in root.findall("./dependencyManagement//dependency")}
    for dep in root.iter("dependency"):
        if id(dep) in managed or (dep.findtext("scope") or "").strip() == "test":
            continue   # test-scoped dependencies do not ship, so they add no blast radius
        p = maven_purl(resolve(dep.findtext("groupId", "")), resolve(dep.findtext("artifactId", "")))
        if p:
            deps.add(p)
    return comps, deps


def _gradle(text: str) -> tuple[set[str], set[str]]:
    deps = set()
    for line in text.splitlines():
        if line.strip().startswith("//") or _GRADLE_TEST_CONF.match(line):
            continue
        for m in _GRADLE.finditer(line):
            if p := maven_purl(m.group(1), m.group(2)):
                deps.add(p)
    return set(), deps   # Gradle's own coordinates need settings.gradle + group: not inferred (documented gap)


def _pyproject(text: str) -> tuple[set[str], set[str]]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return set(), set()
    project = data.get("project", {})
    poetry = data.get("tool", {}).get("poetry", {})
    comps = {p for p in [pypi_purl(project.get("name") or poetry.get("name") or "")] if p}
    specs = list(project.get("dependencies", []))
    for name, group in project.get("optional-dependencies", {}).items():
        if not _DEV_GROUP.search(name):
            specs.extend(group)
    specs.extend(k for k in poetry.get("dependencies", {}) if k.lower() != "python")
    deps = {p for s in specs if (m := _REQ.match(s)) and (p := pypi_purl(m.group(1)))}
    return comps, deps


def _requirements(text: str) -> tuple[set[str], set[str]]:
    deps = set()
    for line in text.splitlines():
        body = line.split("#")[0]
        if body.strip() and not body.strip().startswith("-") and (m := _REQ.match(body)):
            if p := pypi_purl(m.group(1)):
                deps.add(p)
    return set(), deps


def build_inventory(files: list[RepoFile], texts: dict[str, str]) -> dict[str, list[str]]:
    components: set[str] = set()
    dependencies: set[str] = set()
    for f in files:
        if f.kind != "build" or f.rel_path not in texts or classify_context(f.rel_path) != CodeContext.MAIN:
            continue
        name = f.abs_path.name
        if name == "pom.xml":
            c, d = _pom(texts[f.rel_path])
        elif name.startswith("build.gradle"):
            c, d = _gradle(texts[f.rel_path])
        elif name == "pyproject.toml":
            c, d = _pyproject(texts[f.rel_path])
        elif _DEV_GROUP.search(name):
            continue
        else:
            c, d = _requirements(texts[f.rel_path])
        components |= c
        dependencies |= d
    dependencies -= components            # modules of the same multi-module repo are not external deps
    return {"components": sorted(components)[:MAX_ENTRIES], "dependencies": sorted(dependencies)[:MAX_ENTRIES]}
