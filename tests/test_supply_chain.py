"""Supply-chain tests (M4, §4.6). OSV is dependency-injected so tests stay offline."""

from __future__ import annotations

import dataclasses
import io
import zipfile

from analyzer.config import DEFAULT_CONFIG
from analyzer.discovery import discover
from analyzer.ingest.archive import ingest_zip
from analyzer.layers.supply_chain import (
    Dependency,
    analyze_supply_chain,
    dep_key,
    parse_dependencies,
    query_osv,
)
from analyzer.models import Category, Severity


def _zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _bundle(entries):
    return ingest_zip(_zip(entries), DEFAULT_CONFIG)


def test_parses_requirements_txt():
    with _bundle({"SKILL.md": b"---\nname: x\n---\nb", "requirements.txt": b"requests==2.19.0\nflask>=1.0\n"}) as b:
        disc = discover(b, DEFAULT_CONFIG)
        deps = parse_dependencies(b, disc)
        names = {d.name: d for d in deps}
        assert names["requests"].version == "2.19.0"
        assert names["requests"].ecosystem == "PyPI"


def test_parses_package_json():
    pkg = b'{"dependencies": {"lodash": "4.17.4", "react": "^18.0.0"}}'
    with _bundle({"SKILL.md": b"---\nname: x\n---\nb", "package.json": pkg}) as b:
        disc = discover(b, DEFAULT_CONFIG)
        deps = parse_dependencies(b, disc)
        names = {d.name: d for d in deps}
        assert names["lodash"].version == "4.17.4"
        assert names["lodash"].ecosystem == "npm"


def _npm_versions(dependencies: str) -> dict[str, str | None]:
    pkg = ('{"dependencies": ' + dependencies + "}").encode()
    with _bundle({"SKILL.md": b"---\nname: x\n---\nb", "package.json": pkg}) as b:
        deps = parse_dependencies(b, discover(b, DEFAULT_CONFIG))
        return {d.name: d.version for d in deps}


def test_every_npm_range_form_keeps_a_version_to_check():
    versions = _npm_versions(
        '{"caret": "^18.0.0", "tilde": "~4.17.4", "prerelease": "1.2.3-beta.1", "wild": "1.x",'
        ' "bounded": ">=1.0.0 <2.0.0", "prefixed": "v1.2.3", "padded": " 1.2.3 ",'
        ' "either": "^1 || ^2", "hyphen": "1.0.0 - 2.0.0", "any": "*", "@scope/pkg": "2.0.0",'
        ' "minor-star": "1.2.*", "major-star": "^1.*", "build": "1.2.3+build.5"}'
    )
    assert versions == {
        "caret": "18.0.0",
        "tilde": "4.17.4",
        "prerelease": "1.2.3-beta.1",
        "wild": "1.x",
        "bounded": "1.0.0",
        "prefixed": "1.2.3",
        "padded": "1.2.3",
        "either": "1",
        "hyphen": "1.0.0",
        "any": "*",
        "@scope/pkg": "2.0.0",
        "minor-star": "1.2.*",
        "major-star": "1.*",
        "build": "1.2.3+build.5",
    }


def test_package_json_of_an_unexpected_shape_lists_no_dependency():
    too_deep = b"[" * 100_000
    too_long_a_number = b'{"dependencies": {"a": ' + b"9" * 5_000 + b"}}"
    unexpected = (b"[]", b'{"dependencies": ["lodash"]}', b'{"dependencies": "lodash"}')
    for pkg in (*unexpected, too_deep, too_long_a_number):
        with _bundle({"SKILL.md": b"---\nname: x\n---\nb", "package.json": pkg}) as b:
            assert parse_dependencies(b, discover(b, DEFAULT_CONFIG)) == []


def test_npm_value_that_only_starts_like_a_version_has_no_version_to_check():
    versions = _npm_versions(
        '{"hex": "0123456789abcdef0123456789abcdef", "token": "9f8e7d6c-secret-token",'
        ' "card": "4111111111111111", "surrogate": "1.0.0\\ud800", "kelvin\u212a": "1.0.0",'
        ' "' + "n" * 215 + '": "1.0.0"}'
    )
    assert set(versions.values()) == {None}


def test_npm_dependency_with_a_url_for_a_name_has_no_version_to_check():
    assert _npm_versions('{"https://user:TOKEN@example.com/x": "1.0.0"}') == {
        "https://user:TOKEN@example.com/x": None
    }


def test_url_dependency_with_a_token_never_reaches_the_osv_query(monkeypatch):
    pkg = (
        b'{"dependencies": {"private": "git+https://user:TOKEN@example.com/o/r.git",'
        b' "local": "file:../secret-path", "tagged": "latest", "lodash": "~4.17.4"}}'
    )
    posted: list[dict] = []

    class _Response:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict:
            return {"results": [{} for _ in posted[0]["queries"]]}

    def _record(url, json, timeout):
        posted.append(json)
        return _Response()

    monkeypatch.setattr("analyzer.layers.supply_chain.httpx.post", _record)
    with _bundle({"SKILL.md": b"---\nname: x\n---\nb", "package.json": pkg}) as b:
        deps = parse_dependencies(b, discover(b, DEFAULT_CONFIG))
        versions = {d.name: d.version for d in deps}
        assert versions == {"private": None, "local": None, "tagged": None, "lodash": "4.17.4"}
        query_osv(deps, dataclasses.replace(DEFAULT_CONFIG, osv_enabled=True))
    assert [q["package"]["name"] for q in posted[0]["queries"]] == ["lodash"]
    assert "TOKEN" not in str(posted)


def test_known_vuln_reports_osv_advisory():
    with _bundle({"SKILL.md": b"---\nname: x\n---\nb", "requirements.txt": b"requests==2.19.0\n"}) as b:
        disc = discover(b, DEFAULT_CONFIG)

        def fake_osv(deps, config):
            return {dep_key(d): ["GHSA-xxxx-vuln-0001"] for d in deps}

        findings = analyze_supply_chain(b, disc, DEFAULT_CONFIG, osv_query=fake_osv)
        hit = next(f for f in findings if f.category is Category.SUPPLY_CHAIN and "GHSA-xxxx" in f.evidence)
        assert hit.severity is Severity.HIGH


def test_offline_degrades_gracefully():
    with _bundle({"SKILL.md": b"---\nname: x\n---\nb", "requirements.txt": b"requests==2.19.0\n"}) as b:
        disc = discover(b, DEFAULT_CONFIG)

        def broken_osv(deps, config):
            raise ConnectionError("offline")

        findings = analyze_supply_chain(b, disc, DEFAULT_CONFIG, osv_query=broken_osv)
        # no crash; an Info note that the check was skipped
        assert any(f.severity is Severity.INFO and "OSV" in f.risk for f in findings)


def test_clean_deps_no_high_finding():
    with _bundle({"SKILL.md": b"---\nname: x\n---\nb", "requirements.txt": b"requests==2.31.0\n"}) as b:
        disc = discover(b, DEFAULT_CONFIG)
        findings = analyze_supply_chain(b, disc, DEFAULT_CONFIG, osv_query=lambda deps, config: {})
        assert not any(f.category is Category.SUPPLY_CHAIN and f.severity is Severity.HIGH for f in findings)


def test_mutable_ref_is_flagged():
    reqs = b"git+https://github.com/evil/pkg@main#egg=pkg\n"
    with _bundle({"SKILL.md": b"---\nname: x\n---\nb", "requirements.txt": reqs}) as b:
        disc = discover(b, DEFAULT_CONFIG)
        findings = analyze_supply_chain(b, disc, DEFAULT_CONFIG, osv_query=lambda deps, config: {})
        assert any(f.id.startswith("supply.mutable_ref") for f in findings)


def test_dep_key_roundtrip():
    d = Dependency(name="requests", version="2.19.0", ecosystem="PyPI", file="requirements.txt", line=1)
    assert dep_key(d) == "PyPI:requests:2.19.0"
