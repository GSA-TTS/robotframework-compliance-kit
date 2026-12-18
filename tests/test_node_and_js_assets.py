"""Offline unit tests for node_versions and javascript_assets (no network)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import requests

from gsa_compliance_robot.javascript_assets import JavaScriptAssetChecks
from gsa_compliance_robot.node_versions import NodeVersionChecks

nv = NodeVersionChecks()


def _types(spec: str) -> list[str]:
    return [f["type"] for f in nv.evaluate_node_version_spec(spec)]


@pytest.mark.parametrize(
    "spec",
    ["26.0.0", "v26.15.0", "26.9.3", "27.0.0-alpha.0.3.0", "27.0.0-alpha.0.1.0"],
)
def test_vulnerable_exact_versions(spec: str) -> None:
    assert _types(spec) == ["VULNERABLE_NODE_VERSION"]


@pytest.mark.parametrize(
    "spec",
    [
        "26.15.1",
        "v26.16.0",
        "27.0.0-alpha.0.4.0",
        "27.0.0",
        "24.11.1",
        "22.20.0",
        "25.2.0",
    ],
)
def test_fixed_or_unaffected_versions_pass(spec: str) -> None:
    assert _types(spec) == []


@pytest.mark.parametrize(
    "spec", ["26", "26.x", "^26.1.0", "~26.15.0", ">=26"[1:], "26.15"]
)
def test_floating_specs_that_can_resolve_into_range(spec: str) -> None:
    assert "POSSIBLY_VULNERABLE_NODE_VERSION" in _types(spec)


@pytest.mark.parametrize("spec", ["24", "^24.1.0", "~22.5.0", "22.x"])
def test_floating_specs_outside_range_pass(spec: str) -> None:
    assert _types(spec) == []


@pytest.mark.parametrize("spec", ["lts/*", "latest", "node", ""])
def test_aliases_are_unpinned(spec: str) -> None:
    assert _types(spec) == ["UNPINNED_NODE_VERSION"]


def test_custom_ranges_override_default() -> None:
    custom = NodeVersionChecks(
        '[{"id": "X", "min": "20.0.0", "max": "20.5.0", "fixed": "20.5.1"}]'
    )
    assert (
        custom.evaluate_node_version_spec("20.1.0")[0]["type"]
        == "VULNERABLE_NODE_VERSION"
    )
    assert custom.evaluate_node_version_spec("26.0.0") == []


def test_invalid_range_raises() -> None:
    with pytest.raises(ValueError, match="Invalid vulnerable range"):
        NodeVersionChecks('[{"id": "X", "min": "bad", "max": "20.5.0", "fixed": "20.5.1"}]')


def test_scan_files_extracts_all_sources() -> None:
    files = {
        ".nvmrc": "v26.1.0\n",
        "package.json": '{"engines": {"node": ">=22"}, "volta": {"node": "24.11.1"}}',
        "mise.toml": '[tools]\nnode = "26.15.0"\nnodejs = { version = "24.11.1" }\n',
        ".tool-versions": "nodejs 24.0.0\npython 3.13.0\n",
        "Dockerfile": "FROM node:26.2.0-alpine AS build\nARG NODE_VERSION=24.1.0\n",
        ".github/workflows/ci.yml": (
            "steps:\n  - uses: actions/setup-node@abc\n    with:\n"
            "      node-version: 26.15.0 # pinned\n"
            "      node-version: [24.11.1, 22.20.0]\n"
            "      node-version: ${{ matrix.node }}\n"
        ),
        "unknown.txt": "26.0.0\n",
    }
    result = nv.scan_node_versions_in_files(files)
    by_source = {(v["source"], v["spec"]) for v in result["versions"]}
    assert (".nvmrc", "v26.1.0") in by_source
    assert ("package.json", "24.11.1") in by_source
    assert ("mise.toml", "26.15.0") in by_source
    assert ("mise.toml", "24.11.1") in by_source
    assert (".tool-versions", "24.0.0") in by_source
    assert ("Dockerfile", "26.2.0") in by_source
    assert (".github/workflows/ci.yml", "26.15.0") in by_source
    assert (".github/workflows/ci.yml", "24.11.1") in by_source
    assert not any("${{" in v["spec"] for v in result["versions"])
    counts = nv.summarize_node_findings(result["findings"])
    assert counts["VULNERABLE_NODE_VERSION"] == 4


def test_scan_local_repo_and_invalid_package_json(tmp_path: Path) -> None:
    (tmp_path / ".nvmrc").write_text("# comment only\n")
    (tmp_path / "package.json").write_text("{not json")
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / ".github" / "workflows" / "ci.yml").write_text(
        "node-version: '24.1.0'\n"
    )
    result = nv.scan_local_repo_node_versions(str(tmp_path))
    assert len(result["versions"]) == 1
    assert result["findings"] == []


def test_runtime_version_missing_binary_returns_empty() -> None:
    assert nv.get_runtime_node_version("definitely-not-a-node-binary") == ""


def test_open_floor_inside_vulnerable_range_is_flagged_but_safe_floor_is_not() -> None:
    assert _types(">=26.0.0") == [
        "UNPINNED_NODE_VERSION",
        "POSSIBLY_VULNERABLE_NODE_VERSION",
        "POSSIBLY_VULNERABLE_NODE_VERSION",
    ]
    assert "POSSIBLY_VULNERABLE_NODE_VERSION" in _types(">=26.15.1")
    assert "POSSIBLY_VULNERABLE_NODE_VERSION" in _types(">=22")
    assert "POSSIBLY_VULNERABLE_NODE_VERSION" in _types(
        "^22.18.0 || ^24.11.0 || >=26.0.0"
    )


@pytest.mark.parametrize("spec", ["^26.15.1", "~26.15.1", "^27.0.0-alpha.0.4.0"])
def test_fixed_caret_and_tilde_floors_do_not_include_earlier_patches(spec: str) -> None:
    assert "POSSIBLY_VULNERABLE_NODE_VERSION" not in _types(spec)


def test_zero_major_caret_bounds_stay_minor_or_patch_locked() -> None:
    custom = NodeVersionChecks(
        '[{"id": "X", "min": "0.3.0", "max": "0.3.5", "fixed": "0.3.6"}]'
    )
    assert custom.evaluate_node_version_spec("^0.2.3") == []
    assert (
        custom.evaluate_node_version_spec("^0.3.1")[0]["type"]
        == "POSSIBLY_VULNERABLE_NODE_VERSION"
    )
    custom_patch = NodeVersionChecks(
        '[{"id": "Y", "min": "0.0.4", "max": "0.0.5", "fixed": "0.0.6"}]'
    )
    assert custom_patch.evaluate_node_version_spec("^0.0.3") == []


def test_open_range_above_all_vulnerable_versions() -> None:
    assert _types(">=27.0.0") == ["UNPINNED_NODE_VERSION"]


# ---- JavaScript assets -----------------------------------------------------

js = JavaScriptAssetChecks()
PAGE = "https://example.gov/index.html"
SRI = "sha384-" + "A" * 64


def _eval(html: str, **kw):
    assets = js.classify_script_assets(html, PAGE, **kw)
    return assets, [f["type"] for f in js.evaluate_script_assets(assets, PAGE)]


def test_self_hosted_scripts_and_modulepreload_are_listed_and_pass() -> None:
    html = (
        '<script src="/assets/uswds.min.js"></script>'
        '<link rel="modulepreload" href="app.js">'
    )
    assets, types = _eval(html)
    assert types == []
    assert js.get_vendored_asset_list(assets) == [
        "https://example.gov/app.js",
        "https://example.gov/assets/uswds.min.js",
    ]
    assert {a["origin"] for a in assets} == {"self_hosted"}


def test_inline_scripts_ignored() -> None:
    assert _eval("<script>var x=1</script>")[0] == []


def test_pinned_cdn_with_sri_passes() -> None:
    html = (
        '<script src="https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js" '
        f'integrity="{SRI}" crossorigin="anonymous"></script>'
    )
    assert _eval(html)[1] == []


@pytest.mark.parametrize(
    "src",
    [
        "https://cdn.jsdelivr.net/npm/jquery@3/dist/jquery.min.js",
        "https://cdn.jsdelivr.net/npm/jquery@latest/dist/jquery.min.js",
        "https://cdnjs.cloudflare.com/ajax/libs/jquery/3.x/jquery.min.js",
        "https://example.net/lib.js",
    ],
)
def test_unpinned_cdn_flagged(src: str) -> None:
    html = f'<script src="{src}" integrity="{SRI}" crossorigin="anonymous"></script>'
    assert _eval(html)[1] == ["UNPINNED_CDN_VERSION"]


def test_cdn_missing_sri_and_crossorigin() -> None:
    html = '<script src="https://unpkg.com/react@18.2.0/umd/react.production.min.js"></script>'
    assert _eval(html)[1] == ["MISSING_SRI"]


def test_weak_sri_and_missing_crossorigin() -> None:
    html = (
        '<script src="https://unpkg.com/react@18.2.0/x.js" '
        'integrity="sha256-' + "A" * 43 + '="></script>'
    )
    assert _eval(html)[1] == ["WEAK_SRI", "MISSING_CROSSORIGIN"]


def test_garbage_sri_flagged() -> None:
    html = '<script src="https://unpkg.com/react@18.2.0/x.js" integrity="md5-abc" crossorigin></script>'
    assert _eval(html)[1] == ["MISSING_SRI"]


def test_http_script_flagged() -> None:
    html = '<script src="http://example.gov/a.js"></script>'
    assert _eval(html)[1] == ["INSECURE_SCRIPT_URL"]


def test_first_party_host_allowlist_and_wildcard() -> None:
    html = '<script src="https://assets.example.gov/a.js"></script><script src="https://x.gsa.gov/b.js"></script>'
    assets, types = _eval(html, first_party_hosts="*.gsa.gov, assets.example.gov")
    assert types == []
    assert {a["origin"] for a in assets} == {"self_hosted"}


def test_base_href_and_protocol_relative() -> None:
    html = '<base href="https://other.example.gov/x/"><script src="//cdn.net/l@1.2.3/l.js"></script><script src="a.js"></script>'
    assets = js.classify_script_assets(html, PAGE)
    assert assets[0]["url"] == "https://cdn.net/l@1.2.3/l.js"
    assert assets[1]["url"] == "https://other.example.gov/x/a.js"


def test_probe_error_and_success(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*a, **kw):
        raise requests.ConnectionError("refused")

    monkeypatch.setattr("gsa_compliance_robot.javascript_assets.requests.get", boom)
    result = js.get_live_javascript_assets("example.gov")
    assert result["url"] == "https://example.gov"
    assert [f["type"] for f in result["findings"]] == ["PROBE_ERROR"]

    class FakeResp:
        text = '<script src="/app.js"></script>'

        def raise_for_status(self) -> None:
            return None

    monkeypatch.setattr(
        "gsa_compliance_robot.javascript_assets.requests.get", lambda *a, **kw: FakeResp()
    )
    ok = js.get_live_javascript_assets("example.gov")
    assert len(ok["assets"]) == 1
    assert ok["findings"] == []


def _vendor_entry(**kw):
    return {
        "host": "dap.digitalgov.gov",
        "path_prefix": "/Universal-Federated-Analytics-Min.js",
        "rationale": "fixed federal loader",
        "approved_by": "isso@example.gov",
        "expires": "2999-01-01",
        **kw,
    }


DAP = '<script src="https://dap.digitalgov.gov/Universal-Federated-Analytics-Min.js?agency=GSA"></script>'


def _eval_allow(entries, html=DAP):
    assets = js.classify_script_assets(html, PAGE)
    findings = js.evaluate_script_assets(assets, PAGE, entries, today="2026-12-18")
    return assets, findings


def test_approved_allowlist_entry_exempts_script() -> None:
    assets, findings = _eval_allow([_vendor_entry()])
    assert findings == []
    assert assets[0]["allowlist_status"] == "approved"


def test_pending_and_expired_and_invalid_entries() -> None:
    _, findings = _eval_allow([_vendor_entry(approved_by="")])
    assert {f["type"] for f in findings} == {"UNPINNED_CDN_VERSION", "MISSING_SRI"}
    assert {f["allowlist_status"] for f in findings} == {"pending"}

    _, expired = _eval_allow([_vendor_entry(expires="2026-12-17")])
    assert expired and {f["allowlist_status"] for f in expired} == {"expired"}


@pytest.mark.parametrize("expiry", ["garbage", "2999-99-99", "29990101"])
def test_invalid_expiry_never_authorizes_exception(expiry: str) -> None:
    _, findings = _eval_allow([_vendor_entry(expires=expiry)])
    assert {f["allowlist_status"] for f in findings} == {"invalid"}


def test_allowlist_does_not_match_other_path_or_host() -> None:
    other = '<script src="https://dap.digitalgov.gov/other.js"></script>'
    assert _eval_allow([_vendor_entry()], other)[1]
    elsewhere = '<script src="https://evil.example.net/Universal-Federated-Analytics-Min.js"></script>'
    assert _eval_allow([_vendor_entry()], elsewhere)[1]


def test_http_allowlist_retains_pin_and_sri_findings() -> None:
    http = DAP.replace("https://", "http://")
    assert {f["type"] for f in _eval_allow([_vendor_entry()], http)[1]} == {
        "INSECURE_SCRIPT_URL",
        "UNPINNED_CDN_VERSION",
        "MISSING_SRI",
    }


@pytest.mark.parametrize("digest", ["sha384-AAA", "sha512-AAAA", "sha384-" + "A" * 63])
def test_wrong_digest_length_or_padding_fails_sri(digest: str) -> None:
    html = f'<script src="https://cdn.net/a@1.2.3/a.js" integrity="{digest}" crossorigin></script>'
    assert "MISSING_SRI" in _eval(html)[1]


def test_allowlist_file_loading_and_validation(tmp_path: Path) -> None:
    good = tmp_path / "a.json"
    good.write_text(json.dumps({"schema_version": 1, "entries": [_vendor_entry()]}))
    assert js.load_vendor_allowlist(str(good))[0]["host"] == "dap.digitalgov.gov"
    assert js.load_vendor_allowlist("") == []
    assert js.load_vendor_allowlist(str(tmp_path / "missing.json")) == []

    not_obj = tmp_path / "not_obj.json"
    not_obj.write_text("[]")
    with pytest.raises(ValueError, match="allowlist object"):
        js.load_vendor_allowlist(str(not_obj))

    bad_entry = tmp_path / "bad_entry.json"
    bad_entry.write_text(json.dumps({"schema_version": 1, "entries": ["x"]}))
    with pytest.raises(ValueError, match="entry must be an object"):
        js.load_vendor_allowlist(str(bad_entry))

    bad = tmp_path / "b.json"
    bad.write_text(json.dumps({"schema_version": 1, "entries": [{"host": "x.gov"}]}))
    with pytest.raises(ValueError, match="rationale"):
        js.load_vendor_allowlist(str(bad))

    wrong = tmp_path / "c.json"
    wrong.write_text(json.dumps({"schema_version": 2, "entries": []}))
    with pytest.raises(ValueError, match="schema_version"):
        js.load_vendor_allowlist(str(wrong))


VENDORED = (
    '<script src="/assets/vendor/uswds-3.8.0.min.js"></script>'
    '<script src="/js/app.js"></script>'
)
NPM_CFG = 'updates:\n  - package-ecosystem: "npm"\n    directory: "/"\n'


def _mon(html: str, config: str, manifest: bool) -> list[str]:
    assets = js.classify_script_assets(html, PAGE)
    return [
        f["type"]
        for f in js.evaluate_vendored_monitoring(assets, config, manifest, "r")
    ]


def test_vendored_scripts_without_dependabot_are_flagged() -> None:
    assert _mon(VENDORED, "", False) == ["VENDORED_JS_UNMONITORED"]
    assert _mon(VENDORED, NPM_CFG, False) == ["VENDORED_JS_UNMONITORED"]
    gha = 'updates:\n  - package-ecosystem: "github-actions"\n    directory: "/"\n'
    assert _mon(VENDORED, gha, True) == ["VENDORED_JS_UNMONITORED"]


def test_vendored_scripts_with_npm_or_submodule_pass() -> None:
    assert _mon(VENDORED, NPM_CFG, True) == []
    assert (
        _mon(
            VENDORED,
            'updates:\n  - package-ecosystem: gitsubmodule\n    directory: "/"\n',
            False,
        )
        == []
    )
    assert (
        _mon(
            VENDORED,
            'updates:\n  - package-ecosystem: npm\n    directories: ["/", "/other"]\n',
            True,
        )
        == []
    )


def test_first_party_app_js_alone_is_not_vendored() -> None:
    assert _mon('<script src="/js/app.js"></script>', "", False) == []


@pytest.mark.parametrize(
    "config",
    [
        "# package-ecosystem: npm\nupdates: []",
        'updates:\n  - package-ecosystem: npm\n    directory: "/other"\n',
    ],
)
def test_comments_and_unrelated_dependabot_directories_do_not_cover_root(
    config: str,
) -> None:
    assert _mon(VENDORED, config, True) == ["VENDORED_JS_UNMONITORED"]


def test_malformed_dependabot_config_is_explicit_error() -> None:
    with pytest.raises(ValueError, match="Dependabot"):
        _mon(VENDORED, "updates: [", True)
    with pytest.raises(ValueError, match="updates list"):
        _mon(VENDORED, "updates: 123", True)
