*** Settings ***
Documentation       Generic, reusable keywords for (1) Node.js version policy
...                 (CVE-2026-143945 by default) and (2) live-site third-party
...                 JavaScript asset policy (self-hosted, or CDN with pinned
...                 version + Subresource Integrity).
...
...                 Findings are dicts ``{feature, type, expected, actual, source}``
...                 and can be appended straight onto a compliance ``${discrepancies}`` list.
...                 Backed by ``gsa_compliance_robot.node_versions.NodeVersionChecks``
...                 and ``gsa_compliance_robot.javascript_assets.JavaScriptAssetChecks``.

Library             Collections
Library             OperatingSystem
Library             RequestsLibrary
Library             gsa_compliance_robot.node_versions.NodeVersionChecks    ${NODE_VULNERABLE_RANGES}    AS    NodeVersion
Library             gsa_compliance_robot.javascript_assets.JavaScriptAssetChecks    AS    JsAssets


*** Variables ***
${NODE_VULNERABLE_RANGES}       ${EMPTY}
${JS_FIRST_PARTY_HOSTS}         ${EMPTY}
${JS_VENDOR_ALLOWLIST}          ${EMPTY}


*** Keywords ***
Check Local Repo Node Versions
    [Documentation]    Scan a local checkout (.nvmrc, .node-version, .tool-versions, mise.toml,
    ...    package.json engines/volta, Dockerfile FROM node:, workflow node-version).
    ...    Returns ``{versions, findings}``.
    [Arguments]    ${repo_root}
    ${result}=    NodeVersion.Scan Local Repo Node Versions    ${repo_root}
    RETURN    ${result}

Check Node Versions In Files
    [Documentation]    Evaluate an in-memory ``{path: text}`` dict (e.g. files fetched via the GitHub contents API).
    [Arguments]    ${files}
    ${result}=    NodeVersion.Scan Node Versions In Files    ${files}
    RETURN    ${result}

Check Runtime Node Version
    [Documentation]    Evaluate ``node --version`` of the machine running the suite. Returns findings (empty if node is absent).
    ${version}=    NodeVersion.Get Runtime Node Version
    IF    '${version}' == ''
        Log    node not found on PATH; runtime check skipped    level=WARN
        RETURN    @{EMPTY}
    END
    ${findings}=    NodeVersion.Evaluate Node Version Spec    ${version}    runtime:node --version
    RETURN    ${findings}

Check Repo Node Versions Via GitHub
    [Documentation]    Fetch Node-related files from ``${org}/${repo}`` over an initialized GitHub
    ...    session (``${session_name}``) and evaluate them. Returns ``{versions, findings}``.
    [Arguments]    ${org}    ${repo}    ${session_name}=github_session
    ${files}=    Create Dictionary
    @{paths}=    Create List    .nvmrc    .node-version    .tool-versions    mise.toml    .mise.toml    package.json    Dockerfile
    FOR    ${path}    IN    @{paths}
        ${text}=    Fetch Repo Text File    ${org}    ${repo}    ${path}    ${session_name}
        IF    $text is not None    Set To Dictionary    ${files}    ${path}    ${text}
    END
    ${listing}=    GET On Session    ${session_name}    /repos/${org}/${repo}/contents/.github/workflows    expected_status=any
    IF    ${listing.status_code} != 404
        Should Be Equal As Integers    ${listing.status_code}    200    GitHub workflow listing failed for ${org}/${repo}
        FOR    ${entry}    IN    @{listing.json()}
            ${name}=    Get From Dictionary    ${entry}    name
            IF    $name.endswith(('.yml', '.yaml'))
                ${wf}=    Fetch Repo Text File    ${org}    ${repo}    .github/workflows/${name}    ${session_name}
                IF    $wf is not None    Set To Dictionary    ${files}    .github/workflows/${name}    ${wf}
            END
        END
    END
    ${result}=    NodeVersion.Scan Node Versions In Files    ${files}
    RETURN    ${result}

Fetch Repo Text File
    [Documentation]    Return decoded file text via the GitHub contents API, or ${NONE} if absent.
    [Arguments]    ${org}    ${repo}    ${path}    ${session_name}=github_session
    ${resp}=    GET On Session    ${session_name}
    ...    /repos/${org}/${repo}/contents/${path}
    ...    headers=${{ {"Accept": "application/vnd.github.raw+json"} }}
    ...    expected_status=any
    IF    ${resp.status_code} == 404    RETURN    ${NONE}
    Should Be Equal As Integers    ${resp.status_code}    200    GitHub file read failed for ${org}/${repo}/${path}
    RETURN    ${resp.text}

Check Site JavaScript Assets
    [Documentation]    GET the live ``${site_url}`` and return ``{url, assets, findings}``.
    ...    ``assets`` is the full list (url, host, origin self_hosted|third_party, integrity, pinned_version).
    [Arguments]    ${site_url}    ${first_party_hosts}=${JS_FIRST_PARTY_HOSTS}    ${allowlist_path}=${JS_VENDOR_ALLOWLIST}
    ${result}=    JsAssets.Get Live Javascript Assets    ${site_url}    ${first_party_hosts}    ${allowlist_path}
    RETURN    ${result}

Check Vendored JavaScript Monitoring Via GitHub
    [Documentation]    Flag self-hosted, vendored-looking scripts when ``${org}/${repo}`` has no Dependabot
    ...    ``npm`` (+ package.json) or ``gitsubmodule`` coverage. Returns a findings list.
    [Arguments]    ${assets}    ${org}    ${repo}    ${session_name}=github_session
    ${config}=    Fetch Repo Text File    ${org}    ${repo}    .github/dependabot.yml    ${session_name}
    IF    $config is None
        ${config}=    Fetch Repo Text File    ${org}    ${repo}    .github/dependabot.yaml    ${session_name}
    END
    ${manifest}=    Fetch Repo Text File    ${org}    ${repo}    package.json    ${session_name}
    ${config}=    Set Variable If    $config is None    ${EMPTY}    ${config}
    ${present}=    Evaluate    $manifest is not None
    ${findings}=    JsAssets.Evaluate Vendored Monitoring    ${assets}    ${config}    ${present}    github.com/${org}/${repo}
    RETURN    ${findings}

Get Vendored JavaScript Asset List
    [Documentation]    Return sorted URLs of self-hosted scripts from ``Check Site JavaScript Assets`` output.
    [Arguments]    ${assets}
    ${urls}=    JsAssets.Get Vendored Asset List    ${assets}
    RETURN    ${urls}
