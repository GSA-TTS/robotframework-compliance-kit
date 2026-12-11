*** Settings ***
Documentation       Read-only POA&M validation harness and GET-only GitHub evidence keywords.
...
...                 Backed by gsa_compliance_robot.poam_validation.PoamObservationRecorder
...                 and gsa_compliance_robot.github_evidence.ReadOnlyGitHubEvidenceCollector.
Library             gsa_compliance_robot.poam_validation.PoamObservationRecorder    AS    GsaPoamRecorder
Library             gsa_compliance_robot.github_evidence.ReadOnlyGitHubEvidenceCollector    AS    GsaGitHubEvidence


*** Keywords ***
Run POA&M Validation Preflight
    [Documentation]    Verify confined output directory, tier label, and boolean env presence.
    [Arguments]    ${run_dir}    ${tier}=a    ${required_env_vars}=${NONE}
    ${result}=    GsaPoamRecorder.Run Poam Preflight Check
    ...    output_dir=${run_dir}    tier=${tier}    required_env_vars=${required_env_vars}
    RETURN    ${result}

Start POA&M Observation Run
    [Documentation]    Initialize a run-confined redacted observation session and return its run_id.
    [Arguments]    ${run_dir}    ${run_id}=${EMPTY}    ${tier}=a
    ${active_run_id}=    GsaPoamRecorder.Start Poam Observation Run
    ...    output_dir=${run_dir}    run_id=${run_id}    tier=${tier}
    RETURN    ${active_run_id}

Record POA&M Observation
    [Documentation]    Record a redacted observation entry without raising Skip or Fail exceptions.
    [Arguments]    ${check_id}    ${control_id}    ${poam_id}    ${passed}    ${poam_open}=${FALSE}    ${summary}=${EMPTY}    ${details}=${NONE}
    ${entry}=    GsaPoamRecorder.Record Poam Observation
    ...    check_id=${check_id}    control_id=${control_id}    poam_id=${poam_id}
    ...    passed=${passed}    poam_open=${poam_open}    summary=${summary}    details=${details}
    RETURN    ${entry}

Evaluate POA&M Check
    [Documentation]    Record a POA&M check and apply poam-open SKIP (not_met_known_gap) or FAIL semantics.
    [Arguments]    ${check_id}    ${control_id}    ${poam_id}    ${passed}    ${poam_open}=${FALSE}    ${summary}=${EMPTY}    ${details}=${NONE}
    ${entry}=    GsaPoamRecorder.Evaluate Poam Check
    ...    check_id=${check_id}    control_id=${control_id}    poam_id=${poam_id}
    ...    passed=${passed}    poam_open=${poam_open}    summary=${summary}    details=${details}
    RETURN    ${entry}

Write POA&M Observations
    [Documentation]    Persist all recorded observations to <output_dir>/<filename> and return the path.
    [Arguments]    ${filename}=observations.json
    ${written_path}=    GsaPoamRecorder.Write Poam Observations    filename=${filename}
    RETURN    ${written_path}

Configure Read-Only GitHub Evidence
    [Documentation]    Configure the GET-only GitHub evidence collector for owner/repo.
    [Arguments]    ${repo}    ${token}=${EMPTY}
    ${configured}=    GsaGitHubEvidence.Configure Github Evidence    repo=${repo}    token=${token}
    RETURN    ${configured}

Validate Read-Only GitHub Subpath
    [Documentation]    Verify that subpath is in the GET-only repository evidence allowlist.
    [Arguments]    ${subpath}
    ${validated}=    GsaGitHubEvidence.Validate Readonly Subpath    subpath=${subpath}
    RETURN    ${validated}
