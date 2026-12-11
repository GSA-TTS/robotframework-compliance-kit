*** Settings ***
Documentation       Smoke suite exercising every exported keyword in poam_validation.resource.
Library             OperatingSystem
Resource            ../../src/gsa_compliance_robot/resources/poam_validation.resource


*** Test Cases ***
POA&M Validation Harness Keywords Resolve And Run
    ${out_dir}=    Set Variable    ${TEMPDIR}/rf_smoke_poam_validation
    ${preflight}=    Run POA&M Validation Preflight    ${out_dir}    tier=a
    Should Be True    ${preflight}[ok]
    ${run_id}=    Start POA&M Observation Run    ${out_dir}    run_id=smoke-run    tier=a
    Should Be Equal    ${run_id}    smoke-run
    ${obs}=    Record POA&M Observation    chk-1    CM-2(2)    POAM-01    ${TRUE}    summary=Baseline present
    Should Be Equal    ${obs}[status]    met
    ${eval_obs}=    Evaluate POA&M Check    chk-2    CM-6    POAM-02    ${TRUE}    summary=Pinned config verified
    Should Be Equal    ${eval_obs}[status]    met
    ${written}=    Write POA&M Observations
    File Should Exist    ${written}
    Remove Directory    ${out_dir}    recursive=${TRUE}

Read-Only GitHub Evidence Keywords Resolve And Run
    ${repo}=    Configure Read-Only GitHub Evidence    example-org/example-repo    token=synthetic-offline-placeholder
    Should Be Equal    ${repo}    example-org/example-repo
    ${subpath}=    Validate Read-Only GitHub Subpath    /rulesets
    Should Be Equal    ${subpath}    /rulesets
