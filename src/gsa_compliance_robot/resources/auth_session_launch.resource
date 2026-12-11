*** Settings ***
Documentation       Launch GitHub and cloud.gov auth sessions and verify token capture.
...
...                 Backed by gsa_compliance_robot.auth_session_launch.AuthSessionLaunch.
...                 Tokens are registered with RedactionListener; only SHA-256 fingerprints are logged.
Library             gsa_compliance_robot.auth_session_launch.AuthSessionLaunch    AS    GsaAuthLaunch
Resource            redaction.resource


*** Keywords ***
Launch GitHub CLI Session
    [Documentation]    Run gh auth token and return the token; fails on early exit, empty output, or timeout.
    [Arguments]    ${timeout}=30
    ${token}=    GsaAuthLaunch.Capture Cli Session Token    github-cli    gh    auth    token    timeout=${timeout}
    Log Launch Evidence
    RETURN    ${token}

Launch Cloud Gov CLI Session
    [Documentation]    Run cf oauth-token and return the token; fails on early exit, empty output, or timeout.
    [Arguments]    ${timeout}=30
    ${token}=    GsaAuthLaunch.Capture Cli Session Token    cloudgov-cli    cf    oauth-token    timeout=${timeout}
    Log Launch Evidence
    RETURN    ${token}

Wait For Browser Login Token
    [Documentation]    Poll an open Robot Browser page until a session cookie or localStorage key appears.
    [Arguments]    ${source}    ${cookie_names}=${EMPTY}    ${domain_suffix}=${EMPTY}    ${local_storage_keys}=${EMPTY}    ${timeout}=300    ${storage_path}=${EMPTY}
    ${token}=    GsaAuthLaunch.Capture Browser Session Token    ${source}    ${cookie_names}    ${domain_suffix}
    ...    ${local_storage_keys}    ${timeout}    ${storage_path}
    Log Launch Evidence
    RETURN    ${token}

Log Launch Evidence
    [Documentation]    Log the non-reversible fingerprint and timing of the last launch.
    ${evidence}=    GsaAuthLaunch.Last Launch Result
    Log    Session launched: source=${evidence}[source] elapsed=${evidence}[elapsed_seconds]s fingerprint=${evidence}[fingerprint] length=${evidence}[length]
