*** Settings ***
Documentation       Offline smoke coverage for github_session.resource.
Library             Collections
Library             OperatingSystem
Library             GitHubSessionTestHelper.py
Resource            gsa_compliance_robot/resources/github_session.resource
Test Teardown       Run Keywords    Cleanup GitHub Session    AND    Run Keyword And Ignore Error    Remove Environment Variable    GITHUB_TOKEN


*** Test Cases ***
PAT Session Creates A RequestsLibrary Compatible Session
    [Tags]    offline    github
    Set Fake Github Token
    ${session}=    Initialize GitHub Session With PAT    offline_session
    Should Be Equal    ${session}    offline_session
    ${info}=    Get GitHub Session Info    offline_session
    Should Be Equal    ${info}[auth_method]    pat
    Should Be Equal    ${info}[api_url]    https://api.github.com
    Length Should Be    ${info}[token_fingerprint]    12
