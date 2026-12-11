*** Settings ***
Documentation       Smoke suite exercising every exported keyword in auth_session_launch.resource.
Resource            ../../src/gsa_compliance_robot/resources/auth_session_launch.resource


*** Test Cases ***
Auth Session Launch Keywords Resolve
    ${s1}    ${e1}=    Run Keyword And Ignore Error    Log Launch Evidence
    Should Not Contain    ${e1}    No keyword with name
    ${s2}    ${e2}=    Run Keyword And Ignore Error    Launch GitHub CLI Session    timeout=1
    Should Not Contain    ${e2}    No keyword with name
    ${s3}    ${e3}=    Run Keyword And Ignore Error    Launch Cloud Gov CLI Session    timeout=1
    Should Not Contain    ${e3}    No keyword with name
    ${s4}    ${e4}=    Run Keyword And Ignore Error    Wait For Browser Login Token    sso    timeout=0.1
    Should Not Contain    ${e4}    No keyword with name
