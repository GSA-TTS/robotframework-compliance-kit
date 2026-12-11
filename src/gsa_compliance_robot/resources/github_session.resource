*** Settings ***
Documentation       GitHub PAT, gh CLI, and GitHub App session keywords.
...                 Backed by gsa_compliance_robot.github.session (GitHubClient)
...                 with a RequestsLibrary-compatible session for incremental
...                 migration. Tokens are registered with the kit redaction
...                 listener and are never logged.
Library             Collections
Library             RequestsLibrary
Library             gsa_compliance_robot.github.session.GitHubSession    AS    GsaGitHubSession


*** Keywords ***
Initialize GitHub Session
    [Documentation]    Initialize a GitHub session using AUTH_METHOD/auto-detection.
    ...                Compatibility name matching the generic session resource;
    ...                behaves like `Initialize GitHub Session Auto`.
    [Arguments]    ${session_name}=github_session    ${org}=${EMPTY}    ${auth_method}=AUTO    ${token_env}=GITHUB_TOKEN    ${api_url}=${NONE}
    ${session}=    GsaGitHubSession.Initialize Github Session Auto
    ...    session_name=${session_name}
    ...    org=${org}
    ...    auth_method=${auth_method}
    ...    token_env=${token_env}
    ...    api_url=${api_url}
    RETURN    ${session}

Initialize GitHub Session Auto
    [Documentation]    Initialize using AUTH_METHOD or token-environment auto-detection.
    [Arguments]    ${session_name}=github_session    ${org}=${EMPTY}    ${auth_method}=AUTO    ${token_env}=GITHUB_TOKEN    ${api_url}=${NONE}
    ${session}=    GsaGitHubSession.Initialize Github Session Auto
    ...    session_name=${session_name}
    ...    org=${org}
    ...    auth_method=${auth_method}
    ...    token_env=${token_env}
    ...    api_url=${api_url}
    RETURN    ${session}

Initialize GitHub Session With PAT
    [Documentation]    Initialize a session with a PAT from GITHUB_TOKEN.
    ...                When org is supplied, GITHUB_TOKEN_<ORG> is preferred.
    [Arguments]    ${session_name}=github_session    ${org}=${EMPTY}    ${token_env}=GITHUB_TOKEN    ${api_url}=${NONE}    ${requests_session}=${True}
    ${session}=    GsaGitHubSession.Initialize Github Session
    ...    session_name=${session_name}
    ...    org=${org}
    ...    token_env=${token_env}
    ...    api_url=${api_url}
    ...    requests_session=${requests_session}
    RETURN    ${session}

Initialize GitHub Session With Installation Token
    [Documentation]    Initialize with a GitHub App installation token.
    ...                Credentials come from GITHUB_APP_ID,
    ...                GITHUB_APP_INSTALLATION_ID, and GITHUB_APP_PRIVATE_KEY or
    ...                GITHUB_APP_PRIVATE_KEY_PATH. Private-key content must not
    ...                be passed as a Robot keyword argument.
    [Arguments]    ${session_name}=github_session    ${installation_id}=${EMPTY}    ${app_id}=${EMPTY}    ${api_url}=${NONE}    ${requests_session}=${True}
    ${session}=    GsaGitHubSession.Initialize Github Session With Installation Token
    ...    session_name=${session_name}
    ...    installation_id=${installation_id}
    ...    app_id=${app_id}
    ...    api_url=${api_url}
    ...    requests_session=${requests_session}
    RETURN    ${session}

Execute GraphQL Query With Variables
    [Documentation]    Execute a GraphQL query with variables and return its data object.
    [Arguments]    ${query}    ${variables}=${NONE}    ${session_name}=github_session
    ${data}=    GsaGitHubSession.Execute Graphql Query
    ...    query=${query}
    ...    variables=${variables}
    ...    session_name=${session_name}
    RETURN    ${data}

Execute GraphQL Query
    [Documentation]    Execute a GraphQL query and return a compatibility data wrapper.
    [Arguments]    ${query}    ${session_name}=github_session
    ${data}=    Execute GraphQL Query With Variables    ${query}    ${NONE}    ${session_name}
    ${response}=    Create Dictionary    data=${data}
    RETURN    ${response}

Get GitHub Session Info
    [Documentation]    Return non-secret session metadata and token fingerprint.
    [Arguments]    ${session_name}=github_session
    ${info}=    GsaGitHubSession.Session Info    session_name=${session_name}
    RETURN    ${info}

Cleanup GitHub Session
    [Documentation]    Clear in-memory clients and RequestsLibrary sessions.
    [Arguments]    ${session_name}=${EMPTY}
    GsaGitHubSession.Cleanup Github Session    session_name=${session_name}
