*** Settings ***
Documentation       Read-only AWS usage attribution keywords for cost-anomaly
...                 investigations: CloudTrail caller summary, role trust and
...                 policy description, host instance description, and
...                 resource-event lookup. Uses only read-only CloudTrail, IAM,
...                 and EC2 calls; raw events and credentials are never retained.
Library             gsa_compliance_robot.aws_usage_attribution.AwsUsageAttribution    AS    UsageAttribution


*** Keywords ***
Summarize AWS Callers
    [Documentation]    Aggregate CloudTrail callers for an event source over a
    ...    window. Returns a report dict; check ``any_truncated`` before
    ...    concluding that a principal is the only caller.
    [Arguments]    ${start}    ${end}    ${event_source}=bedrock.amazonaws.com    ${region}=${NONE}    ${max_events_per_bucket}=5000    ${bucket_hours}=24
    ${report}=    UsageAttribution.Summarize Callers
    ...    ${start}    ${end}    ${event_source}    ${region}    ${max_events_per_bucket}    ${bucket_hours}
    RETURN    ${report}

Describe AWS Role
    [Documentation]    Describe a role's trust policy, tags, last use, and
    ...    whether AdministratorAccess is attached.
    [Arguments]    ${role_name}
    ${role}=    UsageAttribution.Describe Role    ${role_name}
    RETURN    ${role}

Describe AWS Instance
    [Documentation]    Describe an EC2 instance (state, type, launch time, tags).
    [Arguments]    ${instance_id}    ${region}=${NONE}
    ${instance}=    UsageAttribution.Describe Instance    ${instance_id}    ${region}
    RETURN    ${instance}

Find AWS Resource Events
    [Documentation]    List who touched a resource (AssumeRole excluded by default).
    [Arguments]    ${resource_name}    ${start}    ${end}    ${region}=${NONE}    ${max_events}=500
    ${events}=    UsageAttribution.Find Resource Events
    ...    ${resource_name}    ${start}    ${end}    ${region}    ${max_events}
    RETURN    ${events}

Write AWS Usage Report
    [Documentation]    Write a scrubbed report to a confined directory (mode 0600).
    [Arguments]    ${report}    ${report_dir}    ${filename}=usage-attribution.json
    ${path}=    UsageAttribution.Write Report    ${report}    ${report_dir}    ${filename}
    RETURN    ${path}
