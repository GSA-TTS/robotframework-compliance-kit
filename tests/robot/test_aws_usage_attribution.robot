*** Settings ***
Documentation       Smoke suite: every keyword in aws_usage_attribution.resource
...                 resolves. No live AWS credentials exist in CI; behavior is
...                 covered by the mocked pytest suite
...                 tests/test_aws_usage_attribution.py.
Resource            ../../src/gsa_compliance_robot/resources/aws_usage_attribution.resource


*** Test Cases ***
Summarize AWS Callers Rejects Invalid Event Source
    Run Keyword And Expect Error    *Invalid event source*
    ...    Summarize AWS Callers    2026-12-17T00:00:00Z    2026-12-18T00:00:00Z    event_source=not-a-source

Describe AWS Role Rejects Invalid Name
    Run Keyword And Expect Error    *Invalid role name*
    ...    Describe AWS Role    bad name; rm

Describe AWS Instance Rejects Invalid ID
    Run Keyword And Expect Error    *Invalid instance ID*
    ...    Describe AWS Instance    not-an-instance

Find AWS Resource Events Rejects Invalid Name
    Run Keyword And Expect Error    *Invalid resource name*
    ...    Find AWS Resource Events    bad\nname    2026-12-17T00:00:00Z    2026-12-18T00:00:00Z

Write AWS Usage Report Rejects Unsafe Filename
    Run Keyword And Expect Error    *simple .json basename*
    ...    Write AWS Usage Report    ${{ {"a": 1} }}    ${TEMPDIR}/aws-usage-report    ../x.json
