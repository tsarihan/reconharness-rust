# Security policy

## Reporting a vulnerability

Please do not report a security problem in the harness as a public issue.

Use GitHub's private vulnerability reporting instead. Open this repository's
**Security** tab, choose **Report a vulnerability**, and describe the problem.
Only the maintainer can see the report.

Please include:

- the commit or release you tested,
- the steps to reproduce the problem, or a proof of concept,
- what you expected and what happened instead.

Please give the maintainer reasonable time to fix the problem before making it
public.

## What is in scope

Security problems in the harness itself are in scope. Three examples:

- a way to make the harness send a request with a method other than `GET`,
  `HEAD` or `OPTIONS`,
- a way to make the harness send a request outside the target's scope,
- a way to get hostile text past the filter that runs before evidence is sent
  to the language model.

A weakness found in an application you scanned belongs to that application's
owner, not to this project.

## Supported versions

Only the latest commit on `master` receives security fixes.
