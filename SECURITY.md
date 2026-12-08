# Security

The agent runs on other people's servers, so we treat any weakness in it as urgent.

## Reporting a vulnerability

Please report it privately: open this repository's **Security** tab and choose **Report a vulnerability**. Don't open
a public issue.

Tell us what you found, how to reproduce it and which version you used (`veztor-agent version`). We'll acknowledge
your report within three working days, keep you updated while we work on it, and credit you in the release notes
unless you'd rather we didn't.

## Supported versions

Fixes go into a new release. Only the latest release is supported, so please upgrade before reporting.

## In scope

- anything that lets the server, or anyone between the agent and the server, make the agent run a command, read a
  file it shouldn't, or change the machine;
- the agent sending anything beyond what [DATA.md](DATA.md) lists;
- weaknesses in enrollment, request signing or replay protection;
- the `patch` command upgrading something it should have skipped;
- the release process: anything that would let a published binary differ from what this source builds.

Problems in the Veztor web service itself are also welcome through the same form.
