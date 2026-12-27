# Security Policy

## Supported versions

Security fixes are prepared for the latest code on the `main` branch and for the
production deployment operated by the maintainer. There is no promise of
security fixes for older commits, forks, or self-hosted instances that have not
been updated.

## Reporting a vulnerability

**Please do not report suspected vulnerabilities in public GitHub Issues, pull
requests, discussions, or social media.**

- If GitHub's private vulnerability reporting is enabled for this repository,
  use the **Report a vulnerability** action on the repository's Security tab.
- Otherwise, use the in-app bug report after logging in and ask for a private
  channel before sending technical details. Support is provided only through
  the in-app bug report; there is no contact route if you cannot log in, and
  account recovery is not available. GitHub Issues and email are not official
  support channels.

Do not include exploit payloads, credentials, personal data, or production user
data in an initial message. Please include, where possible:

- A concise description and the affected component or commit.
- The impact and realistic attack prerequisites.
- Reproduction steps or a minimal proof of concept that does not access or
  alter other users' data.
- Any suggested mitigation.

## Coordinated disclosure

Please allow the maintainer a reasonable opportunity to acknowledge,
investigate, and prepare a fix before public disclosure. Do not access, modify,
or retain data that does not belong to you; do not disrupt the service; and stop
testing if you encounter real user data.

## Honest limitations

SecureChat has **not** undergone an independent third-party security audit.
Crypto Protocol v2 is in staged rollout (`optional`): forward secrecy applies
only to conversations that have migrated to v2, and v1 conversations remain on
the legacy path. A security report or fix does not change these limitations.
See the README "既知の制限" section for the current list.
