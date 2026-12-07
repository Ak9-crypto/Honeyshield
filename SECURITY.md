# Security Policy

## Scope

HoneyShield is an educational and research prototype for protecting Flask web applications. It is not a general-purpose network IPS and has not been independently audited.

## Safe use

- Test only systems you own or are authorized to assess.
- Keep the demo bound to loopback (`127.0.0.1`).
- Never enable the demo `--demo-xff` mode on a public or shared deployment.
- Keep admin tokens private; do not commit tokens, logs containing secrets, or local databases.
- Add trusted administrator and lab addresses to the allowlist before testing enforcement.
- Keep OS firewall actions in dry-run mode unless you understand the impact and have a rollback path.
- Do not use real user credentials in the demo.

## Reporting

For a private vulnerability report, contact the repository maintainer through the contact method listed on the GitHub profile. Do not publish secrets, personal data, or exploit details that affect systems you do not own.
