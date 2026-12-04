# Security policy

## Reporting a vulnerability in this tool

Email contact@drg-src.dev with "danfoss-shield security" in the subject. Do not open a public issue.

Include the version (`python3 danfoss_shield.py --version`), your OS, your Python version, the command you ran, what you expected and what happened, with addresses removed. Do not paste a scan report, `--json` output or a log file into an issue or an email: they hold internal addresses, host names and short page snippets from your network.

You get a reply within 7 days. Fixes go into the latest release only. A disclosure date is agreed with you; by default it is the day the fixed release is out. You are credited in the release notes if you wish.

In scope:

- the tool reporting closed, complete or exit 0 when that is untrue;
- rules that do not block what the tool says they block, or a rollback that leaves rules behind;
- root file handling: links, special files, permissions;
- injection into firewall commands, systemd units or report files;
- an API key or local path reaching a report or the log.

Out of scope:

- vulnerabilities in Danfoss or Copeland products: report those to the vendor, CISA or your national CERT;
- attacks that need root already.

## Reporting an exposed controller you found

This tool may show you that a refrigeration controller is exposed on the internet. If it is not yours, do not probe, access or modify it.

1. Try to reach the owner or operator of the system directly.
2. If you cannot, report it through a responsible-disclosure channel: the device vendor's security contact, or your national CERT.
3. Give the owner or vendor reasonable time to act before any public discussion, and do not publish a working path that only enables harm.

## Intended use

danfoss-shield is a defensive stopgap for systems you own or are explicitly authorized to test. Unauthorized scanning or access may be illegal. See [Legal and intended use](DETAILS.md#legal-and-intended-use).

## Release checksums

Each release lists the SHA-256 of the tool and its SBOM in `SHA256SUMS`. They show that a download matches what was published. They come from the same place as the tool and are not signed, so they are not a signature. See [Verify a release](DETAILS.md#verify-a-release).
