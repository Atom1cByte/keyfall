# Security policy

## Reporting a vulnerability in keyfall

keyfall parses untrusted firmware. If you find a way to make it write outside its work directory, follow a link, exhaust memory or disk past its budget, or execute code, please report it privately through GitHub's **Report a vulnerability** button (Security tab) rather than a public issue.

## Reporting what keyfall found in someone's product

If keyfall shows a shipped private key, a forgeable boot path or a similar flaw in a vendor's firmware, report it to the vendor first (most have a PSIRT or `security.txt`). Do not open a public issue or atlas record with details until the vendor has had a reasonable time to respond. Atlas records may say a finding exists and is under disclosure without naming the file or key.
