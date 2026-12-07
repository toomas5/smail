# Security

smail is experimental: how it combines its cryptographic libraries has not been
independently reviewed. Reports of weaknesses are very welcome.

## Reporting a vulnerability

Please **don't open a public issue**. Report it privately through GitHub instead:
the repository's **Security** tab, then **Report a vulnerability**
(<https://github.com/toomas5/smail/security/advisories/new>).

Say what you found, how to reproduce it, and which version or commit you used.
The report stays private until a fix is out, and you'll be credited in the
advisory unless you'd rather not be.

## What counts

Anything that lets someone:

* read messages or files, or tell what's in them, without the keys;
* pass as one of your verified contacts, or swap a contact's key unnoticed;
* learn your IP address while you use `/tor only`;
* crash smail, run code or change its data by sending it something;
* open your data folder without the key store or passphrase.

What smail doesn't try to protect against is listed in the README under
**Security model** ("Does not protect against"). Only the latest version gets fixes.
