# Security

If you've discovered a way around any of hournull's protections, please don't file a public issue. Instead use the "Report a vulnerability" button on this repo's "Security" tab. I'm the only one who can see what you send there.

A security bug in hournull is any way around any of hournull's protections:

* An agent can search logs it shouldn't have access to.
* An agent is handed text written by an attacker and the text isn't marked "untrusted."
* A tool call doesn't show up in the audit log.

Some limits are already known. They are documented in [Limits and known issues](docs/limits.md).

Don't send me your actual logs. Just send a few fake log lines to demonstrate the issue.

I maintain hournull by myself, so you may have to wait a week or two for a response.
