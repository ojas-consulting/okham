# Security

## Report a problem

Please do not open an issue for it. Use GitHub's private form: in this repository, **Security → Report a
vulnerability**, or <https://github.com/ojas-consulting/okham/security/advisories/new>. Only the
maintainers see what you write there.

It helps to know the version (`dpkg-query -W 'okham-*'`), the system and its file system, what you did, and what
happened that should not. Leave real passwords and keys out.

This is an experiment without a fixed time to answer. Only the newest version gets corrections.

## What counts

Above all: getting out of the sandbox of `cap` or out of the copy of a trial run, rights that the caller does
not have, text from outside that becomes a command without a person's yes, a change to the audit log that
`audit verify` does not find, and a secret in the log or in the database of a plan that has ended.

Known limits are in section 4 of [`GAPS.md`](GAPS.md). One of them is on purpose: `databus wrap` and `plan`
run a command with all the rights of whoever starts it.
