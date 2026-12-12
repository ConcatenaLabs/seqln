# Security policy

## Reporting a vulnerability

Report a vulnerability in SeqLN, or any bug that could affect the safety of
users' funds, privately through GitHub's vulnerability reporting on the
Sequentia node repository: the **Report a vulnerability** button under its
**Security** tab (<https://github.com/ConcatenaLabs/Sequentia/security/advisories/new>).
Name this repository (`seqln`) in the report. The report is visible only to the
maintainers until it is published.

Please do not report security issues through public issues, pull requests or
chat channels.

In your report, include as much as you can:

- a description of the vulnerability and how it could be exploited
- its potential impact (theft of funds, loss of a channel, denial of service,
  privacy leak)
- steps or a test that reproduce it
- a proposed patch, if you have one

and a way for us to reach you with follow-up questions.

Security fixes land on `sequentia-stable`, the maintained branch.

## Flaws that are also in Core Lightning

SeqLN is a fork of [Core Lightning](https://github.com/ElementsProject/lightning).
A flaw that also exists in Core Lightning should be reported to its maintainers
as well, as described in Core Lightning's own
[SECURITY.md](https://github.com/ElementsProject/lightning/blob/master/SECURITY.md).
