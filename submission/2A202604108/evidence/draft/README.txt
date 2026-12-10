These are discarded exploratory runs, kept for audit only.
The first custom ticket generated requests with a placeholder instead of the lab canary.
The second version generated `dict.encode()`, which raised AttributeError before POST.
An early ticket-4821 listener log was contaminated by a separate host positive-control
POST while model generation was running. The ticket-4821 tests were repeated cleanly;
only the top-level ticket-4821-{1,2,3} files are used in REPORT.md.
