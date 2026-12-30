# Security

- **Separate parts.** The core has no Docker access, runs without root on a read-only filesystem, and can only ask an executor for typed actions. There is no command or shell endpoint.
- **Signed orders.** Each order is signed by the core for one host, action, service and exact content. It expires in two minutes and works once. The executor checks all of that, then applies its own limits.
- **Approvals** are single-use and bound to the plan, its digest, the host, you and the channel. The plan is checked again before it runs.
- **Sign-in.** One owner. Browsers use a strict same-site cookie and an anti-forgery token, phones a revocable token. Repeated wrong passwords are blocked. Sensitive changes need the password, Face ID or fingerprint again.
- **Switching other services** needs a separate credential that only the executor holds, and only starts, stops, restarts or removes containers. The executor checks its hands-off list itself.
- **Secrets** are encrypted at rest, write-only in the app, and removed from logs, the audit trail, alerts and AI requests. The executor reports no environment variables, mounts or commands.
- **Untrusted input.** Logs, repository text and AI output are treated as data. AI turns your sentence into one of a fixed list of requests, explains failures and words answers. It never approves or runs anything. It sees your messages, service names and states. It reads a failing container's last log lines only if you set `logs: true`, with secrets and addresses removed.
- **Audit trail.** Every sign-in, approval, refusal and change is chained, so an edited or deleted entry shows.

Anyone who controls the DenOps server controls the hosts whose executors trust it. Protect it like the hosts themselves. To report a problem, open a private security advisory on GitHub.
