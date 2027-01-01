# Rotation

General order without interruption: create a second credential, deploy it everywhere, check that the old one is no longer used, disable it, wait, delete it. If abuse is suspected, disable first.

| Secret | Procedure | Trap |
|---|---|---|
| AWS access key | `create-access-key`, deploy, check `get-access-key-last-used`, `update-access-key --status Inactive`, delete later | Two keys at most per user. STS sessions obtained with the key survive: attach a deny policy on `aws:TokenIssueTime` |
| GCP service account key | Create, deploy, disable, delete | Prefer workload identity. Access tokens already issued live for about an hour |
| Azure client secret | Add a second secret to the application, deploy, remove the first | Federated credentials avoid the secret |
| GitHub token | Revoke in the settings | Look at the audit log, deploy keys and webhooks created with it |
| Database password | Two alternating users, or dual password in MySQL 8 | Existing connections stay open after a change: close them |
| JWT or session signing key | Publish the new key with a new `kid`, sign with it, keep the old one for verification until tokens expire | After a leak, drop the old key at once, which disconnects everyone: the attacker can forge any user |
| Encryption key | Envelope encryption: re-encrypt the data keys | Deleting the old key makes old data unreadable |
| Webhook secret | Accept both during the transition | |
| SSH key | Replace in every `authorized_keys` and deploy key | Look for keys added by someone else |
| TLS private key | New key pair, new certificate, revoke the old one | Renewing with the same private key solves nothing |
| npm or PyPI token | Revoke, prefer trusted publishing through OIDC | Check the versions published since the leak |

## Places to update

Secret manager, CI variables (repository, environment and organisation), Kubernetes secrets, serverless functions, developers' `.env` files, third-party integrations, container images and old releases. A Kubernetes Secret read through environment variables requires a pod restart.

## Done when

- The old credential is refused, checked by its owner.
- No use of it appears in the logs after the switch.
- The application works, including rare jobs.
- The leak's origin is fixed, and a scan runs in CI.
