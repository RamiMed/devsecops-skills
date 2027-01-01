# Checks by topic

Read only the sections that match the code: [Access control](#access-control), [Injection](#injection), [SSRF](#ssrf), [Files](#files), [Authentication](#authentication), [Browser](#browser), [Cryptography](#cryptography), [Concurrency and logic](#concurrency-and-logic), [LLM features](#llm-features), [Language traps](#language-traps).

## Access control

- Object loaded by ID without filtering on the owner or tenant. Nested resources: `/orgs/1/users/9` checks org 1, but does user 9 belong to it?
- Check done in the interface or on GET but not on PUT, DELETE, export, bulk, GraphQL or WebSocket.
- Mass assignment: `role`, `tenant_id`, `price` or `is_admin` accepted from the body.
- Tenant taken from a header or the body instead of the session.
- Unguessable IDs reduce the risk but are not authorisation.
- Caches and CDNs that serve one user's response to another.

## Injection

- SQL: concatenation, and also `ORDER BY`, table and column names, which cannot be parameters: use an allowlist. Raw methods of ORMs.
- Command: `shell=True`, `exec`, `child_process.exec`. Even with an argument list, a value starting with `-` can become an option: add `--`.
- NoSQL: an object such as `{"$ne": null}` where a string is expected.
- Templates: user input used as the template itself, not as a variable.
- Code: `eval`, `pickle.loads`, `yaml.load` without a safe loader, Java native deserialization.
- XML: external entities enabled. Logs and headers: newline characters.

## SSRF

A URL chosen by the user and fetched by the server. Checking the string is not enough: redirects, DNS that changes between check and use, `169.254.169.254`, IPv6, decimal IPs, `localhost` variants. Look for a scheme and host allowlist, a check on the resolved address actually used for the connection, redirects disabled or checked again, and network egress limits. Includes webhooks, previews, PDF generation and imports.

## Files

- Path: normalise, then check that the result is inside the directory, with a separator: `/data/app` is also a prefix of `/data/app-secret`. In Python, `os.path.join(base, "/etc/passwd")` ignores `base`.
- Archives: entries with `../`, symbolic links, decompression bombs.
- Upload: type given by the client, extension, size, generated name. SVG and HTML served from the main domain run scripts.

## Authentication

- Password hashed with Argon2id, scrypt or bcrypt. Bcrypt ignores everything after 72 bytes.
- Limits on login, reset and code verification by account as well as by IP.
- Reset token: random, single use, short life, not built from the `Host` header.
- Session renewed at login, invalidated at logout and password change.
- JWT: algorithm fixed on the server, and `exp`, `iss`, `aud` checked. `decode` without verification is a classic.
- OAuth: `state`, PKCE, exact `redirect_uri`. Linking accounts by unverified email allows takeover.
- Webhooks: signature computed on the raw body, constant-time comparison, timestamp checked against replay.

## Browser

- XSS: `innerHTML`, `dangerouslySetInnerHTML`, `v-html`, `|safe`, `javascript:` in links.
- CSRF: cookies sent automatically, without token or `SameSite`, and GET requests that change state.
- CORS: origin reflected together with credentials; check by suffix (`evil-example.com`) or `null` accepted.
- Open redirect, especially in the login flow. `postMessage` without checking the origin.

## Cryptography

- `Math.random()` or `random` for a token. Use the system generator.
- MD5 or SHA-1 for signatures, ECB, reused nonce with GCM, encryption without authentication.
- TLS verification turned off (`verify=False`, `InsecureSkipVerify`, `rejectUnauthorized: false`).
- Key in the code, or a default value used when the variable is missing.

## Concurrency and logic

- Check then act without a lock or constraint: balance, coupon, stock, quota. Two simultaneous requests pass the check.
- Negative amount, zero, rounding, currency, price sent by the client.
- Steps skipped by calling the last one directly.
- Error that leads to access granted (`except: return True`).
- Regular expressions with exponential time, pagination without a maximum, unbounded GraphQL depth.

## LLM features

- Content from a user, page, email or document reaches a model that has tools: assume that it can control the model. Instructions in the prompt are not a security boundary.
- Tools run with the rights of the current user, not of the service, and are checked outside the model.
- Combination to avoid: private data, untrusted content and a way to send data out, including an image in rendered Markdown.
- Model output is untrusted input: do not pass it to SQL, a shell or HTML directly.
- Human confirmation for irreversible actions, limits on cost and number of calls.

## Language traps

- **JavaScript**: prototype pollution through deep merges; `==` with arrays from query strings; regular expressions without anchors.
- **Python**: `assert` removed by `-O`; `tarfile.extractall` without a filter; Flask debug mode.
- **Java**: SpEL and OGNL; XML parsers that resolve entities by default; permissive Jackson polymorphic types.
- **Go**: `text/template` for HTML; ignored errors; shared maps without a lock.
- **PHP**: `unserialize`; `include` of a variable; loose comparison of hashes.
- **Ruby**: `send` and `constantize` on input; `^` and `$` match lines, use `\A` and `\z`.
