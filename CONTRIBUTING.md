# Contributing

Thanks for helping keep the agent herds out. This project lives from real-world traffic: new tricks, new crawlers, false alarms.

## Ways to help

- **Report a false positive.** A human or an honest crawler was challenged or blocked? Open an issue with the
  `events.log` line (mask the address to /24 or /48 if you like), your config excerpt and what the client really was.
- **Report a miss.** A scraper or agent got through? Describe the pattern (UA, headers, timing, networks). A replay excerpt is gold.
- **Add a published crawler list.** Operator, UA pattern, URL of the official list, link to the operator's documentation.
- **New detection or front-end.** Open an issue first for anything bigger than a small fix, so we can agree on the shape.

## Development

```sh
cargo test
cargo build --release --target x86_64-unknown-linux-musl
./target/x86_64-unknown-linux-musl/release/ai-interceptor -c config/example.json replay some-access.log
```

Code map:

| File | What lives there |
|---|---|
| `src/engine.rs` | the decision engine: one call per request, all state, verdicts and reasons |
| `src/gate.rs` | the Apache RewriteMap loop, housekeeping, command queue |
| `src/watch.rs` | the guard agent (health, error storms, hot networks, alerts, report) |
| `src/enforce.rs` | ipset/iptables service |
| `src/lists.rs` | download and validation of published ranges and the ASN table |
| `src/nets.rs` | CIDR sets and IP→ASN table (sorted ranges, binary search) |
| `src/crypto.rs` | SHA-256, HMAC, FNV |
| `src/replay.rs` | log replay for testing |
| `packaging/` | Apache snippet, systemd units |

## Rules of the house

1. **The gate must never take a site down.** Every code path in `gate` answers. No panics on bad input, no blocking I/O
   per request beyond appending to a log, no network calls per request.
2. **Fast.** The gate sees every request. Measure with `replay` on a large log before and after your change and put the
   numbers in the pull request.
3. **Zero trust, but honest crawlers are first-class.** Never weaken the "published networks only" rule for a crawler.
   Never add a rule that blocks a verified crawler from its own published ranges.
4. **Explainable.** Every verdict has a short reason string (`fake-bot:Google`, `swarm`, `cloud:AS16509`). New rules get one too.
5. **Configurable defaults.** Site-specific values belong in the config, not in code.
6. **No new dependencies** without a good reason. The binary should stay small and static.
7. **No secrets, no real visitor data** in issues, tests or commits.

## Pull requests

- one topic per PR, with a short description of *why*
- `cargo test` passes, no new warnings
- for detection changes: replay numbers (requests, ok/chal/deny before → after) and an example of what is now caught
- update `README.md` / `config/example.json` if behaviour or config changes

## Conduct

Be kind and precise. Criticise code, not people. Maintainers may remove comments or contributions that are hostile,
discriminatory or off-topic.
