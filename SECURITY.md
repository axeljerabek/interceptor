# Security policy

The interceptor is a security component. If you find a way to **bypass** it (e.g. forge the pass cookie, slip a
crawler claim past the network check, crash or stall the gate, inject into the RewriteMap key), please **do not open a public issue**.

Report it privately through GitHub's *Report a vulnerability* (Security tab of this repository).
Please include a description, steps to reproduce and the version (`ai-interceptor version`).

You will get an answer within a few days. Fixes are released as soon as possible and credited if you wish.

Out of scope: denial of service through sheer volume against the web server itself, and
behaviour that is configurable (e.g. a crawler you allowed in `bots`).
