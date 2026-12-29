# toolarium-security — Claude Instructions

## Code Style Rules
- Build and test with `cb`, never `gradlew` directly.
- Example: `cb test`, not `./gradlew test`
- Never delete commented-out source code. Fix indentation if checkstyle flags it, but keep the comments.

## Code style
- Do not use the em dash character (`—`) in source files, Javadoc, comments, log messages, README, or CHANGELOG.
- Do not use ` - ` (space-hyphen-space) as a sentence separator in prose.
- When replacing either of those, choose the punctuation that fits the natural language:
  - `:` — after a label, class name, or phrase that introduces what follows (e.g. `Test FooClass: verifies X`)
  - `,` — when the second part is a subordinate clause or a parenthetical remark that belongs to the same sentence (e.g. `FooClass, the auto-detected default, does not...`)
  - `;` — only when the two parts are fully independent clauses that could each stand as a sentence on their own (e.g. `elect() is idempotent; calling it twice returns current state`)
  - `.` — end the sentence and start a new one if the ideas are truly separate
- Never place a space before a semicolon (` ;` is always wrong in prose and in code).

## Java code style
- Do not use the ternary operator (`? :`). Use a plain `if`/`else` block instead.
- This applies everywhere: assignments, method arguments and log statements. Checkstyle enforces `AvoidInlineConditionals`.
- Every method needs a Javadoc comment, also private methods, test methods, methods of inner and anonymous classes and `@Override` methods.
  - A normal method documents every `@param`, `@return` and `@throws`.
  - An `@Override` method uses a `@see` reference to the overridden method, e.g. `/** @see java.lang.Runnable#run() */` written over three lines.
- Always use SLF4J (`org.slf4j.Logger`) — never `java.util.logging`
- Every `LOG.debug(...)` call must be guarded by `if (LOG.isDebugEnabled())`. No exceptions.
- Use parameterized logging (`LOG.debug("msg: {}", value)`) instead of string concatenation (`LOG.debug("msg: " + value)`).
- For warn/error with exception: first `LOG.debug(msg, e)` (with stacktrace), then `LOG.warn(msg)` or `LOG.error(msg)` (message only)

## Security audit decisions
- Do not fix or change the hardcoded default password `SecurityManagerProviderFactory.DEFAULT_PASSWORD` (`"changit"`). This was skipped on purpose (audit finding S4); do not propose it again.
- Do not change the default of the revocation check (`CertificateVerifier` and `ToolariumTrustManager`: revocation is off by default, callers enable it with `setRevocationEnabled(true)`). This was skipped on purpose (audit finding S5); do not propose it again.
