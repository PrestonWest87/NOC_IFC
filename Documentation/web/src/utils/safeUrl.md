# `safeUrl`

**Source:** [`web/src/utils/safeUrl.ts`](../../../../web/src/utils/safeUrl.ts)

Accepts a string no longer than 2,048 characters only when the browser can parse it as an absolute URL with the `http:` or `https:` scheme. It returns the browser-normalized URL or `null` for other values, invalid URLs, and unsupported schemes.

This checks URL syntax and scheme only. It does not verify who controls the destination, whether it is trusted, or whether the destination is safe to visit. Callers must still use the result in the intended context and apply any destination-specific rules.
