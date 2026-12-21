---
'@cipherstash/auth': patch
---

Access-key and device-session tokens are now refreshed before they expire,
in the background. In Node, such a strategy refreshes its token on a task of
its own. The refresh is due between 90 seconds and two minutes before the
token expires. So
`getToken` returns the current token at once while it has more than 30
seconds left. Before, the first call in the last 90 seconds started the
refresh and waited for it.

A call whose token has less than 30 seconds left still refreshes it, or
waits for the refresh already running. It does not get back a token that may
expire before it is used. The refresh runs only while the strategy is in use,
so an idle process stops asking the token service.

`OidcFederationStrategy` has no background task: each user's token is still
refreshed by that user's calls, in the last 90 seconds before it expires. The
30-second rule above does not apply to it.

After a refresh fails, the next attempt waits about a second, doubling up to
30 seconds. Meanwhile a call whose token still works gets it. A call whose
token has expired fails at once with that refresh's error, rather than every
call asking the token service again. This backoff also applies to the WASM
build. That build has no background task, and still refreshes in the last 90
seconds.

The JavaScript API is unchanged.
