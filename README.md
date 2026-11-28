# oauth2-pkce

Sign in with Google, done by hand: the OAuth 2.0 authorization code flow
with PKCE and a state check, in a few small Clojure namespaces, with every
step tested against a fake provider that refuses what a real one refuses.

## The flow

1. **`/login`** makes two random secrets: a *state* and a *code verifier*.
   It keeps both in the server-side session and sends the browser to the
   provider with the state and the verifier's SHA-256, the *code challenge*
   ([RFC 7636](https://www.rfc-editor.org/rfc/rfc7636)). The verifier
   itself never leaves the server.
2. **The provider** asks the user to sign in, records the challenge with the
   code it grants, and sends the browser back to `/callback` with the code
   and the state.
3. **`/callback`** refuses a state that is not the one this browser's session
   is waiting for, so a sign-in the browser did not start cannot be
   finished in it. The waiting sign-in is used up either way.
4. **The server**, not the browser, trades the code for an access token. It
   sends the verifier with it, so a code stolen on its way back is worthless
   without the verifier.
5. **The server** asks the provider for the account's email with the token,
   and accepts it only when the provider has verified it. The session is
   replaced by a new one holding just that email. The token is not kept,
   and no page shows it.

This follows the OAuth 2.0 Security Best Current Practice,
[RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) (January 2025), which
recommends PKCE for every client, confidential ones like this included.

## The code

- `src/oauth2_pkce/pkce.clj`: the random tokens, the S256 challenge, and a
  comparison that takes the same time wherever two secrets differ.
- `src/oauth2_pkce/flow.clj`: the flow as data, with no I/O: the
  authorization URL, the check of a callback, and the token request.
- `src/oauth2_pkce/provider.clj`: the two calls to the provider, through the
  JDK's HTTP client.
- `src/oauth2_pkce/app.clj` and `page.clj`: the Ring handler and its pages,
  every value HTML-escaped. The session cookie is HttpOnly and
  SameSite=Lax, and Secure when the redirect URI is https.
- `src/oauth2_pkce/core.clj`: settings from the environment, and the server
  on 127.0.0.1.

## Run it

Create an OAuth client in the Google Cloud console (APIs & Services →
Credentials → Create credentials → OAuth client ID, of type *Web
application*) with `http://localhost:8080/callback` as an authorized
redirect URI. Then:

```sh
export OAUTH2_CLIENT_ID=…        # the client's id
export OAUTH2_CLIENT_SECRET=…    # its secret, read only from the environment
clojure -M:run                   # http://localhost:8080
```

`PORT` and `OAUTH2_REDIRECT_URI` change the port and the redirect URI.

## Tests

```sh
clojure -M:test       # the unit tests and the whole flow against the fake provider
clojure -M:coverage   # the same, failing below 100% line coverage
```

The fake provider in `test/oauth2_pkce/fake_provider.clj` runs on a free
port of 127.0.0.1. It grants each code once and gives a token only for the
verifier whose challenge it recorded. The tests sign in end to end, then
try what an attacker would: a forged state, a replayed callback, and a code
from one sign-in redeemed in another. They also cover a provider that
answers with an error, with no token, with an unverified email, or not at
all. PKCE is checked against the example in RFC 7636, Appendix B.

## Edges

- Sessions live in the server's memory, so a restart signs everyone out,
  and a second process would not share them.
- There is no sign-out, and no refresh token is asked for: the sign-in is
  the whole point.
- The email comes from the provider's userinfo endpoint over TLS, so the ID
  token is not parsed or verified.
- Google is the provider it is set up for. Another provider is a map of its
  three endpoints, as `flow/GOOGLE` is.

## Licence

MIT. See [LICENSE](LICENSE).
