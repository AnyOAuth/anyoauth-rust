# anyoauth-sdk

Google and GitHub login for your app. [Quickstart](https://anyoauth.com/docs/) · [Frontend integrations](https://anyoauth.com/docs/frontend-integrations/) · [Custom integration](https://anyoauth.com/docs/custom-integration/)

## Install

Add `anyoauth-sdk = { path = "/absolute/path/to/anyoauth-rust" }` to Cargo dependencies. HTTP is blocking; use your async server's blocking executor if needed.

The new helpers are in the updated source; initial published `0.1.0` packages predate them. Registry publication and GitHub source distribution are separate steps.

## Custom backend integration

Register your exact callback and keep credentials on your backend. This SDK exposes the two manual methods; the managed router currently ships in the Node SDK.

### Start login

```rust
use anyoauth_sdk::*;
use serde_json::json;

fn env(key: &str, fallback: &str) -> String { std::env::var(key).unwrap_or_else(|_| fallback.to_owned()) }
fn main() -> Result<(), Box<dyn std::error::Error>> {

// After this call, save loginAttempt in the browser-bound server session, persist it, then redirect to url.
let client = Client::new(&env("ANYOAUTH_API_ORIGIN", "https://api.anyoauth.com"), &env("ANYOAUTH_CLIENT_ID", "YOUR_CLIENT_ID"), &env("ANYOAUTH_CLIENT_SECRET", "YOUR_CLIENT_SECRET"))?;
let login = client.start_login(&json!({"provider": "google", "redirectUri": env("ANYOAUTH_REDIRECT_URI", "https://your-app.example/auth/callback")}))?;
let _ = &login;
Ok(())
}
```

Save `loginAttempt` in the initiating browser's server session, persist it, then redirect to `url`.

### Complete login

```rust
use anyoauth_sdk::*;
use serde_json::json;

fn env(key: &str, fallback: &str) -> String { std::env::var(key).unwrap_or_else(|_| fallback.to_owned()) }
fn main() -> Result<(), Box<dyn std::error::Error>> {

// Inside your callback route: session is the initiating browser's server-side session.
// pendingLogin is the loginAttempt you saved before redirecting. Reject a missing session/attempt.
let client = Client::new(&env("ANYOAUTH_API_ORIGIN", "https://api.anyoauth.com"), &env("ANYOAUTH_CLIENT_ID", "YOUR_CLIENT_ID"), &env("ANYOAUTH_CLIENT_SECRET", "YOUR_CLIENT_SECRET"))?;
let result = client.complete_login(&json!({"loginAttempt": session["pendingLogin"].clone()}))?;
let _ = &result;
Ok(())
}
```

Here `session.pendingLogin` (or its language equivalent) is the saved attempt, not a global value. Keep it for `pending`; clear it for terminal results. Only `succeeded` with `profile` creates your application's session. Use `profile.subject` as the user key, rotate your session ID, and destroy that session on logout. Names and emails may be null.

Attempts expire in ten minutes and terminal results are one-time. On an uncertain retrieval failure, start again rather than automatically retrying. [Custom integration guide](https://anyoauth.com/docs/custom-integration/).

## Reference and compatibility

[sdk.json](sdk.json) defines public methods, inputs, outputs and supported managed integrations. [schema.json](schema.json) contains HTTP and SDK models. Field names stay camelCase; methods use the language's normal casing. Existing SDK methods and HTTP payloads remain compatible.

- `start_login`
- `complete_login`
- `get_profile`
- `get_providers`
- `revoke_profile_token`
- `create_login_attempt`
- `create_login_url`
- `validate_login_callback`

## Verify

Run `node verify.mjs` with the native toolchain installed. Tests use local fixtures, not production credentials.

License: MIT.

## Source and releases

Repository: https://github.com/AnyOAuth/anyoauth-rust

Initial source prerelease: https://github.com/AnyOAuth/anyoauth-rust/releases/tag/v0.2.0. See the installation section for availability of the new API. Source is generated in the AnyOAuth monorepo; propose changes there so every language stays aligned. Registry publication and GitHub distribution are separate release steps.
