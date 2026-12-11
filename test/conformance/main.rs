use anyoauth_sdk::*;
use serde_json::{json, Value};
use std::io::{self, Read};
fn run() -> Result<Value, Error> {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).map_err(|_| Error {
        status: 0,
        code: "invalid_argument".into(),
        message: "Invalid input".into(),
    })?;
    let v: Value = serde_json::from_str(&input).map_err(|_| Error {
        status: 0,
        code: "invalid_argument".into(),
        message: "Invalid input".into(),
    })?;
    let p = &v["params"];
    let c = Client::new(
        v["baseUrl"].as_str().unwrap_or(""),
        v["clientId"].as_str().unwrap_or(""),
        v["clientSecret"].as_str().unwrap_or(""),
    )?;
    match v["action"].as_str().unwrap_or("") {
        "createLoginSession" => c.create_login_session(p),
        "loginResult" => c.login_result(p),
        "exchangeCode" => c.exchange_code(p),
        "profile" => c.profile(p),
        "revoke" => c.revoke(p),
        "providers" => c.providers(p),
        "startLogin" => c.start_login(p),
        "completeLogin" => c.complete_login(p),
        "getProfile" => c.get_profile(p),
        "getProviders" => c.get_providers(p),
        "revokeProfileToken" => c.revoke_profile_token(p),
        "createLoginAttempt" => c.create_login_attempt(p),
        "createLoginURL" => c.create_login_url(p).map(|s| json!(s)),
        "validateLoginCallback" => c.validate_login_callback(p),
        "pkceChallenge" => {
            pkce_challenge(p["codeVerifier"].as_str().unwrap_or("")).map(|s| json!(s))
        }
        "createTransaction" => create_transaction(),
        "authorizationUrl" => c.authorization_url(p).map(|s| json!(s)),
        "validateCallback" => validate_callback(p),
        _ => Err(Error {
            status: 0,
            code: "invalid_argument".into(),
            message: "Unknown action".into(),
        }),
    }
}
fn main() {
    let output = match run() {
        Ok(result) => json!({"ok":true,"result":result}),
        Err(e) => json!({"ok":false,"error":{"status":e.status,"code":e.code,"message":e.message}}),
    };
    println!("{}", output);
}
