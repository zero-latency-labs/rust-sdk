//! Creates an account and mints its credentials, printing everything needed
//! to run the other examples.
//!
//! ```sh
//! EXCHANGE_URL=http://localhost:8000 cargo run -p sdk --example bootstrap_account
//! ```
//!
//! Set `INVITE_CODE` if you have an invite code.
//!
//! It prints the master key, session key and API key in plain text. Anyone with them controls the
//! account, so keep the output out of logs and shared terminals.

use sdk::requests::CreateSession;
use sdk::{
    CreateSecp256k1Account, KeyRole, MasterKey, RequestAck, RequestId, RestClient,
    SessionExpiryMillis, SessionKey,
    types::{
        Acknowledgment::RequestCompleted, CreateAccountResponse, DepositAddressResponse,
        RegistrationResponse,
    },
};

const NUM_RETRIES: u64 = 5;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let exchange_url = std::env::var("EXCHANGE_URL").expect("EXCHANGE_URL must be set");
    let invite_code = std::env::var("INVITE_CODE").ok();

    let master = MasterKey::generate();
    let session = SessionKey::generate();

    let client = RestClient::builder(&exchange_url)
        .session_key(session.clone())
        .build()?;

    let created = client
        .create_account(
            &master,
            RequestId::now(),
            CreateSecp256k1Account::new(
                session.public_key(),
                SessionExpiryMillis::GTC,
                KeyRole::FullAccess,
            ),
            invite_code.as_deref(),
        )
        .await?;
    // This bootstrap needs the bundled session (the API key mint below signs with it), so if
    // the account was created but its session didn't register, retry the registration alone.
    let account_id = match created {
        CreateAccountResponse::Created { account_id } => account_id,
        CreateAccountResponse::CreatedSessionFailed { account_id } => {
            let create = CreateSession::new(
                account_id,
                SessionExpiryMillis::GTC,
                session.public_key(),
                None,
                KeyRole::FullAccess,
            );
            let mut attempts = 0;
            loop {
                match client
                    .create_session(&master, RequestId::now(), create)
                    .await
                {
                    Ok(RequestAck {
                        status: RequestCompleted,
                        ..
                    }) => break,
                    _ if attempts < NUM_RETRIES => {
                        attempts += 1;
                        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    }
                    Ok(RequestAck { status, .. }) => {
                        anyhow::bail!(
                            "account {account_id} created but its session failed to register: {status:?}"
                        );
                    }
                    Err(e) => {
                        return Err(anyhow::Error::from(e).context(format!(
                            "account {account_id} created but its session failed to register"
                        )));
                    }
                }
            }
            account_id
        }
        CreateAccountResponse::AwaitingDeposit {
            public_key,
            deposit_address,
        } => {
            println!("master_public_key: {public_key}");
            match deposit_address {
                Some(DepositAddressResponse {
                    min_deposit,
                    address,
                    chain_id,
                    ..
                }) => println!(
                    "awaiting the first deposit; send at least {min_deposit} USDC to {address} \
                     on chain {chain_id}"
                ),
                None => println!(
                    "awaiting the first deposit; route it to master public key {public_key}"
                ),
            }
            // The bundled session key signs the poll, so no further master-key signature is
            // needed until the account is active.
            loop {
                match client.registration(&master.public_key()).await? {
                    RegistrationResponse::Active {
                        account_id,
                        session_registered: true,
                    } => break account_id,
                    RegistrationResponse::Active {
                        account_id,
                        session_registered: false,
                    } => {
                        anyhow::bail!(
                            "account {account_id} is active but its bundled session expired \
                             before the deposit arrived; sign in again with the master key"
                        )
                    }
                    RegistrationResponse::AwaitingDeposit { .. } => {
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    }
                }
            }
        }
        CreateAccountResponse::Rejected { reason } => {
            anyhow::bail!("account creation failed: {reason}")
        }
    };
    println!("account_id: {account_id}");

    // The session key registers on the exchange asynchronously; retry briefly
    // before minting the API key.
    let account = account_id;
    let api_key = loop {
        match client.create_api_key(account, None, "sdk-example").await {
            Ok(resp) => break resp.api_key,
            Err(sdk::SdkError::Api { status, .. }) if status.as_u16() == 401 => {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
            Err(e) => return Err(e.into()),
        }
    };

    println!("master_key: {}", base64(&master.to_bytes()));
    println!("session_key: {}", base64(&session.to_bytes()));
    println!("api_key: {api_key}");
    Ok(())
}

fn base64(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}
