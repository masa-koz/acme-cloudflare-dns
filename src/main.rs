use argh::FromArgs;

use hickory_resolver::proto::rr::RecordType;
use hickory_resolver::{
    TokioAsyncResolver,
    config::{NameServerConfigGroup, ResolverConfig, ResolverOpts},
};
use instant_acme::{
    Account, AuthorizationStatus, ChallengeType, CryptoProvider, DefaultClient, Identifier,
    LetsEncrypt, NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use reqwest::Client;
use serde_json::json;
use std::net::IpAddr;
use std::sync::Arc;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(FromArgs, Clone)]
/// client args
pub struct CmdOptions {
    /// credentials file path. If not specified, a new account will be created and the credentials will be printed to stdout.
    #[argh(option, short = 'c')]
    credential_path: Option<String>,
    /// domains for generating certificate
    #[argh(option, short = 'h')]
    hosts: Vec<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let filter = EnvFilter::try_from_env("SEERA_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
    let cmd_opts: CmdOptions = argh::from_env();

    let api_token = "cfut_cAwmeEMpsJmZQn5pAd0kkTaWbfOOLvH3xA3kEkJS3b6ea0c4";
    let zone_id = "7881f6525212eef2d155926741713f05";

    let (provider, rustls_crypto_provider) = (
        CryptoProvider::aws_lc_rs(),
        rustls::crypto::aws_lc_rs::default_provider(),
    );

    // Create a new account. This will generate a fresh ECDSA key for you.
    // Alternatively, restore an account from serialized credentials by
    // using `Account::from_credentials()`.
    let account = if let Some(credential_path) = cmd_opts.credential_path {
        let credentials = std::fs::read_to_string(credential_path)?;
        let account = Account::builder(
            Box::new(DefaultClient::new(Arc::new(rustls_crypto_provider))?),
            provider,
        )?
        .from_credentials(serde_json::from_str(&credentials)?)
        .await?;
        account
    } else {
        let (account, credentials) = Account::builder(
            Box::new(DefaultClient::new(Arc::new(rustls_crypto_provider))?),
            provider,
        )?
        .create(
            &NewAccount {
                contact: &[],
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            LetsEncrypt::Staging.url().to_owned(),
            None,
        )
        .await?;
        info!(
            "account credentials:\n\n{}",
            serde_json::to_string_pretty(&credentials)?
        );
        println!("{}", serde_json::to_string(&credentials)?);
        account
    };

    for profile in account.profiles() {
        info!("account profile: {:#?}", profile);
    }

    // Create the ACME order based on the given domain names.
    // Note that this only needs an `&Account`, so the library will let you
    // process multiple orders in parallel for a single account.
    let identifiers = cmd_opts
        .hosts
        .iter()
        .map(|ident| Identifier::Dns(format!("{ident}.seera-masque.dev")))
        .collect::<Vec<_>>();
    let mut order = account
        .new_order(&NewOrder::new(identifiers.as_slice()).profile("shortlived"))
        .await?;

    let state = order.state();
    info!("order state: {:#?}", state);

    if state.status == OrderStatus::Pending {
        let client = Client::new();

        // Pick the desired challenge type and prepare the response.
        let mut authorizations = order.authorizations();
        while let Some(result) = authorizations.next().await {
            let mut authz = result?;
            match authz.status {
                AuthorizationStatus::Pending => {}
                AuthorizationStatus::Valid => continue,
                _ => todo!(),
            }

            // We'll use the DNS challenges for this example, but you could
            // pick something else to use here.

            let mut challenge = authz
                .challenge(ChallengeType::Dns01)
                .ok_or_else(|| anyhow::anyhow!("no dns01 challenge found"))?;

            let url = format!(
                "https://api.cloudflare.com/client/v4/zones/{}/dns_records",
                zone_id
            );

            let body = json!({
                "type": "TXT",
                "name": format!("_acme-challenge.{}", challenge.identifier()),
                "content": format!("\"{}\"", challenge.key_authorization()?.dns_value()),
                "ttl": 120,
                "proxied": false
            });

            let res = client
                .post(&url)
                .bearer_auth(api_token)
                .json(&body)
                .send()
                .await?;

            let text = res.text().await?;
            info!("{}", text);

            let name_servers = NameServerConfigGroup::from_ips_clear(
                &[IpAddr::from([108, 162, 193, 175])],
                53,
                true,
            );

            let resolver_config = ResolverConfig::from_parts(None, vec![], name_servers);
            let mut resolver_opts = ResolverOpts::default();
            resolver_opts.negative_max_ttl = Some(std::time::Duration::from_secs(0));
            let resolver = TokioAsyncResolver::tokio(resolver_config, resolver_opts);
            loop {
                match resolver
                    .lookup(
                        format!("_acme-challenge.{}.", challenge.identifier()),
                        RecordType::TXT,
                    )
                    .await
                {
                    Ok(lookup) => {
                        for txt in lookup.iter() {
                            info!("TXT record: {}", txt);
                        }
                        break;
                    }
                    Err(e) => {
                        info!("failed to lookup TXT record: {e}");
                        tokio::time::sleep(std::time::Duration::from_secs(6)).await;
                    }
                }
            }

            challenge.set_ready().await?;
        }

        // Exponentially back off until the order becomes ready or invalid.

        let status = order.poll_ready(&RetryPolicy::default()).await?;
        if status != OrderStatus::Ready {
            return Err(anyhow::anyhow!("unexpected order status: {status:?}"));
        }
    }

    // Finalize the order and print certificate chain, private key and account credentials.

    let private_key_pem = order.finalize().await?;
    let cert_chain_pem = order.poll_certificate(&RetryPolicy::default()).await?;

    info!("certificate chain:\n\n{cert_chain_pem}");
    info!("private key:\n\n{private_key_pem}");
    Ok(())
}
