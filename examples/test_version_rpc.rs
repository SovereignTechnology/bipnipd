// Example RPC client for Mostro version check
// Run with: BIPNIPD_RPC_TOKEN=<token> cargo run --example test_version_rpc

use tonic::transport::Channel;

// Include the generated protobuf code
pub mod admin {
    tonic::include_proto!("mostro.admin.v1");
}

use admin::{admin_service_client::AdminServiceClient, GetVersionRequest};

/// The admin token, from `BIPNIPD_RPC_TOKEN` (the `[rpc].auth_token` the daemon runs with). Every
/// RPC must carry it as `authorization: Bearer <token>`.
fn bearer(
) -> Result<tonic::metadata::MetadataValue<tonic::metadata::Ascii>, Box<dyn std::error::Error>> {
    let token = std::env::var("BIPNIPD_RPC_TOKEN")
        .map_err(|_| "set BIPNIPD_RPC_TOKEN to the daemon's [rpc].auth_token")?;
    Ok(format!("Bearer {token}").parse()?)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("Connecting to Mostro RPC server...");

    // Connect to the RPC server
    let channel = Channel::from_static("http://127.0.0.1:50051")
        .connect()
        .await?;

    let bearer = bearer()?;
    let mut client =
        AdminServiceClient::with_interceptor(channel, move |mut request: tonic::Request<()>| {
            request
                .metadata_mut()
                .insert("authorization", bearer.clone());
            Ok(request)
        });
    println!("Connected! Calling GetVersion...");

    let request = tonic::Request::new(GetVersionRequest {});
    let response = client.get_version(request).await?;
    let version = response.get_ref().version.clone();

    println!("Mostro version: {}", version);
    Ok(())
}
