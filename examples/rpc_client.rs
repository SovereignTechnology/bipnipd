// Example RPC client for Mostro admin operations
// Run with: BIPNIPD_RPC_TOKEN=<token> cargo run --example rpc_client

use tonic::transport::Channel;

// Include the generated protobuf code
pub mod admin {
    tonic::include_proto!("mostro.admin.v1");
}

use admin::{
    admin_service_client::AdminServiceClient, AddSolverRequest, CancelOrderRequest,
    ValidateDbPasswordRequest,
};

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
    // Example 0: ValidateDbPassword — backward-compat only; password is ignored by the server
    println!("Calling ValidateDbPassword (backward-compat endpoint)...");
    let validate_request = tonic::Request::new(ValidateDbPasswordRequest {
        password: String::new(),
    });

    match client.validate_db_password(validate_request).await {
        Ok(response) => {
            let resp = response.get_ref();
            if resp.success {
                println!("✅ ValidateDbPassword returned success");
            } else {
                println!(
                    "❌ ValidateDbPassword returned failure: {:?}",
                    resp.error_message
                );
            }
        }
        Err(e) => {
            println!("❌ RPC Error: {}", e);
        }
    }

    // Example 1: Cancel an order
    println!("Attempting to cancel order...");
    let cancel_request = tonic::Request::new(CancelOrderRequest {
        order_id: "550e8400-e29b-41d4-a716-446655440000".to_string(),
        request_id: Some("12345".to_string()),
        pretrade_only: None,
    });

    match client.cancel_order(cancel_request).await {
        Ok(response) => {
            let resp = response.get_ref();
            if resp.success {
                println!("✅ Order cancelled successfully");
            } else {
                println!("❌ Failed to cancel order: {:?}", resp.error_message);
            }
        }
        Err(e) => {
            println!("❌ RPC Error: {}", e);
        }
    }

    // Example 2: Add a solver
    println!("\nAttempting to add solver...");
    let add_solver_request = tonic::Request::new(AddSolverRequest {
        solver_pubkey: "npub1example...".to_string(),
        request_id: Some("67890".to_string()),
    });

    match client.add_solver(add_solver_request).await {
        Ok(response) => {
            let resp = response.get_ref();
            if resp.success {
                println!("✅ Solver added successfully");
            } else {
                println!("❌ Failed to add solver: {:?}", resp.error_message);
            }
        }
        Err(e) => {
            println!("❌ RPC Error: {}", e);
        }
    }

    Ok(())
}
