use std::str::FromStr;

use crate::app::bond::{self, BondSlashReason};
use crate::app::context::AppContext;
use crate::app::dispute::{close_dispute_after_resolution, close_dispute_with_ruling};
use crate::db::{
    ensure_dispute_finalize_permission, is_assigned_solver, is_dispute_taken_by_admin,
};
use crate::lightning::LndConnector;
use crate::util::{enqueue_order_msg, get_order, update_order_event};
use mostro_core::prelude::*;
use nostr_sdk::prelude::*;
use tracing::{error, info, warn};

/// Admin-initiated order cancellation.
///
/// Allows authorized dispute solvers or admins to cancel an order and refund
/// any held Lightning invoice back to the seller. A still-`Pending` order
/// (no taker, no escrow) may instead be cancelled by the operator through
/// the daemon key — the gRPC `CancelOrder` path — see
/// [`admin_cancel_pending_order`].
///
/// # Parameters
///
/// * `ctx` - Application context containing DB pool, settings, and message queue
/// * `msg` - Incoming message with the order ID and request metadata
/// * `event` - Unwrapped NIP-59 message exposing `sender` (trade key, rumor
///   author) and `identity` (long-lived identity key, seal signer); admin
///   gating is performed against `event.identity`
/// * `my_keys` - Mostro daemon's signing keys
/// * `ln_client` - Lightning network client for hold invoice cancellation
///
/// # Side Effects
///
/// - Cancels Lightning hold invoice (if present)
/// - Updates order status to `CanceledByAdmin` in database
/// - Publishes updated order event to Nostr
/// - Sends direct messages to both buyer and seller
///
/// # Errors
///
/// Returns `MostroError` if:
/// - Solver is not assigned to the dispute
/// - A pre-trade (`Pending` / `WaitingTakerBond` / `WaitingMakerBond`)
///   order is cancelled by anything but the daemon key
/// - Order/dispute not found
/// - The dispute initiator flags are unset or ambiguous, or a counterparty
///   pubkey is missing/unparseable — both are checked before the refund, so
///   they leave the escrow and the order untouched (#805)
/// - Lightning invoice cancellation fails
/// - Database update fails
/// - Nostr publish fails
///
/// After the refund, only a failure to write the new status with the ruling
/// is returned: the order is still in dispute then, and the solver can send
/// the same ruling again. Everything that follows this write is logged and
/// swallowed (dispute close, DM fan-out, bond settles and releases, range
/// close), so the handler runs to the end.
pub async fn admin_cancel_action(
    ctx: &AppContext,
    msg: Message,
    event: &UnwrappedMessage,
    my_keys: &Keys,
    ln_client: &mut LndConnector,
) -> Result<(), MostroError> {
    let pool = ctx.pool();
    // Get request id
    let request_id = msg.get_inner_message_kind().request_id;
    // Get order
    let order = get_order(&msg, pool).await?;

    // Operator cancel of a pre-trade order (`Pending`, or parked at
    // `WaitingTakerBond` while a taker is mid-bond — the same window the
    // maker's own cancel covers, see `cancel::cancel_action_generic`). There
    // is no dispute to be assigned to and no escrow to refund, so the solver
    // gates below do not apply; instead only the daemon key may do this —
    // which is exactly what the gRPC `CancelOrder` path synthesises as
    // `identity`. A solver acting over Nostr never carries the daemon key and
    // is refused. Used to drain the book (open range-order maker bonds)
    // ahead of a Lightning node migration instead of waiting for
    // `max_expiration_days`.
    if order.check_status(Status::Pending).is_ok()
        || order.check_status(Status::WaitingTakerBond).is_ok()
    {
        if event.identity != my_keys.public_key() {
            return Err(MostroCantDo(CantDoReason::NotAuthorized));
        }
        return admin_cancel_pending_order(pool, &order, my_keys, ln_client).await;
    }

    // #942: an order still waiting for its maker bond was never published,
    // so the pre-trade cancel above (which replaces the NIP-33 event) does
    // not fit: it is closed in the DB only, its bond released and the maker
    // told. Same daemon-key gate. Lets a drain close these instead of
    // waiting for the maker's deadline.
    if order.check_status(Status::WaitingMakerBond).is_ok() {
        if event.identity != my_keys.public_key() {
            return Err(MostroCantDo(CantDoReason::NotAuthorized));
        }
        let closed = bond::close_unpublished_maker_order(
            pool,
            order.id,
            Status::CanceledByAdmin,
            Action::AdminCanceled,
            None,
        )
        .await?;
        if !closed {
            // The bond locked (or another path closed the order) meanwhile.
            return Err(MostroCantDo(CantDoReason::NotAllowedByStatus));
        }
        info!(
            "Order Id {}: unpublished maker-bond order cancelled by operator",
            order.id
        );
        return Ok(());
    }

    // Check if the solver is assigned to the order
    match is_assigned_solver(pool, &event.identity.to_string(), order.id).await {
        Ok(false) => {
            // Check if admin has taken over the dispute
            if is_dispute_taken_by_admin(pool, order.id, &my_keys.public_key().to_string()).await? {
                return Err(MostroCantDo(CantDoReason::DisputeTakenByAdmin));
            } else {
                return Err(MostroCantDo(CantDoReason::IsNotYourDispute));
            }
        }
        Err(e) => {
            return Err(MostroInternalErr(ServiceError::DbAccessError(
                e.to_string(),
            )));
        }
        _ => {}
    }

    ensure_dispute_finalize_permission(
        pool,
        &event.identity.to_string(),
        &my_keys.public_key().to_string(),
        order.id,
    )
    .await?;

    // Was order cooperatively cancelled?
    if order.check_status(Status::CooperativelyCanceled).is_ok() {
        enqueue_order_msg(
            request_id,
            Some(order.id),
            Action::CooperativeCancelAccepted,
            None,
            event.identity,
            msg.get_inner_message_kind().trade_index,
        )
        .await;

        return Ok(());
    }

    // Was order in dispute?
    if order.check_status(Status::Dispute).is_err() {
        return Err(MostroCantDo(CantDoReason::NotAllowedByStatus));
    }

    // Phase 2: extract and validate the optional `BondResolution` payload
    // here — after the status guards above (which are non-destructive
    // early returns, so an admin retry against an already-cooperatively-
    // cancelled or out-of-dispute order still gets the prior status-
    // driven response) and before the LND `cancel_hold_invoice` on the
    // escrow below, which would otherwise be irreversible. On a
    // `slash_*=true` for a side with no `Locked` bond row we return
    // `CantDo(InvalidPayload)` and the trade does not cancel; the solver
    // resends a corrected directive. See `docs/ANTI_ABUSE_BOND.md` §7.3.
    let bond_resolution = bond::extract_bond_resolution(&msg);
    bond::validate_bond_resolution(pool, &order, &bond_resolution).await?;
    // The ruling is worked out here for the same reason: a read that fails, or
    // a bond preimage that is missing or does not open, must stop it while
    // nothing has moved.
    let ruling =
        bond::plan_bond_ruling(pool, &order, &bond_resolution, BondSlashReason::LostDispute)
            .await?;

    // Refuse ambiguous initiator flags *before* the escrow is touched (#805).
    // `cancel_hold_invoice` below is irreversible: running it first meant
    // a rejected request could still refund the seller while leaving the order
    // in `Dispute`, so the LN side and the DB disagreed with no way back.
    // This initiator check now precedes the refund, as does the counterparty
    // resolution below. What remains after the refund either can't reject the
    // call or is a DB/event write after which the ruling can be repeated.
    //
    // Only the refusal happens here, as in `admin_settle`:
    // `close_dispute_after_resolution` derives the initiator for its event tag
    // from the same two flags.
    match (order.seller_dispute, order.buyer_dispute) {
        (true, false) | (false, true) => {}
        (seller_dispute, buyer_dispute) => {
            // A bare `DisputeEventError` doesn't tell the operator why the
            // cancel bounces. The pair is only reachable through a corrupted
            // row — `dispute_action` gates on `Active`/`FiatSent`, so exactly
            // one flag is set by the time an order reaches `Dispute`.
            error!(
                order_id = %order.id,
                seller_dispute,
                buyer_dispute,
                "admin_cancel: ambiguous dispute initiator flags; refusing before the escrow is touched"
            );
            return Err(MostroInternalErr(ServiceError::DisputeEventError));
        }
    }

    // Same reasoning as the initiator check above: resolving the
    // counterparties is pure validation over the `order` snapshot, so it
    // belongs before the irreversible refund rather than after it. Left
    // where it was, an unparseable or missing pubkey aborted the handler
    // once the escrow was already refunded and the order already
    // `CanceledByAdmin` — past the point where a solver retry is possible
    // (the `Dispute` guard above rejects it) and before the bond resolution
    // below, stranding every `Locked` bond with no reconciler.
    let (seller_pubkey, buyer_pubkey) = match (&order.seller_pubkey, &order.buyer_pubkey) {
        (Some(seller), Some(buyer)) => (
            PublicKey::from_str(seller.as_str())
                .map_err(|_| MostroInternalErr(ServiceError::InvalidPubkey))?,
            PublicKey::from_str(buyer.as_str())
                .map_err(|_| MostroInternalErr(ServiceError::InvalidPubkey))?,
        ),
        (None, _) | (_, None) => return Err(MostroInternalErr(ServiceError::InvalidPubkey)),
    };

    if let Some(hash) = order.hash.as_ref() {
        // We return funds to seller. A hold invoice that LND already
        // canceled (CLTV expiry refunded the seller long ago) or does not
        // know at all (the daemon now runs against a different node) is
        // not an error: the HTLC is verifiably gone and the dispute can
        // still be closed. Only a transient LND failure aborts the cancel.
        if tolerate_gone_hold_invoice(&order.id, ln_client.cancel_hold_invoice(hash).await)? {
            info!("Order Id {}: Funds returned to seller", &order.id);
        }
    }

    // The solver's ruling is stored nowhere else, and the new status refuses a
    // second one. So its slashes are written with the status, all or nothing:
    // after an error here the order is still in dispute, and the same ruling
    // can be sent again (an escrow that is already gone is accepted above).
    // Drop-when: 2027-03-01 (review: does upstream write the two together by then?)
    let mut tx = crate::db::begin_write(pool)
        .await
        .map_err(|e| bond::ruling_not_recorded(order.id, e))?;
    // Drop-when: MostroP2P/mostro#810 (upstream makes this write conditional)
    // Compare-and-swap the row against the status we read it in, not a
    // full-row write: a concurrent release/settle may have already moved
    // the order (buyer paid, escrow settled) between the dispute check and
    // here. `crud::update` would silently overwrite that transition and the
    // escrow/bonds would be resolved against a stale snapshot.
    let cas = sqlx::query("UPDATE orders SET status = ? WHERE id = ? AND status = ?")
        .bind(Status::CanceledByAdmin.to_string())
        .bind(order.id)
        .bind(Status::Dispute.to_string())
        .execute(&mut *tx)
        .await
        .map_err(|e| bond::ruling_not_recorded(order.id, e))?;
    if cas.rows_affected() == 0 {
        let _ = tx.rollback().await;
        warn!(
            "Order {}: cancel lost the race to a concurrent transition; skipping bond resolution",
            order.id
        );
        // The cancel did not happen: say so, as the pending-order cancel does,
        // rather than report success for a cancel that never committed.
        return Err(MostroCantDo(CantDoReason::NotAllowedByStatus));
    }
    let ruling = ruling
        .record(&order, &mut tx)
        .await
        .map_err(|e| bond::ruling_not_recorded(order.id, e))?;
    close_dispute_with_ruling(&mut tx, order.id, DisputeStatus::SellerRefunded).await;
    tx.commit()
        .await
        .map_err(|e| bond::ruling_not_recorded(order.id, e))?;

    // From here on the ruling stands and a second admin cancel is refused by the
    // `Dispute` guard above, so no failure below may end the handler: the bonds
    // still have to be settled and released.

    // Publish the canceled order and save the new event id. Only now: relays must
    // not show a canceled order while it is still in dispute.
    match update_order_event(my_keys, Status::CanceledByAdmin, &order).await {
        Ok(published) => {
            let saved = sqlx::query("UPDATE orders SET event_id = ? WHERE id = ?")
                .bind(published.event_id)
                .bind(order.id)
                .execute(pool)
                .await;
            if let Err(e) = saved {
                error!(
                    order_id = %order.id,
                    "admin_cancel: could not save the id of the published event: {e}"
                );
            }
        }
        Err(e) => {
            error!(
                order_id = %order.id,
                "admin_cancel: could not publish the canceled order; queued for republish: {e}"
            );
            crate::util::mark_orderbook_publish_failed(order.id);
        }
    }

    // Publish the end of the dispute, best effort.
    close_dispute_after_resolution(
        ctx,
        &order,
        DisputeStatus::SellerRefunded,
        my_keys,
        "admin cancel",
    )
    .await;

    // Queued, as in `admin_settle`: the queue sends a notice again when a relay
    // fails, and none of them holds up the bonds.
    for destination in [event.sender, seller_pubkey, buyer_pubkey] {
        enqueue_order_msg(
            request_id,
            Some(order.id),
            Action::AdminCanceled,
            None,
            destination,
            msg.get_inner_message_kind().trade_index,
        )
        .await;
    }

    // Phase 2: the part of the solver's `BondResolution` that needs LND.
    // The slashed bonds are recorded by now and have their hold invoices
    // settled immediately; every other bond is released (all of them when
    // the payload is absent). The recipient payout to the winning
    // counterparty is still Phase 3's job.
    // #768: notify each slashed party with a best-effort `BondSlashed`
    // forfeiture notice, mirroring the timeout-slash path. Only confirmed
    // slashes are returned, so a dropped settle never produces an untruthful
    // notice.
    for slashed in bond::finish_bond_ruling(pool, ln_client, &order, ruling).await {
        bond::notify_bond_slashed(&order, &slashed).await;
    }

    // Phase 6: a dispute resolution ends the range (no remainder is
    // republished), so resolve the maker bond at close — settle the parent
    // HTLC once and refund the unslashed remainder if any slice was slashed,
    // otherwise release. A no-op for non-range maker bonds and for orders
    // with no maker bond.
    if let Err(e) = bond::resolve_range_maker_bond_at_close(pool, ln_client, &order).await {
        tracing::warn!(
            order_id = %order.id,
            "admin_cancel: maker bond close failed: {}", e
        );
    }

    Ok(())
}

/// Map the result of `cancel_hold_invoice` on the escrow: an invoice that
/// is already canceled / unknown to the node counts as done (the HTLC is
/// not encumbered), the same classification the bond release uses
/// (`bond::flow::classify_cancel_error`). Transient failures propagate so
/// the solver retries once LND is back.
///
/// Returns `true` when this call actually canceled the invoice and `false`
/// when it was already gone. In the unknown-invoice case after a node
/// change ([lightning].allow_node_change = true) the seller's HTLC is still
/// ACCEPTED on the old node and is refunded there at CLTV expiry, so the
/// caller must not log "funds returned" as if it happened now.
fn tolerate_gone_hold_invoice<T>(
    order_id: &uuid::Uuid,
    result: Result<T, MostroError>,
) -> Result<bool, MostroError> {
    use crate::app::bond::flow::{classify_cancel_error, CancelOutcome};
    match result {
        Ok(_) => Ok(true),
        Err(e) => match classify_cancel_error(&e) {
            CancelOutcome::AlreadyDone => {
                warn!(
                    "Order Id {}: hold invoice already canceled or unknown to LND ({}); closing \
                     anyway. If this daemon was moved to a different node the seller is refunded \
                     by the old node at CLTV expiry, not now",
                    order_id, e
                );
                Ok(false)
            }
            CancelOutcome::Transient => Err(e),
        },
    }
}

/// Operator cancel of a pre-trade (`Pending` / `WaitingTakerBond`) order
/// (see the gate in [`admin_cancel_action`]). Mirrors the maker's own pending cancel
/// (`cancel::cancel_pending_order_from_maker`): publish the replaceable
/// event with `CanceledByAdmin`, persist it with a pre-trade CAS so a take
/// that commits concurrently wins, then notify the maker and any bonded
/// prospective taker, release the taker bonds and resolve the maker bond at
/// range close.
async fn admin_cancel_pending_order(
    pool: &sqlx::SqlitePool,
    order: &Order,
    my_keys: &Keys,
    ln_client: &mut LndConnector,
) -> Result<(), MostroError> {
    let order_updated = update_order_event(my_keys, Status::CanceledByAdmin, order)
        .await
        .map_err(|e| MostroInternalErr(ServiceError::DbAccessError(e.to_string())))?;
    let won = crate::db::cas_pretrade_order_status(
        pool,
        order_updated.id,
        Status::CanceledByAdmin,
        &order_updated.event_id,
    )
    .await?;
    if !won {
        // A take committed while we were publishing: the order has left the
        // pre-trade window and now carries escrow. Put the winning state back
        // on Nostr and tell the operator to look again.
        crate::util::republish_winning_state_after_cas_miss(pool, my_keys, order_updated.id).await;
        return Err(MostroCantDo(CantDoReason::NotAllowedByStatus));
    }
    info!("Order Id {}: pending order cancelled by operator", order.id);

    let maker = order.get_creator_pubkey().map_err(MostroInternalErr)?;
    enqueue_order_msg(
        None,
        Some(order.id),
        Action::AdminCanceled,
        None,
        maker,
        None,
    )
    .await;

    // Prospective takers with a bond in flight must not keep waiting on an
    // order that will never be taken. A lookup failure is logged, not
    // propagated: the release below still runs.
    match bond::db::find_active_bonds_for_order(pool, order.id).await {
        Ok(active_bonds) => {
            for active in active_bonds.iter() {
                if let Ok(taker_pk) = PublicKey::from_str(&active.pubkey) {
                    if taker_pk != maker {
                        enqueue_order_msg(
                            None,
                            Some(order.id),
                            Action::AdminCanceled,
                            None,
                            taker_pk,
                            None,
                        )
                        .await;
                    }
                }
            }
        }
        Err(err) => {
            tracing::warn!(
                order_id = %order.id,
                "admin_cancel_pending: failed to look up active bonds for taker notification: {}",
                err
            );
        }
    }
    bond::release_taker_bonds_for_order_or_warn(pool, order.id, "admin_cancel_pending").await;
    if let Err(e) = bond::resolve_range_maker_bond_at_close(pool, ln_client, order).await {
        tracing::warn!(
            order_id = %order.id,
            "admin_cancel_pending: maker bond close failed: {}", e
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::bond::{Bond, BondRole, BondState};
    use crate::app::context::test_utils::{test_settings, TestContextBuilder};
    use crate::db::find_dispute_by_order_id;
    use crate::lightning::LndConnector;
    use crate::util::{is_orderbook_publish_queued, ORDERBOOK_QUEUE_TEST_LOCK};
    use sqlx::SqlitePool;
    use std::sync::Arc;

    async fn setup_pool() -> Arc<SqlitePool> {
        let pool = Arc::new(SqlitePool::connect("sqlite::memory:").await.unwrap());
        sqlx::migrate!("./migrations")
            .run(pool.as_ref())
            .await
            .unwrap();
        pool
    }

    fn build_ctx(pool: Arc<SqlitePool>) -> AppContext {
        let _ = crate::config::MOSTRO_CONFIG.set(test_settings());
        TestContextBuilder::new()
            .with_pool(pool)
            .with_settings(test_settings())
            .build()
    }

    /// Real `LndConnector` against a dead endpoint: `connect` is lazy so it
    /// always builds; every RPC fails fast. Required because the handler
    /// takes `&mut LndConnector` even on paths that return before any LND
    /// call.
    async fn dead_lnd() -> LndConnector {
        let dir = std::env::temp_dir().join(format!("mostro-test-lnd-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert = dir.join("tls.cert");
        let mac = dir.join("admin.macaroon");
        std::fs::write(&cert, b"").unwrap();
        std::fs::write(&mac, [1u8, 2u8]).unwrap();
        let client = fedimint_tonic_lnd::connect(
            "https://127.0.0.1:1".to_string(),
            cert.to_str().unwrap().to_string(),
            mac.to_str().unwrap().to_string(),
        )
        .await
        .expect("lazy connect never dials");
        LndConnector { client }
    }

    fn admin_event(identity: PublicKey) -> UnwrappedMessage {
        UnwrappedMessage {
            message: Message::new_order(None, Some(1), None, Action::AdminCancel, None),
            signature: None,
            sender: Keys::generate().public_key(),
            identity,
            created_at: Timestamp::now(),
        }
    }

    fn dispute_order(seller: PublicKey, buyer: PublicKey) -> Order {
        Order {
            id: uuid::Uuid::new_v4(),
            status: Status::Dispute.to_string(),
            kind: mostro_core::order::Kind::Sell.to_string(),
            fiat_code: "USD".to_string(),
            creator_pubkey: seller.to_string(),
            seller_pubkey: Some(seller.to_string()),
            buyer_pubkey: Some(buyer.to_string()),
            amount: 21_000,
            fee: 210,
            ..Default::default()
        }
    }

    async fn assign_solver(pool: &SqlitePool, order_id: uuid::Uuid, solver: &PublicKey) {
        let mut dispute = Dispute::new(order_id, Status::Dispute.to_string());
        dispute.status = DisputeStatus::InProgress.to_string();
        dispute.solver_pubkey = Some(solver.to_string());
        dispute.create(pool).await.unwrap();
    }

    fn cancel_msg(order_id: uuid::Uuid) -> Message {
        Message::new_order(Some(order_id), Some(1), None, Action::AdminCancel, None)
    }

    async fn queued_actions_for(destination: PublicKey) -> Vec<Action> {
        crate::config::MESSAGE_QUEUES
            .queue_order_msg
            .read()
            .await
            .iter()
            .filter(|(_, pk)| *pk == destination)
            .map(|(m, _)| m.get_inner_message_kind().action.clone())
            .collect()
    }

    #[tokio::test]
    async fn fails_when_order_missing() {
        let pool = setup_pool().await;
        let ctx = build_ctx(pool);
        let mut ln = dead_lnd().await;
        let admin = Keys::generate();

        let result = admin_cancel_action(
            &ctx,
            cancel_msg(uuid::Uuid::new_v4()),
            &admin_event(admin.public_key()),
            &admin,
            &mut ln,
        )
        .await;

        assert!(matches!(result, Err(MostroCantDo(CantDoReason::NotFound))));
    }

    #[tokio::test]
    async fn rejects_caller_not_assigned_and_no_admin_takeover() {
        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let admin = Keys::generate();
        let seller = Keys::generate().public_key();
        let buyer = Keys::generate().public_key();

        let order = dispute_order(seller, buyer)
            .create(ctx.pool())
            .await
            .unwrap();

        let result = admin_cancel_action(
            &ctx,
            cancel_msg(order.id),
            &admin_event(Keys::generate().public_key()),
            &admin,
            &mut ln,
        )
        .await;

        assert!(matches!(
            result,
            Err(MostroCantDo(CantDoReason::IsNotYourDispute))
        ));
    }

    #[tokio::test]
    async fn reports_admin_takeover_when_dispute_in_progress_with_admin() {
        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let admin = Keys::generate();
        let seller = Keys::generate().public_key();
        let buyer = Keys::generate().public_key();

        let order = dispute_order(seller, buyer)
            .create(ctx.pool())
            .await
            .unwrap();
        assign_solver(ctx.pool(), order.id, &admin.public_key()).await;

        let result = admin_cancel_action(
            &ctx,
            cancel_msg(order.id),
            &admin_event(Keys::generate().public_key()),
            &admin,
            &mut ln,
        )
        .await;

        assert!(matches!(
            result,
            Err(MostroCantDo(CantDoReason::DisputeTakenByAdmin))
        ));
    }

    #[tokio::test]
    async fn rejects_assigned_solver_without_write_permission() {
        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let admin = Keys::generate();
        let solver = Keys::generate();
        let seller = Keys::generate().public_key();
        let buyer = Keys::generate().public_key();

        let order = dispute_order(seller, buyer)
            .create(ctx.pool())
            .await
            .unwrap();
        assign_solver(ctx.pool(), order.id, &solver.public_key()).await;

        let result = admin_cancel_action(
            &ctx,
            cancel_msg(order.id),
            &admin_event(solver.public_key()),
            &admin,
            &mut ln,
        )
        .await;

        assert!(matches!(
            result,
            Err(MostroCantDo(CantDoReason::NotAuthorized))
        ));
    }

    #[tokio::test]
    async fn cooperatively_cancelled_order_acknowledges_admin() {
        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let admin = Keys::generate();
        let seller = Keys::generate().public_key();
        let buyer = Keys::generate().public_key();

        let mut order = dispute_order(seller, buyer);
        order.status = Status::CooperativelyCanceled.to_string();
        let order = order.create(ctx.pool()).await.unwrap();
        assign_solver(ctx.pool(), order.id, &admin.public_key()).await;

        let result = admin_cancel_action(
            &ctx,
            cancel_msg(order.id),
            &admin_event(admin.public_key()),
            &admin,
            &mut ln,
        )
        .await;

        assert!(
            result.is_ok(),
            "coop-cancel must ack and return Ok: {result:?}"
        );
        assert!(queued_actions_for(admin.public_key())
            .await
            .contains(&Action::CooperativeCancelAccepted));
    }

    #[tokio::test]
    async fn rejects_order_not_in_dispute() {
        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let admin = Keys::generate();
        let seller = Keys::generate().public_key();
        let buyer = Keys::generate().public_key();

        let mut order = dispute_order(seller, buyer);
        order.status = Status::Active.to_string();
        let order = order.create(ctx.pool()).await.unwrap();
        assign_solver(ctx.pool(), order.id, &admin.public_key()).await;

        let result = admin_cancel_action(
            &ctx,
            cancel_msg(order.id),
            &admin_event(admin.public_key()),
            &admin,
            &mut ln,
        )
        .await;

        assert!(matches!(
            result,
            Err(MostroCantDo(CantDoReason::NotAllowedByStatus))
        ));
    }

    /// With neither `seller_dispute` nor `buyer_dispute` set, the
    /// dispute-initiator resolution fails with `DisputeEventError`. The
    /// order carries no `hash`, so this covers the resolution itself
    /// independently of the escrow; the pre-refund ordering is pinned by
    /// `dispute_without_initiator_flag_errors_before_refunding` below.
    #[tokio::test]
    async fn dispute_without_initiator_flag_errors() {
        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let admin = Keys::generate();
        let seller = Keys::generate().public_key();
        let buyer = Keys::generate().public_key();

        // hash is None, seller_dispute/buyer_dispute both false.
        let order = dispute_order(seller, buyer)
            .create(ctx.pool())
            .await
            .unwrap();
        assign_solver(ctx.pool(), order.id, &admin.public_key()).await;

        let result = admin_cancel_action(
            &ctx,
            cancel_msg(order.id),
            &admin_event(admin.public_key()),
            &admin,
            &mut ln,
        )
        .await;

        assert!(matches!(
            result,
            Err(MostroInternalErr(ServiceError::DisputeEventError))
        ));
    }

    /// Regression for #805: an order carrying a hold-invoice `hash` whose
    /// dispute-initiator flags are unset must fail validation *before* the
    /// irreversible `cancel_hold_invoice`. Reaching the LND seam here would
    /// surface as `LnNodeError` and would mean the seller was already
    /// refunded on a request that goes on to be rejected.
    ///
    /// The discriminator is the error *type*, which depends on `dead_lnd`
    /// making every RPC fail: if the LND seam is ever replaced by a mock
    /// that returns `Ok`, the pre-fix ordering would also end in
    /// `DisputeEventError` and this test would stop guarding the invariant.
    /// Assert on a cancel-call spy instead if that day comes.
    #[tokio::test]
    async fn dispute_without_initiator_flag_errors_before_refunding() {
        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let admin = Keys::generate();
        let seller = Keys::generate().public_key();
        let buyer = Keys::generate().public_key();

        let mut order = dispute_order(seller, buyer);
        // Hold invoice present, but neither side is flagged as the dispute
        // initiator, so `dispute_initiator` resolution must reject the call.
        order.hash = Some("11".repeat(32));
        let order = order.create(ctx.pool()).await.unwrap();
        assign_solver(ctx.pool(), order.id, &admin.public_key()).await;

        let result = admin_cancel_action(
            &ctx,
            cancel_msg(order.id),
            &admin_event(admin.public_key()),
            &admin,
            &mut ln,
        )
        .await;

        assert!(
            matches!(
                result,
                Err(MostroInternalErr(ServiceError::DisputeEventError))
            ),
            "expected the initiator check to reject before the LND cancel, got {result:?}"
        );

        // The order must be left untouched so the solver can retry.
        let stored = get_order(&cancel_msg(order.id), ctx.pool()).await.unwrap();
        assert_eq!(stored.status, Status::Dispute.to_string());
    }

    /// Both initiator flags set is as ambiguous as neither: the same arm
    /// rejects it before the escrow is touched, so a corrupted row can't
    /// pick an arbitrary side for the kind-38386 `initiator` tag.
    #[tokio::test]
    async fn dispute_with_both_initiator_flags_errors_before_refunding() {
        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let admin = Keys::generate();
        let seller = Keys::generate().public_key();
        let buyer = Keys::generate().public_key();

        let mut order = dispute_order(seller, buyer);
        order.seller_dispute = true;
        order.buyer_dispute = true;
        order.hash = Some("11".repeat(32));
        let order = order.create(ctx.pool()).await.unwrap();
        assign_solver(ctx.pool(), order.id, &admin.public_key()).await;

        let result = admin_cancel_action(
            &ctx,
            cancel_msg(order.id),
            &admin_event(admin.public_key()),
            &admin,
            &mut ln,
        )
        .await;

        assert!(
            matches!(
                result,
                Err(MostroInternalErr(ServiceError::DisputeEventError))
            ),
            "expected the initiator check to reject before the LND cancel, got {result:?}"
        );
    }

    /// Counterparty resolution is validation too, so a missing pubkey must
    /// be rejected before the refund (#805). Pre-fix this parsed only after
    /// `cancel_hold_invoice`, the dispute row and the order status had all
    /// been written — a rejection that had already moved the money and left
    /// the bonds `Locked` past any retry.
    #[tokio::test]
    async fn missing_counterparty_pubkey_errors_before_refunding() {
        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let admin = Keys::generate();
        let seller = Keys::generate().public_key();
        let buyer = Keys::generate().public_key();

        let mut order = dispute_order(seller, buyer);
        order.seller_dispute = true;
        order.buyer_pubkey = None;
        order.hash = Some("11".repeat(32));
        let order = order.create(ctx.pool()).await.unwrap();
        assign_solver(ctx.pool(), order.id, &admin.public_key()).await;

        let result = admin_cancel_action(
            &ctx,
            cancel_msg(order.id),
            &admin_event(admin.public_key()),
            &admin,
            &mut ln,
        )
        .await;

        assert!(
            matches!(result, Err(MostroInternalErr(ServiceError::InvalidPubkey))),
            "expected the pubkey check to reject before the LND cancel, got {result:?}"
        );

        // Untouched: no refund, no status change, so the row is still
        // recoverable once the pubkey is repaired.
        let stored = Order::by_id(ctx.pool(), order.id).await.unwrap().unwrap();
        assert_eq!(stored.status, Status::Dispute.to_string());
    }

    /// A dispute order carrying a hold-invoice `hash` returns funds to the
    /// seller via `cancel_hold_invoice`, which fails against the dead LND
    /// endpoint and surfaces as `LnNodeError`.
    #[tokio::test]
    async fn dispute_with_hash_reaches_ln_cancel_seam() {
        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let admin = Keys::generate();
        let seller = Keys::generate().public_key();
        let buyer = Keys::generate().public_key();

        let mut order = dispute_order(seller, buyer);
        order.seller_dispute = true;
        // Valid 32-byte hex hash so `cancel_hold_invoice` reaches the RPC
        // (it panics on non-hex input) and then fails on the dead node.
        order.hash = Some("11".repeat(32));
        let order = order.create(ctx.pool()).await.unwrap();
        assign_solver(ctx.pool(), order.id, &admin.public_key()).await;

        let result = admin_cancel_action(
            &ctx,
            cancel_msg(order.id),
            &admin_event(admin.public_key()),
            &admin,
            &mut ln,
        )
        .await;

        assert!(matches!(
            result,
            Err(MostroInternalErr(ServiceError::LnNodeError(_)))
        ));
    }

    /// Full no-LND cancel path: a seller-initiated dispute with no hold
    /// invoice hash. The dispute row is moved to `SellerRefunded` and the
    /// order to `CanceledByAdmin`. The notices are queued, never sent from
    /// here: the queue tries again when a relay fails, and nothing holds up
    /// the bond resolution that follows them.
    #[tokio::test]
    async fn seller_dispute_without_hash_refunds_and_cancels() {
        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let admin = Keys::generate();
        let seller = Keys::generate().public_key();
        let buyer = Keys::generate().public_key();

        let mut order = dispute_order(seller, buyer);
        order.seller_dispute = true;
        let order = order.create(ctx.pool()).await.unwrap();
        assign_solver(ctx.pool(), order.id, &admin.public_key()).await;
        let dispute_id = find_dispute_by_order_id(ctx.pool(), order.id)
            .await
            .unwrap()
            .id;

        let event = admin_event(admin.public_key());
        let result = admin_cancel_action(&ctx, cancel_msg(order.id), &event, &admin, &mut ln).await;

        assert!(result.is_ok(), "{result:?}");
        for party in [event.sender, seller, buyer] {
            assert_eq!(queued_actions_for(party).await, vec![Action::AdminCanceled]);
        }

        let stored_order = Order::by_id(ctx.pool(), order.id).await.unwrap().unwrap();
        assert_eq!(stored_order.status, Status::CanceledByAdmin.to_string());
        let stored_dispute = Dispute::by_id(ctx.pool(), dispute_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            stored_dispute.status,
            DisputeStatus::SellerRefunded.to_string()
        );
    }

    /// A sell range whose maker (the seller) and taker both have a bond locked.
    /// No hash: releasing one needs no LND.
    async fn disputed_range_with_bonds(
        pool: &SqlitePool,
        seller: PublicKey,
        buyer: PublicKey,
    ) -> (Order, Bond, Bond) {
        let mut order = dispute_order(seller, buyer);
        order.seller_dispute = true;
        order.amount = 0;
        order.fiat_amount = 40;
        order.min_amount = Some(10);
        order.max_amount = Some(100);
        let order = order.create(pool).await.unwrap();
        let mut bonds = Vec::new();
        for (party, role) in [(seller, BondRole::Maker), (buyer, BondRole::Taker)] {
            let mut bond = Bond::new_requested(order.id, party.to_string(), role, 1_000);
            bond.state = BondState::Locked.to_string();
            bond.preimage = Some("ab".repeat(32));
            bonds.push(bond::db::create_bond(pool, bond).await.unwrap());
        }
        let taker = bonds.pop().unwrap();
        (order, bonds.pop().unwrap(), taker)
    }

    fn ruling(order_id: uuid::Uuid, slash_seller: bool, slash_buyer: bool) -> Message {
        Message::new_order(
            Some(order_id),
            Some(1),
            None,
            Action::AdminCancel,
            Some(Payload::BondResolution(BondResolution {
                slash_seller,
                slash_buyer,
            })),
        )
    }

    async fn state_of(pool: &SqlitePool, bond: &Bond) -> String {
        let bond = Bond::by_id(pool, bond.id).await.unwrap().unwrap();
        bond.state
    }

    /// The ruling is stored nowhere but in the solver's message, and a closed
    /// order takes no second one. So when its slash cannot be written, the
    /// order stays in dispute with every bond locked, and the solver repeats it.
    #[tokio::test]
    async fn a_slash_that_cannot_be_recorded_leaves_the_order_in_dispute() {
        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let admin = Keys::generate();
        let seller = Keys::generate().public_key();
        let buyer = Keys::generate().public_key();
        let (order, maker, taker) = disputed_range_with_bonds(ctx.pool(), seller, buyer).await;
        assign_solver(ctx.pool(), order.id, &admin.public_key()).await;
        let event = admin_event(admin.public_key());
        let ruling = ruling(order.id, true, false);
        sqlx::query(
            "CREATE TRIGGER no_slice BEFORE INSERT ON bonds \
             BEGIN SELECT RAISE(ABORT, 'injected slice failure'); END",
        )
        .execute(ctx.pool())
        .await
        .unwrap();

        let result = admin_cancel_action(&ctx, ruling.clone(), &event, &admin, &mut ln).await;

        assert!(result.is_err(), "the solver must not be told it is done");
        // No relay is connected here, so an order that is published is queued.
        assert!(
            !is_orderbook_publish_queued(order.id),
            "relays must not show a canceled order while it is still in dispute"
        );
        let stored = Order::by_id(ctx.pool(), order.id).await.unwrap().unwrap();
        assert_eq!(stored.status, Status::Dispute.to_string());
        for bond in [&maker, &taker] {
            let state = state_of(ctx.pool(), bond).await;
            assert_eq!(state, BondState::Locked.to_string());
        }
        // A closed dispute can no longer be taken over by another solver.
        let dispute = find_dispute_by_order_id(ctx.pool(), order.id)
            .await
            .unwrap();
        assert_eq!(dispute.status, DisputeStatus::InProgress.to_string());

        sqlx::query("DROP TRIGGER no_slice")
            .execute(ctx.pool())
            .await
            .unwrap();
        {
            // The reconciler's tests empty the same queue.
            let _lock = ORDERBOOK_QUEUE_TEST_LOCK.lock().await;
            admin_cancel_action(&ctx, ruling, &event, &admin, &mut ln)
                .await
                .unwrap();
            assert!(is_orderbook_publish_queued(order.id));
        }

        let stored = Order::by_id(ctx.pool(), order.id).await.unwrap().unwrap();
        assert_eq!(stored.status, Status::CanceledByAdmin.to_string());
        assert!(!stored.event_id.is_empty());
        // LND is not reachable here, so the maker's bond waits for the sweep,
        // with the slice recorded against it.
        let maker = Bond::by_id(ctx.pool(), maker.id).await.unwrap().unwrap();
        assert_eq!(maker.state, BondState::Locked.to_string());
        assert_eq!(maker.slashed_share_sats, 400);
        let state = state_of(ctx.pool(), &taker).await;
        assert_eq!(state, BondState::Released.to_string());
        assert!(queued_actions_for(seller)
            .await
            .contains(&Action::BondSlashed));
        let dispute = find_dispute_by_order_id(ctx.pool(), order.id)
            .await
            .unwrap();
        assert_eq!(dispute.status, DisputeStatus::SellerRefunded.to_string());
    }

    /// The dispute closes in the write that records the ruling. A failure there
    /// that undoes all of it, as a full disk does, leaves everything to repeat.
    #[tokio::test]
    async fn the_dispute_closes_in_the_write_that_records_the_ruling() {
        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let admin = Keys::generate();
        let seller = Keys::generate().public_key();
        let buyer = Keys::generate().public_key();
        let (order, _, taker) = disputed_range_with_bonds(ctx.pool(), seller, buyer).await;
        assign_solver(ctx.pool(), order.id, &admin.public_key()).await;
        sqlx::query(
            "CREATE TRIGGER no_close BEFORE UPDATE ON disputes \
             BEGIN SELECT RAISE(ROLLBACK, 'injected dispute failure'); END",
        )
        .execute(ctx.pool())
        .await
        .unwrap();
        let event = admin_event(admin.public_key());
        let ruling = ruling(order.id, false, true);

        let result = admin_cancel_action(&ctx, ruling.clone(), &event, &admin, &mut ln).await;

        assert!(result.is_err(), "the solver must not be told it is done");
        let stored = Order::by_id(ctx.pool(), order.id).await.unwrap().unwrap();
        assert_eq!(stored.status, Status::Dispute.to_string());
        let state = state_of(ctx.pool(), &taker).await;
        assert_eq!(state, BondState::Locked.to_string());

        sqlx::query("DROP TRIGGER no_close")
            .execute(ctx.pool())
            .await
            .unwrap();
        admin_cancel_action(&ctx, ruling, &event, &admin, &mut ln)
            .await
            .unwrap();
        let stored = Order::by_id(ctx.pool(), order.id).await.unwrap().unwrap();
        assert_eq!(stored.status, Status::CanceledByAdmin.to_string());
        let dispute = find_dispute_by_order_id(ctx.pool(), order.id)
            .await
            .unwrap();
        assert_eq!(dispute.status, DisputeStatus::SellerRefunded.to_string());
    }

    /// A bond without a preimage that opens can never be settled, so its slash can
    /// never be recorded. The ruling is refused while the escrow is still held:
    /// LND is not reachable here, so a refund would be the error that comes back.
    #[tokio::test]
    async fn a_bond_that_does_not_open_stops_the_ruling_before_the_refund() {
        let unusable = [Some("sealed1:by another key"), None];
        // The bond of a range maker is settled later, but with the same preimage.
        for (preimage, slash_maker) in unusable.into_iter().flat_map(|p| [(p, false), (p, true)]) {
            let pool = setup_pool().await;
            let ctx = build_ctx(pool.clone());
            let mut ln = dead_lnd().await;
            let admin = Keys::generate();
            let seller = Keys::generate().public_key();
            let buyer = Keys::generate().public_key();
            let (order, maker, taker) = disputed_range_with_bonds(ctx.pool(), seller, buyer).await;
            assign_solver(ctx.pool(), order.id, &admin.public_key()).await;
            sqlx::query("UPDATE orders SET hash = ? WHERE id = ?")
                .bind("11".repeat(32))
                .bind(order.id)
                .execute(ctx.pool())
                .await
                .unwrap();
            sqlx::query("UPDATE bonds SET preimage = ? WHERE id = ?")
                .bind(preimage)
                .bind(if slash_maker { maker.id } else { taker.id })
                .execute(ctx.pool())
                .await
                .unwrap();

            let result = admin_cancel_action(
                &ctx,
                ruling(order.id, slash_maker, !slash_maker),
                &admin_event(admin.public_key()),
                &admin,
                &mut ln,
            )
            .await;

            assert!(
                matches!(
                    result,
                    Err(MostroInternalErr(ServiceError::UnexpectedError(_)))
                ),
                "slash the maker: {slash_maker}, preimage {preimage:?}, expected the bond to stop the ruling before the LND cancel, got {result:?}"
            );
        }
    }

    // ── Operator cancel of a still-Pending order ─────────────────────────

    fn pending_sell_order(maker: PublicKey) -> Order {
        Order {
            id: uuid::Uuid::new_v4(),
            status: Status::Pending.to_string(),
            kind: mostro_core::order::Kind::Sell.to_string(),
            fiat_code: "USD".to_string(),
            creator_pubkey: maker.to_string(),
            seller_pubkey: Some(maker.to_string()),
            buyer_pubkey: None,
            amount: 21_000,
            fee: 210,
            ..Default::default()
        }
    }

    /// The daemon key (what the gRPC `CancelOrder` path synthesises as
    /// `identity`) may cancel a `Pending` order: no dispute, no escrow,
    /// no counterparty. The row flips to `CanceledByAdmin` and the maker
    /// is told via `AdminCanceled`.
    #[tokio::test]
    async fn daemon_key_cancels_pending_order_and_notifies_maker() {
        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let daemon = Keys::generate();
        let maker = Keys::generate().public_key();

        let order = pending_sell_order(maker).create(ctx.pool()).await.unwrap();

        admin_cancel_action(
            &ctx,
            cancel_msg(order.id),
            &admin_event(daemon.public_key()),
            &daemon,
            &mut ln,
        )
        .await
        .expect("operator cancel of a pending order succeeds");

        let stored = Order::by_id(ctx.pool(), order.id).await.unwrap().unwrap();
        assert_eq!(stored.status, Status::CanceledByAdmin.to_string());
        assert!(
            queued_actions_for(maker)
                .await
                .contains(&Action::AdminCanceled),
            "maker must be told their order was cancelled by the operator"
        );
    }

    /// A solver (any identity other than the daemon key) has no business
    /// cancelling a Pending order: there is no dispute to be assigned to.
    /// Refused with `NotAuthorized`, and the row is untouched.
    #[tokio::test]
    async fn pending_cancel_refuses_non_daemon_identity() {
        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let daemon = Keys::generate();
        let solver = Keys::generate();
        let maker = Keys::generate().public_key();

        let order = pending_sell_order(maker).create(ctx.pool()).await.unwrap();

        let result = admin_cancel_action(
            &ctx,
            cancel_msg(order.id),
            &admin_event(solver.public_key()),
            &daemon,
            &mut ln,
        )
        .await;

        assert!(matches!(
            result,
            Err(MostroCantDo(CantDoReason::NotAuthorized))
        ));
        let stored = Order::by_id(ctx.pool(), order.id).await.unwrap().unwrap();
        assert_eq!(stored.status, Status::Pending.to_string());
        assert!(queued_actions_for(maker).await.is_empty());
    }

    /// A prospective taker who has a bond in flight on the Pending order
    /// is released and notified, so no HTLC is left waiting on an order
    /// that will never be taken.
    #[tokio::test]
    async fn pending_cancel_releases_and_notifies_bonded_taker() {
        use crate::app::bond::{db::create_bond, model::Bond, BondRole, BondState};

        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let daemon = Keys::generate();
        let maker = Keys::generate().public_key();
        let taker = Keys::generate().public_key();

        let order = pending_sell_order(maker).create(ctx.pool()).await.unwrap();
        let bond = create_bond(
            ctx.pool(),
            Bond {
                id: uuid::Uuid::new_v4(),
                order_id: order.id,
                pubkey: taker.to_string(),
                role: BondRole::Taker.to_string(),
                amount_sats: 1_000,
                state: BondState::Requested.to_string(),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        admin_cancel_action(
            &ctx,
            cancel_msg(order.id),
            &admin_event(daemon.public_key()),
            &daemon,
            &mut ln,
        )
        .await
        .expect("operator cancel of a pending order succeeds");

        let stored_bond = crate::app::bond::db::find_bond_by_id(ctx.pool(), bond.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored_bond.state, BondState::Released.to_string());
        assert!(queued_actions_for(taker)
            .await
            .contains(&Action::AdminCanceled));
    }

    /// `WaitingTakerBond` is the same pre-trade window as `Pending` (a
    /// taker is mid-bond, still no escrow): the operator can cancel it too,
    /// and the in-flight taker bond is released.
    #[tokio::test]
    async fn daemon_key_cancels_waiting_taker_bond_order_and_releases_bond() {
        use crate::app::bond::{db::create_bond, model::Bond, BondRole, BondState};

        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let daemon = Keys::generate();
        let maker = Keys::generate().public_key();
        let taker = Keys::generate().public_key();

        let mut order = pending_sell_order(maker);
        order.status = Status::WaitingTakerBond.to_string();
        let order = order.create(ctx.pool()).await.unwrap();
        let bond = create_bond(
            ctx.pool(),
            Bond {
                id: uuid::Uuid::new_v4(),
                order_id: order.id,
                pubkey: taker.to_string(),
                role: BondRole::Taker.to_string(),
                amount_sats: 1_000,
                state: BondState::Locked.to_string(),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        admin_cancel_action(
            &ctx,
            cancel_msg(order.id),
            &admin_event(daemon.public_key()),
            &daemon,
            &mut ln,
        )
        .await
        .expect("operator cancel during the taker bond window succeeds");

        let stored = Order::by_id(ctx.pool(), order.id).await.unwrap().unwrap();
        assert_eq!(stored.status, Status::CanceledByAdmin.to_string());
        let stored_bond = crate::app::bond::db::find_bond_by_id(ctx.pool(), bond.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored_bond.state, BondState::Released.to_string());
        assert!(queued_actions_for(taker)
            .await
            .contains(&Action::AdminCanceled));
    }

    /// #942: an order waiting for its maker bond was never published. The
    /// operator can close it: DB only, the maker bond released and the
    /// maker told.
    #[tokio::test]
    async fn daemon_key_cancels_waiting_maker_bond_order_and_releases_bond() {
        use crate::app::bond::{db::create_bond, model::Bond, BondRole, BondState};

        // Arrange
        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let daemon = Keys::generate();
        let maker = Keys::generate().public_key();
        let mut order = pending_sell_order(maker);
        order.status = Status::WaitingMakerBond.to_string();
        let order = order.create(ctx.pool()).await.unwrap();
        let bond = create_bond(
            ctx.pool(),
            Bond {
                id: uuid::Uuid::new_v4(),
                order_id: order.id,
                pubkey: maker.to_string(),
                role: BondRole::Maker.to_string(),
                amount_sats: 1_000,
                state: BondState::Requested.to_string(),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        // Act
        admin_cancel_action(
            &ctx,
            cancel_msg(order.id),
            &admin_event(daemon.public_key()),
            &daemon,
            &mut ln,
        )
        .await
        .expect("operator cancel during the maker bond window succeeds");

        // Assert
        let stored = Order::by_id(ctx.pool(), order.id).await.unwrap().unwrap();
        assert_eq!(stored.status, Status::CanceledByAdmin.to_string());
        assert!(
            stored.event_id.is_empty(),
            "a never-published order must not get a NIP-33 event"
        );
        let stored_bond = crate::app::bond::db::find_bond_by_id(ctx.pool(), bond.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored_bond.state, BondState::Released.to_string());
        assert!(queued_actions_for(maker)
            .await
            .contains(&Action::AdminCanceled));
    }

    /// The maker-bond close keeps the daemon-key gate of the pre-trade one.
    #[tokio::test]
    async fn waiting_maker_bond_cancel_refuses_non_daemon_identity() {
        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let daemon = Keys::generate();
        let solver = Keys::generate();
        let maker = Keys::generate().public_key();
        let mut order = pending_sell_order(maker);
        order.status = Status::WaitingMakerBond.to_string();
        let order = order.create(ctx.pool()).await.unwrap();

        let result = admin_cancel_action(
            &ctx,
            cancel_msg(order.id),
            &admin_event(solver.public_key()),
            &daemon,
            &mut ln,
        )
        .await;

        assert!(matches!(
            result,
            Err(MostroCantDo(CantDoReason::NotAuthorized))
        ));
        let stored = Order::by_id(ctx.pool(), order.id).await.unwrap().unwrap();
        assert_eq!(stored.status, Status::WaitingMakerBond.to_string());
        assert!(queued_actions_for(maker).await.is_empty());
    }

    /// A take that commits between the operator's read and the CAS wins:
    /// the cancel reports `NotAllowedByStatus`, the escrowed row keeps its
    /// status and nobody is told the order was cancelled.
    #[tokio::test]
    async fn pending_cancel_loses_cas_to_a_concurrent_take() {
        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let daemon = Keys::generate();
        let maker = Keys::generate().public_key();

        // The operator's snapshot says Pending, but the row has already
        // moved on to `waiting-payment` (a take committed).
        let snapshot = pending_sell_order(maker).create(ctx.pool()).await.unwrap();
        let mut taken = snapshot.clone();
        taken.status = Status::WaitingPayment.to_string();
        taken.update(ctx.pool()).await.unwrap();

        let result = admin_cancel_pending_order(ctx.pool(), &snapshot, &daemon, &mut ln).await;

        assert!(matches!(
            result,
            Err(MostroCantDo(CantDoReason::NotAllowedByStatus))
        ));
        let stored = Order::by_id(ctx.pool(), snapshot.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.status, Status::WaitingPayment.to_string());
        assert!(queued_actions_for(maker).await.is_empty());
    }

    // ── tolerate_gone_hold_invoice ───────────────────────────────────────

    fn ln_err(msg: &str) -> MostroError {
        MostroInternalErr(ServiceError::LnNodeError(msg.to_string()))
    }

    /// An escrow whose HTLC is already gone must not block the dispute
    /// close: LND "not found" / "already canceled" are treated as done.
    #[test]
    fn gone_hold_invoice_is_not_an_error() {
        let id = uuid::Uuid::new_v4();
        assert_eq!(tolerate_gone_hold_invoice(&id, Ok::<(), _>(())), Ok(true));
        for msg in [
            "code=NotFound message=unable to locate invoice",
            "code=Unknown message=invoice already canceled",
            "code=AlreadyExists message=duplicate",
        ] {
            assert_eq!(
                tolerate_gone_hold_invoice(&id, Err::<(), _>(ln_err(msg))),
                Ok(false),
                "{msg} must be tolerated"
            );
        }
    }

    /// Anything that may leave the HTLC encumbered still aborts the cancel.
    #[test]
    fn transient_ln_failure_still_aborts() {
        let id = uuid::Uuid::new_v4();
        for msg in [
            "code=Unavailable message=transport error",
            "code=DeadlineExceeded message=timeout",
            "code=Internal message=something broke",
        ] {
            assert!(
                matches!(
                    tolerate_gone_hold_invoice(&id, Err::<(), _>(ln_err(msg))),
                    Err(MostroInternalErr(ServiceError::LnNodeError(_)))
                ),
                "{msg} must propagate"
            );
        }
    }
}
