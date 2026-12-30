use crate::app::bond::{self, BondSlashReason};
use crate::app::context::AppContext;
use crate::app::dispute::{close_dispute_after_resolution, close_dispute_with_ruling};
use crate::db::{
    ensure_dispute_finalize_permission, is_assigned_solver, is_dispute_taken_by_admin,
};
use crate::lightning::LndConnector;
use crate::util::{enqueue_order_msg, get_order, settle_seller_hold_invoice, update_order_event};

use mostro_core::prelude::*;
use nostr_sdk::prelude::*;
use std::str::FromStr;
use std::time::Duration;
use tracing::error;

use super::release::spawn_payment;

/// How long the solver's settle waits for LND. The scheduler may take an earlier
/// release forward [`crate::scheduler::UNMARKED_CLAIM_GRACE_SECS`] after the ruling
/// came in. A settle that is still waiting then would find the order closed
/// without the ruling, so it gives up long before that.
// Drop-when: 2027-03-01 (review: does upstream limit its settle calls by then?)
const SETTLE_ANSWER_TIMEOUT: Duration = Duration::from_secs(60);

pub async fn admin_settle_action(
    ctx: &AppContext,
    msg: Message,
    event: &UnwrappedMessage,
    my_keys: &Keys,
    ln_client: &mut LndConnector,
) -> Result<(), MostroError> {
    admin_settle_action_with_settle(
        ctx,
        msg,
        event,
        my_keys,
        ln_client,
        async |event, ln_client, order| {
            settle_seller_hold_invoice(event, ln_client, Action::AdminSettled, true, order).await
        },
    )
    .await
}

async fn admin_settle_action_with_settle(
    ctx: &AppContext,
    msg: Message,
    event: &UnwrappedMessage,
    my_keys: &Keys,
    ln_client: &mut LndConnector,
    settle: impl AsyncFnOnce(&UnwrappedMessage, &mut LndConnector, &Order) -> Result<(), MostroError>,
) -> Result<(), MostroError> {
    let pool = ctx.pool();
    // Get request id
    let request_id = msg.get_inner_message_kind().request_id;
    // Get order
    let order = get_order(&msg, pool).await?;

    match is_assigned_solver(pool, &event.identity.to_string(), order.id).await {
        Ok(false) => {
            // Check if admin has taken over the dispute
            if is_dispute_taken_by_admin(pool, order.id, &my_keys.public_key().to_string()).await? {
                return Err(MostroCantDo(
                    mostro_core::error::CantDoReason::DisputeTakenByAdmin,
                ));
            } else {
                return Err(MostroCantDo(
                    mostro_core::error::CantDoReason::IsNotYourDispute,
                ));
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

    if let Err(cause) = order.check_status(Status::Dispute) {
        return Err(MostroCantDo(cause));
    }

    // Phase 2: extract and validate the optional `BondResolution` payload
    // here — after the status guards above (which are non-destructive
    // early returns, so an admin retry against an already-cooperatively-
    // cancelled or out-of-dispute order still gets the prior status-
    // driven response) and before any trade-side mutation
    // (`settle_seller_hold_invoice` / `update_order_event` below). On a
    // `slash_*=true` for a side with no `Locked` bond row we return
    // `CantDo(InvalidPayload)` and the trade does not settle; the solver
    // resends a corrected directive. Absent payload ≡
    // `BondResolution { false, false }` ≡ Phase 1 behaviour (release all
    // active bonds, slash none). See `docs/ANTI_ABUSE_BOND.md` §7.3.
    let bond_resolution = bond::extract_bond_resolution(&msg);
    bond::validate_bond_resolution(pool, &order, &bond_resolution).await?;
    // The ruling is worked out here for the same reason: a read that fails, or
    // a bond preimage that is missing or does not open, must stop it while
    // nothing has moved.
    let ruling =
        bond::plan_bond_ruling(pool, &order, &bond_resolution, BondSlashReason::LostDispute)
            .await?;

    // Refuse ambiguous initiator flags *before* the settle (#805, same class
    // as the fix applied to `admin_cancel`). `settle_seller_hold_invoice` is
    // irreversible: refusing afterwards meant a rejected request had already
    // moved the escrow, and the early return then also skipped the
    // `AdminSettled` fan-out and the bond resolution below.
    //
    // Only the refusal happens here. `close_dispute_after_resolution` derives
    // the initiator for its event tag from the same two flags, so one of the
    // exactly-one-flag pair below is what it needs, not a value passed down.
    match (order.seller_dispute, order.buyer_dispute) {
        (true, false) | (false, true) => {}
        (seller_dispute, buyer_dispute) => {
            // Only reachable through a corrupted row — `dispute_action`
            // gates on `Active`/`FiatSent`, so exactly one flag is set by
            // the time an order reaches `Dispute`.
            error!(
                order_id = %order.id,
                seller_dispute,
                buyer_dispute,
                "admin_settle: ambiguous dispute initiator flags; refusing before the escrow is settled"
            );
            return Err(MostroInternalErr(ServiceError::DisputeEventError));
        }
    }

    // A release of this order that was handed back must not go ahead of the
    // ruling once the escrow is settled. Its claim is kept for the case that the
    // settle below lands without an answer, or that the daemon stops before the
    // ruling is written: then the scheduler still sees to the buyer's payout.
    if !crate::db::take_over_release_claim(pool, order.id).await? {
        return Err(MostroCantDo(CantDoReason::InvalidOrderStatus));
    }

    // Settle seller hold invoice. Still aborts, because on the failures that
    // actually happen here — LND unreachable, invoice in the wrong state —
    // nothing has moved and the order stays `Dispute` for a retry. Not a
    // guarantee: an RPC timeout on a settle LND did apply returns `Err` with the
    // escrow already gone. The retry goes on then, because
    // `settle_seller_hold_invoice` accepts an escrow that is already settled.
    tokio::time::timeout(SETTLE_ANSWER_TIMEOUT, settle(event, ln_client, &order))
        .await
        .map_err(|_| "LND did not answer the settle in time".to_string())
        .and_then(|settled| settled.map_err(|e| e.to_string()))
        .map_err(|e| MostroInternalErr(ServiceError::LnNodeError(e)))?;

    // ---- Past this point the escrow has moved. ----
    //
    // Until the new status is written the order is still in dispute, and the
    // same ruling can be sent again. Two exits remain up to there, the event
    // update and that write, and each says why it stays. Afterwards the `Dispute`
    // guard above rejects a retry, so an early return has no path back: it
    // strands every `Locked` bond on the order and skips the buyer's payout.
    // Every step from the dispute close onwards therefore logs its failure and
    // carries on.

    // `?` survives here only because this cannot fail for `SettledHoldInvoice`:
    // `create_status_tags` has no arm for it, so `order_to_tags` returns `None`
    // and the whole publish body is skipped. If an arm is ever added there, this
    // becomes an abort past the settle — move it down with the rest.
    let order_updated = update_order_event(my_keys, Status::SettledHoldInvoice, &order)
        .await
        .map_err(|e| MostroInternalErr(ServiceError::DbAccessError(e.to_string())))?;

    // Persist the status change to DB before calling spawn_payment (same reason as
    // release_action). `?` stays: without this write `claim_order_payout` cannot
    // claim (it requires `settled-hold-invoice`), so carrying on would not pay
    // the buyer anyway.
    //
    // The solver's ruling is stored nowhere else, and the new status refuses a
    // second one. So its slashes are written with the status, all or nothing:
    // after an error here the order is still in dispute, and the same ruling
    // can be sent again.
    // Drop-when: 2027-03-01 (review: does upstream write the two together by then?)
    let db_error = |e: sqlx::Error| MostroInternalErr(ServiceError::DbAccessError(e.to_string()));
    let written: Result<_, MostroError> = async {
        let mut tx = crate::db::begin_write(pool).await.map_err(db_error)?;
        let result = sqlx::query(
            "UPDATE orders SET status = ?, event_id = ?, hold_settled_at = ? \
                 WHERE id = ? AND status = ?",
        )
        .bind(&order_updated.status)
        .bind(&order_updated.event_id)
        .bind(chrono::Utc::now().timestamp())
        .bind(order_updated.id)
        .bind(Status::Dispute.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        if result.rows_affected() == 0 {
            return Ok(None);
        }
        let ruling = ruling.record(&order_updated, &mut tx).await?;
        close_dispute_with_ruling(&mut tx, order_updated.id, DisputeStatus::Settled).await;
        tx.commit().await.map_err(db_error)?;
        Ok(Some(ruling))
    }
    .await;
    let ruling = match written {
        Ok(Some(ruling)) => ruling,
        // Another path closed the order meanwhile, and sees to its payout. Nothing of
        // this ruling is written, and it cannot be sent again.
        Ok(None) => {
            error!(
                order_id = %order_updated.id,
                "admin_settle: the order left the dispute before the solver's ruling could be recorded; an operator has to look at its bonds"
            );
            return Err(MostroCantDo(CantDoReason::NotAllowedByStatus));
        }
        Err(e) => {
            // The escrow is settled, so an earlier release would now go forward.
            if let Err(e) = crate::db::withdraw_release_claim(pool, order_updated.id).await {
                error!(
                    order_id = %order_updated.id,
                    "admin_settle: could not withdraw the claim of an earlier release; it may close the order without the ruling: {e}"
                );
            }
            return Err(bond::ruling_not_recorded(order_updated.id, e));
        }
    };

    // Publish the end of the dispute. Best effort by construction: the helper
    // logs each failure instead of returning, which is what this position past
    // the settle requires.
    close_dispute_after_resolution(
        ctx,
        &order_updated,
        DisputeStatus::Settled,
        my_keys,
        "admin settle",
    )
    .await;

    // Send message to event creator
    enqueue_order_msg(
        request_id,
        Some(order_updated.id),
        Action::AdminSettled,
        None,
        event.sender,
        msg.get_inner_message_kind().trade_index,
    )
    .await;

    // Send message to seller and buyer. A pubkey that will not parse costs one
    // notification; returning here would cost the bond resolution and the
    // payout below, over a message nobody could have received anyway. Same
    // fan-out shape `admin_cancel` uses for its own notifications.
    for (role, pubkey) in [
        ("seller", &order_updated.seller_pubkey),
        ("buyer", &order_updated.buyer_pubkey),
    ] {
        let Some(pubkey) = pubkey else { continue };
        match PublicKey::from_str(pubkey) {
            Ok(pubkey) => {
                enqueue_order_msg(
                    None,
                    Some(order_updated.id),
                    Action::AdminSettled,
                    None,
                    pubkey,
                    msg.get_inner_message_kind().trade_index,
                )
                .await;
            }
            Err(e) => error!(
                order_id = %order_updated.id,
                "admin_settle: could not notify the {role} of the settlement: {e}"
            ),
        }
    }
    // Phase 2: the part of the solver's `BondResolution` that needs LND.
    // The slashed bonds are recorded by now and have their hold invoices
    // settled immediately; every other bond is released (all of them when
    // the payload is absent). The recipient payout (asking the winning
    // counterparty for a bolt11, `send_payment`, retries, forfeiture on
    // the long-stop window) is still Phase 3's job.
    // #768: notify each slashed party with a best-effort `BondSlashed`
    // forfeiture notice, mirroring the timeout-slash path. Only confirmed
    // slashes are returned, so a dropped settle never produces an untruthful
    // notice.
    for slashed in bond::finish_bond_ruling(pool, ln_client, &order_updated, ruling).await {
        bond::notify_bond_slashed(&order_updated, &slashed).await;
    }

    // Phase 6: a dispute resolution ends the range (no remainder is
    // republished), so resolve the maker bond at close — settle the parent
    // HTLC once and refund the unslashed remainder if any slice was slashed,
    // otherwise release. A no-op for non-range maker bonds (already handled
    // inline by `finish_bond_ruling`) and for orders with no maker bond.
    if let Err(e) = bond::resolve_range_maker_bond_at_close(pool, ln_client, &order_updated).await {
        tracing::warn!(
            order_id = %order_updated.id,
            "admin_settle: maker bond close failed: {}", e
        );
    }

    spawn_payment(ctx, order_updated, request_id);

    Ok(())
}

#[cfg(test)]
mod handler_tests {
    use super::*;
    use crate::app::bond::{Bond, BondRole, BondState};
    use crate::app::context::test_utils::{test_settings, TestContextBuilder};
    use crate::app::release::test_utils::{wait_for, wait_for_attempt_to_end, MuteHost};
    use crate::lightning::LndConnector;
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
    /// always builds, but every RPC fails fast. Handlers take `&mut
    /// LndConnector` by value, so tests must supply one even for paths that
    /// return before any LND call.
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

    /// `event.identity` is the seal signer the admin-gating checks against;
    /// `sender` is the trade key.
    fn admin_event(identity: PublicKey) -> UnwrappedMessage {
        UnwrappedMessage {
            message: Message::new_order(None, Some(1), None, Action::AdminSettle, None),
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
        // `Dispute::new` always starts in `Initiated`; the admin-takeover
        // detection queries for `in-progress`, so set it explicitly.
        let mut dispute = Dispute::new(order_id, Status::Dispute.to_string());
        dispute.status = DisputeStatus::InProgress.to_string();
        dispute.solver_pubkey = Some(solver.to_string());
        dispute.create(pool).await.unwrap();
    }

    fn settle_msg(order_id: uuid::Uuid) -> Message {
        Message::new_order(Some(order_id), Some(1), None, Action::AdminSettle, None)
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

        let result = admin_settle_action(
            &ctx,
            settle_msg(uuid::Uuid::new_v4()),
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

        // No dispute row → not assigned and not taken by admin.
        let result = admin_settle_action(
            &ctx,
            settle_msg(order.id),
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
        // Dispute is in-progress and taken over by the admin (mostro) key.
        assign_solver(ctx.pool(), order.id, &admin.public_key()).await;

        // Caller is some unrelated solver key, not assigned.
        let result = admin_settle_action(
            &ctx,
            settle_msg(order.id),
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

    /// Caller is the assigned solver but is neither the admin key nor a
    /// read-write solver user row → `ensure_dispute_finalize_permission`
    /// rejects with `NotAuthorized`.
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

        let result = admin_settle_action(
            &ctx,
            settle_msg(order.id),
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

    /// A cooperatively-cancelled order short-circuits: the admin (whose
    /// identity == the mostro key, so the finalize-permission admin
    /// shortcut applies) is acknowledged and the handler returns `Ok`
    /// before any settle.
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
        // Admin identity is the assigned solver → finalize permission via
        // the caller==admin shortcut.
        assign_solver(ctx.pool(), order.id, &admin.public_key()).await;

        let result = admin_settle_action(
            &ctx,
            settle_msg(order.id),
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

    /// An order that is neither cooperatively-cancelled nor in dispute is
    /// rejected by the status guard.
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

        let result = admin_settle_action(
            &ctx,
            settle_msg(order.id),
            &admin_event(admin.public_key()),
            &admin,
            &mut ln,
        )
        .await;

        assert!(matches!(
            result,
            Err(MostroCantDo(CantDoReason::InvalidOrderStatus))
        ));
    }

    /// Same invariant as `admin_cancel` (#805): with the initiator flags
    /// unset, the request must be rejected *before* the irreversible
    /// `settle_seller_hold_invoice`. Pre-fix the initiator was resolved
    /// after the settle, so this order reached the settle seam and returned
    /// `LnNodeError` — the escrow moved on a request that was then rejected,
    /// skipping the `AdminSettled` fan-out and the bond resolution.
    #[tokio::test]
    async fn dispute_without_initiator_flag_errors_before_settling() {
        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let admin = Keys::generate();
        let seller = Keys::generate().public_key();
        let buyer = Keys::generate().public_key();

        // Neither side flagged as initiator; `preimage` is left as the
        // dispute-order default so the settle seam is genuinely reachable.
        let order = dispute_order(seller, buyer)
            .create(ctx.pool())
            .await
            .unwrap();
        assign_solver(ctx.pool(), order.id, &admin.public_key()).await;

        let result = admin_settle_action(
            &ctx,
            settle_msg(order.id),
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
            "expected the initiator check to reject before the settle, got {result:?}"
        );

        let stored = Order::by_id(ctx.pool(), order.id).await.unwrap().unwrap();
        assert_eq!(stored.status, Status::Dispute.to_string());
    }

    /// A genuine dispute settle reaches `settle_seller_hold_invoice`, which
    /// short-circuits on the missing preimage before any LND call and is
    /// mapped to `LnNodeError`. Successful LND settlement itself requires
    /// a live node; the post-settle progression is tested separately below.
    #[tokio::test]
    async fn dispute_order_reaches_settle_seam() {
        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let admin = Keys::generate();
        let seller = Keys::generate().public_key();
        let buyer = Keys::generate().public_key();

        let mut order = dispute_order(seller, buyer);
        order.seller_dispute = true;
        order.preimage = None; // settle short-circuits with InvalidInvoice
        let order = order.create(ctx.pool()).await.unwrap();
        assign_solver(ctx.pool(), order.id, &admin.public_key()).await;

        let result = admin_settle_action(
            &ctx,
            settle_msg(order.id),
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

    #[tokio::test]
    async fn post_settle_failures_do_not_skip_payout_bookkeeping() {
        for (fail_dispute_update, invalid_seller, invalid_buyer) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            let pool = setup_pool().await;
            let ctx = build_ctx(pool.clone());
            let mut ln = dead_lnd().await;
            let admin = Keys::generate();
            let seller = Keys::generate().public_key();
            let buyer = Keys::generate().public_key();
            let mut order = dispute_order(seller, buyer);
            order.seller_dispute = true;
            if invalid_seller {
                order.seller_pubkey = Some("invalid-seller".to_string());
            }
            if invalid_buyer {
                order.buyer_pubkey = Some("invalid-buyer".to_string());
            }
            let order = order.create(ctx.pool()).await.unwrap();
            assign_solver(ctx.pool(), order.id, &admin.public_key()).await;
            if fail_dispute_update {
                sqlx::query(
                    "CREATE TRIGGER fail_dispute_close BEFORE UPDATE ON disputes \
                     BEGIN SELECT RAISE(ABORT, 'injected dispute close failure'); END",
                )
                .execute(ctx.pool())
                .await
                .unwrap();
            }
            let event = admin_event(admin.public_key());
            let before = chrono::Utc::now().timestamp();
            let result = admin_settle_action_with_settle(
                &ctx,
                settle_msg(order.id),
                &event,
                &admin,
                &mut ln,
                async |_, _, _| Ok(()),
            )
            .await;

            assert!(result.is_ok(), "post-settle failure aborted: {result:?}");
            // The payout runs in its own task, so its failure shows a little later.
            wait_for("the payout's failure to be recorded", async || {
                let stored = Order::by_id(ctx.pool(), order.id).await.unwrap().unwrap();
                stored.failed_payment && stored.payment_attempts == 1
            })
            .await;
            let stored = Order::by_id(ctx.pool(), order.id).await.unwrap().unwrap();
            assert_eq!(stored.status, Status::SettledHoldInvoice.to_string());
            assert!(stored.failed_payment, "payout bookkeeping must be reached");
            assert_eq!(stored.payment_attempts, 1);
            assert!(queued_actions_for(event.sender)
                .await
                .contains(&Action::AdminSettled));
            let dispute = crate::db::find_dispute_by_order_id(ctx.pool(), order.id)
                .await
                .unwrap();
            // A failed close leaves the row open; fixing #1086 changes this.
            let expected_status = if fail_dispute_update {
                DisputeStatus::InProgress
            } else {
                DisputeStatus::Settled
            };
            assert_eq!(dispute.status, expected_status.to_string());

            // Each side is notified on its own: one bad pubkey must not cost the other its message.
            if !invalid_seller {
                assert!(queued_actions_for(seller)
                    .await
                    .contains(&Action::AdminSettled));
            }
            if !invalid_buyer {
                assert!(queued_actions_for(buyer)
                    .await
                    .contains(&Action::AdminSettled));
            }
            // The payouts health check ages a settled order from this column.
            let settled_at: Option<i64> =
                sqlx::query_scalar("SELECT hold_settled_at FROM orders WHERE id = ?")
                    .bind(order.id)
                    .fetch_one(ctx.pool())
                    .await
                    .unwrap();
            assert!(
                settled_at.is_some_and(|t| t >= before),
                "hold_settled_at must be written at settle time: {settled_at:?}"
            );
        }
    }

    /// The ruling runs on the serial message loop, so it must not wait for the
    /// host in the buyer's LNURL. Nor may a
    /// crash while it is being asked lose the payout.
    #[tokio::test]
    async fn admin_settle_does_not_wait_for_a_silent_payout_host() {
        let _policy_lock = crate::lnurl::AllowPrivateLnurlHostsGuard::lock_policy().await;
        let _allow_private = crate::lnurl::AllowPrivateLnurlHostsGuard::enable();
        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let admin = Keys::generate();
        let seller = Keys::generate().public_key();
        let buyer = Keys::generate().public_key();
        let host = MuteHost::silent().await;
        let mut order = dispute_order(seller, buyer);
        order.seller_dispute = true;
        order.buyer_invoice = Some(host.lnurl.clone());
        let order = order.create(ctx.pool()).await.unwrap();
        assign_solver(ctx.pool(), order.id, &admin.public_key()).await;

        let settled = tokio::time::timeout(
            crate::lnurl::LESS_THAN_A_SILENT_HOST_GETS,
            admin_settle_action_with_settle(
                &ctx,
                settle_msg(order.id),
                &admin_event(admin.public_key()),
                &admin,
                &mut ln,
                async |_, _, _| Ok(()),
            ),
        )
        .await;

        // Back while the host is still being asked, with the order already
        // where the stranded-payout re-drive looks for it.
        assert!(
            matches!(settled, Ok(Ok(()))),
            "the handler must not wait for the payout: {settled:?}"
        );
        host.wait_until_asked(1).await;
        let left_by_a_crash = crate::db::find_stranded_settled_unpaid(ctx.pool(), -1)
            .await
            .unwrap();
        assert!(left_by_a_crash.iter().any(|o| o.id == order.id));

        // The payout does go on, and its failure is booked and reported once.
        host.hang_up();
        wait_for_attempt_to_end(order.id).await;
        let stored = Order::by_id(ctx.pool(), order.id).await.unwrap().unwrap();
        assert!(stored.failed_payment);
        assert_eq!(stored.payment_attempts, 1);
        let mut told = queued_actions_for(buyer).await;
        told.retain(|action| *action == Action::PaymentFailed);
        assert_eq!(told.len(), 1);
        assert_eq!(host.asked(), 1);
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
            Action::AdminSettle,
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

    /// The same rule as in `admin_cancel`: a slash that cannot be written keeps
    /// the order in dispute, so the solver can repeat the ruling.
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
        sqlx::query(
            "CREATE TRIGGER no_slash BEFORE UPDATE OF slashed_reason ON bonds \
             BEGIN SELECT RAISE(ABORT, 'injected slash failure'); END",
        )
        .execute(ctx.pool())
        .await
        .unwrap();

        let result = admin_settle_action_with_settle(
            &ctx,
            ruling(order.id, false, true),
            &admin_event(admin.public_key()),
            &admin,
            &mut ln,
            async |_, _, _| Ok(()),
        )
        .await;

        assert!(result.is_err(), "the solver must not be told it is done");
        let stored = Order::by_id(ctx.pool(), order.id).await.unwrap().unwrap();
        assert_eq!(stored.status, Status::Dispute.to_string());
        for bond in [&maker, &taker] {
            let state = state_of(ctx.pool(), bond).await;
            assert_eq!(state, BondState::Locked.to_string());
        }
    }

    /// The same rule as in `admin_cancel`: the dispute closes in the write that
    /// records the ruling.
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

        let result = admin_settle_action_with_settle(
            &ctx,
            ruling(order.id, false, true),
            &admin_event(admin.public_key()),
            &admin,
            &mut ln,
            async |_, _, _| Ok(()),
        )
        .await;

        assert!(result.is_err(), "the solver must not be told it is done");
        let stored = Order::by_id(ctx.pool(), order.id).await.unwrap().unwrap();
        assert_eq!(stored.status, Status::Dispute.to_string());
        let state = state_of(ctx.pool(), &taker).await;
        assert_eq!(state, BondState::Locked.to_string());
    }

    /// Whether the scheduler takes a release of this order forward once its grace
    /// time is over and LND shows the escrow settled.
    async fn is_left_to_the_scheduler(pool: &SqlitePool, order_id: uuid::Uuid) -> bool {
        let found = crate::db::find_unmarked_release_claims(pool, -1)
            .await
            .unwrap();
        found.iter().any(|order| order.id == order_id)
    }

    /// The seller's release out of this dispute hung, and the scheduler handed it
    /// back. Then the solver's settle gets no answer. It may have landed, or that
    /// of the release, so the buyer's payout must still have somebody to see to it.
    #[tokio::test]
    async fn a_settle_that_fails_leaves_an_earlier_release_to_the_scheduler() {
        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let admin = Keys::generate();
        let seller = Keys::generate().public_key();
        let buyer = Keys::generate().public_key();
        let (order, _, _) = disputed_range_with_bonds(ctx.pool(), seller, buyer).await;
        assign_solver(ctx.pool(), order.id, &admin.public_key()).await;
        let event = admin_event(admin.public_key());
        for released in [true, false] {
            sqlx::query(
                "UPDATE orders SET release_claimed_at = ?, release_prior_status = 'dispute'",
            )
            .bind(released.then_some(1))
            .execute(ctx.pool())
            .await
            .unwrap();

            let failed = admin_settle_action_with_settle(
                &ctx,
                ruling(order.id, false, true),
                &event,
                &admin,
                &mut ln,
                async |_, _, _| Err(MostroInternalErr(ServiceError::LnNodeError("lost".into()))),
            )
            .await;

            assert!(failed.is_err());
            let stored = Order::by_id(ctx.pool(), order.id).await.unwrap().unwrap();
            assert_eq!(stored.status, Status::Dispute.to_string());
            // The solver comes first for the grace time, then the release.
            let soon = crate::db::find_unmarked_release_claims(ctx.pool(), 600).await;
            assert!(soon.unwrap().is_empty());
            let left = is_left_to_the_scheduler(ctx.pool(), order.id).await;
            assert_eq!(
                left, released,
                "an order nobody released stays with the solver"
            );
        }
    }

    /// Once the escrow is settled, the order must not be closed by such a release
    /// while the ruling still has to be repeated.
    #[tokio::test]
    async fn a_release_handed_back_before_does_not_overtake_the_ruling() {
        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let admin = Keys::generate();
        let seller = Keys::generate().public_key();
        let buyer = Keys::generate().public_key();
        let (order, _, taker) = disputed_range_with_bonds(ctx.pool(), seller, buyer).await;
        assign_solver(ctx.pool(), order.id, &admin.public_key()).await;
        for step in [
            "UPDATE orders SET release_claimed_at = 1, release_prior_status = 'dispute'",
            "CREATE TRIGGER no_slash BEFORE UPDATE OF slashed_reason ON bonds \
             BEGIN SELECT RAISE(ABORT, 'injected slash failure'); END",
        ] {
            sqlx::query(step).execute(ctx.pool()).await.unwrap();
        }
        let event = admin_event(admin.public_key());
        let ruling = ruling(order.id, false, true);

        let failed = admin_settle_action_with_settle(
            &ctx,
            ruling.clone(),
            &event,
            &admin,
            &mut ln,
            async |_, _, _| Ok(()),
        )
        .await;
        assert!(failed.is_err());
        // However long the solver takes to repeat it.
        assert!(!is_left_to_the_scheduler(ctx.pool(), order.id).await);
        sqlx::query("DROP TRIGGER no_slash")
            .execute(ctx.pool())
            .await
            .unwrap();

        admin_settle_action_with_settle(&ctx, ruling, &event, &admin, &mut ln, async |_, _, _| {
            Ok(())
        })
        .await
        .expect("the ruling can be repeated");
        let taker = Bond::by_id(ctx.pool(), taker.id).await.unwrap().unwrap();
        assert!(taker.slashed_reason.is_some());
    }

    /// The order can leave the dispute while the settle runs, by an earlier release
    /// that the scheduler takes forward, say. Then nothing of the ruling is written,
    /// and the solver must hear that.
    #[tokio::test]
    async fn a_ruling_that_comes_too_late_is_not_reported_as_done() {
        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let admin = Keys::generate();
        let seller = Keys::generate().public_key();
        let buyer = Keys::generate().public_key();
        let (order, _, taker) = disputed_range_with_bonds(ctx.pool(), seller, buyer).await;
        assign_solver(ctx.pool(), order.id, &admin.public_key()).await;

        let result = admin_settle_action_with_settle(
            &ctx,
            ruling(order.id, false, true),
            &admin_event(admin.public_key()),
            &admin,
            &mut ln,
            async |_, _, _| {
                sqlx::query("UPDATE orders SET status = 'settled-hold-invoice'")
                    .execute(ctx.pool())
                    .await
                    .unwrap();
                Ok(())
            },
        )
        .await;

        assert!(
            matches!(result, Err(MostroCantDo(CantDoReason::NotAllowedByStatus))),
            "the solver must not be told it is done, got {result:?}"
        );
        let taker = Bond::by_id(ctx.pool(), taker.id).await.unwrap().unwrap();
        assert_eq!(taker.state, BondState::Locked.to_string());
        assert!(taker.slashed_reason.is_none());
    }

    /// Once the grace time is over, the scheduler may take an earlier release
    /// forward. A settle that LND does not answer has given up by then, and the
    /// solver can repeat the ruling.
    #[tokio::test]
    async fn a_settle_without_an_answer_ends_well_before_the_scheduler_takes_over() {
        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let admin = Keys::generate();
        let seller = Keys::generate().public_key();
        let buyer = Keys::generate().public_key();
        let (order, _, _) = disputed_range_with_bonds(ctx.pool(), seller, buyer).await;
        assign_solver(ctx.pool(), order.id, &admin.public_key()).await;
        let grace = crate::scheduler::UNMARKED_CLAIM_GRACE_SECS.unsigned_abs();

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(grace / 2),
            admin_settle_action_with_settle(
                &ctx,
                ruling(order.id, false, true),
                &admin_event(admin.public_key()),
                &admin,
                &mut ln,
                async |_, _, _| {
                    // From here on only the timers move, and the clock jumps to the
                    // next one. The database has its own, so not before.
                    tokio::time::pause();
                    std::future::pending().await
                },
            ),
        )
        .await;
        tokio::time::resume();

        let result = result.expect("the settle must not wait for ever");
        assert!(
            matches!(result, Err(MostroInternalErr(ServiceError::LnNodeError(_)))),
            "got {result:?}"
        );
        let stored = Order::by_id(ctx.pool(), order.id).await.unwrap().unwrap();
        assert_eq!(stored.status, Status::Dispute.to_string());
    }

    /// The same rule as in `admin_cancel`: a bond preimage that does not open,
    /// or is missing, stops the ruling while the escrow is still held.
    #[tokio::test]
    async fn a_bond_that_does_not_open_stops_the_ruling_before_the_settle() {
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
            sqlx::query("UPDATE bonds SET preimage = ? WHERE id = ?")
                .bind(preimage)
                .bind(if slash_maker { maker.id } else { taker.id })
                .execute(ctx.pool())
                .await
                .unwrap();
            let settled = std::cell::Cell::new(false);

            let result = admin_settle_action_with_settle(
                &ctx,
                ruling(order.id, slash_maker, !slash_maker),
                &admin_event(admin.public_key()),
                &admin,
                &mut ln,
                async |_, _, _| {
                    settled.set(true);
                    Ok(())
                },
            )
            .await;

            assert!(
                result.is_err(),
                "slash the maker: {slash_maker}, preimage {preimage:?}"
            );
            assert!(
                !settled.get(),
                "the escrow must not move for this ruling, slash the maker: {slash_maker}, preimage {preimage:?}"
            );
        }
    }

    /// Closing the dispute waits for the relays, and a restart meanwhile would
    /// lose a ruling that is not written yet. Here the close only works once
    /// both slashes are.
    #[tokio::test]
    async fn the_ruling_is_recorded_before_the_dispute_is_closed() {
        let pool = setup_pool().await;
        let ctx = build_ctx(pool.clone());
        let mut ln = dead_lnd().await;
        let admin = Keys::generate();
        let seller = Keys::generate().public_key();
        let buyer = Keys::generate().public_key();
        let (order, maker, taker) = disputed_range_with_bonds(ctx.pool(), seller, buyer).await;
        assign_solver(ctx.pool(), order.id, &admin.public_key()).await;
        sqlx::query(
            "CREATE TRIGGER close_needs_the_ruling BEFORE UPDATE ON disputes \
             WHEN (SELECT COUNT(*) FROM bonds WHERE slashed_reason IS NOT NULL) < 2 \
             BEGIN SELECT RAISE(ABORT, 'the ruling is not recorded yet'); END",
        )
        .execute(ctx.pool())
        .await
        .unwrap();

        admin_settle_action_with_settle(
            &ctx,
            ruling(order.id, true, true),
            &admin_event(admin.public_key()),
            &admin,
            &mut ln,
            async |_, _, _| Ok(()),
        )
        .await
        .unwrap();

        let dispute = crate::db::find_dispute_by_order_id(ctx.pool(), order.id)
            .await
            .unwrap();
        assert_eq!(dispute.status, DisputeStatus::Settled.to_string());
        // LND is not reachable here: the retry job and the sweep do the rest.
        let state = state_of(ctx.pool(), &taker).await;
        assert_eq!(state, BondState::PendingSettle.to_string());
        let maker = Bond::by_id(ctx.pool(), maker.id).await.unwrap().unwrap();
        assert_eq!(maker.state, BondState::Locked.to_string());
        assert_eq!(maker.slashed_share_sats, 400);
    }
}

#[cfg(test)]
mod tests {
    use mostro_core::error::CantDoReason;

    /// Test that our error handling logic correctly identifies admin takeover vs regular disputes
    /// This tests the core business logic of issue #302 without complex database setup
    #[test]
    fn test_dispute_error_types() {
        // Test that we have the correct error types available
        // This ensures our mostro-core dependency includes the new DisputeTakenByAdmin variant

        // Original error for regular dispute issues
        let regular_error = CantDoReason::IsNotYourDispute;
        assert_eq!(format!("{:?}", regular_error), "IsNotYourDispute");

        // New error for admin takeover scenarios
        let admin_error = CantDoReason::DisputeTakenByAdmin;
        assert_eq!(format!("{:?}", admin_error), "DisputeTakenByAdmin");

        // New error for authenticated callers lacking enough permissions
        let unauthorized_error = CantDoReason::NotAuthorized;
        assert_eq!(format!("{:?}", unauthorized_error), "NotAuthorized");

        // Verify they are different error types
        assert_ne!(regular_error, admin_error);
        assert_ne!(admin_error, unauthorized_error);
    }
}
