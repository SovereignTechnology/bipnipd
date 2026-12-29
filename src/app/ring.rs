//! bipnip: liquidity ring coordination (bipnip repo, `docs/nips/liquidity-rings.md`).
//!
//! The instance fills a ring's slots, fixes the order of its members, collects their commits and
//! relays their channel reports. No channel money moves through it: every member opens a channel
//! from its own node to the next member. The one thing it may hold is a bond, when the ring asks
//! for one (below, and `app::liquidity_bond`).
//!
//! A ring's state lives in `ring_offers.status`:
//!
//! ```text
//! pending -> committing -> [bonding ->] open -> success
//!    |            \             \          \----> partial     (the window ended)
//!    |             \             \-> canceled               (a bond was not paid)
//!    |              \-> partial                             (the window ended)
//!    \-> canceled | expired
//! ```
//!
//! - `pending`: slots are open. The count of taken slots changes by compare-and-swap, so a ring
//!   never has more members than slots.
//! - `committing`: the last slot was taken; the order of the members was drawn at random and the
//!   roster sent to all of them. Each must sign the ring id.
//! - `open`: every member has committed; all commits were sent to all members. Members open
//!   their channel and report it; the member opened to confirms.
//! - `success`: every channel was confirmed. `partial`: the window ended first, or the last commit
//!   came too late.
//! - `bonding` (rings with a bond only): every member has committed and was sent a hold invoice
//!   on this instance's node for the bond. Nobody is told to open until every bond is locked. A
//!   bond not paid in time cancels the ring, and the bonds already locked go back. The time is
//!   an hour, and never past half of the window: the other half is for opening the channels.
//!
//! **Bonds.** When every channel is confirmed, every bond goes back. When the window ends first,
//! each member's bond is decided on its own: it goes back if the member it opened to confirmed
//! the channel, or if **this instance's own node** sees that channel in the public graph (a new
//! channel of the ring's capacity between the two nodes, the one the member reported if it
//! reported one, and not one another member reported). Otherwise the bond is taken and owed to
//! the member it should have opened to, who claims it with an invoice. So a member's word alone
//! never takes another member's bond, and a member that opened is safe from a neighbour that
//! denies it. While the node cannot be asked, nothing is decided, and the ring closes only once
//! the node has settled every bond that is taken.
//!
//! **When a ring opens.** In the first half of its window or not at all, with a bond or without:
//! the other half is for opening the channels. Otherwise the member that commits last could open
//! the ring a moment before its window ends, and all the others would have failed to open a
//! channel. A ring that never opened owes nobody a channel, so when it ends this instance states
//! nothing about its members.
//!
//! **Lost messages.** The instance sends each message once, from memory: a restart, or relays that
//! are away, lose it. A member that hears nothing sends its commit or its channel report again,
//! and is answered with what it missed ([`tell_again`], [`report_again`]), made from the stored
//! rows. A repeat changes none of them. It only finishes a step this instance stopped in: the
//! last commit opens the ring, and the last confirmation closes it, also when sent again.
//!
//! What the instance vouches for is small on purpose. Members check the roster, every binding in
//! it and every commit themselves, and a channel counts only when the member it was opened to
//! says its own node sees it. The instance records an opener's report as a claim.
//!
//! Each ring has a public order event (kind 38735, `k` = `ring`) with its status and how many
//! slots are taken; it names no member. Publishing follows the same rules as for leases.

use crate::app::context::AppContext;
use crate::app::lease::stored_request_id;
use crate::app::liquidity_bond::{self, BOND_PAY_WINDOW_SECS, RING};
use crate::app::liquidity_outcome;
use crate::app::liquidity_vet::{self, Candidate};
use crate::util::enqueue_order_msg;
use bipnip_ln::LightningBackend;
use mostro_core::bond::bond_cltv_delta;
use mostro_core::outcome::{Deal, OutcomeResult};
use mostro_core::prelude::*;
use mostro_core::ring::Ring;
use mostro_core::ring_message::{
    RingClosed, RingCommitment, RingInvoice, RingMessageError, RingOffer, RingOpen, RingPayload,
    RingRoster, RingSeat,
};
use mostro_core::ring_order::{RingOrder, RingOrderStatus};
use nostr_sdk::prelude::{Event, FinalizeEvent, Keys, PublicKey, Timestamp};
use rand::seq::SliceRandom;
use sqlx::{Row, SqliteExecutor, SqlitePool};
use std::collections::hash_map::{Entry, HashMap};
use std::future::Future;
use std::sync::{LazyLock, Mutex, PoisonError};
use uuid::Uuid;

/// Most rings one identity may have open for slots at a time.
const MAX_OPEN_RINGS_PER_CREATOR: i64 = 5;
/// Longest a ring may wait for its slots to fill: 30 days.
const MAX_OFFER_LIFETIME_SECS: u64 = 30 * 24 * 3600;
/// How long after the time to pay a ring still opens when its bonds are all seen locked, if half
/// of its window is not over by then. They are asked for every ten seconds, so a minute covers a
/// few passes that failed.
const BONDS_SEEN_LATE_SECS: u64 = 60;
/// Shortest time between two repeats of one channel report that go on to the next member. An agent
/// that hears nothing repeats it after five minutes; one that repeats it all the time would
/// otherwise make this instance flood the other member.
const REPORT_AGAIN_SECS: u64 = 60;
/// Most order events one housekeeping pass brings up to date.
const MAX_ORDER_EVENTS_PER_PASS: i64 = 100;

const PENDING: &str = "pending";
const COMMITTING: &str = "committing";
const BONDING: &str = "bonding";
const OPEN: &str = "open";
const SUCCESS: &str = "success";
const PARTIAL: &str = "partial";
const CANCELED: &str = "canceled";
const EXPIRED: &str = "expired";

/// One order event is built and sent at a time, so the status a relay holds last is the one
/// read last.
static ORDER_EVENTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn now() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0)
}

fn db_err(e: sqlx::Error) -> MostroError {
    MostroInternalErr(ServiceError::DbAccessError(e.to_string()))
}

fn refuse(reason: CantDoReason) -> MostroError {
    MostroCantDo(reason)
}

fn broken(what: &str) -> MostroError {
    MostroInternalErr(ServiceError::UnexpectedError(what.to_string()))
}

fn stored_key(hex: &str) -> Result<PublicKey, MostroError> {
    PublicKey::parse(hex).map_err(|_| MostroInternalErr(ServiceError::InvalidPubkey))
}

/// A ring row.
struct Offer {
    creator_identity: String,
    offer: RingOffer,
    status: String,
    ring: Option<String>,
    window_ends_at: Option<i64>,
}

impl Offer {
    /// The fixed roster, for a ring that has one.
    fn ring(&self) -> Result<Ring, MostroError> {
        let text = self
            .ring
            .as_deref()
            .ok_or_else(|| broken("a ring past its slots has no roster"))?;
        Ring::parse(text).map_err(|_| broken("a stored roster does not parse"))
    }
}

/// A member row.
struct Member {
    identity: String,
    trade_pubkey: String,
    node: String,
    commit_sig: Option<String>,
    edge_txid: Option<String>,
    edge_index: Option<i64>,
    edge_verified: bool,
}

impl Member {
    /// The outpoint of the channel this member says it opened, as `txid:index`.
    fn reported(&self) -> Option<String> {
        Some(format!("{}:{}", self.edge_txid.as_ref()?, self.edge_index?))
    }
}

async fn offer_by_id(db: impl SqliteExecutor<'_>, id: Uuid) -> Result<Option<Offer>, MostroError> {
    let row = sqlx::query(
        "SELECT creator_identity, offer, status, ring, window_ends_at \
         FROM ring_offers WHERE id = ?",
    )
    .bind(id.to_string())
    .fetch_optional(db)
    .await
    .map_err(db_err)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let json: String = row.try_get("offer").map_err(db_err)?;
    let offer = serde_json::from_str(&json)
        .map_err(|_| MostroInternalErr(ServiceError::MessageSerializationError))?;
    Ok(Some(Offer {
        creator_identity: row.try_get("creator_identity").map_err(db_err)?,
        offer,
        status: row.try_get("status").map_err(db_err)?,
        ring: row.try_get("ring").map_err(db_err)?,
        window_ends_at: row.try_get("window_ends_at").map_err(db_err)?,
    }))
}

/// A ring's members: in opening order once the roster is fixed, in joining order before.
async fn members_of(db: impl SqliteExecutor<'_>, id: Uuid) -> Result<Vec<Member>, MostroError> {
    let rows = sqlx::query(
        "SELECT identity, trade_pubkey, node, commit_sig, edge_txid, edge_index, edge_verified \
         FROM ring_members WHERE ring_offer_id = ? ORDER BY position, joined_at, identity",
    )
    .bind(id.to_string())
    .fetch_all(db)
    .await
    .map_err(db_err)?;
    let mut members = Vec::with_capacity(rows.len());
    for row in rows {
        let verified: i64 = row.try_get("edge_verified").map_err(db_err)?;
        members.push(Member {
            identity: row.try_get("identity").map_err(db_err)?,
            trade_pubkey: row.try_get("trade_pubkey").map_err(db_err)?,
            node: row.try_get("node").map_err(db_err)?,
            commit_sig: row.try_get("commit_sig").map_err(db_err)?,
            edge_txid: row.try_get("edge_txid").map_err(db_err)?,
            edge_index: row.try_get("edge_index").map_err(db_err)?,
            edge_verified: verified != 0,
        });
    }
    Ok(members)
}

/// Moves a ring from one of `from` to `to`; false when it was in none of them.
async fn advance(
    pool: &SqlitePool,
    id: Uuid,
    from: &[&str],
    to: &str,
) -> Result<bool, MostroError> {
    for state in from {
        let done = sqlx::query("UPDATE ring_offers SET status = ? WHERE id = ? AND status = ?")
            .bind(to)
            .bind(id.to_string())
            .bind(*state)
            .execute(pool)
            .await
            .map_err(db_err)?;
        if done.rows_affected() == 1 {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Opens a ring that is in `from`, unless half of its window is over; false when it did not open.
/// The clock is read with the write lock held: waiting for that can take seconds, and the other
/// half of the window is the members' time to open their channels.
async fn open_in_time(
    pool: &SqlitePool,
    id: Uuid,
    from: &str,
    half: u64,
    clock: Clock<'_>,
) -> Result<bool, MostroError> {
    let mut tx = crate::db::begin_write(pool).await.map_err(db_err)?;
    if clock() >= half {
        return Ok(false);
    }
    let done = sqlx::query("UPDATE ring_offers SET status = ? WHERE id = ? AND status = ?")
        .bind(OPEN)
        .bind(id.to_string())
        .bind(from)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok(done.rows_affected() == 1)
}

/// A ring with a roster, as one of its members finds it.
struct Seated {
    ring: Ring,
    status: String,
    members: Vec<Member>,
    /// The member's place in `members`.
    place: usize,
}

impl Seated {
    fn member(&self) -> &Member {
        &self.members[self.place]
    }

    /// The member this one opens its channel to.
    fn next(&self) -> &Member {
        &self.members[(self.place + 1) % self.members.len()]
    }

    /// The member that opens its channel to this one.
    fn previous(&self) -> &Member {
        let n = self.members.len();
        &self.members[(self.place + n - 1) % n]
    }

    /// True while channels are opened and reported: the ring is open and its window goes on.
    fn is_open(&self, now: u64) -> bool {
        self.status == OPEN && now < self.ring.window_ends_at()
    }
}

/// Ring `id` for the sender of `event`, which must be one of its members. Refused with
/// `NotAllowedByStatus` while the ring has no roster, or if it ended before it had one.
async fn seated(
    pool: &SqlitePool,
    id: Uuid,
    event: &UnwrappedMessage,
) -> Result<Seated, MostroError> {
    let row = offer_by_id(pool, id)
        .await?
        .ok_or(refuse(CantDoReason::NotFound))?;
    if row.ring.is_none() {
        return Err(refuse(CantDoReason::NotAllowedByStatus));
    }
    let ring = row.ring()?;
    let members = members_of(pool, id).await?;
    let sender = event.identity.to_hex();
    let place = members
        .iter()
        .position(|m| m.identity == sender)
        .ok_or(refuse(CantDoReason::IsNotYourOrder))?;
    Ok(Seated {
        ring,
        status: row.status,
        members,
        place,
    })
}

/// When half of a window that ends at `window_end` is over. A ring opens before that or not at
/// all: its members have the other half to open their channels in.
fn half_over(ring: &Ring, window_end: u64) -> u64 {
    window_end.saturating_sub(ring.terms.open_window_secs.div_ceil(2))
}

fn ring_payload(msg: &Message) -> Result<&RingPayload, MostroError> {
    match msg.get_inner_message_kind().get_payload() {
        Some(Payload::Ring(payload)) => Ok(payload),
        _ => Err(refuse(CantDoReason::InvalidPayload)),
    }
}

fn order_id(msg: &Message) -> Result<Uuid, MostroError> {
    msg.get_inner_message_kind()
        .id
        .ok_or(refuse(CantDoReason::InvalidParameters))
}

/// Sends one ring message to a member's trade key.
async fn tell(
    to: &str,
    request_id: Option<u64>,
    id: Uuid,
    action: Action,
    payload: Option<RingPayload>,
) -> Result<(), MostroError> {
    enqueue_order_msg(
        request_id,
        Some(id),
        action,
        payload.map(Payload::Ring),
        stored_key(to)?,
        None,
    )
    .await;
    Ok(())
}

/// True when the message's id is a ring's. Used to keep a `cancel` for a ring away from the
/// escrow cancel path. A database error counts as "not a ring": the escrow path then answers
/// as it would for any unknown order.
pub async fn names_a_ring(ctx: &AppContext, msg: &Message) -> bool {
    let Some(id) = msg.get_inner_message_kind().id else {
        return false;
    };
    matches!(offer_by_id(ctx.pool(), id).await, Ok(Some(_)))
}

/// Routes one ring action.
pub async fn ring_action(
    ctx: &AppContext,
    action: &Action,
    msg: Message,
    event: &UnwrappedMessage,
) -> Result<(), MostroError> {
    match action {
        Action::RingOffer => ring_offer_action(ctx, msg, event).await,
        Action::TakeRingSlot => take_ring_slot_action(ctx, msg, event).await,
        Action::RingCommit => ring_commit_action(ctx, msg, event).await,
        Action::RingEdgeOpened => ring_edge_opened_action(ctx, msg, event).await,
        Action::RingEdgeVerified => ring_edge_verified_action(ctx, msg, event).await,
        Action::RingBondClaim => ring_bond_claim_action(ctx, msg, event).await,
        // The roster, the collected commits, the bond invoices and the closing report are the
        // instance's own to send. One that arrives here is refused unread.
        _ => Err(refuse(CantDoReason::InvalidAction)),
    }
}

/// The ring of an offer sent again: the same offer, byte for byte as stored, from the same
/// creator identity (proven by the transport) and trade key, under the same request id. Its
/// answer was lost, or this instance was down when it came and never read it (bipnip #108).
/// `Some` while that ring stands: filling, or past its roster. Refused with `NotAllowedByStatus`
/// once it is over before it filled (canceled, or not filled before its expiry), which ends the
/// creator's run. `None` for anything else: a new offer.
async fn first_ring_of_repeat(
    pool: &SqlitePool,
    offer: &RingOffer,
    request_id: Option<u64>,
    event: &UnwrappedMessage,
    now: u64,
) -> Result<Option<Uuid>, MostroError> {
    let Some(request_id) = request_id else {
        return Ok(None);
    };
    let json = serde_json::to_string(offer)
        .map_err(|_| MostroInternalErr(ServiceError::MessageSerializationError))?;
    // The creator's trade key is its seat's: the offer and that seat are stored together.
    let Some(row) = sqlx::query(
        "SELECT o.id, o.status, o.expires_at FROM ring_offers o \
         JOIN ring_members m ON m.ring_offer_id = o.id AND m.identity = o.creator_identity \
         WHERE o.creator_identity = ? AND m.trade_pubkey = ? AND o.request_id = ? AND o.offer = ? \
         ORDER BY o.created_at LIMIT 1",
    )
    .bind(event.identity.to_hex())
    .bind(event.sender.to_hex())
    .bind(stored_request_id(request_id))
    .bind(&json)
    .fetch_optional(pool)
    .await
    .map_err(db_err)?
    else {
        return Ok(None);
    };
    let status: String = row.try_get("status").map_err(db_err)?;
    let expires_at: i64 = row.try_get("expires_at").map_err(db_err)?;
    let never_filled = status == PENDING && now as i64 >= expires_at;
    if status == CANCELED || status == EXPIRED || never_filled {
        return Err(refuse(CantDoReason::NotAllowedByStatus));
    }
    let id: String = row.try_get("id").map_err(db_err)?;
    Uuid::parse_str(&id).map(Some).map_err(|_| {
        MostroInternalErr(ServiceError::DbAccessError(
            "a ring offer has a malformed id".into(),
        ))
    })
}

/// A creator proposes a ring and takes its first slot. Checked: the terms, the lifetime, and
/// that the creator's node binds the identity key the transport proved. The same offer sent
/// again under the same request id gets its first ring back instead, before any other check:
/// see [`first_ring_of_repeat`] (bipnip #108).
async fn ring_offer_action(
    ctx: &AppContext,
    msg: Message,
    event: &UnwrappedMessage,
) -> Result<(), MostroError> {
    let pool = ctx.pool();
    let kind = msg.get_inner_message_kind();
    let RingPayload::Offer(offer) = ring_payload(&msg)? else {
        return Err(refuse(CantDoReason::InvalidPayload));
    };
    if kind.id.is_some() {
        return Err(refuse(CantDoReason::InvalidParameters));
    }
    let now = now();
    if let Some(first) = first_ring_of_repeat(pool, offer, kind.request_id, event, now).await? {
        enqueue_order_msg(
            kind.request_id,
            Some(first),
            Action::RingOffer,
            Some(Payload::Ring(RingPayload::Offer(offer.clone()))),
            event.sender,
            None,
        )
        .await;
        let row = offer_by_id(pool, first)
            .await?
            .ok_or_else(|| broken("a ring sent again has no row"))?;
        roster_again(pool, &row, first, &event.identity.to_hex(), &event.sender).await?;
        return Ok(());
    }
    if ctx.maintenance().is_enabled() {
        return Err(refuse(CantDoReason::MaintenanceMode));
    }
    offer
        .validate()
        .map_err(|_| refuse(CantDoReason::InvalidParameters))?;
    if offer.is_expired(now) || offer.expires_at > now.saturating_add(MAX_OFFER_LIFETIME_SECS) {
        return Err(refuse(CantDoReason::InvalidParameters));
    }
    // A bond is money this instance would hold: only if its operator turned bonds on, and only
    // up to the operator's limit.
    if !liquidity_bond::allowed(&liquidity_bond::settings(), offer.bond_sat) {
        return Err(refuse(CantDoReason::OutOfRangeSatsAmount));
    }
    let creator = event.identity.to_hex();
    offer
        .check_binding(&creator, now)
        .map_err(|_| refuse(CantDoReason::NotAuthorized))?;
    // The creator takes the first seat, so it meets the ring's own rules too.
    let candidate = Candidate {
        node: offer
            .seat
            .node_key()
            .map_err(|_| refuse(CantDoReason::InvalidParameters))?,
        network: offer.network,
        identity: &creator,
        binding: &offer.seat.binding,
        rules: offer.rules,
        must_be_in_graph: false,
    };
    liquidity_vet::vet(&candidate, now).await.map_err(refuse)?;

    let open: i64 = sqlx::query(
        "SELECT COUNT(*) AS n FROM ring_offers \
         WHERE creator_identity = ? AND status = ? AND expires_at > ?",
    )
    .bind(&creator)
    .bind(PENDING)
    .bind(now as i64)
    .fetch_one(pool)
    .await
    .map_err(db_err)?
    .try_get("n")
    .map_err(db_err)?;
    if open >= MAX_OPEN_RINGS_PER_CREATOR {
        return Err(refuse(CantDoReason::TooManyRequests));
    }

    let id = Uuid::new_v4();
    let json = serde_json::to_string(offer)
        .map_err(|_| MostroInternalErr(ServiceError::MessageSerializationError))?;
    let seat = serde_json::to_string(&offer.seat)
        .map_err(|_| MostroInternalErr(ServiceError::MessageSerializationError))?;
    // The ring and its creator's seat land together or not at all.
    let mut tx = pool.begin().await.map_err(db_err)?;
    sqlx::query(
        "INSERT INTO ring_offers \
         (id, creator_identity, network, offer, slots, taken, status, created_at, expires_at, \
          request_id) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?)",
    )
    .bind(id.to_string())
    .bind(&creator)
    .bind(offer.network.as_str())
    .bind(json)
    .bind(i64::from(offer.slots))
    .bind(PENDING)
    .bind(now as i64)
    .bind(offer.expires_at as i64)
    .bind(kind.request_id.map(stored_request_id))
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    sqlx::query(
        "INSERT INTO ring_members \
         (ring_offer_id, identity, trade_pubkey, node, seat, joined_at) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(id.to_string())
    .bind(&creator)
    .bind(event.sender.to_hex())
    .bind(&offer.seat.node)
    .bind(seat)
    .bind(now as i64)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;

    enqueue_order_msg(
        kind.request_id,
        Some(id),
        Action::RingOffer,
        Some(Payload::Ring(RingPayload::Offer(offer.clone()))),
        event.sender,
        None,
    )
    .await;
    sync_order_event(ctx, id).await;
    Ok(())
}

/// What the rows of a ring that just filled turn into.
struct Filled {
    roster: RingRoster,
    /// Trade keys of the members, in opening order.
    trade_keys: Vec<String>,
}

/// Fixes the roster of a ring whose last slot was just taken, inside the transaction that took
/// it: draws the order at random, writes each member's position, the roster and the window.
async fn fix_roster(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    id: Uuid,
    offer: &RingOffer,
    now: u64,
) -> Result<Filled, MostroError> {
    let rows = sqlx::query(
        "SELECT identity, trade_pubkey, seat FROM ring_members WHERE ring_offer_id = ?",
    )
    .bind(id.to_string())
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)?;
    let mut drawn = Vec::with_capacity(rows.len());
    for row in rows {
        let identity: String = row.try_get("identity").map_err(db_err)?;
        let trade: String = row.try_get("trade_pubkey").map_err(db_err)?;
        let seat: String = row.try_get("seat").map_err(db_err)?;
        let seat: RingSeat = serde_json::from_str(&seat)
            .map_err(|_| MostroInternalErr(ServiceError::MessageSerializationError))?;
        drawn.push((identity, trade, seat));
    }
    // The generator is dropped before the next await: it must not cross one.
    {
        let mut rng = rand::rng();
        drawn.shuffle(&mut rng);
    }
    let seats = drawn.iter().map(|(_, _, seat)| seat.clone()).collect();
    let roster = RingRoster::from_seats(offer.terms(), seats, now)
        .map_err(|_| broken("the members of a filled ring do not make a roster"))?;
    let ring = roster
        .validate()
        .map_err(|_| broken("a roster just built does not validate"))?;

    for (position, (identity, _, _)) in drawn.iter().enumerate() {
        sqlx::query(
            "UPDATE ring_members SET position = ? WHERE ring_offer_id = ? AND identity = ?",
        )
        .bind(position as i64)
        .bind(id.to_string())
        .bind(identity)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    }
    let moved = sqlx::query(
        "UPDATE ring_offers SET status = ?, ring = ?, ring_id = ?, window_ends_at = ? \
         WHERE id = ? AND status = ?",
    )
    .bind(COMMITTING)
    .bind(&roster.ring)
    .bind(ring.id())
    .bind(ring.window_ends_at() as i64)
    .bind(id.to_string())
    .bind(PENDING)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    if moved.rows_affected() != 1 {
        return Err(refuse(CantDoReason::NotAllowedByStatus));
    }
    Ok(Filled {
        roster,
        trade_keys: drawn.into_iter().map(|(_, trade, _)| trade).collect(),
    })
}

/// Sends ring `id`'s roster again to `trade`, the trade key of `identity`, a member whose offer or
/// take came again (bipnip #108). The roster first went out from memory: an instance that stopped
/// before sending it lost it, and a member cannot sign the ring without it. Only while the ring
/// collects commits, and only to a member that has not signed: one that signed had it. It is the
/// roster the members were sent: the stored text, and the seats in the order it fixed.
async fn roster_again(
    pool: &SqlitePool,
    row: &Offer,
    id: Uuid,
    identity: &str,
    trade: &PublicKey,
) -> Result<(), MostroError> {
    if row.status != COMMITTING {
        return Ok(());
    }
    let members = sqlx::query(
        "SELECT identity, seat, commit_sig FROM ring_members WHERE ring_offer_id = ? \
         ORDER BY position",
    )
    .bind(id.to_string())
    .fetch_all(pool)
    .await
    .map_err(db_err)?;
    let mut seats = Vec::with_capacity(members.len());
    for member in members {
        let who: String = member.try_get("identity").map_err(db_err)?;
        let signed: Option<String> = member.try_get("commit_sig").map_err(db_err)?;
        if who == identity && signed.is_some() {
            return Ok(());
        }
        let seat: String = member.try_get("seat").map_err(db_err)?;
        let seat: RingSeat = serde_json::from_str(&seat)
            .map_err(|_| MostroInternalErr(ServiceError::MessageSerializationError))?;
        seats.push(seat);
    }
    let roster = RingRoster {
        ring: row
            .ring
            .clone()
            .ok_or_else(|| broken("a ring past its slots has no roster"))?,
        seats,
    };
    tell(
        &trade.to_hex(),
        None,
        id,
        Action::RingRoster,
        Some(RingPayload::Roster(roster)),
    )
    .await
}

/// True when `identity`, not the creator, holds a seat in ring `id` under trade key `trade`, with
/// exactly `seat` as stored: a take sent again by the run it seated.
async fn seated_by_this_take(
    pool: &SqlitePool,
    row: &Offer,
    id: Uuid,
    identity: &str,
    trade: &PublicKey,
    seat: &RingSeat,
) -> Result<bool, MostroError> {
    if identity == row.creator_identity {
        return Ok(false);
    }
    let json = serde_json::to_string(seat)
        .map_err(|_| MostroInternalErr(ServiceError::MessageSerializationError))?;
    let seated = sqlx::query(
        "SELECT 1 FROM ring_members \
         WHERE ring_offer_id = ? AND identity = ? AND trade_pubkey = ? AND seat = ?",
    )
    .bind(id.to_string())
    .bind(identity)
    .bind(trade.to_hex())
    .bind(json)
    .fetch_optional(pool)
    .await
    .map_err(db_err)?;
    Ok(seated.is_some())
}

/// A node runner takes a slot. Checked: the ring has a free slot and has not expired; the seat's
/// node binds the identity the transport proved, on the ring's network; neither that identity
/// nor that node is in the ring already. With the last slot the roster is fixed and sent to
/// every member.
///
/// The same take sent again by the member it seated, from the same trade key with the same
/// seat, gets its answer again, before any other check, and changes nothing: its answer was
/// lost, or this instance was down when the first copy came (bipnip #108). Refused with
/// `NotAllowedByStatus` once the ring is over before it filled, which ends the member's run.
async fn take_ring_slot_action(
    ctx: &AppContext,
    msg: Message,
    event: &UnwrappedMessage,
) -> Result<(), MostroError> {
    let pool = ctx.pool();
    let id = order_id(&msg)?;
    let RingPayload::Take(seat) = ring_payload(&msg)? else {
        return Err(refuse(CantDoReason::InvalidPayload));
    };
    seat.validate()
        .map_err(|_| refuse(CantDoReason::InvalidParameters))?;
    let row = offer_by_id(pool, id)
        .await?
        .ok_or(refuse(CantDoReason::NotFound))?;
    let now = now();
    let taker = event.identity.to_hex();
    if seated_by_this_take(pool, &row, id, &taker, &event.sender, seat).await? {
        let never_filled = row.status == PENDING && row.offer.is_expired(now);
        if row.status == CANCELED || row.status == EXPIRED || never_filled {
            return Err(refuse(CantDoReason::NotAllowedByStatus));
        }
        enqueue_order_msg(
            msg.get_inner_message_kind().request_id,
            Some(id),
            Action::TakeRingSlot,
            Some(Payload::Ring(RingPayload::Take(seat.clone()))),
            event.sender,
            None,
        )
        .await;
        roster_again(pool, &row, id, &taker, &event.sender).await?;
        return Ok(());
    }
    if ctx.maintenance().is_enabled() {
        return Err(refuse(CantDoReason::MaintenanceMode));
    }
    if row.status != PENDING || row.offer.is_expired(now) {
        return Err(refuse(CantDoReason::NotAllowedByStatus));
    }
    seat.check_binding(row.offer.network, &taker, now)
        .map_err(|_| refuse(CantDoReason::NotAuthorized))?;
    // The member's node meets the ring's rules in this instance's graph and has not revoked its
    // binding.
    let candidate = Candidate {
        node: seat
            .node_key()
            .map_err(|_| refuse(CantDoReason::InvalidParameters))?,
        network: row.offer.network,
        identity: &taker,
        binding: &seat.binding,
        rules: row.offer.rules,
        must_be_in_graph: false,
    };
    liquidity_vet::vet(&candidate, now).await.map_err(refuse)?;
    let seat_json = serde_json::to_string(seat)
        .map_err(|_| MostroInternalErr(ServiceError::MessageSerializationError))?;

    let mut tx = pool.begin().await.map_err(db_err)?;
    // One statement decides whether there is a slot: two takers cannot both get the last one.
    let taken = sqlx::query(
        "UPDATE ring_offers SET taken = taken + 1 WHERE id = ? AND status = ? AND taken < slots",
    )
    .bind(id.to_string())
    .bind(PENDING)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    if taken.rows_affected() != 1 {
        return Err(refuse(CantDoReason::NotAllowedByStatus));
    }
    let inserted = sqlx::query(
        "INSERT INTO ring_members \
         (ring_offer_id, identity, trade_pubkey, node, seat, joined_at) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(id.to_string())
    .bind(&taker)
    .bind(event.sender.to_hex())
    .bind(&seat.node)
    .bind(seat_json)
    .bind(now as i64)
    .execute(&mut *tx)
    .await;
    match inserted {
        Ok(_) => {}
        // This identity or this node is in the ring already: dropping the transaction gives
        // the slot back.
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            return Err(refuse(CantDoReason::InvalidParameters));
        }
        Err(e) => return Err(db_err(e)),
    }
    let counts = sqlx::query("SELECT taken, slots FROM ring_offers WHERE id = ?")
        .bind(id.to_string())
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
    let taken: i64 = counts.try_get("taken").map_err(db_err)?;
    let slots: i64 = counts.try_get("slots").map_err(db_err)?;
    let filled = if taken == slots {
        Some(fix_roster(&mut tx, id, &row.offer, now).await?)
    } else {
        None
    };
    tx.commit().await.map_err(db_err)?;

    enqueue_order_msg(
        msg.get_inner_message_kind().request_id,
        Some(id),
        Action::TakeRingSlot,
        Some(Payload::Ring(RingPayload::Take(seat.clone()))),
        event.sender,
        None,
    )
    .await;
    if let Some(filled) = filled {
        for trade in &filled.trade_keys {
            let roster = RingPayload::Roster(filled.roster.clone());
            tell(trade, None, id, Action::RingRoster, Some(roster)).await?;
        }
    }
    sync_order_event(ctx, id).await;
    Ok(())
}

/// A member signs the ring id. Checked: the sender is a member, the signature is that member's
/// over this ring's id, and the ring is collecting commits. With the last commit all of them go
/// to every member, and the ring is open.
///
/// Past that, a valid commit changes nothing and is answered with what the member missed
/// ([`tell_again`]). While other members still have to sign there is nothing to tell, and a
/// commit sent again is refused with `NotAllowedByStatus`.
async fn ring_commit_action(
    ctx: &AppContext,
    msg: Message,
    event: &UnwrappedMessage,
) -> Result<(), MostroError> {
    ring_commit_at(ctx, msg, event, &now).await
}

/// [`ring_commit_action`] by `clock`.
async fn ring_commit_at(
    ctx: &AppContext,
    msg: Message,
    event: &UnwrappedMessage,
    clock: Clock<'_>,
) -> Result<(), MostroError> {
    let pool = ctx.pool();
    let id = order_id(&msg)?;
    let RingPayload::Commit(commit) = ring_payload(&msg)? else {
        return Err(refuse(CantDoReason::InvalidPayload));
    };
    commit
        .validate()
        .map_err(|_| refuse(CantDoReason::InvalidParameters))?;
    let seated = seated(pool, id, event).await?;
    commit
        .verify(&seated.ring, &event.identity)
        .map_err(|e| match e {
            RingMessageError::Commit(_) => refuse(CantDoReason::InvalidSignature),
            _ => refuse(CantDoReason::InvalidParameters),
        })?;
    if seated.status != COMMITTING {
        return tell_again(pool, id, &seated, clock()).await;
    }

    let stored = sqlx::query(
        "UPDATE ring_members SET commit_sig = ? \
         WHERE ring_offer_id = ? AND identity = ? AND commit_sig IS NULL",
    )
    .bind(&commit.signature)
    .bind(id.to_string())
    .bind(&seated.member().identity)
    .execute(pool)
    .await
    .map_err(db_err)?;

    let ring = seated.ring;
    let members = members_of(pool, id).await?;
    if members.iter().any(|member| member.commit_sig.is_none()) {
        if stored.rows_affected() != 1 {
            return Err(refuse(CantDoReason::NotAllowedByStatus));
        }
        return Ok(());
    }
    // Every commit is in. From here on a commit sent again does what the last one did, should
    // this instance have stopped right after storing that one.
    if ring.terms.bond_sat > 0 {
        // Bonds first: nobody is told to open until every member's bond is locked.
        if advance(pool, id, &[COMMITTING], BONDING).await? {
            bonding_step_now(pool, id).await;
        }
        return Ok(());
    }
    // Only the handler that moves the ring to `open` sends the commits out.
    let half = half_over(&ring, ring.window_ends_at());
    if open_in_time(pool, id, COMMITTING, half, clock).await? {
        return send_open(id, &ring, &members).await;
    }
    // Too late to open: the ring ends here, and no member failed another. One that another
    // handler has opened is not in `committing` any more, and stays open.
    if close(pool, id, &[COMMITTING], PARTIAL, clock()).await? {
        sync_order_event(ctx, id).await;
    }
    Ok(())
}

/// Tells a member of a ring past its commits again what this instance last had to tell it:
///
/// - while the ring collects bonds, its bond invoice, unless the bond was seen paid;
/// - while the ring is open and its window goes on, every member's commit: the signal to open;
/// - once the ring is over, the closing report, or the cancel of a ring whose bonds were not all
///   paid.
///
/// Refused with `NotAllowedByStatus` when it is none of these.
async fn tell_again(
    pool: &SqlitePool,
    id: Uuid,
    seated: &Seated,
    now: u64,
) -> Result<(), MostroError> {
    let (ring, member) = (&seated.ring, seated.member());
    let (action, payload) = match seated.status.as_str() {
        BONDING => {
            let invoice = liquidity_bond::unpaid_invoice(pool, RING, id, &member.identity)
                .await?
                .ok_or(refuse(CantDoReason::NotAllowedByStatus))?;
            let invoice = RingInvoice {
                ring_id: ring.id(),
                invoice,
            };
            (Action::RingBondInvoice, Some(RingPayload::Invoice(invoice)))
        }
        OPEN if seated.is_open(now) => {
            let open = open_signal(ring, &seated.members)?;
            (Action::RingOpen, Some(RingPayload::Open(open)))
        }
        SUCCESS | PARTIAL => {
            let bonds = liquidity_bond::of_order(pool, RING, id).await?;
            let closed = closing_report(ring, &seated.members, &bonds);
            (Action::RingClosed, Some(RingPayload::Closed(closed)))
        }
        CANCELED => (Action::Canceled, None),
        _ => return Err(refuse(CantDoReason::NotAllowedByStatus)),
    };
    tell(&member.trade_pubkey, None, id, action, payload).await
}

/// Every member's commit, as every member is sent them: the signal to open.
fn open_signal(ring: &Ring, members: &[Member]) -> Result<RingOpen, MostroError> {
    let mut commits = Vec::with_capacity(members.len());
    for member in members {
        let signature = member
            .commit_sig
            .clone()
            .ok_or_else(|| broken("a ring opens without a commit"))?;
        commits.push(RingCommitment {
            nostr_pubkey: member.identity.clone(),
            signature,
        });
    }
    Ok(RingOpen {
        ring_id: ring.id(),
        commits,
    })
}

/// Sends every member the signal to open.
async fn send_open(id: Uuid, ring: &Ring, members: &[Member]) -> Result<(), MostroError> {
    let open = open_signal(ring, members)?;
    for member in members {
        let payload = RingPayload::Open(open.clone());
        tell(
            &member.trade_pubkey,
            None,
            id,
            Action::RingOpen,
            Some(payload),
        )
        .await?;
    }
    Ok(())
}

/// One bonding step now, on this instance's node. Best effort: a failure is logged and the
/// housekeeping job tries again, and it never fails the commit that led here.
async fn bonding_step_now(pool: &SqlitePool, id: Uuid) {
    let step = match liquidity_bond::node().await {
        Ok(node) => bonding_step(pool, &*node, id, &now).await,
        Err(e) => Err(e),
    };
    if let Err(e) = step {
        tracing::warn!("ring {id}: bonds not brought forward ({e}); housekeeping retries");
    }
}

/// The time in unix seconds, read anew at every call: a node may take long to answer.
type Clock<'a> = &'a (dyn Fn() -> u64 + Sync);

/// Brings a ring that is collecting bonds forward:
///
/// 1. every member that has none yet gets a bond invoice, while there is still time to pay;
/// 2. the node is asked which bonds are locked;
/// 3. with all of them locked, the channels the graph already shows between each member and the
///    next are written down (they will not count as the opening), and the ring opens;
/// 4. if the time to pay is over, or the node let a bond go, the ring is canceled and the bonds
///    already locked go back. The time to pay is an hour from the first bond, and never past
///    half of the ring's window, so that the members have the other half to open in. The
///    invoices cannot be paid any longer than that either. Bonds that are all locked, but seen
///    so only more than [`BONDS_SEEN_LATE_SECS`] after that, or once half of the window is over,
///    cancel the ring too.
async fn bonding_step(
    pool: &SqlitePool,
    node: &dyn LightningBackend,
    id: Uuid,
    clock: Clock<'_>,
) -> Result<(), MostroError> {
    let Some(row) = offer_by_id(pool, id).await? else {
        return Ok(());
    };
    if row.status != BONDING {
        return Ok(());
    }
    let ring = row.ring()?;
    let ring_id = ring.id();
    let members = members_of(pool, id).await?;
    let window_end = u64::try_from(row.window_ends_at.unwrap_or(0)).unwrap_or(0);

    let had = liquidity_bond::of_order(pool, RING, id).await?;
    let started = had
        .iter()
        .map(|bond| u64::try_from(bond.created_at).unwrap_or(0))
        .min()
        .unwrap_or_else(clock);
    let half = half_over(&ring, window_end);
    let pay_by = started.saturating_add(BOND_PAY_WINDOW_SECS).min(half);
    if clock() < pay_by {
        let description = format!("bipnip ring bond {}", &ring_id[..16]);
        for member in &members {
            if had
                .iter()
                .any(|bond| bond.payer_identity == member.identity)
            {
                continue;
            }
            // The invoices before this one took their time, and the time to pay ends for all of
            // them at once.
            let now = clock();
            if now >= pay_by {
                break;
            }
            let request = liquidity_bond::Request {
                kind: RING,
                order_id: id,
                payer_identity: &member.identity,
                payer_trade_pubkey: &member.trade_pubkey,
                amount_sat: ring.terms.bond_sat,
                cltv_delta: bond_cltv_delta(window_end.saturating_sub(now)),
                expiry_secs: pay_by.saturating_sub(now),
                description: &description,
            };
            let invoice = liquidity_bond::request(pool, node, &request, now).await?;
            let payload = RingPayload::Invoice(RingInvoice {
                ring_id: ring_id.clone(),
                invoice,
            });
            tell(
                &member.trade_pubkey,
                None,
                id,
                Action::RingBondInvoice,
                Some(payload),
            )
            .await?;
        }
    }

    let asked = clock();
    let bonds = liquidity_bond::refresh(pool, node, RING, id).await?;
    let seen = clock();
    let all_locked = bonds.len() == members.len()
        && bonds
            .iter()
            .all(|bond| bond.state == liquidity_bond::LOCKED);
    // Only if they were seen in time: when the node could not be asked for longer than that, the
    // members have lost part of the half they open in. The ring is canceled below, and the bonds
    // go back.
    if all_locked && seen < half && seen <= pay_by.saturating_add(BONDS_SEEN_LATE_SECS) {
        for (place, member) in members.iter().enumerate() {
            let next = &members[(place + 1) % members.len()];
            let before = liquidity_bond::channels_between(
                node,
                &member.node,
                &next.node,
                ring.terms.capacity_sat,
            )
            .await?;
            let bond = bonds
                .iter()
                .find(|bond| bond.payer_identity == member.identity)
                .ok_or_else(|| broken("a member of a bonded ring has no bond"))?;
            liquidity_bond::note_graph_before(pool, bond.id, &before).await?;
        }
        // The graph may have taken what was left of the first half.
        if open_in_time(pool, id, BONDING, half, clock).await? {
            return send_open(id, &ring, &members).await;
        }
    }

    let gone = bonds.iter().any(|bond| {
        bond.state != liquidity_bond::REQUESTED && bond.state != liquidity_bond::LOCKED
    });
    // All locked by now means too late. A bond that is not was asked for once the time to pay was
    // over, or it may have been paid since: then the next pass looks again.
    if (all_locked || gone || asked >= pay_by) && advance(pool, id, &[BONDING], CANCELED).await? {
        liquidity_bond::release_all(pool, node, RING, id).await?;
        for member in &members {
            tell(&member.trade_pubkey, None, id, Action::Canceled, None).await?;
        }
    }
    Ok(())
}

/// Decides every bond of a ring whose window has ended, one member at a time. A member's bond
/// goes back when the member it opened to confirmed the channel, or when this instance's node
/// sees the channel in the graph: between the member's node and the next member's, of the
/// ring's capacity, not there before the ring opened, not a channel another member reported,
/// and, if the member reported one, that very channel. Otherwise the bond is taken and owed to
/// the next member. An error (the node cannot be asked) leaves the remaining bonds undecided.
async fn judge(
    pool: &SqlitePool,
    node: &dyn LightningBackend,
    id: Uuid,
    now: u64,
) -> Result<(), MostroError> {
    let Some(row) = offer_by_id(pool, id).await? else {
        return Ok(());
    };
    let ring = row.ring()?;
    let members = members_of(pool, id).await?;
    let bonds = liquidity_bond::of_order(pool, RING, id).await?;
    let reported: Vec<Option<String>> = members.iter().map(Member::reported).collect();
    for (place, member) in members.iter().enumerate() {
        let Some(bond) = bonds
            .iter()
            .find(|bond| bond.payer_identity == member.identity)
        else {
            continue;
        };
        if bond.state != liquidity_bond::LOCKED {
            continue;
        }
        let next = &members[(place + 1) % members.len()];
        let mut kept = member.edge_verified;
        if !kept {
            let in_graph = liquidity_bond::channels_between(
                node,
                &member.node,
                &next.node,
                ring.terms.capacity_sat,
            )
            .await?;
            let counts = |outpoint: &String| {
                let was_there = bond.graph_before.contains(outpoint);
                let someone_elses = reported
                    .iter()
                    .enumerate()
                    .any(|(other, theirs)| other != place && theirs.as_ref() == Some(outpoint));
                !was_there && !someone_elses
            };
            kept = match &reported[place] {
                Some(own) => in_graph
                    .iter()
                    .any(|outpoint| outpoint == own && counts(outpoint)),
                None => in_graph.iter().any(counts),
            };
        }
        if kept {
            liquidity_bond::release(pool, node, bond.id).await?;
        } else {
            // Whether it was taken is read from the row (`bonds_decided`, `close`): the node may
            // settle it only later.
            liquidity_bond::slash(pool, node, bond.id, &next.identity, &next.trade_pubkey, now)
                .await?;
        }
    }
    Ok(())
}

/// True once it is certain how every bond of a ring ended (a ring may have none). Members are
/// told whose bond was taken only then, and only once.
async fn bonds_decided(pool: &SqlitePool, id: Uuid) -> Result<bool, MostroError> {
    let bonds = liquidity_bond::of_order(pool, RING, id).await?;
    Ok(bonds.iter().all(|bond| bond.is_decided()))
}

/// Lets go every bond of a ring that is still held, now. Best effort: a bond the node could not
/// be told about is picked up by the housekeeping job.
async fn release_bonds_now(pool: &SqlitePool, id: Uuid) {
    let released = async {
        if liquidity_bond::of_order(pool, RING, id).await?.is_empty() {
            return Ok(());
        }
        let node = liquidity_bond::node().await?;
        liquidity_bond::release_all(pool, &*node, RING, id).await
    };
    if let Err::<(), MostroError>(e) = released.await {
        tracing::warn!("ring {id}: bonds not released ({e}); housekeeping retries");
    }
}

/// A member that is owed a bond sends its invoice for it. Checked here: the ring ended with its
/// window (`partial`) and the claim names it. Checked by [`liquidity_bond::claim`]: the sender is
/// the member the taken bond is owed to, and the invoice asks for exactly what is owed.
async fn ring_bond_claim_action(
    ctx: &AppContext,
    msg: Message,
    event: &UnwrappedMessage,
) -> Result<(), MostroError> {
    let pool = ctx.pool();
    let id = order_id(&msg)?;
    let RingPayload::Invoice(claim) = ring_payload(&msg)? else {
        return Err(refuse(CantDoReason::InvalidPayload));
    };
    claim
        .validate()
        .map_err(|_| refuse(CantDoReason::InvalidParameters))?;
    let row = offer_by_id(pool, id)
        .await?
        .ok_or(refuse(CantDoReason::NotFound))?;
    if row.status != PARTIAL {
        return Err(refuse(CantDoReason::NotAllowedByStatus));
    }
    if claim.ring_id != row.ring()?.id() {
        return Err(refuse(CantDoReason::InvalidParameters));
    }
    let sender = event.identity.to_hex();
    liquidity_bond::claim(pool, RING, id, &sender, &claim.invoice, now()).await
}

/// A member reports the channel it opened to the next member. Recorded once, as a claim, while
/// the ring is open, and passed on to that member, whose node is the judge of it. The same report
/// sent again is answered, and changes nothing ([`report_again`]).
async fn ring_edge_opened_action(
    ctx: &AppContext,
    msg: Message,
    event: &UnwrappedMessage,
) -> Result<(), MostroError> {
    let pool = ctx.pool();
    let id = order_id(&msg)?;
    let payload = ring_payload(&msg)?;
    let RingPayload::Edge(edge) = payload else {
        return Err(refuse(CantDoReason::InvalidPayload));
    };
    edge.validate()
        .map_err(|_| refuse(CantDoReason::InvalidParameters))?;
    let seated = seated(pool, id, event).await?;
    let now = now();
    let outpoint = edge.channel_point();
    let same_ring = edge.ring_id == seated.ring.id();
    if same_ring && seated.member().reported().as_ref() == Some(&outpoint) {
        return report_again(pool, id, &seated, payload, now).await;
    }
    if !seated.is_open(now) {
        return Err(refuse(CantDoReason::NotAllowedByStatus));
    }
    if !same_ring {
        return Err(refuse(CantDoReason::InvalidParameters));
    }
    // One channel is one member's opening: an outpoint another member reported is refused.
    let mut reports = seated.members.iter().map(Member::reported);
    if reports.any(|reported| reported.as_ref() == Some(&outpoint)) {
        return Err(refuse(CantDoReason::InvalidParameters));
    }
    let recorded = sqlx::query(
        "UPDATE ring_members SET edge_txid = ?, edge_index = ? \
         WHERE ring_offer_id = ? AND identity = ? AND edge_txid IS NULL \
         AND EXISTS (SELECT 1 FROM ring_offers r WHERE r.id = ring_members.ring_offer_id \
         AND r.status = 'open')",
    )
    .bind(&edge.funding_txid)
    .bind(i64::from(edge.output_index))
    .bind(id.to_string())
    .bind(&seated.member().identity)
    .execute(pool)
    .await
    .map_err(db_err)?;
    if recorded.rows_affected() != 1 {
        return Err(refuse(CantDoReason::NotAllowedByStatus));
    }
    tell(
        &seated.next().trade_pubkey,
        None,
        id,
        Action::RingEdgeOpened,
        Some(payload.clone()),
    )
    .await
}

/// When a repeated channel report last went on, by ring and reporting member. In memory only: after a
/// restart one more goes out.
#[derive(Default)]
struct PassedOn(Mutex<HashMap<(Uuid, String), u64>>);

static PASSED_ON: LazyLock<PassedOn> = LazyLock::new(PassedOn::default);

impl PassedOn {
    /// True when `member`'s repeat may go on at `now`, which is then noted.
    fn may_go(&self, ring: Uuid, member: &str, now: u64) -> bool {
        let mut passed = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        passed.retain(|_, at| now < at.saturating_add(REPORT_AGAIN_SECS));
        match passed.entry((ring, member.to_string())) {
            Entry::Occupied(_) => false,
            Entry::Vacant(place) => {
                place.insert(now);
                true
            }
        }
    }
}

/// Answers the channel report a member already made. It sends it again until it hears that the
/// next member confirmed the channel, so one of three messages did not arrive: the report
/// itself, which that member then never confirms; its confirmation; or the closing report. The
/// report goes on again once in [`REPORT_AGAIN_SECS`], and other repeats of it are dropped.
async fn report_again(
    pool: &SqlitePool,
    id: Uuid,
    seated: &Seated,
    report: &RingPayload,
    now: u64,
) -> Result<(), MostroError> {
    if !seated.is_open(now) {
        return tell_again(pool, id, seated, now).await;
    }
    let (to, action) = if seated.member().edge_verified {
        (seated.member(), Action::RingEdgeVerified)
    } else if PASSED_ON.may_go(id, &seated.member().identity, now) {
        (seated.next(), Action::RingEdgeOpened)
    } else {
        return Ok(());
    };
    tell(&to.trade_pubkey, None, id, action, Some(report.clone())).await
}

/// Records that the channel `opener` opened in ring `id` was confirmed; false when that changes
/// nothing. Not once the verdict has taken the opener's bond: the ring then ends without this
/// channel. Nor once the ring is over: what its closing report says stays as it was sent.
async fn confirm(pool: &SqlitePool, id: Uuid, opener: &str) -> Result<bool, MostroError> {
    let confirmed = sqlx::query(
        "UPDATE ring_members SET edge_verified = 1 \
         WHERE ring_offer_id = ? AND identity = ? AND edge_verified = 0 \
         AND EXISTS (SELECT 1 FROM ring_offers r WHERE r.id = ring_members.ring_offer_id \
         AND r.status = 'open') \
         AND NOT EXISTS (SELECT 1 FROM liquidity_bonds b WHERE b.kind = 'ring' \
         AND b.order_id = ring_members.ring_offer_id \
         AND b.payer_identity = ring_members.identity \
         AND b.state IN ('slashed', 'claimed', 'paid', 'forfeited'))",
    )
    .bind(id.to_string())
    .bind(opener)
    .execute(pool)
    .await
    .map_err(db_err)?;
    Ok(confirmed.rows_affected() == 1)
}

/// A member confirms the channel the previous member opened to it. Checked: it names the very
/// outpoint that member reported. The opener is told; when every channel is confirmed the ring
/// closes as a success. The same confirmation sent again is refused with `NotAllowedByStatus`
/// while other channels are not confirmed, and answered with the closing report once the ring is
/// over. If it was the last one and the ring is still open, it closes the ring.
async fn ring_edge_verified_action(
    ctx: &AppContext,
    msg: Message,
    event: &UnwrappedMessage,
) -> Result<(), MostroError> {
    ring_edge_verified_action_at(ctx, msg, event, &now).await
}

async fn ring_edge_verified_action_at(
    ctx: &AppContext,
    msg: Message,
    event: &UnwrappedMessage,
    clock: Clock<'_>,
) -> Result<(), MostroError> {
    let pool = ctx.pool();
    let id = order_id(&msg)?;
    let payload = ring_payload(&msg)?;
    let RingPayload::Edge(edge) = payload else {
        return Err(refuse(CantDoReason::InvalidPayload));
    };
    edge.validate()
        .map_err(|_| refuse(CantDoReason::InvalidParameters))?;
    let seated = seated(pool, id, event).await?;
    let now = clock();
    let opener = seated.previous();
    let same_channel = edge.ring_id == seated.ring.id()
        && opener.reported().as_ref() == Some(&edge.channel_point());
    let confirmed = if seated.is_open(now) {
        if !same_channel {
            return Err(refuse(CantDoReason::InvalidParameters));
        }
        confirm(pool, id, &opener.identity).await?
    } else if !same_channel || !opener.edge_verified {
        return Err(refuse(CantDoReason::NotAllowedByStatus));
    } else if seated.status != OPEN {
        return tell_again(pool, id, &seated, now).await;
    } else {
        // Its window is over: nothing is confirmed any more, but the ring can still be closed.
        false
    };
    if confirmed {
        tell(
            &opener.trade_pubkey,
            None,
            id,
            Action::RingEdgeVerified,
            Some(payload.clone()),
        )
        .await?;
    }
    let members = members_of(pool, id).await?;
    if members.iter().any(|member| !member.edge_verified) {
        if !confirmed {
            return Err(refuse(CantDoReason::NotAllowedByStatus));
        }
        return Ok(());
    }
    // Every channel is confirmed. A confirmation sent again does what the last one did, should
    // this instance have stopped right after storing that one.
    if close(pool, id, &[OPEN], SUCCESS, now).await? {
        // Every channel is there: every bond goes back.
        release_bonds_now(pool, id).await;
        sync_order_event(ctx, id).await;
    }
    Ok(())
}

/// What every member is told when a ring is over: whose channel was confirmed, and whose bond was
/// taken. The rows it is made from do not change any more once the ring is closed.
fn closing_report(ring: &Ring, members: &[Member], bonds: &[liquidity_bond::Bond]) -> RingClosed {
    let positions = |of: &dyn Fn(&Member) -> bool| {
        let places = members.iter().enumerate();
        places
            .filter(|(_, member)| of(member))
            .map(|(position, _)| position as u8)
            .collect()
    };
    RingClosed {
        ring_id: ring.id(),
        verified: positions(&|member| member.edge_verified),
        slashed: positions(&|member| {
            bonds
                .iter()
                .any(|bond| bond.payer_identity == member.identity && bond.was_taken())
        }),
    }
}

/// Ends a ring that has a roster, from one of `from` as `to` (`success` or `partial`), and tells
/// every member which channels were confirmed and whose bond was taken. Does nothing if the ring
/// was in none of them, or if `to` is not how it ended: an open ring is a success exactly when
/// every channel was confirmed and no bond was taken, which nobody could claim then. The bonds
/// themselves are decided before this is called ([`judge`]); this only reports them. The end and
/// this instance's account of each channel are stored together, or neither is: a ring that has
/// ended is not looked at again.
async fn close(
    pool: &SqlitePool,
    id: Uuid,
    from: &[&str],
    to: &str,
    now: u64,
) -> Result<bool, MostroError> {
    // Members can claim once the ring is closed: the status changes together with the start of
    // the window, or neither does.
    let mut tx = pool.begin().await.map_err(db_err)?;
    // The state it ends from. The update finds it, not a read before the update: a transaction
    // that reads first fails when another one writes in between.
    let mut ended = None;
    for state in from {
        let closed = sqlx::query(
            "UPDATE ring_offers SET status = ?1 WHERE id = ?2 AND status = ?3 \
             AND ((?1 = 'success') = (ring_offers.status = 'open' \
             AND NOT EXISTS (SELECT 1 FROM ring_members m WHERE m.ring_offer_id = ring_offers.id \
             AND m.edge_verified = 0) \
             AND NOT EXISTS (SELECT 1 FROM liquidity_bonds b \
             WHERE b.kind = 'ring' AND b.order_id = ring_offers.id \
             AND b.state IN ('slashed', 'claimed', 'paid', 'forfeited'))))",
        )
        .bind(to)
        .bind(id.to_string())
        .bind(*state)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if closed.rows_affected() == 1 {
            ended = Some(*state);
            break;
        }
    }
    let Some(ended) = ended else {
        return Ok(false);
    };
    liquidity_bond::restart_claim_window(&mut tx, RING, id, now).await?;

    // Read after the status has changed: no channel is confirmed any more ([`confirm`]).
    let row = offer_by_id(&mut *tx, id)
        .await?
        .ok_or_else(|| broken("a ring vanished while closing"))?;
    let members = members_of(&mut *tx, id).await?;
    let bonds = liquidity_bond::of_order(&mut *tx, RING, id).await?;
    let ring = row.ring()?;
    // This instance's account of each edge, for announced rings: opened when the receiver
    // confirmed it or the bond was given back, missing otherwise. A bond with a recipient was
    // to be taken: the channel was missing, even if the payment had gone back by then. A ring
    // that never opened has no such account: no member was told to open a channel.
    if ring.terms.announce && ended == OPEN {
        for (place, member) in members.iter().enumerate() {
            let next = &members[(place + 1) % members.len()];
            let bond = bonds
                .iter()
                .find(|bond| bond.payer_identity == member.identity);
            let opened =
                member.edge_verified || bond.is_some_and(|bond| bond.recipient_identity.is_none());
            let decided = liquidity_outcome::Decided {
                deal: Deal::Ring,
                subject: ring.id(),
                network: ring.terms.network,
                nodes: [member.node.clone(), next.node.clone()],
                result: if opened {
                    OutcomeResult::Opened
                } else {
                    OutcomeResult::Missing
                },
                outpoint: member.reported().filter(|_| member.edge_verified),
            };
            liquidity_outcome::queue(&mut *tx, &decided, now).await?;
        }
    }
    tx.commit().await.map_err(db_err)?;

    let closed = closing_report(&ring, &members, &bonds);
    for member in &members {
        let payload = RingPayload::Closed(closed.clone());
        tell(
            &member.trade_pubkey,
            None,
            id,
            Action::RingClosed,
            Some(payload),
        )
        .await?;
    }
    Ok(true)
}

/// Ends a ring whose window is over. With every channel confirmed it is a success, and every bond
/// goes back: this instance then stopped right after it stored the last confirmation, before it
/// could close the ring. Otherwise it is closed as `partial`, once its bonds are decided.
async fn close_overdue(pool: &SqlitePool, id: Uuid, now: u64) -> Result<(), MostroError> {
    if close(pool, id, &[OPEN], SUCCESS, now).await? {
        release_bonds_now(pool, id).await;
    } else if bonds_decided(pool, id).await? {
        close(pool, id, &[OPEN, COMMITTING], PARTIAL, now).await?;
    }
    Ok(())
}

/// A cancel while slots are still open. The creator withdraws the ring, and every member is
/// told; any other member gives its slot back. Once the roster is fixed nobody can cancel: a
/// ring then ends by its channels or by its window.
pub async fn ring_cancel_action(
    ctx: &AppContext,
    msg: Message,
    event: &UnwrappedMessage,
) -> Result<(), MostroError> {
    let pool = ctx.pool();
    let id = order_id(&msg)?;
    let request_id = msg.get_inner_message_kind().request_id;
    let row = offer_by_id(pool, id)
        .await?
        .ok_or(refuse(CantDoReason::NotFound))?;
    let sender = event.identity.to_hex();
    let members = members_of(pool, id).await?;
    if !members.iter().any(|m| m.identity == sender) {
        return Err(refuse(CantDoReason::IsNotYourOrder));
    }
    if row.status == CANCELED {
        return Err(refuse(CantDoReason::OrderAlreadyCanceled));
    }
    if row.status != PENDING {
        return Err(refuse(CantDoReason::NotAllowedByStatus));
    }

    if sender == row.creator_identity {
        if !advance(pool, id, &[PENDING], CANCELED).await? {
            return Err(refuse(CantDoReason::NotAllowedByStatus));
        }
        for member in &members {
            let request_id = (member.identity == sender).then_some(request_id).flatten();
            tell(&member.trade_pubkey, request_id, id, Action::Canceled, None).await?;
        }
    } else {
        // The slot count and the member row change together or not at all.
        let mut tx = pool.begin().await.map_err(db_err)?;
        let freed = sqlx::query(
            "UPDATE ring_offers SET taken = taken - 1 WHERE id = ? AND status = ? AND taken > 1",
        )
        .bind(id.to_string())
        .bind(PENDING)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if freed.rows_affected() != 1 {
            return Err(refuse(CantDoReason::NotAllowedByStatus));
        }
        sqlx::query("DELETE FROM ring_members WHERE ring_offer_id = ? AND identity = ?")
            .bind(id.to_string())
            .bind(&sender)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        enqueue_order_msg(
            request_id,
            Some(id),
            Action::Canceled,
            None,
            event.sender,
            None,
        )
        .await;
    }
    sync_order_event(ctx, id).await;
    Ok(())
}

/// The status the public order event shows for an internal one.
fn public_status(status: &str) -> Option<RingOrderStatus> {
    Some(match status {
        PENDING => RingOrderStatus::Pending,
        COMMITTING | BONDING | OPEN => RingOrderStatus::InProgress,
        SUCCESS => RingOrderStatus::Success,
        PARTIAL => RingOrderStatus::Partial,
        CANCELED => RingOrderStatus::Canceled,
        EXPIRED => RingOrderStatus::Expired,
        _ => return None,
    })
}

/// What the order event shows: the public status and the slots taken.
fn shown(status: &str, taken: i64) -> Option<(RingOrderStatus, u8)> {
    Some((public_status(status)?, u8::try_from(taken).ok()?))
}

/// What one attempt to bring a ring's order event up to date did.
#[derive(Debug, PartialEq, Eq)]
enum OrderSync {
    /// The event was already up to date.
    Current,
    /// A new event went out.
    Published,
    /// Nothing needed publishing; the row is marked up to date.
    Skipped,
}

/// Brings the public order event of ring `id` up to date with its status and slot count,
/// sending through `send`. Nothing is sent when what the event shows did not change
/// (`committing` to `open`, say), when the offer's expiry has passed (the event carries it as
/// NIP-40 expiration, so relays have dropped it and would refuse a new one), or when relays
/// never saw the order and it is already over. A failed `send` leaves the row behind, and the
/// housekeeping job tries again.
async fn sync_order_event_with<F, Fut>(
    pool: &SqlitePool,
    keys: &Keys,
    id: Uuid,
    now: u64,
    send: F,
) -> Result<OrderSync, MostroError>
where
    F: FnOnce(Event) -> Fut,
    Fut: Future<Output = Result<(), MostroError>>,
{
    let _one_at_a_time = ORDER_EVENTS.lock().await;
    let row = sqlx::query(
        "SELECT offer, status, taken, synced, order_event_at FROM ring_offers WHERE id = ?",
    )
    .bind(id.to_string())
    .fetch_optional(pool)
    .await
    .map_err(db_err)?;
    let Some(row) = row else {
        return Ok(OrderSync::Current);
    };
    let status: String = row.try_get("status").map_err(db_err)?;
    let taken: i64 = row.try_get("taken").map_err(db_err)?;
    let synced: Option<String> = row.try_get("synced").map_err(db_err)?;
    let mark = format!("{status}:{taken}");
    if synced.as_deref() == Some(mark.as_str()) {
        return Ok(OrderSync::Current);
    }
    let (public, slots_taken) =
        shown(&status, taken).ok_or_else(|| broken("a ring has an unknown status"))?;
    let json: String = row.try_get("offer").map_err(db_err)?;
    let offer: RingOffer = serde_json::from_str(&json)
        .map_err(|_| MostroInternalErr(ServiceError::MessageSerializationError))?;
    let last_at: Option<i64> = row.try_get("order_event_at").map_err(db_err)?;

    // What relays show now, if anything.
    let before = synced.as_deref().and_then(|mark| {
        let (status, taken) = mark.split_once(':')?;
        shown(status, taken.parse().ok()?)
    });
    let over = matches!(public, RingOrderStatus::Canceled | RingOrderStatus::Expired);
    let nothing_to_send = before == Some((public, slots_taken))
        || offer.is_expired(now)
        || (before.is_none() && over);
    let (outcome, event_at) = if nothing_to_send {
        (OrderSync::Skipped, last_at)
    } else {
        // Always newer than the last one, so a relay replaces it even within the same second.
        let newer_than_last =
            last_at.map_or(0, |t| u64::try_from(t).unwrap_or(0).saturating_add(1));
        let at = now.max(newer_than_last);
        let event = RingOrder::from_offer(id, public, slots_taken, &offer)
            .map_err(|_| MostroInternalErr(ServiceError::MessageSerializationError))?
            .to_event_builder()
            .custom_created_at(Timestamp::from(at))
            .finalize(keys)
            .map_err(|e| MostroInternalErr(ServiceError::NostrError(e.to_string())))?;
        send(event).await?;
        (OrderSync::Published, Some(at as i64))
    };
    sqlx::query("UPDATE ring_offers SET synced = ?, order_event_at = ? WHERE id = ?")
        .bind(&mark)
        .bind(event_at)
        .bind(id.to_string())
        .execute(pool)
        .await
        .map_err(db_err)?;
    Ok(outcome)
}

/// Brings the order event of ring `id` up to date on this instance's relays. Best effort: a
/// failure is logged and left to the housekeeping job, and never fails the step that led here.
async fn sync_order_event(ctx: &AppContext, id: Uuid) {
    let client = ctx.nostr_client();
    let synced = sync_order_event_with(ctx.pool(), ctx.keys(), id, now(), |event| async move {
        crate::publish::send_event_first_ack(client, &event, |_| {}).await
    })
    .await;
    if let Err(e) = synced {
        tracing::warn!("ring order {id}: order event not published ({e}); housekeeping retries");
    }
}

async fn ids(
    pool: &SqlitePool,
    sql: &'static str,
    statuses: &[&str],
    at: i64,
) -> Result<Vec<Uuid>, MostroError> {
    let mut query = sqlx::query(sql);
    for status in statuses {
        query = query.bind(*status);
    }
    let rows = query.bind(at).fetch_all(pool).await.map_err(db_err)?;
    let mut ids = Vec::with_capacity(rows.len());
    for row in rows {
        let id: String = row.try_get("id").map_err(db_err)?;
        if let Ok(id) = Uuid::parse_str(&id) {
            ids.push(id);
        }
    }
    Ok(ids)
}

/// One housekeeping pass at `now`:
///
/// 1. rings whose slots did not fill before their expiry become `expired`, and the members that
///    had joined are told;
/// 2. rings whose window has ended are closed ([`close_overdue`]), and every member is told which
///    channels were confirmed (the channels that were opened stand). A ring that cannot be closed
///    does not hold up the others, and the error is returned at the end;
/// 3. order events that are behind are brought up to date, stopping at the first failure.
async fn housekeeping_pass_with<F, Fut>(
    pool: &SqlitePool,
    keys: &Keys,
    now: u64,
    mut send: F,
) -> Result<(), MostroError>
where
    F: FnMut(Event) -> Fut,
    Fut: Future<Output = Result<(), MostroError>>,
{
    let unfilled = ids(
        pool,
        "SELECT id FROM ring_offers WHERE status = ? AND expires_at <= ?",
        &[PENDING],
        now as i64,
    )
    .await?;
    for id in unfilled {
        if advance(pool, id, &[PENDING], EXPIRED).await? {
            for member in members_of(pool, id).await? {
                tell(&member.trade_pubkey, None, id, Action::Canceled, None).await?;
            }
        }
    }

    let overdue = ids(
        pool,
        "SELECT id FROM ring_offers WHERE status IN (?, ?) AND window_ends_at <= ?",
        &[COMMITTING, OPEN],
        now as i64,
    )
    .await?;
    let mut outcome = Ok(());
    for id in overdue {
        if let Err(e) = close_overdue(pool, id, now).await {
            tracing::warn!("ring {id}: not closed ({e}); the next pass retries");
            outcome = Err(e);
        }
    }

    let rows = sqlx::query(
        "SELECT id FROM ring_offers WHERE synced IS NULL OR synced != status || ':' || taken \
         ORDER BY created_at LIMIT ?",
    )
    .bind(MAX_ORDER_EVENTS_PER_PASS)
    .fetch_all(pool)
    .await
    .map_err(db_err)?;
    let mut behind = Vec::with_capacity(rows.len());
    for row in rows {
        let id: String = row.try_get("id").map_err(db_err)?;
        behind.push(id);
    }
    for id in behind {
        let Ok(id) = Uuid::parse_str(&id) else {
            continue;
        };
        sync_order_event_with(pool, keys, id, now, &mut send).await?;
    }
    outcome
}

/// The part of housekeeping that needs this instance's node, at `now`:
///
/// 1. rings collecting bonds are brought forward ([`bonding_step`]);
/// 2. rings with bonds whose window has ended have each bond decided ([`judge`]) and are then
///    closed; if the node cannot be asked, or does not confirm a settle, the ring stays open
///    until it does;
/// 3. a bond still held on a ring that is over is let go (a safety net: it errs towards the
///    member that paid);
/// 4. node calls still owed and payouts are moved on (`liquidity_bond::housekeeping`).
///
/// A ring that cannot be brought forward does not hold up the others, nor step 4, which another
/// ring may need to close. The error is returned at the end.
async fn bond_pass(
    pool: &SqlitePool,
    node: &dyn LightningBackend,
    clock: Clock<'_>,
) -> Result<(), MostroError> {
    let now = clock();
    // `created_at <= now` is always true; it is there for the helper's last bind.
    let bonding = ids(
        pool,
        "SELECT id FROM ring_offers WHERE status = ? AND created_at <= ?",
        &[BONDING],
        now as i64,
    )
    .await?;
    let mut outcome = Ok(());
    let mut go_on = |id: Uuid, step: Result<(), MostroError>| {
        if let Err(e) = step {
            tracing::warn!("ring {id}: bonds not brought forward ({e}); the next pass retries");
            outcome = Err(e);
        }
    };
    for id in bonding {
        go_on(id, bonding_step(pool, node, id, clock).await);
    }

    let overdue = ids(
        pool,
        "SELECT id FROM ring_offers WHERE status = ? AND window_ends_at <= ?",
        &[OPEN],
        now as i64,
    )
    .await?;
    // The verdict reads this node's graph: not before the node says it is synced, or a channel
    // gossip has not brought yet would look missing. The ring stays open until then.
    // A node that cannot be asked at all fails the verdict below, as before.
    let info = node.node_info().await;
    let lagging = matches!(&info, Ok(info) if !info.synced);
    let height = info.as_ref().ok().map(|info| info.block_height);
    let grace = liquidity_bond::settings().bond_grace_blocks;
    for id in overdue {
        if liquidity_bond::of_order(pool, RING, id).await?.is_empty() {
            continue;
        }
        if lagging {
            tracing::info!("ring {id}: its bonds wait until this node is synced");
            continue;
        }
        // And for a few blocks more: a channel opened near the end of the window is announced
        // only after six confirmations, and gossip takes time to bring it.
        if let Some(height) = height {
            if !liquidity_bond::grace_over(pool, RING, id, height, grace).await? {
                tracing::info!("ring {id}: its bonds wait {grace} blocks past the window");
                continue;
            }
        }
        go_on(id, judge_and_close(pool, node, id, now).await);
    }

    let rows = sqlx::query(
        "SELECT b.id AS id FROM liquidity_bonds b JOIN ring_offers r ON r.id = b.order_id \
         WHERE b.kind = 'ring' AND b.state IN ('requested', 'locked') \
         AND r.status IN ('success', 'partial', 'canceled', 'expired')",
    )
    .fetch_all(pool)
    .await
    .map_err(db_err)?;
    for row in rows {
        let bond: String = row.try_get("id").map_err(db_err)?;
        if let Ok(bond) = Uuid::parse_str(&bond) {
            liquidity_bond::release(pool, node, bond).await?;
        }
    }

    liquidity_bond::housekeeping(pool, node, now)
        .await
        .and(outcome)
}

/// Decides the bonds of a ring whose window has ended, and closes it if they are all settled.
async fn judge_and_close(
    pool: &SqlitePool,
    node: &dyn LightningBackend,
    id: Uuid,
    now: u64,
) -> Result<(), MostroError> {
    judge(pool, node, id, now).await?;
    close_overdue(pool, id, now).await
}

/// True when [`bond_pass`] has something to do, so an instance without bonds never connects to
/// its node for them.
async fn bond_work(pool: &SqlitePool) -> Result<bool, MostroError> {
    let row = sqlx::query("SELECT COUNT(*) AS n FROM ring_offers WHERE status = ?")
        .bind(BONDING)
        .fetch_one(pool)
        .await
        .map_err(db_err)?;
    let bonding: i64 = row.try_get("n").map_err(db_err)?;
    Ok(bonding > 0
        || crate::app::lease::bonding_count(pool).await? > 0
        || liquidity_bond::any_open(pool).await?)
}

/// One pass over the bonds now, of rings and of leases, on this instance's node. Called by the
/// scheduler, more often than the full housekeeping pass: a ring opens, and a take goes to its
/// seller, as soon as the bond is seen locked.
pub async fn bond_pass_now(ctx: &AppContext) {
    let pool = ctx.pool();
    let pass = async {
        liquidity_bond::forfeit_unclaimed(pool, now()).await?;
        if !bond_work(pool).await? {
            return Ok(());
        }
        let node = liquidity_bond::node().await?;
        // Rings and leases are passed over separately: a problem with one does not hold up
        // the other.
        if let Err(e) = crate::app::lease::bond_pass(pool, &*node, now()).await {
            tracing::warn!("lease bonds: pass not completed ({e}); the next one continues");
        }
        bond_pass(pool, &*node, &now).await
    };
    if let Err::<(), MostroError>(e) = pass.await {
        tracing::warn!("ring bonds: pass not completed ({e}); the next one continues");
    }
}

/// One housekeeping pass now, on this instance's relays. Called by the scheduler.
pub async fn housekeeping_pass(ctx: &AppContext) {
    let client = ctx.nostr_client();
    let pass = housekeeping_pass_with(ctx.pool(), ctx.keys(), now(), |event| async move {
        crate::publish::send_event_first_ack(client, &event, |_| {}).await
    })
    .await;
    if let Err(e) = pass {
        tracing::warn!("ring housekeeping: pass ended early ({e}); the next one continues");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::context::test_utils::{test_settings, TestContextBuilder};
    use crate::app::liquidity_bond::testing::{self, MockNode};
    use bipnip_ln::HoldState;
    use mostro_core::bond::{payout_sat, routing_reserve_sat, BOND_CLAIM_WINDOW_SECS};
    use mostro_core::node_binding::{
        sign_ln_message, Action as BindingAction, Network, SignedStatement, Statement,
    };
    use mostro_core::ring_message::{RingCommit, RingEdge};
    use secp256k1::{Secp256k1, SecretKey};
    use sqlx::sqlite::SqlitePoolOptions;
    use sqlx::AssertSqlSafe;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;

    /// A node runner: an identity key, a trade key, and a node key the identity is bound to.
    struct Party {
        identity: Keys,
        trade: Keys,
        node: SecretKey,
        /// The bond this party asks for in a ring it creates.
        bond_sat: u64,
        /// The time to open the channels in a ring it creates.
        window_secs: u64,
    }

    impl Party {
        fn new() -> Self {
            let node =
                SecretKey::from_slice(&Keys::generate().secret_key().to_secret_bytes()).unwrap();
            Party {
                identity: Keys::generate(),
                trade: Keys::generate(),
                node,
                bond_sat: 0,
                window_secs: 48 * 3_600,
            }
        }

        /// A party whose rings ask every member for a bond.
        fn bonded() -> Self {
            Party {
                bond_sat: BOND,
                ..Party::new()
            }
        }

        fn node_key(&self) -> secp256k1::PublicKey {
            secp256k1::PublicKey::from_secret_key(&Secp256k1::signing_only(), &self.node)
        }

        /// This node's binding of `identity`.
        fn binding_of(&self, identity: &Keys) -> String {
            let statement = Statement::new(
                BindingAction::Bind,
                Network::Regtest,
                &identity.public_key().to_hex(),
                self.node_key(),
                now() - 60,
            )
            .unwrap();
            let node_signature = sign_ln_message(statement.text().as_bytes(), &self.node);
            SignedStatement {
                statement,
                node_signature,
            }
            .to_event_builder()
            .finalize(identity)
            .unwrap()
            .as_json()
        }

        fn seat(&self) -> RingSeat {
            RingSeat {
                node: self.node_key().to_string(),
                binding: self.binding_of(&self.identity),
                node_address: Some("203.0.113.7:9735".into()),
            }
        }

        fn offer(&self, slots: u8) -> RingOffer {
            RingOffer {
                network: Network::Regtest,
                capacity_sat: 2_000_000,
                slots,
                announce: true,
                open_window_secs: self.window_secs,
                bond_sat: self.bond_sat,
                expires_at: now() + 86_400,
                seat: self.seat(),
                rules: Default::default(),
            }
        }

        /// Sends one ring action as this party and returns the handler's verdict.
        async fn send(
            &self,
            ctx: &AppContext,
            id: Option<Uuid>,
            action: Action,
            payload: Option<RingPayload>,
        ) -> Result<(), MostroError> {
            self.send_with(ctx, id, Some(7), action, payload).await
        }

        /// As [`Party::send`], under `request_id`.
        async fn send_with(
            &self,
            ctx: &AppContext,
            id: Option<Uuid>,
            request_id: Option<u64>,
            action: Action,
            payload: Option<RingPayload>,
        ) -> Result<(), MostroError> {
            let msg = Message::new_order(
                id,
                request_id,
                None,
                action.clone(),
                payload.map(Payload::Ring),
            );
            let event = UnwrappedMessage {
                message: msg.clone(),
                signature: None,
                sender: self.trade.public_key(),
                identity: self.identity.public_key(),
                created_at: Timestamp::now(),
            };
            if action == Action::Cancel {
                assert!(names_a_ring(ctx, &msg).await);
                return ring_cancel_action(ctx, msg, &event).await;
            }
            ring_action(ctx, &action, msg, &event).await
        }

        async fn take(&self, ctx: &AppContext, id: Uuid) -> Result<(), MostroError> {
            let seat = Some(RingPayload::Take(self.seat()));
            self.send(ctx, Some(id), Action::TakeRingSlot, seat).await
        }

        /// The messages queued for this party's trade key, oldest first.
        async fn inbox(&self) -> Vec<MessageKind> {
            crate::config::MESSAGE_QUEUES
                .queue_order_msg
                .read()
                .await
                .iter()
                .filter(|(_, pk)| *pk == self.trade.public_key())
                .map(|(m, _)| m.get_inner_message_kind().clone())
                .collect()
        }

        /// The ring payloads this party was sent under `action`, oldest first.
        async fn got(&self, action: Action) -> Vec<RingPayload> {
            self.inbox()
                .await
                .into_iter()
                .filter(|kind| kind.action == action)
                .filter_map(|kind| match kind.payload {
                    Some(Payload::Ring(payload)) => Some(payload),
                    _ => None,
                })
                .collect()
        }

        async fn count(&self, action: Action) -> usize {
            self.inbox()
                .await
                .iter()
                .filter(|kind| kind.action == action)
                .count()
        }
    }

    async fn ctx() -> AppContext {
        let _ = crate::config::MOSTRO_CONFIG.set(test_settings());
        // One connection: an in-memory SQLite database is per connection.
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        TestContextBuilder::new()
            .with_pool(Arc::new(pool))
            .with_settings(test_settings())
            .build()
    }

    fn refused(result: Result<(), MostroError>) -> CantDoReason {
        match result {
            Err(MostroCantDo(reason)) => reason,
            other => panic!("expected a cant-do, got {other:?}"),
        }
    }

    async fn status(ctx: &AppContext, id: Uuid) -> String {
        offer_by_id(ctx.pool(), id).await.unwrap().unwrap().status
    }

    async fn taken(ctx: &AppContext, id: Uuid) -> i64 {
        sqlx::query("SELECT taken FROM ring_offers WHERE id = ?")
            .bind(id.to_string())
            .fetch_one(ctx.pool())
            .await
            .unwrap()
            .get("taken")
    }

    /// The creator's ring is stored; returns its order id.
    #[tokio::test]
    async fn a_ring_with_rules_takes_only_nodes_that_meet_them_here() {
        let ctx = ctx().await;
        let (creator, member) = (Party::new(), Party::new());
        let rules = mostro_core::rules::Rules {
            min_channels: 1,
            ..Default::default()
        };
        let mut offer = creator.offer(2);
        offer.rules = rules;
        // The creator takes the first seat, so its node is held to the rules too.
        assert_eq!(
            refused(
                creator
                    .send(
                        &ctx,
                        None,
                        Action::RingOffer,
                        Some(RingPayload::Offer(offer.clone()))
                    )
                    .await
            ),
            CantDoReason::RulesNotMet
        );
        let graph = testing::shared();
        graph.know(&creator.node_key().to_string(), 1, 500_000);
        creator
            .send(
                &ctx,
                None,
                Action::RingOffer,
                Some(RingPayload::Offer(offer)),
            )
            .await
            .unwrap();
        let id = creator.inbox().await.pop().unwrap().id.unwrap();
        assert_eq!(
            refused(member.take(&ctx, id).await),
            CantDoReason::RulesNotMet
        );
        graph.know(&member.node_key().to_string(), 3, 3_000_000);
        member.take(&ctx, id).await.unwrap();
        assert_eq!(status(&ctx, id).await, COMMITTING);
        // The roster names the rules: every member's commit covers them.
        let rosters = member.got(Action::RingRoster).await;
        let RingPayload::Roster(roster) = &rosters[0] else {
            panic!("not a roster");
        };
        let (ring, _) = roster.check(now()).unwrap();
        assert_eq!(ring.terms.rules, rules);
    }

    async fn offered(ctx: &AppContext, creator: &Party, slots: u8) -> Uuid {
        let offer = Some(RingPayload::Offer(creator.offer(slots)));
        creator
            .send(ctx, None, Action::RingOffer, offer)
            .await
            .unwrap();
        let echo = creator.inbox().await.pop().unwrap();
        assert_eq!(echo.action, Action::RingOffer);
        assert_eq!(echo.request_id, Some(7));
        echo.id.unwrap()
    }

    /// A ring of all `parties`, full: the first creates it, the others take a slot. Returns the
    /// order id and the roster every member was sent.
    async fn filled(ctx: &AppContext, parties: &[Party]) -> (Uuid, Ring) {
        let id = offered(ctx, &parties[0], parties.len() as u8).await;
        for party in &parties[1..] {
            party.take(ctx, id).await.unwrap();
        }
        assert_eq!(status(ctx, id).await, COMMITTING);
        let mut rings = Vec::new();
        for party in parties {
            let rosters = party.got(Action::RingRoster).await;
            assert_eq!(rosters.len(), 1, "one roster each");
            let RingPayload::Roster(roster) = &rosters[0] else {
                panic!("not a roster");
            };
            // What a member checks on its own: every binding, and the offer's terms.
            let (ring, keys) = roster.check(now()).unwrap();
            assert_eq!(keys.len(), parties.len());
            parties[0]
                .offer(parties.len() as u8)
                .check_ring(&ring)
                .unwrap();
            rings.push(ring);
        }
        assert!(rings.windows(2).all(|pair| pair[0] == pair[1]), "one ring");
        (id, rings.remove(0))
    }

    /// The party whose node sits at `position` of `ring`.
    fn at<'a>(parties: &'a [Party], ring: &Ring, position: usize) -> &'a Party {
        let node = ring.members[position % ring.members.len()];
        parties
            .iter()
            .find(|party| party.node_key() == node)
            .expect("a member")
    }

    async fn commit(
        ctx: &AppContext,
        id: Uuid,
        party: &Party,
        ring: &Ring,
    ) -> Result<(), MostroError> {
        let commit = Some(RingPayload::Commit(RingCommit::sign(ring, &party.identity)));
        party.send(ctx, Some(id), Action::RingCommit, commit).await
    }

    /// As [`commit`], when this instance's clock says `now`.
    async fn commit_at(
        ctx: &AppContext,
        id: Uuid,
        party: &Party,
        ring: &Ring,
        now: u64,
    ) -> Result<(), MostroError> {
        commit_by(ctx, id, party, ring, &|| now).await
    }

    /// As [`commit`], by this clock.
    async fn commit_by(
        ctx: &AppContext,
        id: Uuid,
        party: &Party,
        ring: &Ring,
        clock: Clock<'_>,
    ) -> Result<(), MostroError> {
        let commit = RingPayload::Commit(RingCommit::sign(ring, &party.identity));
        let payload = Some(Payload::Ring(commit));
        let msg = Message::new_order(Some(id), Some(7), None, Action::RingCommit, payload);
        let event = UnwrappedMessage {
            message: msg.clone(),
            signature: None,
            sender: party.trade.public_key(),
            identity: party.identity.public_key(),
            created_at: Timestamp::now(),
        };
        ring_commit_at(ctx, msg, &event, clock).await
    }

    /// What this instance will publish about the channels of `ring`, one result per channel owed.
    async fn outcomes_of(ctx: &AppContext, ring: &Ring) -> Vec<String> {
        sqlx::query_scalar("SELECT result FROM liquidity_outcomes WHERE subject = ?")
            .bind(ring.id())
            .fetch_all(ctx.pool())
            .await
            .unwrap()
    }

    /// The commits as stored, in roster order.
    async fn stored_commits(ctx: &AppContext, id: Uuid) -> Vec<Option<String>> {
        let members = members_of(ctx.pool(), id).await.unwrap();
        members.into_iter().map(|m| m.commit_sig).collect()
    }

    /// A full ring with every commit in.
    async fn opened(ctx: &AppContext, parties: &[Party]) -> (Uuid, Ring) {
        let (id, ring) = filled(ctx, parties).await;
        for party in parties {
            commit(ctx, id, party, &ring).await.unwrap();
        }
        assert_eq!(status(ctx, id).await, OPEN);
        (id, ring)
    }

    fn edge(ring: &Ring, n: u8) -> RingPayload {
        RingPayload::Edge(RingEdge {
            ring_id: ring.id(),
            funding_txid: format!("{n:02x}").repeat(32),
            output_index: u32::from(n),
        })
    }

    #[tokio::test]
    async fn a_ring_of_three_runs_from_offer_to_success() {
        let ctx = ctx().await;
        let parties = [Party::new(), Party::new(), Party::new()];
        let (id, ring) = filled(&ctx, &parties).await;
        assert_eq!(taken(&ctx, id).await, 3);
        // Each taker was told its slot is taken.
        for party in &parties[1..] {
            assert_eq!(party.count(Action::TakeRingSlot).await, 1);
        }

        // Nobody is told the ring is open until the last commit is in.
        for (n, party) in parties.iter().enumerate() {
            for other in &parties {
                assert_eq!(other.count(Action::RingOpen).await, 0, "after {n} commits");
            }
            commit(&ctx, id, party, &ring).await.unwrap();
            // A repeat changes nothing, and there is nothing to tell while others have to sign.
            if n + 1 < parties.len() {
                let again = commit(&ctx, id, party, &ring).await;
                assert_eq!(refused(again), CantDoReason::NotAllowedByStatus);
            }
        }
        assert_eq!(status(&ctx, id).await, OPEN);
        let (_, keys) = match &parties[0].got(Action::RingRoster).await[0] {
            RingPayload::Roster(roster) => roster.check(now()).unwrap(),
            _ => panic!("not a roster"),
        };
        for party in &parties {
            let opens = party.got(Action::RingOpen).await;
            assert_eq!(opens.len(), 1);
            let RingPayload::Open(open) = &opens[0] else {
                panic!("not the commits");
            };
            // What a member checks before it opens: one valid commit per member.
            open.check(&ring, &keys).unwrap();
        }

        // Each member reports its channel; only the member it opened to is told. That member
        // confirms; only the opener is told.
        for position in 0..3 {
            let opener = at(&parties, &ring, position);
            let receiver = at(&parties, &ring, position + 1);
            let report = edge(&ring, position as u8 + 1);
            opener
                .send(&ctx, Some(id), Action::RingEdgeOpened, Some(report.clone()))
                .await
                .unwrap();
            assert_eq!(
                receiver.got(Action::RingEdgeOpened).await.last(),
                Some(&report)
            );
            // It has that one channel to report.
            let other = Some(edge(&ring, position as u8 + 11));
            let second = opener
                .send(&ctx, Some(id), Action::RingEdgeOpened, other)
                .await;
            assert_eq!(refused(second), CantDoReason::NotAllowedByStatus);

            assert_eq!(parties[0].count(Action::RingClosed).await, 0);
            receiver
                .send(
                    &ctx,
                    Some(id),
                    Action::RingEdgeVerified,
                    Some(report.clone()),
                )
                .await
                .unwrap();
            assert_eq!(
                opener.got(Action::RingEdgeVerified).await.last(),
                Some(&report)
            );
        }
        for party in &parties {
            assert_eq!(party.count(Action::RingEdgeOpened).await, 1);
            assert_eq!(party.count(Action::RingEdgeVerified).await, 1);
        }

        assert_eq!(status(&ctx, id).await, SUCCESS);
        for party in &parties {
            let closed = party.got(Action::RingClosed).await;
            assert_eq!(closed.len(), 1);
            let RingPayload::Closed(closed) = &closed[0] else {
                panic!("not a closing report");
            };
            closed.check(&ring).unwrap();
            assert!(closed.is_complete(&ring));
        }
        // A finished ring takes no more steps.
        let late = at(&parties, &ring, 0)
            .send(&ctx, Some(id), Action::RingEdgeOpened, Some(edge(&ring, 9)))
            .await;
        assert_eq!(refused(late), CantDoReason::NotAllowedByStatus);
    }

    #[tokio::test]
    async fn an_offer_needs_valid_terms_a_sane_lifetime_and_the_senders_own_binding() {
        let ctx = ctx().await;
        let creator = Party::new();
        let send = |offer: RingOffer| {
            let (ctx, creator) = (&ctx, &creator);
            async move {
                let offer = Some(RingPayload::Offer(offer));
                creator.send(ctx, None, Action::RingOffer, offer).await
            }
        };
        let good = creator.offer(3);

        let mut alone = good.clone();
        alone.slots = 1;
        let mut tiny = good.clone();
        tiny.capacity_sat = 1;
        let mut expired = good.clone();
        expired.expires_at = now() - 1;
        let mut forever = good.clone();
        forever.expires_at = now() + MAX_OFFER_LIFETIME_SECS + 3_600;
        for bad in [alone, tiny, expired, forever] {
            assert_eq!(refused(send(bad).await), CantDoReason::InvalidParameters);
        }
        // A binding of the node to someone else's key does not make the sender its operator.
        let mut borrowed = good.clone();
        borrowed.seat.binding = creator.binding_of(&Keys::generate());
        assert_eq!(refused(send(borrowed).await), CantDoReason::NotAuthorized);
        // An offer with an id is not a new offer.
        let with_id = creator
            .send(
                &ctx,
                Some(Uuid::new_v4()),
                Action::RingOffer,
                Some(RingPayload::Offer(good.clone())),
            )
            .await;
        assert_eq!(refused(with_id), CantDoReason::InvalidParameters);
        assert!(creator.inbox().await.is_empty());

        // One identity can only have so many rings waiting for members.
        for _ in 0..MAX_OPEN_RINGS_PER_CREATOR {
            offered(&ctx, &creator, 3).await;
        }
        assert_eq!(refused(send(good).await), CantDoReason::TooManyRequests);
    }

    #[tokio::test]
    async fn a_ring_never_has_more_members_than_slots_nor_the_same_member_twice() {
        let ctx = ctx().await;
        let (creator, second, third, late) =
            (Party::new(), Party::new(), Party::new(), Party::new());
        let id = offered(&ctx, &creator, 3).await;
        assert_eq!(taken(&ctx, id).await, 1);

        let unknown = second.take(&ctx, Uuid::new_v4()).await;
        assert_eq!(refused(unknown), CantDoReason::NotFound);
        // Someone else's binding; the creator again; a second identity on a node already in.
        let borrowed = RingSeat {
            binding: third.seat().binding,
            ..second.seat()
        };
        let result = second
            .send(
                &ctx,
                Some(id),
                Action::TakeRingSlot,
                Some(RingPayload::Take(borrowed)),
            )
            .await;
        assert_eq!(refused(result), CantDoReason::NotAuthorized);
        assert_eq!(
            refused(creator.take(&ctx, id).await),
            CantDoReason::InvalidParameters
        );
        let same_node = Party {
            identity: Keys::generate(),
            trade: Keys::generate(),
            node: creator.node,
            ..Party::new()
        };
        assert_eq!(
            refused(same_node.take(&ctx, id).await),
            CantDoReason::InvalidParameters
        );
        // None of that took a slot.
        assert_eq!(taken(&ctx, id).await, 1);
        assert_eq!(status(&ctx, id).await, PENDING);

        second.take(&ctx, id).await.unwrap();
        assert_eq!(taken(&ctx, id).await, 2);
        assert_eq!(creator.count(Action::RingRoster).await, 0, "not full yet");
        assert_eq!(
            refused(second.take(&ctx, id).await),
            CantDoReason::InvalidParameters
        );
        third.take(&ctx, id).await.unwrap();
        assert_eq!(status(&ctx, id).await, COMMITTING);
        // Full: nobody else gets in, and the roster went to the three members only.
        assert_eq!(
            refused(late.take(&ctx, id).await),
            CantDoReason::NotAllowedByStatus
        );
        assert_eq!(taken(&ctx, id).await, 3);
        assert!(late.inbox().await.is_empty());
        for member in [&creator, &second, &third] {
            assert_eq!(member.count(Action::RingRoster).await, 1);
        }
    }

    #[tokio::test]
    async fn a_commit_must_be_a_members_own_signature_of_this_ring() {
        let ctx = ctx().await;
        let parties = [Party::new(), Party::new()];
        let stranger = Party::new();
        let (id, ring) = filled(&ctx, &parties).await;

        assert_eq!(
            refused(commit(&ctx, id, &stranger, &ring).await),
            CantDoReason::IsNotYourOrder
        );
        // Another member's signature under the sender's name.
        let forged = Some(RingPayload::Commit(RingCommit::sign(
            &ring,
            &parties[1].identity,
        )));
        let result = parties[0]
            .send(&ctx, Some(id), Action::RingCommit, forged)
            .await;
        assert_eq!(refused(result), CantDoReason::InvalidSignature);
        // A commit to another ring.
        let mut other = ring.clone();
        other.created_at += 1;
        assert_eq!(
            refused(commit(&ctx, id, &parties[0], &other).await),
            CantDoReason::InvalidParameters
        );
        // A channel report before the ring is open.
        let early = parties[0]
            .send(&ctx, Some(id), Action::RingEdgeOpened, Some(edge(&ring, 1)))
            .await;
        assert_eq!(refused(early), CantDoReason::NotAllowedByStatus);
        assert_eq!(status(&ctx, id).await, COMMITTING);
        assert_eq!(parties[0].count(Action::RingOpen).await, 0);

        // A commit on a ring that is still filling.
        let filling = offered(&ctx, &parties[0], 3).await;
        assert_eq!(
            refused(commit(&ctx, filling, &parties[0], &ring).await),
            CantDoReason::NotAllowedByStatus
        );
    }

    #[tokio::test]
    async fn a_ring_that_never_opened_says_nothing_about_its_members() {
        let ctx = ctx().await;
        // The last member takes its slot and keeps its commit back.
        let parties = [Party::new(), Party::new(), Party::new()];
        let (id, ring) = filled(&ctx, &parties).await;
        for party in &parties[..2] {
            commit(&ctx, id, party, &ring).await.unwrap();
        }
        pass_at(&ctx, ring.window_ends_at()).await;
        assert_eq!(status(&ctx, id).await, PARTIAL);
        for party in &parties {
            assert_eq!(party.count(Action::RingOpen).await, 0);
            assert!(closed_of(party).await.verified.is_empty());
        }
        assert!(outcomes_of(&ctx, &ring).await.is_empty());

        // One that opened and ran out is another matter: every member owed a channel.
        let parties = [Party::new(), Party::new(), Party::new()];
        let (id, ring) = opened(&ctx, &parties).await;
        pass_at(&ctx, ring.window_ends_at()).await;
        assert_eq!(status(&ctx, id).await, PARTIAL);
        assert_eq!(outcomes_of(&ctx, &ring).await, ["missing"; 3]);
    }

    #[tokio::test]
    async fn a_ring_opens_in_the_first_half_of_its_window_or_not_at_all() {
        let ctx = ctx().await;
        // The last commit a second before half of the window is over, then on the second.
        for (late, ends_as) in [(false, OPEN), (true, PARTIAL)] {
            let parties = [Party::new(), Party::new(), Party::new()];
            let (id, ring) = filled(&ctx, &parties).await;
            for party in &parties[..2] {
                commit(&ctx, id, party, &ring).await.unwrap();
            }
            let half = ring.created_at + ring.terms.open_window_secs / 2;
            let at = half - u64::from(!late);
            commit_at(&ctx, id, &parties[2], &ring, at).await.unwrap();
            assert_eq!(status(&ctx, id).await, ends_as, "{late}");
            for party in &parties {
                let opens = party.count(Action::RingOpen).await;
                let closed = party.count(Action::RingClosed).await;
                assert_eq!((opens, closed), if late { (0, 1) } else { (1, 0) });
            }
            assert!(outcomes_of(&ctx, &ring).await.is_empty());
        }

        // A ring that has opened meanwhile is not ended by a commit that comes that late.
        let parties = [Party::new(), Party::new()];
        let (id, ring) = opened(&ctx, &parties).await;
        let end = ring.window_ends_at();
        assert!(!close(ctx.pool(), id, &[COMMITTING], PARTIAL, end)
            .await
            .unwrap());
        assert_eq!(status(&ctx, id).await, OPEN);
    }

    #[tokio::test]
    async fn a_commit_sent_again_is_answered_with_what_the_member_missed() {
        let ctx = ctx().await;
        let parties = [Party::new(), Party::new(), Party::new()];
        let (id, ring) = opened(&ctx, &parties).await;
        let stored = stored_commits(&ctx, id).await;

        // The signal to open, to the member that asks and nobody else.
        commit(&ctx, id, &parties[0], &ring).await.unwrap();
        let opens = parties[0].got(Action::RingOpen).await;
        assert_eq!(opens.len(), 2);
        assert_eq!(opens[1], opens[0], "the same commits");
        for other in &parties[1..] {
            assert_eq!(other.count(Action::RingOpen).await, 1);
        }
        // Only for a member's own valid commit.
        let stranger = Party::new();
        assert_eq!(
            refused(commit(&ctx, id, &stranger, &ring).await),
            CantDoReason::IsNotYourOrder
        );
        let forged = Some(RingPayload::Commit(RingCommit::sign(
            &ring,
            &parties[1].identity,
        )));
        let result = parties[0]
            .send(&ctx, Some(id), Action::RingCommit, forged)
            .await;
        assert_eq!(refused(result), CantDoReason::InvalidSignature);

        // Nobody is told to open once the window is over, though the ring is not closed yet.
        let end = ring.window_ends_at();
        assert_eq!(
            refused(commit_at(&ctx, id, &parties[0], &ring, end).await),
            CantDoReason::NotAllowedByStatus
        );
        assert_eq!(parties[0].count(Action::RingOpen).await, 2);

        // Then the closing report.
        pass_at(&ctx, end).await;
        assert_eq!(status(&ctx, id).await, PARTIAL);
        commit(&ctx, id, &parties[0], &ring).await.unwrap();
        let closed = parties[0].got(Action::RingClosed).await;
        assert_eq!(closed.len(), 2);
        assert_eq!(closed[1], closed[0], "the same report");
        assert_eq!(parties[1].count(Action::RingClosed).await, 1);
        assert_eq!(status(&ctx, id).await, PARTIAL);
        assert_eq!(stored_commits(&ctx, id).await, stored);
    }

    #[tokio::test]
    async fn a_first_commit_that_comes_after_the_end_of_the_ring_is_told_so_and_not_kept() {
        let ctx = ctx().await;
        let parties = [Party::new(), Party::new()];
        let (id, ring) = filled(&ctx, &parties).await;
        commit(&ctx, id, &parties[0], &ring).await.unwrap();
        pass_at(&ctx, ring.window_ends_at()).await;
        assert_eq!(status(&ctx, id).await, PARTIAL);
        let stored = stored_commits(&ctx, id).await;

        commit(&ctx, id, &parties[1], &ring).await.unwrap();
        let closed = parties[1].got(Action::RingClosed).await;
        assert_eq!(closed.len(), 2);
        assert_eq!(closed[1], closed[0], "the same report");
        assert_eq!(parties[1].count(Action::RingOpen).await, 0);
        assert_eq!(status(&ctx, id).await, PARTIAL);
        assert_eq!(stored_commits(&ctx, id).await, stored);
    }

    #[tokio::test]
    async fn a_commit_sent_again_opens_a_ring_whose_last_commit_was_only_stored() {
        let ctx = ctx().await;
        let parties = [Party::new(), Party::new(), Party::new()];
        let (id, ring) = filled(&ctx, &parties).await;
        for party in &parties[..2] {
            commit(&ctx, id, party, &ring).await.unwrap();
        }
        // This instance stopped right after it had stored the last commit.
        let last = RingCommit::sign(&ring, &parties[2].identity);
        sqlx::query("UPDATE ring_members SET commit_sig = ? WHERE identity = ?")
            .bind(&last.signature)
            .bind(parties[2].identity.public_key().to_hex())
            .execute(ctx.pool())
            .await
            .unwrap();
        assert_eq!(status(&ctx, id).await, COMMITTING);

        commit(&ctx, id, &parties[0], &ring).await.unwrap();
        assert_eq!(status(&ctx, id).await, OPEN);
        for party in &parties {
            assert_eq!(party.count(Action::RingOpen).await, 1);
        }
    }

    #[tokio::test]
    async fn a_channel_report_sent_again_is_answered_with_what_was_missed() {
        let ctx = ctx().await;
        let parties = [Party::new(), Party::new(), Party::new()];
        let (id, ring) = opened(&ctx, &parties).await;
        let (opener, receiver, third) = (
            at(&parties, &ring, 0),
            at(&parties, &ring, 1),
            at(&parties, &ring, 2),
        );
        let what = edge(&ring, 1);

        // Not confirmed yet: the next member may not have heard of the channel. It is told again,
        // but not each time the opener repeats itself.
        for _ in 0..5 {
            report(&ctx, id, opener, Action::RingEdgeOpened, what.clone()).await;
        }
        let heard = receiver.got(Action::RingEdgeOpened).await;
        assert_eq!(heard, vec![what.clone(); 2]);
        assert_eq!(opener.count(Action::RingEdgeVerified).await, 0);

        // Confirmed: the opener did not hear of that.
        report(&ctx, id, receiver, Action::RingEdgeVerified, what.clone()).await;
        report(&ctx, id, opener, Action::RingEdgeOpened, what.clone()).await;
        let heard = opener.got(Action::RingEdgeVerified).await;
        assert_eq!(heard, vec![what.clone(); 2]);
        assert_eq!(receiver.count(Action::RingEdgeOpened).await, 2);
        for party in &parties {
            assert_eq!(party.count(Action::RingClosed).await, 0);
        }

        // Over: both get the closing report again, whichever report they repeat.
        pass_at(&ctx, ring.window_ends_at()).await;
        assert_eq!(status(&ctx, id).await, PARTIAL);
        report(&ctx, id, opener, Action::RingEdgeOpened, what.clone()).await;
        report(&ctx, id, receiver, Action::RingEdgeVerified, what.clone()).await;
        for party in [opener, receiver] {
            let closed = party.got(Action::RingClosed).await;
            assert_eq!(closed.len(), 2);
            assert_eq!(closed[1], closed[0], "the same report");
        }
        assert_eq!(third.count(Action::RingClosed).await, 1);

        // A report that this instance does not have comes too late, and so does a confirmation.
        for (who, action, what) in [
            (third, Action::RingEdgeOpened, edge(&ring, 3)),
            (opener, Action::RingEdgeOpened, edge(&ring, 9)),
            (third, Action::RingEdgeVerified, what.clone()),
            (receiver, Action::RingEdgeVerified, edge(&ring, 9)),
        ] {
            let late = who.send(&ctx, Some(id), action, Some(what)).await;
            assert_eq!(refused(late), CantDoReason::NotAllowedByStatus);
        }
        assert_eq!(third.count(Action::RingClosed).await, 1);
    }

    #[test]
    fn one_repeat_of_a_channel_report_goes_on_in_a_minute() {
        let passed = PassedOn::default();
        let (ring, other) = (Uuid::new_v4(), Uuid::new_v4());
        let later = |secs: u64| 1_000 + secs;
        assert!(passed.may_go(ring, "a", later(0)));
        assert!(!passed.may_go(ring, "a", later(0)));
        assert!(!passed.may_go(ring, "a", later(REPORT_AGAIN_SECS - 1)));
        // Each member of each ring has its own minute.
        assert!(passed.may_go(ring, "b", later(1)));
        assert!(passed.may_go(other, "a", later(1)));
        // It counts from the repeat that went on, not from those that were dropped.
        assert!(passed.may_go(ring, "a", later(REPORT_AGAIN_SECS)));
        assert!(!passed.may_go(ring, "a", later(2 * REPORT_AGAIN_SECS - 1)));
        // Nothing older is kept.
        assert!(passed.may_go(ring, "c", later(10 * REPORT_AGAIN_SECS)));
        assert_eq!(passed.0.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_confirmation_sent_again_closes_a_ring_whose_last_one_was_only_stored() {
        enum Recovery {
            Retry,
            LateRetry,
            Housekeeping,
            BondPass,
        }
        for recovery in [
            Recovery::Retry,
            Recovery::LateRetry,
            Recovery::Housekeeping,
            Recovery::BondPass,
        ] {
            let ctx = ctx().await;
            let parties = [Party::bonded(), Party::new()];
            let (id, ring, _) = bonded(&ctx, &parties).await;
            let (a, b) = (at(&parties, &ring, 0), at(&parties, &ring, 1));
            report(&ctx, id, a, Action::RingEdgeOpened, edge(&ring, 1)).await;
            report(&ctx, id, b, Action::RingEdgeOpened, edge(&ring, 2)).await;
            report(&ctx, id, b, Action::RingEdgeVerified, edge(&ring, 1)).await;
            let end = ring.window_ends_at();
            let late = Message::new_order(
                Some(id),
                Some(7),
                None,
                Action::RingEdgeVerified,
                Some(Payload::Ring(edge(&ring, 2))),
            );
            let event = UnwrappedMessage {
                message: late.clone(),
                signature: None,
                sender: a.trade.public_key(),
                identity: a.identity.public_key(),
                created_at: Timestamp::from(end),
            };
            if matches!(recovery, Recovery::LateRetry) {
                // The same message cannot record the missing confirmation at the deadline.
                let result =
                    ring_edge_verified_action_at(&ctx, late.clone(), &event, &|| end).await;
                assert_eq!(refused(result), CantDoReason::NotAllowedByStatus);
            }

            // This instance stops right after storing the last confirmation.
            let opener = b.identity.public_key().to_hex();
            assert!(confirm(ctx.pool(), id, &opener).await.unwrap());
            assert_eq!(status(&ctx, id).await, OPEN);

            match recovery {
                Recovery::Retry => {
                    report(&ctx, id, a, Action::RingEdgeVerified, edge(&ring, 2)).await;
                }
                Recovery::LateRetry => {
                    ring_edge_verified_action_at(&ctx, late, &event, &|| end)
                        .await
                        .unwrap();
                }
                Recovery::Housekeeping => {
                    pass_at(&ctx, end).await;
                }
                Recovery::BondPass => {
                    bonds_pass(&ctx, end).await;
                }
            }
            assert_eq!(status(&ctx, id).await, SUCCESS);
            for party in &parties {
                assert!(closed_of(party).await.is_complete(&ring));
            }
            let states = bond_states(&ctx, id, &parties, &ring).await;
            assert_eq!(states, [liquidity_bond::RELEASED; 2]);
        }
    }

    #[tokio::test]
    async fn a_ring_without_bonds_whose_last_confirmation_was_only_stored_ends_as_a_success() {
        let ctx = ctx().await;
        let parties = [Party::new(), Party::new()];
        let (id, ring) = opened(&ctx, &parties).await;
        for (party, n) in parties.iter().zip(1..) {
            report(&ctx, id, party, Action::RingEdgeOpened, edge(&ring, n)).await;
        }
        // This instance stops right after storing the last confirmation, and nobody sends one
        // again before the window ends.
        for party in &parties {
            let opener = party.identity.public_key().to_hex();
            assert!(confirm(ctx.pool(), id, &opener).await.unwrap());
        }
        let end = ring.window_ends_at();
        pass_at(&ctx, end - 1).await;
        assert_eq!(status(&ctx, id).await, OPEN);
        // It is not `partial`, whoever asks for that.
        let from = [OPEN, COMMITTING];
        assert!(!close(ctx.pool(), id, &from, PARTIAL, end).await.unwrap());
        pass_at(&ctx, end).await;
        assert_eq!(status(&ctx, id).await, SUCCESS);
        assert_eq!(outcomes_of(&ctx, &ring).await, ["opened"; 2]);
        for party in &parties {
            assert!(closed_of(party).await.is_complete(&ring));
        }
    }

    /// The one rules out the other, whichever comes first. Should the rows still hold both, the
    /// member that is owed the bond has to be able to claim it.
    #[tokio::test]
    async fn a_ring_with_a_taken_bond_ends_as_partial_whatever_was_confirmed() {
        let ctx = ctx().await;
        let parties = [Party::bonded(), Party::new()];
        let (id, ring, _) = bonded(&ctx, &parties).await;
        for party in &parties {
            let opener = party.identity.public_key().to_hex();
            assert!(confirm(ctx.pool(), id, &opener).await.unwrap());
        }
        sqlx::query("UPDATE liquidity_bonds SET state = ?, node_done = 1 WHERE order_id = ?")
            .bind(liquidity_bond::SLASHED)
            .bind(id.to_string())
            .execute(ctx.pool())
            .await
            .unwrap();
        pass_at(&ctx, ring.window_ends_at()).await;
        assert_eq!(status(&ctx, id).await, PARTIAL);
    }

    #[tokio::test]
    async fn a_ring_ends_together_with_what_is_published_about_it_and_holds_up_no_other() {
        let ctx = ctx().await;
        for by_age in [false, true] {
            let parties = [[Party::new(), Party::new()], [Party::new(), Party::new()]];
            let mut rings = Vec::new();
            for two in &parties {
                rings.push(opened(&ctx, two).await);
            }
            // The pass comes to the ring that cannot be closed first, whether it goes by age or by
            // order id.
            let stuck = if by_age || rings[0].0 < rings[1].0 {
                0
            } else {
                1
            };
            let end = rings.iter().map(|(_, ring)| ring.window_ends_at()).max();
            let end = end.unwrap();
            // What is said about its first channel can be stored, and about its second it cannot.
            sqlx::query(AssertSqlSafe(format!(
                "CREATE TRIGGER full BEFORE INSERT ON liquidity_outcomes \
                 WHEN NEW.subject = '{}' \
                 AND EXISTS (SELECT 1 FROM liquidity_outcomes o WHERE o.subject = NEW.subject) \
                 BEGIN SELECT RAISE(ABORT, 'full'); END",
                rings[stuck].1.id()
            )))
            .execute(ctx.pool())
            .await
            .unwrap();
            let sent = Sent::default();
            let pass = housekeeping_pass_with(ctx.pool(), ctx.keys(), end, sender(&sent)).await;
            assert!(pass.is_err());
            let (id, ring) = &rings[stuck];
            assert_eq!(status(&ctx, *id).await, OPEN);
            assert!(outcomes_of(&ctx, ring).await.is_empty());
            for party in &parties[stuck] {
                assert_eq!(party.count(Action::RingClosed).await, 0);
            }
            assert_eq!(status(&ctx, rings[1 - stuck].0).await, PARTIAL);

            sqlx::query("DROP TRIGGER full")
                .execute(ctx.pool())
                .await
                .unwrap();
            pass_at(&ctx, end).await;
            for ((id, ring), two) in rings.iter().zip(&parties) {
                assert_eq!(status(&ctx, *id).await, PARTIAL);
                assert_eq!(outcomes_of(&ctx, ring).await, ["missing"; 2]);
                for party in two {
                    assert_eq!(party.count(Action::RingClosed).await, 1);
                }
            }
        }
    }

    #[tokio::test]
    async fn a_closing_report_stays_as_it_was_sent() {
        let ctx = ctx().await;
        let parties = [Party::new(), Party::new()];
        let (id, ring) = opened(&ctx, &parties).await;
        let opener = at(&parties, &ring, 0);
        report(&ctx, id, opener, Action::RingEdgeOpened, edge(&ring, 1)).await;
        pass_at(&ctx, ring.window_ends_at()).await;
        assert_eq!(status(&ctx, id).await, PARTIAL);

        // The confirmation was accepted a moment before the ring closed, and is written after it.
        let who = opener.identity.public_key().to_hex();
        assert!(!confirm(ctx.pool(), id, &who).await.unwrap());
        report(&ctx, id, opener, Action::RingEdgeOpened, edge(&ring, 1)).await;
        let closed = opener.got(Action::RingClosed).await;
        assert_eq!(closed.len(), 2);
        assert_eq!(closed[1], closed[0], "the same report");

        // The other member confirms it for the first time now. That is not a confirmation sent
        // again: it is refused, and the report it got says already that the channel was not.
        let receiver = at(&parties, &ring, 1);
        let late = receiver
            .send(
                &ctx,
                Some(id),
                Action::RingEdgeVerified,
                Some(edge(&ring, 1)),
            )
            .await;
        assert_eq!(refused(late), CantDoReason::NotAllowedByStatus);
        assert_eq!(receiver.count(Action::RingClosed).await, 1);
    }

    #[tokio::test]
    async fn a_channel_counts_only_when_the_member_it_was_opened_to_confirms_that_outpoint() {
        let ctx = ctx().await;
        let parties = [Party::new(), Party::new(), Party::new()];
        let stranger = Party::new();
        let (id, ring) = opened(&ctx, &parties).await;
        let (opener, receiver, third) = (
            at(&parties, &ring, 0),
            at(&parties, &ring, 1),
            at(&parties, &ring, 2),
        );
        let report = edge(&ring, 1);

        // Nothing to confirm before the opener has reported.
        let result = receiver
            .send(
                &ctx,
                Some(id),
                Action::RingEdgeVerified,
                Some(report.clone()),
            )
            .await;
        assert_eq!(refused(result), CantDoReason::InvalidParameters);
        let result = stranger
            .send(&ctx, Some(id), Action::RingEdgeOpened, Some(report.clone()))
            .await;
        assert_eq!(refused(result), CantDoReason::IsNotYourOrder);
        let mut other = ring.clone();
        other.created_at += 1;
        let result = opener
            .send(
                &ctx,
                Some(id),
                Action::RingEdgeOpened,
                Some(edge(&other, 1)),
            )
            .await;
        assert_eq!(refused(result), CantDoReason::InvalidParameters);

        opener
            .send(&ctx, Some(id), Action::RingEdgeOpened, Some(report.clone()))
            .await
            .unwrap();
        assert_eq!(receiver.count(Action::RingEdgeOpened).await, 1);
        assert_eq!(third.count(Action::RingEdgeOpened).await, 0);

        // Another outpoint than the one reported; the opener confirming itself; a member the
        // channel was not opened to.
        let result = receiver
            .send(
                &ctx,
                Some(id),
                Action::RingEdgeVerified,
                Some(edge(&ring, 2)),
            )
            .await;
        assert_eq!(refused(result), CantDoReason::InvalidParameters);
        for other in [opener, third] {
            let result = other
                .send(
                    &ctx,
                    Some(id),
                    Action::RingEdgeVerified,
                    Some(report.clone()),
                )
                .await;
            assert_eq!(refused(result), CantDoReason::InvalidParameters);
        }
        assert_eq!(opener.count(Action::RingEdgeVerified).await, 0);

        receiver
            .send(
                &ctx,
                Some(id),
                Action::RingEdgeVerified,
                Some(report.clone()),
            )
            .await
            .unwrap();
        assert_eq!(opener.count(Action::RingEdgeVerified).await, 1);
        let again = receiver
            .send(&ctx, Some(id), Action::RingEdgeVerified, Some(report))
            .await;
        assert_eq!(refused(again), CantDoReason::NotAllowedByStatus);
        assert_eq!(
            status(&ctx, id).await,
            OPEN,
            "two channels are still missing"
        );
    }

    #[tokio::test]
    async fn a_ring_can_be_withdrawn_or_left_only_while_its_slots_are_open() {
        let ctx = ctx().await;
        let (creator, member, stranger, another) =
            (Party::new(), Party::new(), Party::new(), Party::new());
        let id = offered(&ctx, &creator, 3).await;
        member.take(&ctx, id).await.unwrap();

        let result = stranger.send(&ctx, Some(id), Action::Cancel, None).await;
        assert_eq!(refused(result), CantDoReason::IsNotYourOrder);
        // A member leaves: its slot is free again, the ring stays open, the others hear nothing.
        member
            .send(&ctx, Some(id), Action::Cancel, None)
            .await
            .unwrap();
        assert_eq!(taken(&ctx, id).await, 1);
        assert_eq!(status(&ctx, id).await, PENDING);
        assert_eq!(member.count(Action::Canceled).await, 1);
        assert_eq!(creator.count(Action::Canceled).await, 0);
        another.take(&ctx, id).await.unwrap();
        member.take(&ctx, id).await.unwrap();
        assert_eq!(status(&ctx, id).await, COMMITTING);
        // Once the roster is fixed nobody backs out.
        for party in [&creator, &member, &another] {
            let result = party.send(&ctx, Some(id), Action::Cancel, None).await;
            assert_eq!(refused(result), CantDoReason::NotAllowedByStatus);
        }

        // The creator withdraws a ring that is still filling: every member is told.
        let open = offered(&ctx, &creator, 3).await;
        member.take(&ctx, open).await.unwrap();
        let before = member.count(Action::Canceled).await;
        creator
            .send(&ctx, Some(open), Action::Cancel, None)
            .await
            .unwrap();
        assert_eq!(status(&ctx, open).await, CANCELED);
        assert_eq!(member.count(Action::Canceled).await, before + 1);
        assert_eq!(creator.count(Action::Canceled).await, 1);
        let again = creator.send(&ctx, Some(open), Action::Cancel, None).await;
        assert_eq!(refused(again), CantDoReason::OrderAlreadyCanceled);
        assert_eq!(
            refused(another.take(&ctx, open).await),
            CantDoReason::NotAllowedByStatus
        );
    }

    type Sent = Arc<std::sync::Mutex<Vec<Event>>>;

    fn sender(sent: &Sent) -> impl FnMut(Event) -> std::future::Ready<Result<(), MostroError>> {
        let sent = sent.clone();
        move |event| {
            sent.lock().unwrap().push(event);
            std::future::ready(Ok(()))
        }
    }

    /// One housekeeping pass at `at`: the ring orders it published, as (status, slots taken).
    async fn pass_at(ctx: &AppContext, at: u64) -> Vec<(Uuid, RingOrderStatus, u8)> {
        let sent = Sent::default();
        housekeeping_pass_with(ctx.pool(), ctx.keys(), at, sender(&sent))
            .await
            .unwrap();
        let events = sent.lock().unwrap();
        let published = events
            .iter()
            .map(|event| {
                assert_eq!(event.pubkey, ctx.keys().public_key());
                let order = RingOrder::from_event(event).unwrap();
                (order.id, order.status, order.taken)
            })
            .collect();
        published
    }

    #[tokio::test]
    async fn housekeeping_expires_unfilled_rings_closes_overdue_ones_and_publishes_orders() {
        let ctx = ctx().await;
        let t = now();

        // The order event follows the slots and the status.
        let (creator, member) = (Party::new(), Party::new());
        let filling = offered(&ctx, &creator, 3).await;
        assert_eq!(
            pass_at(&ctx, t).await,
            vec![(filling, RingOrderStatus::Pending, 1)]
        );
        assert!(pass_at(&ctx, t).await.is_empty(), "nothing is behind now");
        member.take(&ctx, filling).await.unwrap();
        assert_eq!(
            pass_at(&ctx, t).await,
            vec![(filling, RingOrderStatus::Pending, 2)]
        );

        // A ring that fills, opens and gets one channel confirmed.
        let parties = [Party::new(), Party::new(), Party::new()];
        let (id, ring) = opened(&ctx, &parties).await;
        assert_eq!(
            pass_at(&ctx, t).await,
            vec![(id, RingOrderStatus::InProgress, 3)]
        );
        let report = edge(&ring, 1);
        at(&parties, &ring, 0)
            .send(&ctx, Some(id), Action::RingEdgeOpened, Some(report.clone()))
            .await
            .unwrap();
        at(&parties, &ring, 1)
            .send(&ctx, Some(id), Action::RingEdgeVerified, Some(report))
            .await
            .unwrap();
        // A second channel is reported and never confirmed.
        at(&parties, &ring, 1)
            .send(&ctx, Some(id), Action::RingEdgeOpened, Some(edge(&ring, 2)))
            .await
            .unwrap();

        // An hour on nothing has changed.
        assert!(pass_at(&ctx, t + 3_600).await.is_empty());
        assert_eq!(status(&ctx, id).await, OPEN);
        assert_eq!(status(&ctx, filling).await, PENDING);

        // Past the offers' expiry: the unfilled ring expires and its two members are told. The
        // full ring is still inside its window. Nothing is published after the expiry.
        let expiry = creator.offer(3).expires_at + 60;
        assert!(pass_at(&ctx, expiry).await.is_empty());
        assert_eq!(status(&ctx, filling).await, EXPIRED);
        assert_eq!(creator.count(Action::Canceled).await, 1);
        assert_eq!(member.count(Action::Canceled).await, 1);
        assert_eq!(status(&ctx, id).await, OPEN);
        assert_eq!(
            refused(Party::new().take(&ctx, filling).await),
            CantDoReason::NotAllowedByStatus
        );

        // Past the window: the ring closes as partial, and every member learns that only the
        // first member's channel was confirmed.
        pass_at(&ctx, ring.window_ends_at() + 60).await;
        assert_eq!(status(&ctx, id).await, PARTIAL);
        for party in &parties {
            let closed = party.got(Action::RingClosed).await;
            assert_eq!(closed.len(), 1);
            let RingPayload::Closed(closed) = &closed[0] else {
                panic!("not a closing report");
            };
            closed.check(&ring).unwrap();
            assert_eq!(closed.verified, vec![0]);
            assert!(!closed.is_complete(&ring));
        }
        // A second pass tells nobody again, and a closed ring takes no more reports.
        pass_at(&ctx, ring.window_ends_at() + 120).await;
        assert_eq!(parties[0].count(Action::RingClosed).await, 1);
        let late = at(&parties, &ring, 2)
            .send(&ctx, Some(id), Action::RingEdgeOpened, Some(edge(&ring, 3)))
            .await;
        assert_eq!(refused(late), CantDoReason::NotAllowedByStatus);
    }

    #[tokio::test]
    async fn the_instances_own_messages_are_refused_and_maintenance_takes_no_new_rings() {
        let ctx = ctx().await;
        let parties = [Party::new(), Party::new()];
        let (id, ring) = filled(&ctx, &parties).await;

        // A member cannot send the roster, the commits or the closing report.
        let roster = parties[0].got(Action::RingRoster).await.remove(0);
        let closed = RingPayload::Closed(RingClosed {
            ring_id: ring.id(),
            verified: vec![0, 1],
            slashed: vec![],
        });
        let open = RingPayload::Open(RingOpen {
            ring_id: ring.id(),
            commits: vec![],
        });
        for (action, payload) in [
            (Action::RingRoster, roster),
            (Action::RingClosed, closed),
            (Action::RingOpen, open),
        ] {
            let result = parties[0].send(&ctx, Some(id), action, Some(payload)).await;
            assert_eq!(refused(result), CantDoReason::InvalidAction);
        }
        assert_eq!(status(&ctx, id).await, COMMITTING);

        // An id that is not a ring stays on the escrow cancel path.
        let fiat = Message::new_order(Some(Uuid::new_v4()), None, None, Action::Cancel, None);
        assert!(!names_a_ring(&ctx, &fiat).await);

        let filling = offered(&ctx, &parties[0], 3).await;
        ctx.maintenance().set(ctx.pool(), true, None).await.unwrap();
        let offer = Some(RingPayload::Offer(parties[0].offer(3)));
        let result = parties[0].send(&ctx, None, Action::RingOffer, offer).await;
        assert_eq!(refused(result), CantDoReason::MaintenanceMode);
        assert_eq!(
            refused(parties[1].take(&ctx, filling).await),
            CantDoReason::MaintenanceMode
        );
        // A ring under way goes on.
        commit(&ctx, id, &parties[0], &ring).await.unwrap();
        commit(&ctx, id, &parties[1], &ring).await.unwrap();
        assert_eq!(status(&ctx, id).await, OPEN);
    }

    // ---- bonds -------------------------------------------------------------------------------

    /// What every member of a bonded test ring locks.
    const BOND: u64 = 50_000;

    /// The outpoint [`edge`] reports for `n`.
    fn outpoint(n: u8) -> String {
        format!("{}:{n}", format!("{n:02x}").repeat(32))
    }

    fn node_of(party: &Party) -> String {
        party.node_key().to_string()
    }

    /// The payment hash of the one bond invoice a party was sent. The simulated node's invoices
    /// are `lnbcrt1` followed by the hash.
    async fn bond_hash(party: &Party) -> String {
        let invoices = party.got(Action::RingBondInvoice).await;
        assert_eq!(invoices.len(), 1, "one bond invoice");
        let RingPayload::Invoice(invoice) = &invoices[0] else {
            panic!("not an invoice");
        };
        invoice.validate().unwrap();
        invoice
            .invoice
            .strip_prefix("lnbcrt1")
            .expect("a simulated invoice")
            .to_string()
    }

    /// One pass over the bonds at `at`, on the simulated node every test shares.
    async fn bonds_pass(ctx: &AppContext, at: u64) {
        bond_pass(ctx.pool(), &*testing::shared(), &|| at)
            .await
            .unwrap();
    }

    /// A full ring with every commit in, waiting for its bonds. Returns the bond hashes in the
    /// order of `parties`.
    async fn bonding(ctx: &AppContext, parties: &[Party]) -> (Uuid, Ring, Vec<String>) {
        let (id, ring) = filled(ctx, parties).await;
        assert_eq!(ring.terms.bond_sat, BOND);
        for party in parties {
            commit(ctx, id, party, &ring).await.unwrap();
        }
        assert_eq!(status(ctx, id).await, BONDING);
        let mut hashes = Vec::new();
        for party in parties {
            hashes.push(bond_hash(party).await);
        }
        (id, ring, hashes)
    }

    /// A ring with bonds, every bond paid and seen: open.
    async fn bonded(ctx: &AppContext, parties: &[Party]) -> (Uuid, Ring, Vec<String>) {
        let (id, ring, hashes) = bonding(ctx, parties).await;
        for hash in &hashes {
            testing::shared().pay(hash);
        }
        bonds_pass(ctx, now()).await;
        assert_eq!(status(ctx, id).await, OPEN);
        (id, ring, hashes)
    }

    /// The states of a ring's bonds, in roster order.
    async fn bond_states(
        ctx: &AppContext,
        id: Uuid,
        parties: &[Party],
        ring: &Ring,
    ) -> Vec<String> {
        let bonds = liquidity_bond::of_order(ctx.pool(), RING, id)
            .await
            .unwrap();
        (0..ring.members.len())
            .map(|position| {
                let who = at(parties, ring, position).identity.public_key().to_hex();
                let bond = bonds
                    .iter()
                    .find(|bond| bond.payer_identity == who)
                    .expect("a bond");
                bond.state.clone()
            })
            .collect()
    }

    /// The closing report a party was sent.
    async fn closed_of(party: &Party) -> RingClosed {
        let closed = party.got(Action::RingClosed).await;
        assert_eq!(closed.len(), 1, "one closing report");
        match &closed[0] {
            RingPayload::Closed(closed) => closed.clone(),
            _ => panic!("not a closing report"),
        }
    }

    /// This instance's account of the channel `opener` owed the next member.
    async fn outcome_of(ctx: &AppContext, ring: &Ring, opener: &Party) -> String {
        sqlx::query_scalar("SELECT result FROM liquidity_outcomes WHERE subject = ? AND node_a = ?")
            .bind(ring.id())
            .bind(node_of(opener))
            .fetch_one(ctx.pool())
            .await
            .unwrap()
    }

    fn claim_with(ring_id: String, invoice: &str) -> Option<RingPayload> {
        Some(RingPayload::Invoice(RingInvoice {
            ring_id,
            invoice: invoice.to_string(),
        }))
    }

    async fn report(ctx: &AppContext, id: Uuid, who: &Party, action: Action, what: RingPayload) {
        who.send(ctx, Some(id), action, Some(what)).await.unwrap();
    }

    #[tokio::test]
    async fn a_ring_with_bonds_opens_only_when_every_bond_is_locked_and_gives_them_all_back() {
        let ctx = ctx().await;
        let node = testing::shared();
        let parties = [Party::bonded(), Party::new(), Party::new()];
        let (id, ring, hashes) = bonding(&ctx, &parties).await;
        for (party, hash) in parties.iter().zip(&hashes) {
            assert_eq!(node.hold(hash), Some(HoldState::Open));
            assert_eq!(party.count(Action::RingOpen).await, 0);
        }

        // Two of three bonds paid: nobody is told to open, and nobody is sent a second invoice.
        node.pay(&hashes[0]);
        node.pay(&hashes[1]);
        bonds_pass(&ctx, now()).await;
        assert_eq!(status(&ctx, id).await, BONDING);
        for party in &parties {
            assert_eq!(party.count(Action::RingBondInvoice).await, 1);
            assert_eq!(party.count(Action::RingOpen).await, 0);
        }
        // A channel report is not taken yet.
        let early = at(&parties, &ring, 0)
            .send(&ctx, Some(id), Action::RingEdgeOpened, Some(edge(&ring, 1)))
            .await;
        assert_eq!(refused(early), CantDoReason::NotAllowedByStatus);

        node.pay(&hashes[2]);
        bonds_pass(&ctx, now()).await;
        assert_eq!(status(&ctx, id).await, OPEN);
        bonds_pass(&ctx, now()).await;
        for party in &parties {
            assert_eq!(party.count(Action::RingOpen).await, 1);
        }
        assert_eq!(
            bond_states(&ctx, id, &parties, &ring).await,
            vec![liquidity_bond::LOCKED; 3]
        );

        // Every member opens and every channel is confirmed: every bond goes back.
        for n in 0..3u8 {
            let (opener, receiver) = (
                at(&parties, &ring, usize::from(n)),
                at(&parties, &ring, usize::from(n) + 1),
            );
            let what = edge(&ring, n + 1);
            report(&ctx, id, opener, Action::RingEdgeOpened, what.clone()).await;
            report(&ctx, id, receiver, Action::RingEdgeVerified, what).await;
        }
        assert_eq!(status(&ctx, id).await, SUCCESS);
        for hash in &hashes {
            assert_eq!(node.hold(hash), Some(HoldState::Canceled));
        }
        assert_eq!(
            bond_states(&ctx, id, &parties, &ring).await,
            vec![liquidity_bond::RELEASED; 3]
        );
        for party in &parties {
            let closed = closed_of(party).await;
            closed.check(&ring).unwrap();
            assert!(closed.is_complete(&ring));
            assert!(closed.slashed.is_empty());
        }
        // Nothing was taken, so nothing can be claimed.
        let (invoice, _) = testing::invoice(payout_sat(BOND) * 1_000, 3_600);
        let claim = at(&parties, &ring, 0)
            .send(
                &ctx,
                Some(id),
                Action::RingBondClaim,
                claim_with(ring.id(), &invoice),
            )
            .await;
        assert_eq!(refused(claim), CantDoReason::NotAllowedByStatus);
        bonds_pass(&ctx, now()).await;
        assert!(!node.sent().iter().any(|(sent, _)| sent == &invoice));
    }

    #[tokio::test]
    async fn a_bond_that_is_not_paid_in_time_cancels_the_ring_and_frees_the_others() {
        let ctx = ctx().await;
        let node = testing::shared();
        let parties = [Party::bonded(), Party::new(), Party::new()];
        let (id, ring, hashes) = bonding(&ctx, &parties).await;
        node.pay(&hashes[0]);
        node.pay(&hashes[1]);
        bonds_pass(&ctx, now() + BOND_PAY_WINDOW_SECS - 30).await;
        assert_eq!(status(&ctx, id).await, BONDING);
        bonds_pass(&ctx, now() + BOND_PAY_WINDOW_SECS + 1).await;
        assert_eq!(status(&ctx, id).await, CANCELED);
        for (party, hash) in parties.iter().zip(&hashes) {
            assert_eq!(node.hold(hash), Some(HoldState::Canceled));
            assert_eq!(party.count(Action::Canceled).await, 1);
            assert_eq!(party.count(Action::RingOpen).await, 0);
        }
        assert_eq!(
            bond_states(&ctx, id, &parties, &ring).await,
            vec![liquidity_bond::RELEASED; 3]
        );
        // The third member pays too late: the invoice is gone.
        bonds_pass(&ctx, now() + BOND_PAY_WINDOW_SECS + 60).await;
        assert_eq!(status(&ctx, id).await, CANCELED);

        // The node letting one locked payment go ends the ring the same way.
        let parties = [Party::bonded(), Party::new()];
        let (id, ring, hashes) = bonding(&ctx, &parties).await;
        node.pay(&hashes[0]);
        node.pay(&hashes[1]);
        node.time_out(&hashes[1]);
        bonds_pass(&ctx, now()).await;
        assert_eq!(status(&ctx, id).await, CANCELED);
        assert_eq!(node.hold(&hashes[0]), Some(HoldState::Canceled));
        assert_eq!(
            bond_states(&ctx, id, &parties, &ring).await,
            vec![liquidity_bond::RELEASED; 2]
        );
    }

    #[tokio::test]
    async fn a_commit_sent_again_gets_the_unpaid_bond_invoice_or_the_cancel_again() {
        let ctx = ctx().await;
        let node = testing::shared();
        let parties = [Party::bonded(), Party::new(), Party::new()];
        let (id, ring, hashes) = bonding(&ctx, &parties).await;
        commit(&ctx, id, &parties[0], &ring).await.unwrap();
        let invoices = parties[0].got(Action::RingBondInvoice).await;
        assert_eq!(invoices.len(), 2);
        assert_eq!(invoices[1], invoices[0], "the same invoice");
        for other in &parties[1..] {
            assert_eq!(other.count(Action::RingBondInvoice).await, 1);
        }
        assert_eq!(
            bond_states(&ctx, id, &parties, &ring).await,
            vec![liquidity_bond::REQUESTED; 3],
            "one bond each"
        );

        // Paid and seen: there is nothing to tell until every bond is.
        node.pay(&hashes[0]);
        bonds_pass(&ctx, now()).await;
        assert_eq!(
            refused(commit(&ctx, id, &parties[0], &ring).await),
            CantDoReason::NotAllowedByStatus
        );
        assert_eq!(parties[0].count(Action::RingBondInvoice).await, 2);
        node.pay(&hashes[1]);
        node.pay(&hashes[2]);
        bonds_pass(&ctx, now()).await;
        commit(&ctx, id, &parties[0], &ring).await.unwrap();
        assert_eq!(parties[0].count(Action::RingOpen).await, 2);

        // A bond that was not paid in time cancels the ring.
        let parties = [Party::bonded(), Party::new()];
        let (id, ring, hashes) = bonding(&ctx, &parties).await;
        node.pay(&hashes[0]);
        bonds_pass(&ctx, now() + BOND_PAY_WINDOW_SECS + 1).await;
        assert_eq!(status(&ctx, id).await, CANCELED);
        commit(&ctx, id, &parties[0], &ring).await.unwrap();
        assert_eq!(parties[0].count(Action::Canceled).await, 2);
        assert_eq!(parties[1].count(Action::Canceled).await, 1);
        assert_eq!(parties[0].count(Action::RingBondInvoice).await, 1);
        assert_eq!(status(&ctx, id).await, CANCELED);
    }

    #[tokio::test]
    async fn a_member_that_is_owed_a_bond_can_hear_of_it_again() {
        let ctx = ctx().await;
        let parties = [Party::bonded(), Party::new()];
        let (id, ring, _) = bonded(&ctx, &parties).await;
        let (a, b) = (at(&parties, &ring, 0), at(&parties, &ring, 1));
        // a's channel is confirmed; b never opened one.
        report(&ctx, id, a, Action::RingEdgeOpened, edge(&ring, 1)).await;
        report(&ctx, id, b, Action::RingEdgeVerified, edge(&ring, 1)).await;
        bonds_pass(&ctx, ring.window_ends_at()).await;
        assert_eq!(status(&ctx, id).await, PARTIAL);
        let told = closed_of(a).await;
        assert!(told.owed_a_bond(&ring, 0));

        // Before it claims the bond, and once it has been paid.
        let told = RingPayload::Closed(told);
        report(&ctx, id, a, Action::RingEdgeOpened, edge(&ring, 1)).await;
        assert_eq!(a.got(Action::RingClosed).await, vec![told.clone(); 2]);
        let (invoice, _) = testing::invoice(payout_sat(BOND) * 1_000, 3_600);
        let claim = claim_with(ring.id(), &invoice).unwrap();
        report(&ctx, id, a, Action::RingBondClaim, claim).await;
        bonds_pass(&ctx, now()).await;
        assert_eq!(
            bond_states(&ctx, id, &parties, &ring).await[1],
            liquidity_bond::PAID
        );
        commit(&ctx, id, a, &ring).await.unwrap();
        assert_eq!(a.got(Action::RingClosed).await, vec![told; 3]);
    }

    /// A party whose rings ask for a bond and leave so long to open the channels.
    fn hurried(window_secs: u64) -> Party {
        Party {
            window_secs,
            ..Party::bonded()
        }
    }

    #[tokio::test]
    async fn a_bond_can_be_paid_for_an_hour_and_never_past_half_of_the_window() {
        let ctx = ctx().await;
        let node = testing::shared();
        for (window, payable) in [
            (3_600, 1_800),
            (3_601, 1_800),
            (7_200, 3_600),
            (48 * 3_600, 3_600),
        ] {
            let parties = [hurried(window), Party::new()];
            let (id, ring, hashes) = bonding(&ctx, &parties).await;
            // The invoices run out with the time to pay. The ring was filled a moment before
            // they were made.
            let since = now() - ring.created_at;
            for hash in &hashes {
                let expiry = u64::from(node.expiry(hash).unwrap());
                assert!(expiry <= payable && expiry + since >= payable, "{window}");
            }

            // One bond is paid, the other is not.
            node.pay(&hashes[0]);
            bonds_pass(&ctx, ring.created_at + payable - 1).await;
            assert_eq!(status(&ctx, id).await, BONDING, "{window}");
            bonds_pass(&ctx, now() + payable).await;
            assert_eq!(status(&ctx, id).await, CANCELED, "{window}");
            for (party, hash) in parties.iter().zip(&hashes) {
                assert_eq!(node.hold(hash), Some(HoldState::Canceled));
                assert_eq!(party.count(Action::Canceled).await, 1);
                assert_eq!(party.count(Action::RingOpen).await, 0);
            }
        }
    }

    #[tokio::test]
    async fn a_node_that_is_slow_with_the_invoices_does_not_stretch_the_time_to_pay() {
        let ctx = ctx().await;
        // So long before the time to pay is over: the second invoice is a second shorter, or is
        // not made any more.
        for (left, asked) in [(100, 2), (1, 1)] {
            let node = testing::MockNode::new();
            node.set_slow(1);
            let parties = [hurried(3_600), Party::new()];
            let (id, ring) = filled(&ctx, &parties).await;
            assert!(advance(ctx.pool(), id, &[COMMITTING], BONDING)
                .await
                .unwrap());
            let at = ring.created_at + 1_800 - left;
            bonding_step(ctx.pool(), &*node, id, &|| at + node.spent())
                .await
                .unwrap();
            let bonds = liquidity_bond::of_order(ctx.pool(), RING, id)
                .await
                .unwrap();
            let mut expiries: Vec<_> = (bonds.iter())
                .map(|bond| u64::from(node.expiry(&bond.payment_hash).unwrap()))
                .collect();
            expiries.sort_by_key(|expiry| std::cmp::Reverse(*expiry));
            assert_eq!(expiries.len(), asked, "{left}");
            for (expiry, before) in expiries.iter().zip(0..) {
                assert!(expiry + before <= left, "{expiries:?} of {left}");
            }
        }
    }

    #[tokio::test]
    async fn bonds_locked_in_time_open_the_ring_a_pass_after_the_time_to_pay() {
        let ctx = ctx().await;
        let parties = [hurried(48 * 3_600), Party::new()];
        let (id, ring, hashes) = bonding(&ctx, &parties).await;
        for hash in &hashes {
            testing::shared().pay(hash);
        }
        bonds_pass(&ctx, ring.created_at + 3_600 + 10).await;
        assert_eq!(status(&ctx, id).await, OPEN);
        for party in &parties {
            assert_eq!(party.count(Action::RingOpen).await, 1);
            assert_eq!(party.count(Action::Canceled).await, 0);
        }
        assert_eq!(
            bond_states(&ctx, id, &parties, &ring).await,
            vec![liquidity_bond::LOCKED; 2]
        );
    }

    /// The time to pay is an hour, or half of the window if that is less.
    #[tokio::test]
    async fn bonds_seen_locked_within_a_minute_and_the_first_half_open_the_ring_or_cancel_it() {
        let ctx = ctx().await;
        let node = testing::shared();
        type From = fn(u64, u64) -> u64;
        let hour: From = |first_bond, _| first_bond + 3_600;
        let half: From = |_, half| half;
        for (window, from, late, opens) in [
            (48 * 3_600, hour, 60, true),
            (48 * 3_600, hour, 61, false),
            (48 * 3_600, hour, 48 * 3_600, false),
            // Half of the window is over within that minute, or before the hour is.
            (7_260, half, -1, true),
            (7_260, half, 0, false),
            (3_600, half, -1, true),
            (3_600, half, 0, false),
        ] {
            let parties = [hurried(window), Party::new()];
            let (id, ring, hashes) = bonding(&ctx, &parties).await;
            for hash in &hashes {
                node.pay(hash);
            }
            let bonds = liquidity_bond::of_order(ctx.pool(), RING, id)
                .await
                .unwrap();
            let first = bonds.iter().map(|bond| bond.created_at as u64).min();
            let from = from(first.unwrap(), ring.created_at + window / 2);

            bonds_pass(&ctx, from.checked_add_signed(late).unwrap()).await;

            let (state, bond, hold) = if opens {
                (OPEN, liquidity_bond::LOCKED, HoldState::Accepted)
            } else {
                (CANCELED, liquidity_bond::RELEASED, HoldState::Canceled)
            };
            assert_eq!(status(&ctx, id).await, state, "{late} of {window}");
            assert_eq!(
                bond_states(&ctx, id, &parties, &ring).await,
                vec![bond; 2],
                "{late} of {window}"
            );
            for (party, hash) in parties.iter().zip(&hashes) {
                assert_eq!(node.hold(hash), Some(hold));
                let told = (
                    party.count(Action::RingOpen).await,
                    party.count(Action::Canceled).await,
                );
                assert_eq!(told, if opens { (1, 0) } else { (0, 1) }, "{late}");
            }
        }
    }

    /// A ring that leaves `window` to open in, with its invoices made on `node` and the first
    /// `paid` of them paid. Returns the end of its time to pay as well.
    async fn paid_on(
        ctx: &AppContext,
        node: &testing::MockNode,
        window: u64,
        paid: usize,
    ) -> (Uuid, u64) {
        let parties = [hurried(window), Party::new()];
        let (id, ring) = filled(ctx, &parties).await;
        // Not by a message each: the last one would make the invoices on the shared node.
        for party in &parties {
            let stored = sqlx::query(
                "UPDATE ring_members SET commit_sig = ? WHERE ring_offer_id = ? AND identity = ?",
            )
            .bind(RingCommit::sign(&ring, &party.identity).signature)
            .bind(id.to_string())
            .bind(party.identity.public_key().to_hex())
            .execute(ctx.pool())
            .await
            .unwrap();
            assert_eq!(stored.rows_affected(), 1);
        }
        assert!(advance(ctx.pool(), id, &[COMMITTING], BONDING)
            .await
            .unwrap());
        bonding_step(ctx.pool(), node, id, &|| ring.created_at)
            .await
            .unwrap();
        let bonds = liquidity_bond::of_order(ctx.pool(), RING, id)
            .await
            .unwrap();
        assert_eq!(bonds.len(), 2);
        for bond in &bonds[..paid] {
            node.pay(&bond.payment_hash);
        }
        (id, ring.created_at + (window / 2).min(3_600))
    }

    async fn states_of(ctx: &AppContext, id: Uuid) -> Vec<String> {
        let bonds = liquidity_bond::of_order(ctx.pool(), RING, id)
            .await
            .unwrap();
        bonds.into_iter().map(|bond| bond.state).collect()
    }

    /// The node takes `slow` seconds for each answer: two on the bonds, then two on the graph.
    #[tokio::test]
    async fn the_time_a_node_takes_to_answer_counts() {
        let ctx = ctx().await;
        for (window, from_pay_by, slow, paid, state) in [
            // The bonds are seen locked 59 seconds after the time to pay, or 61.
            (48 * 3_600, -1, 30, 2, OPEN),
            (48 * 3_600, -1, 31, 2, CANCELED),
            // The graph is read before half of the window is over, or just as it is.
            (3_600, -17, 4, 2, OPEN),
            (3_600, -16, 4, 2, CANCELED),
            // One bond is not paid: that is final only if it was asked for after the time to pay.
            (3_600, -1, 5, 1, BONDING),
            (3_600, 0, 5, 1, CANCELED),
        ] {
            let case = format!("{from_pay_by} by {slow} of {window}");
            let node = testing::MockNode::new();
            let (id, pay_by) = paid_on(&ctx, &node, window, paid).await;
            let at = pay_by.checked_add_signed(from_pay_by).unwrap();
            node.set_slow(slow);
            bonding_step(ctx.pool(), &*node, id, &|| at + node.spent())
                .await
                .unwrap();
            assert_eq!(status(&ctx, id).await, state, "{case}");
            let released = states_of(&ctx, id).await == [liquidity_bond::RELEASED; 2];
            assert_eq!(released, state == CANCELED, "{case}");
        }
    }

    /// Runs `step` beside another writer that gets to the database before each of its turns, and
    /// keeps it for a second of `time`. Returns when the ring opened, if it did.
    async fn beside_a_writer(
        ctx: &AppContext,
        id: Uuid,
        time: &AtomicU64,
        step: impl Future<Output = Result<(), MostroError>>,
    ) -> Option<u64> {
        let mut opened = None;
        let ended = AtomicBool::new(false);
        let step = async {
            step.await.unwrap();
            ended.store(true, Ordering::SeqCst);
        };
        // It ends its last turn: dropped while it waits for the pool's one connection, it could
        // take that along, and the database is gone with it.
        let writer = async {
            while !ended.load(Ordering::SeqCst) {
                let mut held = ctx.pool().acquire().await.unwrap();
                let row = offer_by_id(&mut *held, id).await.unwrap().unwrap();
                let at = time.fetch_add(1, Ordering::SeqCst);
                if row.status == OPEN {
                    opened.get_or_insert(at);
                }
            }
        };
        tokio::join!(step, writer);
        opened
    }

    /// A ring may end between the look at it and the write of a member's report, which is then
    /// neither stored nor passed on.
    #[tokio::test]
    async fn a_report_does_not_come_in_after_the_end_of_its_ring() {
        let ctx = ctx().await;
        let reported = async |id: Uuid| -> i64 {
            sqlx::query("SELECT COUNT(edge_txid) AS n FROM ring_members WHERE ring_offer_id = ?")
                .bind(id.to_string())
                .fetch_one(ctx.pool())
                .await
                .unwrap()
                .get("n")
        };
        let mut before = Vec::new();
        for turns in 0..12 {
            let parties = [Party::new(), Party::new()];
            let (id, ring) = opened(&ctx, &parties).await;
            let what = Some(edge(&ring, turns + 1));
            let report = parties[0].send(&ctx, Some(id), Action::RingEdgeOpened, what);
            // It ends the ring after `turns` turns on the database.
            let end = async {
                for _ in 0..turns {
                    assert_eq!(status(&ctx, id).await, OPEN);
                }
                sqlx::query("UPDATE ring_offers SET status = ? WHERE id = ?")
                    .bind(PARTIAL)
                    .bind(id.to_string())
                    .execute(ctx.pool())
                    .await
                    .unwrap();
                reported(id).await
            };
            let (told, by_the_end) = tokio::join!(report, end);
            assert_eq!(reported(id).await, by_the_end, "after {turns} turns");
            assert_eq!(told.is_ok(), by_the_end == 1, "after {turns} turns");
            before.push(by_the_end);
        }
        assert!(before.contains(&0) && before.contains(&1), "{before:?}");
    }

    /// Another writer may keep the database for seconds, also between the last look at the clock
    /// and the opening.
    #[tokio::test]
    async fn the_time_a_ring_waits_for_the_database_counts() {
        let ctx = ctx().await;
        for bonds in [false, true] {
            let mut late = Vec::new();
            let mut ends = Vec::new();
            for left in 1..=30 {
                let node = testing::MockNode::new();
                let time = AtomicU64::new(0);
                let clock = || time.load(Ordering::SeqCst);
                let (half, opened) = if bonds {
                    let (id, half) = paid_on(&ctx, &node, 3_600, 2).await;
                    time.store(half - left, Ordering::SeqCst);
                    let step = bonding_step(ctx.pool(), &*node, id, &clock);
                    (half, beside_a_writer(&ctx, id, &time, step).await)
                } else {
                    let parties = [Party::new(), Party::new()];
                    let (id, ring) = filled(&ctx, &parties).await;
                    commit(&ctx, id, &parties[0], &ring).await.unwrap();
                    let half = ring.created_at + ring.terms.open_window_secs / 2;
                    time.store(half - left, Ordering::SeqCst);
                    let step = commit_by(&ctx, id, &parties[1], &ring, &clock);
                    (half, beside_a_writer(&ctx, id, &time, step).await)
                };
                late.extend(opened.filter(|at| *at >= half).map(|at| (left, at - half)));
                ends.push(opened.is_some());
            }
            assert!(late.is_empty(), "opened late (left, by): {late:?}");
            // The waits took the rest of the half when little was left, and only then.
            assert!(!ends[0] && ends[29], "{ends:?}");
        }
    }

    #[tokio::test]
    async fn the_time_one_ring_takes_counts_for_the_next_one_in_the_pass() {
        let ctx = ctx().await;
        let node = testing::MockNode::new();
        let (one, pay_by) = paid_on(&ctx, &node, 48 * 3_600, 2).await;
        let (two, _) = paid_on(&ctx, &node, 48 * 3_600, 2).await;
        // Both have the same time to pay, however long it took to make them.
        sqlx::query("UPDATE liquidity_bonds SET created_at = ?")
            .bind((pay_by - 3_600) as i64)
            .execute(ctx.pool())
            .await
            .unwrap();

        // The first one's bonds are seen after 50 seconds, and the second one's after 90.
        node.set_slow(10);
        bond_pass(ctx.pool(), &*node, &|| pay_by + 30 + node.spent())
            .await
            .unwrap();
        let mut both = Vec::new();
        for id in [one, two] {
            both.push((status(&ctx, id).await, states_of(&ctx, id).await));
        }
        both.sort();
        let all = |state: &str| vec![state.to_string(); 2];
        assert_eq!(
            both,
            [
                (CANCELED.to_string(), all(liquidity_bond::RELEASED)),
                (OPEN.to_string(), all(liquidity_bond::LOCKED)),
            ]
        );
    }

    /// The passes before this one failed, because the node could not be asked.
    #[tokio::test]
    async fn a_node_away_past_the_time_to_pay_costs_the_ring_and_no_bond() {
        let ctx = ctx().await;
        let node = testing::MockNode::new();
        let parties = [hurried(3_600), Party::new()];
        let (id, ring) = filled(&ctx, &parties).await;
        assert!(advance(ctx.pool(), id, &[COMMITTING], BONDING)
            .await
            .unwrap());
        let pay_by = ring.created_at + 1_800;
        bonding_step(ctx.pool(), &*node, id, &|| pay_by - 100)
            .await
            .unwrap();
        let bonds = liquidity_bond::of_order(ctx.pool(), RING, id)
            .await
            .unwrap();
        assert_eq!(bonds.len(), 2);
        for bond in &bonds {
            node.pay(&bond.payment_hash);
        }

        node.set_down(true);
        for late in [1, 600] {
            let step = bonding_step(ctx.pool(), &*node, id, &|| pay_by + late).await;
            assert!(step.is_err());
            assert_eq!(status(&ctx, id).await, BONDING);
        }
        node.set_down(false);
        bonding_step(ctx.pool(), &*node, id, &|| pay_by + 610)
            .await
            .unwrap();
        assert_eq!(status(&ctx, id).await, CANCELED);
        assert_eq!(
            bond_states(&ctx, id, &parties, &ring).await,
            vec![liquidity_bond::RELEASED; 2]
        );
        for bond in &bonds {
            assert_eq!(node.hold(&bond.payment_hash), Some(HoldState::Canceled));
        }
    }

    #[tokio::test]
    async fn a_ring_brought_to_its_bonds_after_half_of_its_window_is_canceled_without_an_invoice() {
        let ctx = ctx().await;
        // The last commit came ten seconds before half of the window was over: ten to pay.
        let parties = [hurried(3_600), Party::new()];
        let (id, ring) = filled(&ctx, &parties).await;
        assert!(advance(ctx.pool(), id, &[COMMITTING], BONDING)
            .await
            .unwrap());
        bonds_pass(&ctx, ring.created_at + 1_790).await;
        assert_eq!(status(&ctx, id).await, BONDING);
        for party in &parties {
            let hash = bond_hash(party).await;
            let expiry = testing::shared().expiry(&hash).unwrap();
            assert!((1..=10).contains(&expiry), "{expiry}");
        }

        // It came when half was over: nobody is asked to pay.
        let parties = [hurried(3_600), Party::new()];
        let (id, ring) = filled(&ctx, &parties).await;
        assert!(advance(ctx.pool(), id, &[COMMITTING], BONDING)
            .await
            .unwrap());
        bonds_pass(&ctx, ring.created_at + 1_800).await;
        assert_eq!(status(&ctx, id).await, CANCELED);
        for party in &parties {
            assert_eq!(party.count(Action::RingBondInvoice).await, 0);
            assert_eq!(party.count(Action::Canceled).await, 1);
        }
        let bonds = liquidity_bond::of_order(ctx.pool(), RING, id)
            .await
            .unwrap();
        assert!(bonds.is_empty());
    }

    #[tokio::test]
    async fn when_the_window_ends_a_missing_channel_costs_its_opener_the_bond() {
        let ctx = ctx().await;
        let node = testing::shared();
        let parties = [Party::bonded(), Party::new(), Party::new()];
        let (id, ring, _) = bonded(&ctx, &parties).await;
        let (m0, m1, m2) = (
            at(&parties, &ring, 0),
            at(&parties, &ring, 1),
            at(&parties, &ring, 2),
        );
        let hash = |party: &Party| {
            let who = party.identity.public_key().to_hex();
            let pool = ctx.pool().clone();
            async move {
                let bonds = liquidity_bond::of_order(&pool, RING, id).await.unwrap();
                let bond = bonds.iter().find(|bond| bond.payer_identity == who);
                bond.expect("a bond").payment_hash.clone()
            }
        };
        let (h0, h1, h2) = (hash(m0).await, hash(m1).await, hash(m2).await);

        // m0 opens to m1, who confirms. m1 opens to m2, who stays silent, but the graph shows
        // the channel. m2 never opens.
        report(&ctx, id, m0, Action::RingEdgeOpened, edge(&ring, 1)).await;
        report(&ctx, id, m1, Action::RingEdgeVerified, edge(&ring, 1)).await;
        report(&ctx, id, m1, Action::RingEdgeOpened, edge(&ring, 2)).await;
        node.announce(&node_of(m1), &node_of(m2), 2_000_000, &outpoint(2));

        // Before the window ends nothing is decided, by either pass.
        let end = ring.window_ends_at();
        bonds_pass(&ctx, end - 1).await;
        assert_eq!(status(&ctx, id).await, OPEN);
        assert_eq!(
            bond_states(&ctx, id, &parties, &ring).await,
            vec![liquidity_bond::LOCKED; 3]
        );
        // The pass that has no node leaves a ring with bonds alone, even overdue.
        pass_at(&ctx, end).await;
        assert_eq!(status(&ctx, id).await, OPEN);

        // A node that says it is not synced yet: nothing is decided, the ring stays open.
        let lagging = MockNode::new();
        lagging.set_unsynced(true);
        bond_pass(ctx.pool(), &*lagging, &|| end)
            .await
            .expect("a pass that waits");
        assert_eq!(status(&ctx, id).await, OPEN);
        assert_eq!(
            bond_states(&ctx, id, &parties, &ring).await,
            vec![liquidity_bond::LOCKED; 3]
        );

        // A node that cannot be asked: the bond that needs no graph (its channel was confirmed)
        // goes back; the two that need the graph stay locked and the ring stays open.
        let blind = MockNode::new();
        blind.set_down(true);
        assert!(bond_pass(ctx.pool(), &*blind, &|| end).await.is_err());
        assert_eq!(status(&ctx, id).await, OPEN);
        assert_eq!(
            bond_states(&ctx, id, &parties, &ring).await,
            vec![
                liquidity_bond::RELEASED,
                liquidity_bond::LOCKED,
                liquidity_bond::LOCKED
            ]
        );
        assert_eq!(node.hold(&h2), Some(HoldState::Accepted));
        for party in &parties {
            assert_eq!(party.count(Action::RingClosed).await, 0);
        }

        bonds_pass(&ctx, end).await;
        assert_eq!(status(&ctx, id).await, PARTIAL);
        assert_eq!(
            bond_states(&ctx, id, &parties, &ring).await,
            vec![
                liquidity_bond::RELEASED,
                liquidity_bond::RELEASED,
                liquidity_bond::SLASHED
            ]
        );
        assert_eq!(node.hold(&h0), Some(HoldState::Canceled));
        assert_eq!(node.hold(&h1), Some(HoldState::Canceled));
        assert_eq!(node.hold(&h2), Some(HoldState::Settled));
        for party in &parties {
            let closed = closed_of(party).await;
            closed.check(&ring).unwrap();
            assert_eq!(closed.verified, vec![0]);
            assert_eq!(closed.slashed, vec![2]);
            // m2 should have opened to m0: m0 is owed, nobody else.
            assert!(closed.owed_a_bond(&ring, 0));
            assert!(!closed.owed_a_bond(&ring, 1) && !closed.owed_a_bond(&ring, 2));
        }

        // Only m0 can claim it, for this ring, and it is paid once.
        let (invoice, _) = testing::invoice(payout_sat(BOND) * 1_000, 3_600);
        for other in [m1, m2, &Party::new()] {
            let claim = other
                .send(
                    &ctx,
                    Some(id),
                    Action::RingBondClaim,
                    claim_with(ring.id(), &invoice),
                )
                .await;
            assert_eq!(refused(claim), CantDoReason::IsNotYourOrder);
        }
        let elsewhere = m0
            .send(
                &ctx,
                Some(id),
                Action::RingBondClaim,
                claim_with("ef".repeat(32), &invoice),
            )
            .await;
        assert_eq!(refused(elsewhere), CantDoReason::InvalidParameters);
        m0.send(
            &ctx,
            Some(id),
            Action::RingBondClaim,
            claim_with(ring.id(), &invoice),
        )
        .await
        .unwrap();
        bonds_pass(&ctx, now()).await;
        bonds_pass(&ctx, now()).await;
        assert_eq!(
            bond_states(&ctx, id, &parties, &ring).await[2],
            liquidity_bond::PAID
        );
        let payments: Vec<_> = node
            .sent()
            .into_iter()
            .filter(|(sent, _)| sent == &invoice)
            .collect();
        assert_eq!(payments, vec![(invoice, routing_reserve_sat(BOND) * 1_000)]);
        let (again, _) = testing::invoice(payout_sat(BOND) * 1_000, 3_600);
        let twice = m0
            .send(
                &ctx,
                Some(id),
                Action::RingBondClaim,
                claim_with(ring.id(), &again),
            )
            .await;
        assert_eq!(refused(twice), CantDoReason::NotAllowedByStatus);
    }

    #[tokio::test]
    async fn only_a_new_channel_of_its_own_saves_a_members_bond() {
        let ctx = ctx().await;
        let node = testing::shared();

        // A ring of two: one channel between the two nodes is one member's opening, not both's.
        let parties = [Party::bonded(), Party::new()];
        let (id, ring, _) = bonded(&ctx, &parties).await;
        let (a, b) = (at(&parties, &ring, 0), at(&parties, &ring, 1));
        report(&ctx, id, a, Action::RingEdgeOpened, edge(&ring, 1)).await;
        node.announce(&node_of(a), &node_of(b), 2_000_000, &outpoint(1));
        // b cannot pass a's channel off as its own.
        let copied = b
            .send(&ctx, Some(id), Action::RingEdgeOpened, Some(edge(&ring, 1)))
            .await;
        assert_eq!(refused(copied), CantDoReason::InvalidParameters);
        bonds_pass(&ctx, ring.window_ends_at()).await;
        assert_eq!(status(&ctx, id).await, PARTIAL);
        assert_eq!(
            bond_states(&ctx, id, &parties, &ring).await,
            vec![liquidity_bond::RELEASED, liquidity_bond::SLASHED]
        );
        let closed = closed_of(a).await;
        assert!(closed.verified.is_empty());
        assert_eq!(closed.slashed, vec![1]);
        assert!(closed.owed_a_bond(&ring, 0));

        // A ring of three where nobody opens a channel that counts.
        let parties = [Party::bonded(), Party::new(), Party::new()];
        let (id, ring, hashes) = bonding(&ctx, &parties).await;
        let (m0, m1, m2) = (
            at(&parties, &ring, 0),
            at(&parties, &ring, 1),
            at(&parties, &ring, 2),
        );
        // m1 and m2 already have a channel of the ring's capacity when the bonds lock.
        node.announce(&node_of(m1), &node_of(m2), 2_000_000, "0ld:0");
        for hash in &hashes {
            node.pay(hash);
        }
        bonds_pass(&ctx, now()).await;
        assert_eq!(status(&ctx, id).await, OPEN);
        // m0 opens a channel to m1 of the wrong size.
        node.announce(&node_of(m0), &node_of(m1), 1_999_999, "5ma11:0");
        // m2 reports one channel; the graph shows another.
        report(&ctx, id, m2, Action::RingEdgeOpened, edge(&ring, 3)).await;
        node.announce(&node_of(m2), &node_of(m0), 2_000_000, "0ther:1");
        bonds_pass(&ctx, ring.window_ends_at()).await;
        assert_eq!(status(&ctx, id).await, PARTIAL);
        assert_eq!(
            bond_states(&ctx, id, &parties, &ring).await,
            vec![liquidity_bond::SLASHED; 3]
        );
        let closed = closed_of(m0).await;
        closed.check(&ring).unwrap();
        assert!(closed.verified.is_empty());
        assert_eq!(closed.slashed, vec![0, 1, 2]);
        // Each bond is owed to the member its payer should have opened to.
        let bonds = liquidity_bond::of_order(ctx.pool(), RING, id)
            .await
            .unwrap();
        for (payer, owed) in [(m0, m1), (m1, m2), (m2, m0)] {
            let bond = bonds
                .iter()
                .find(|bond| bond.payer_identity == payer.identity.public_key().to_hex())
                .unwrap();
            assert_eq!(
                bond.recipient_identity,
                Some(owed.identity.public_key().to_hex())
            );
        }
    }

    #[tokio::test]
    async fn a_missing_channel_stays_missing_when_the_bonds_payment_had_gone_back() {
        let ctx = ctx().await;
        let node = testing::shared();
        let parties = [Party::bonded(), Party::new()];
        let (id, ring, _) = bonded(&ctx, &parties).await;
        let (a, b) = (at(&parties, &ring, 0), at(&parties, &ring, 1));
        // a opens, which the graph shows. b does not, and there is nothing left to take from it.
        report(&ctx, id, a, Action::RingEdgeOpened, edge(&ring, 1)).await;
        node.announce(&node_of(a), &node_of(b), 2_000_000, &outpoint(1));
        node.time_out(&bond_hash(b).await);
        bonds_pass(&ctx, ring.window_ends_at()).await;
        assert_eq!(status(&ctx, id).await, PARTIAL);
        assert_eq!(
            bond_states(&ctx, id, &parties, &ring).await,
            vec![liquidity_bond::RELEASED; 2]
        );
        assert!(closed_of(a).await.slashed.is_empty());
        assert_eq!(outcome_of(&ctx, &ring, a).await, "opened");
        assert_eq!(outcome_of(&ctx, &ring, b).await, "missing");
    }

    #[tokio::test]
    async fn a_ring_closes_once_the_node_has_settled_every_bond_it_takes() {
        // The node settles it later, or the payment has gone back by then.
        for settled in [true, false] {
            let ctx = ctx().await;
            let parties = [Party::bonded(), Party::new()];
            let (id, ring, _) = bonded(&ctx, &parties).await;
            let (a, b) = (at(&parties, &ring, 0), at(&parties, &ring, 1));
            report(&ctx, id, a, Action::RingEdgeOpened, edge(&ring, 1)).await;
            report(&ctx, id, b, Action::RingEdgeVerified, edge(&ring, 1)).await;

            // The verdict falls, and the node does not answer the settle: whether b's bond is
            // taken is not known yet, so nobody is told anything.
            let end = ring.window_ends_at();
            let unsure = MockNode::new();
            unsure.set_settle_unanswered(true);
            bond_pass(ctx.pool(), &*unsure, &|| end).await.unwrap();
            pass_at(&ctx, end).await;
            assert_eq!(status(&ctx, id).await, OPEN);
            assert_eq!(a.count(Action::RingClosed).await, 0);

            if !settled {
                testing::shared().time_out(&bond_hash(b).await);
            }
            bonds_pass(&ctx, end).await;
            // No node call is owed any more, so only the pass without a node can end the ring.
            assert!(!bond_work(ctx.pool()).await.unwrap());
            pass_at(&ctx, end).await;
            assert_eq!(status(&ctx, id).await, PARTIAL);
            let closed = closed_of(a).await;
            assert_eq!(closed.slashed, if settled { vec![1] } else { vec![] });
            assert_eq!(closed.owed_a_bond(&ring, 0), settled);
            assert_eq!(outcome_of(&ctx, &ring, b).await, "missing");
        }
    }

    #[tokio::test]
    async fn a_member_has_seven_days_from_the_close_of_the_ring_to_claim_a_bond() {
        let ctx = ctx().await;
        let parties = [Party::bonded(), Party::new()];
        let (id, ring, _) = bonded(&ctx, &parties).await;
        let (a, b) = (at(&parties, &ring, 0), at(&parties, &ring, 1));
        let end = ring.window_ends_at();

        // Nobody opened a channel. The node settles a's bond at once, and does not answer for b's.
        let bonds = liquidity_bond::of_order(ctx.pool(), RING, id)
            .await
            .unwrap();
        let first = bonds
            .iter()
            .find(|bond| bond.payer_identity == a.identity.public_key().to_hex())
            .unwrap();
        let settled = liquidity_bond::slash(
            ctx.pool(),
            &*testing::shared(),
            first.id,
            &b.identity.public_key().to_hex(),
            &b.trade.public_key().to_hex(),
            end,
        )
        .await
        .unwrap();
        assert!(settled);
        let unsure = MockNode::new();
        unsure.set_settle_unanswered(true);
        bond_pass(ctx.pool(), &*unsure, &|| end).await.unwrap();
        assert_eq!(status(&ctx, id).await, OPEN);

        // The ring stays open for longer than a claim may take: b could not claim until now.
        let late = end + BOND_CLAIM_WINDOW_SECS + 1;
        bond_pass(ctx.pool(), &*unsure, &|| late).await.unwrap();
        assert_eq!(status(&ctx, id).await, OPEN);
        let taken = vec![liquidity_bond::SLASHED; 2];
        assert_eq!(bond_states(&ctx, id, &parties, &ring).await, taken);

        // The node answers, the ring closes, and the seven days start.
        bonds_pass(&ctx, late).await;
        pass_at(&ctx, late).await;
        assert_eq!(status(&ctx, id).await, PARTIAL);
        bonds_pass(&ctx, late + BOND_CLAIM_WINDOW_SECS - 1).await;
        assert_eq!(bond_states(&ctx, id, &parties, &ring).await, taken);
        let (invoice, _) = testing::invoice(payout_sat(BOND) * 1_000, 3_600);
        report(
            &ctx,
            id,
            b,
            Action::RingBondClaim,
            claim_with(ring.id(), &invoice).unwrap(),
        )
        .await;
        liquidity_bond::forfeit_unclaimed(ctx.pool(), late + BOND_CLAIM_WINDOW_SECS)
            .await
            .unwrap();
        assert_eq!(
            bond_states(&ctx, id, &parties, &ring).await,
            vec![liquidity_bond::CLAIMED, liquidity_bond::FORFEITED]
        );
    }

    #[tokio::test]
    async fn closing_a_ring_again_does_not_move_the_deadline_for_claims() {
        let ctx = ctx().await;
        let parties = [Party::bonded(), Party::new()];
        let (id, ring, _) = bonded(&ctx, &parties).await;
        // Nobody opened a channel: both bonds are taken, and the ring closes.
        let end = ring.window_ends_at();
        bonds_pass(&ctx, end).await;
        assert_eq!(status(&ctx, id).await, PARTIAL);

        let deadline = end + BOND_CLAIM_WINDOW_SECS;
        let from = [OPEN, COMMITTING];
        for to in [PARTIAL, SUCCESS] {
            assert!(!close(ctx.pool(), id, &from, to, deadline - 1)
                .await
                .unwrap());
        }
        assert_eq!(status(&ctx, id).await, PARTIAL);
        liquidity_bond::forfeit_unclaimed(ctx.pool(), deadline)
            .await
            .unwrap();
        assert_eq!(
            bond_states(&ctx, id, &parties, &ring).await,
            vec![liquidity_bond::FORFEITED; 2]
        );
    }

    #[tokio::test]
    async fn a_confirmation_that_comes_after_the_verdict_changes_nothing() {
        let ctx = ctx().await;
        let parties = [Party::bonded(), Party::new()];
        let (id, ring, _) = bonded(&ctx, &parties).await;
        let (a, b) = (at(&parties, &ring, 0), at(&parties, &ring, 1));
        report(&ctx, id, a, Action::RingEdgeOpened, edge(&ring, 1)).await;
        report(&ctx, id, b, Action::RingEdgeVerified, edge(&ring, 1)).await;
        report(&ctx, id, b, Action::RingEdgeOpened, edge(&ring, 2)).await;

        // The verdict takes b's bond, and the node does not settle it yet. Only then the
        // instance gets to a's confirmation, which had come in time.
        let end = ring.window_ends_at();
        let unsure = MockNode::new();
        unsure.set_settle_unanswered(true);
        bond_pass(ctx.pool(), &*unsure, &|| end).await.unwrap();
        let confirmation = Some(edge(&ring, 2));
        let late = a
            .send(&ctx, Some(id), Action::RingEdgeVerified, confirmation)
            .await;
        assert_eq!(status(&ctx, id).await, OPEN);
        assert_eq!(refused(late), CantDoReason::NotAllowedByStatus);
        assert!(!close(ctx.pool(), id, &[OPEN], SUCCESS, end).await.unwrap());

        // The ring closes once the node has settled, and a can claim the bond.
        bonds_pass(&ctx, end).await;
        pass_at(&ctx, end).await;
        assert_eq!(status(&ctx, id).await, PARTIAL);
        assert_eq!(
            bond_states(&ctx, id, &parties, &ring).await,
            vec![liquidity_bond::RELEASED, liquidity_bond::SLASHED]
        );
        assert_eq!(closed_of(a).await.slashed, vec![1]);
        assert_eq!(outcome_of(&ctx, &ring, b).await, "missing");
        let (invoice, _) = testing::invoice(payout_sat(BOND) * 1_000, 3_600);
        let claim = claim_with(ring.id(), &invoice).unwrap();
        report(&ctx, id, a, Action::RingBondClaim, claim).await;
    }

    #[tokio::test]
    async fn a_verdict_that_comes_after_the_confirmation_or_the_close_takes_no_bond() {
        let ctx = ctx().await;
        let parties = [Party::bonded(), Party::new()];
        let (id, ring, _) = bonded(&ctx, &parties).await;
        let (a, b) = (at(&parties, &ring, 0), at(&parties, &ring, 1));
        let take = |from: &Party, to: &Party| {
            let payer = from.identity.public_key().to_hex();
            let recipient = to.identity.public_key().to_hex();
            let trade = to.trade.public_key().to_hex();
            let pool = ctx.pool().clone();
            async move {
                let bonds = liquidity_bond::of_order(&pool, RING, id).await.unwrap();
                let bond = bonds.iter().find(|bond| bond.payer_identity == payer);
                let bond = bond.expect("a bond").id;
                liquidity_bond::slash(&pool, &*testing::shared(), bond, &recipient, &trade, now())
                    .await
                    .unwrap()
            }
        };
        // The verdict was reached before b confirmed a's channel, and is carried out after it.
        report(&ctx, id, a, Action::RingEdgeOpened, edge(&ring, 1)).await;
        report(&ctx, id, b, Action::RingEdgeVerified, edge(&ring, 1)).await;
        assert!(!take(a, b).await);
        // The same for a ring that is over by then.
        assert!(advance(ctx.pool(), id, &[OPEN], SUCCESS).await.unwrap());
        assert!(!take(b, a).await);
        assert_eq!(
            bond_states(&ctx, id, &parties, &ring).await,
            vec![liquidity_bond::LOCKED; 2]
        );
    }

    #[tokio::test]
    async fn a_ring_that_cannot_be_judged_does_not_hold_up_another() {
        let ctx = ctx().await;
        let stuck = [Party::bonded(), Party::new()];
        let (stuck_id, stuck_ring, _) = bonded(&ctx, &stuck).await;
        let parties = [Party::bonded(), Party::new()];
        let (id, ring, _) = bonded(&ctx, &parties).await;
        let end = ring.window_ends_at().max(stuck_ring.window_ends_at());

        // Nobody opened a channel. The node cannot say so for the first ring, and does not
        // answer the settles of the second.
        let blind_to = node_of(at(&stuck, &stuck_ring, 0));
        let unsure = MockNode::new();
        unsure.set_settle_unanswered(true);
        unsure.set_graph_fails_for(&blind_to);
        assert!(bond_pass(ctx.pool(), &*unsure, &|| end).await.is_err());
        let taken = vec![liquidity_bond::SLASHED; 2];
        assert_eq!(bond_states(&ctx, id, &parties, &ring).await, taken);

        // The node answers them, while it still cannot judge the first ring.
        testing::shared().set_graph_fails_for(&blind_to);
        assert!(bond_pass(ctx.pool(), &*testing::shared(), &|| end)
            .await
            .is_err());
        pass_at(&ctx, end).await;
        assert_eq!(status(&ctx, id).await, PARTIAL);
        assert_eq!(status(&ctx, stuck_id).await, OPEN);
    }

    #[tokio::test]
    async fn a_bond_above_the_instances_limit_and_the_instances_own_bond_messages_are_refused() {
        let ctx = ctx().await;
        // The instance's limit is a million satoshi; the terms themselves allow this bond.
        let mut greedy = Party::bonded();
        greedy.bond_sat = 1_500_000;
        let offer = greedy.offer(3);
        offer.validate().unwrap();
        let result = greedy
            .send(
                &ctx,
                None,
                Action::RingOffer,
                Some(RingPayload::Offer(offer)),
            )
            .await;
        assert_eq!(refused(result), CantDoReason::OutOfRangeSatsAmount);

        // A member cannot send a bond invoice, and a ring without bonds owes nobody one.
        let parties = [Party::new(), Party::new()];
        let (id, ring) = opened(&ctx, &parties).await;
        let (invoice, _) = testing::invoice(payout_sat(BOND) * 1_000, 3_600);
        let forged = parties[0]
            .send(
                &ctx,
                Some(id),
                Action::RingBondInvoice,
                claim_with(ring.id(), &invoice),
            )
            .await;
        assert_eq!(refused(forged), CantDoReason::InvalidAction);
        pass_at(&ctx, ring.window_ends_at()).await;
        assert_eq!(status(&ctx, id).await, PARTIAL);
        let claim = parties[0]
            .send(
                &ctx,
                Some(id),
                Action::RingBondClaim,
                claim_with(ring.id(), &invoice),
            )
            .await;
        assert_eq!(refused(claim), CantDoReason::IsNotYourOrder);
        assert!(closed_of(&parties[0]).await.slashed.is_empty());
    }

    /// The ids of the ring offers `creator` made, oldest first.
    async fn rings_of(ctx: &AppContext, creator: &Party) -> Vec<String> {
        sqlx::query("SELECT id FROM ring_offers WHERE creator_identity = ? ORDER BY created_at")
            .bind(creator.identity.public_key().to_hex())
            .fetch_all(ctx.pool())
            .await
            .unwrap()
            .iter()
            .map(|row| row.get("id"))
            .collect()
    }

    /// The ring orders this party was echoed under `action`, with their request ids.
    async fn echoes(party: &Party, action: Action) -> Vec<(Option<Uuid>, Option<u64>)> {
        party
            .inbox()
            .await
            .into_iter()
            .filter(|kind| kind.action == action)
            .map(|kind| (kind.id, kind.request_id))
            .collect()
    }

    /// An offer that reached a relay while the instance was down is never read, and a creator
    /// that heard no answer sends it again (bipnip #108). The same offer from the same identity
    /// and trade key, under the same request id, gets back the ring its first copy made while
    /// that ring stands; never a second ring. Anything else is a new offer.
    #[tokio::test]
    async fn a_ring_offer_sent_again_gets_its_first_order_back() {
        let ctx = ctx().await;
        let creator = Party::new();
        let offer = RingPayload::Offer(creator.offer(3));
        creator
            .send_with(
                &ctx,
                None,
                Some(u64::MAX),
                Action::RingOffer,
                Some(offer.clone()),
            )
            .await
            .unwrap();
        let first = rings_of(&ctx, &creator).await;
        assert_eq!(first.len(), 1);
        let id = Uuid::parse_str(&first[0]).unwrap();
        creator
            .send_with(
                &ctx,
                None,
                Some(u64::MAX),
                Action::RingOffer,
                Some(offer.clone()),
            )
            .await
            .unwrap();
        assert_eq!(rings_of(&ctx, &creator).await, first, "no second ring");
        assert_eq!(taken(&ctx, id).await, 1);
        assert_eq!(
            echoes(&creator, Action::RingOffer).await,
            vec![(Some(id), Some(u64::MAX)); 2]
        );
        // The offer sent again under the first copy's request id still gets it once slots are
        // taken, and once the roster is fixed.
        let (member, last) = (Party::new(), Party::new());
        member.take(&ctx, id).await.unwrap();
        last.take(&ctx, id).await.unwrap();
        assert_eq!(status(&ctx, id).await, COMMITTING);
        creator
            .send_with(
                &ctx,
                None,
                Some(u64::MAX),
                Action::RingOffer,
                Some(offer.clone()),
            )
            .await
            .unwrap();
        assert_eq!(rings_of(&ctx, &creator).await, first);
        assert_eq!(echoes(&creator, Action::RingOffer).await.len(), 3);
        // With the roster again, as a take sent again gets it: the creator has not signed.
        let rosters = creator.got(Action::RingRoster).await;
        assert_eq!(rosters.len(), 2, "the roster again");
        assert_eq!(rosters[1], rosters[0], "the same roster");
        // Once the creator signed, the offer sent again gets its order back only.
        let RingPayload::Roster(roster) = &rosters[0] else {
            panic!("not a roster");
        };
        let (ring, _) = roster.check(now()).unwrap();
        commit(&ctx, id, &creator, &ring).await.unwrap();
        creator
            .send_with(
                &ctx,
                None,
                Some(u64::MAX),
                Action::RingOffer,
                Some(offer.clone()),
            )
            .await
            .unwrap();
        assert_eq!(echoes(&creator, Action::RingOffer).await.len(), 4);
        assert_eq!(
            creator.got(Action::RingRoster).await.len(),
            2,
            "no third roster"
        );

        // Under another request id, it is a new offer.
        creator
            .send_with(&ctx, None, Some(8), Action::RingOffer, Some(offer.clone()))
            .await
            .unwrap();
        assert_eq!(rings_of(&ctx, &creator).await.len(), 2);
        // So is the same request id from another trade key, or with another offer.
        let other_trade = Party {
            trade: Keys::generate(),
            identity: creator.identity.clone(),
            ..Party::new()
        };
        other_trade
            .send_with(
                &ctx,
                None,
                Some(u64::MAX),
                Action::RingOffer,
                Some(offer.clone()),
            )
            .await
            .unwrap();
        assert_eq!(rings_of(&ctx, &creator).await.len(), 3);
        creator
            .send_with(
                &ctx,
                None,
                Some(u64::MAX),
                Action::RingOffer,
                Some(RingPayload::Offer(creator.offer(2))),
            )
            .await
            .unwrap();
        assert_eq!(rings_of(&ctx, &creator).await.len(), 4);
    }

    /// A ring offer sent again once its first ring is over is refused, which ends the creator's
    /// run: the ring was canceled, or expired without filling.
    #[tokio::test]
    async fn a_ring_offer_sent_again_after_its_ring_ended_is_refused() {
        let ctx = ctx().await;
        let creator = Party::new();
        let offer = RingPayload::Offer(creator.offer(2));
        creator
            .send(&ctx, None, Action::RingOffer, Some(offer.clone()))
            .await
            .unwrap();
        let id = creator.inbox().await.pop().unwrap().id.unwrap();
        creator
            .send(&ctx, Some(id), Action::Cancel, None)
            .await
            .unwrap();
        assert_eq!(status(&ctx, id).await, CANCELED);
        assert_eq!(
            refused(
                creator
                    .send(&ctx, None, Action::RingOffer, Some(offer))
                    .await
            ),
            CantDoReason::NotAllowedByStatus
        );
        assert_eq!(rings_of(&ctx, &creator).await.len(), 1);

        // Never filled, and past its expiry: the instance expires it at its next pass.
        let creator = Party::new();
        let offer = RingPayload::Offer(creator.offer(2));
        creator
            .send(&ctx, None, Action::RingOffer, Some(offer.clone()))
            .await
            .unwrap();
        let id = creator.inbox().await.pop().unwrap().id.unwrap();
        sqlx::query("UPDATE ring_offers SET expires_at = ? WHERE id = ?")
            .bind(now() as i64 - 1)
            .bind(id.to_string())
            .execute(ctx.pool())
            .await
            .unwrap();
        assert_eq!(
            refused(
                creator
                    .send(&ctx, None, Action::RingOffer, Some(offer))
                    .await
            ),
            CantDoReason::NotAllowedByStatus
        );
        assert_eq!(rings_of(&ctx, &creator).await.len(), 1);
    }

    /// A take that reached a relay while the instance was down is never read either, and a
    /// member that heard no answer sends it again (bipnip #108). The same take from a member
    /// already seated, with the same trade key and seat, gets its answer again: no slot is taken
    /// twice, and the member is not refused, which would end its run while it holds a seat.
    #[tokio::test]
    async fn a_slot_take_sent_again_gets_its_answer_again() {
        let ctx = ctx().await;
        let (creator, member, last) = (Party::new(), Party::new(), Party::new());
        let id = offered(&ctx, &creator, 3).await;
        let seat = Some(RingPayload::Take(member.seat()));
        member
            .send(&ctx, Some(id), Action::TakeRingSlot, seat.clone())
            .await
            .unwrap();
        member
            .send_with(&ctx, Some(id), Some(9), Action::TakeRingSlot, seat.clone())
            .await
            .unwrap();
        assert_eq!(taken(&ctx, id).await, 2, "one slot");
        assert_eq!(
            echoes(&member, Action::TakeRingSlot).await,
            vec![(Some(id), Some(7)), (Some(id), Some(9))]
        );
        // The same member under another trade key is another run: refused as before.
        let other_run = Party {
            trade: Keys::generate(),
            identity: member.identity.clone(),
            node: member.node,
            ..Party::new()
        };
        assert_eq!(
            refused(other_run.take(&ctx, id).await),
            CantDoReason::InvalidParameters
        );
        // Once the ring filled, the take sent again still gets its answer, and the roster again:
        // the first went out from memory, lost if the instance stopped before it was sent.
        last.take(&ctx, id).await.unwrap();
        assert_eq!(status(&ctx, id).await, COMMITTING);
        member
            .send(&ctx, Some(id), Action::TakeRingSlot, seat.clone())
            .await
            .unwrap();
        assert_eq!(echoes(&member, Action::TakeRingSlot).await.len(), 3);
        let rosters = member.got(Action::RingRoster).await;
        assert_eq!(rosters.len(), 2, "the roster again");
        assert_eq!(rosters[1], rosters[0], "the same roster");
        assert_eq!(taken(&ctx, id).await, 3);
        assert_eq!(status(&ctx, id).await, COMMITTING);
        // A member that signed has the roster: its take sent again gets the answer only.
        let RingPayload::Roster(roster) = &rosters[0] else {
            panic!("not a roster");
        };
        let (ring, _) = roster.check(now()).unwrap();
        commit(&ctx, id, &member, &ring).await.unwrap();
        member
            .send(&ctx, Some(id), Action::TakeRingSlot, seat.clone())
            .await
            .unwrap();
        assert_eq!(echoes(&member, Action::TakeRingSlot).await.len(), 4);
        assert_eq!(
            member.got(Action::RingRoster).await.len(),
            2,
            "no third roster"
        );
        assert_eq!(status(&ctx, id).await, COMMITTING);

        // A take sent again once the ring is over is refused, which ends the member's run.
        let (creator, member) = (Party::new(), Party::new());
        let id = offered(&ctx, &creator, 3).await;
        let seat = Some(RingPayload::Take(member.seat()));
        member
            .send(&ctx, Some(id), Action::TakeRingSlot, seat.clone())
            .await
            .unwrap();
        creator
            .send(&ctx, Some(id), Action::Cancel, None)
            .await
            .unwrap();
        assert_eq!(
            refused(
                member
                    .send(&ctx, Some(id), Action::TakeRingSlot, seat)
                    .await
            ),
            CantDoReason::NotAllowedByStatus
        );
    }
}
