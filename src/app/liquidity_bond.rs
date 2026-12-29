//! bipnip: bonds on liquidity orders (bipnip repo, `docs/nips/liquidity-rings.md`).
//!
//! This is the only place where the liquidity side of an instance holds anyone's money. A bond
//! is a hold invoice on this instance's own node. A member pays it before anything is opened;
//! the payment stays locked, and one of two things ends it:
//!
//! - the member did what it signed up for: the invoice is cancelled and the payment goes back
//!   (`released`);
//! - it did not: the invoice is settled (`slashed`) and the amount, less a routing reserve, is
//!   paid on to the member that was let down, against an invoice that member sends (`claimed`,
//!   then `paid`). A bond nobody claims within seven days stays with the instance (`forfeited`).
//!   The seven days start once that member can claim it: the node has settled the bond, and a
//!   ring has closed.
//!
//! ```text
//! requested -> locked -> released
//!     |           \----> slashed -> claimed -> paid
//!     \-> released          |  ^------/ (the payout failed; a new invoice may be sent)
//!                           \-> forfeited
//! ```
//!
//! Rules this module keeps, whatever its callers do:
//!
//! - Every change of state is a compare-and-swap on the row, and the row changes **before** the
//!   node is told. A crash in between leaves `node_done = 0`, and the housekeeping pass repeats
//!   the node call, which is safe to repeat. The node is never asked to settle a bond the
//!   database does not already show as taken.
//! - A bond is settled only from `locked`, and only once.
//! - A payout goes to the one identity recorded when the bond was taken, for exactly
//!   [`mostro_core::bond::payout_sat`], with the routing fee capped at the reserve. It is sent
//!   only when the node has no record of a payment for that invoice, and a new invoice is
//!   accepted only after the node reported the last payment as failed. So one bond is never
//!   paid out twice.
//! - When the node is unreachable nothing is decided: no bond is taken or let go on a guess.
//!
//! Who is let down, and on what evidence, is not decided here: see `app::ring`. Mostro's own
//! bond code and tables (`app::bond`) are separate and untouched.

use crate::lightning::invoice::{decode_invoice, validate_payout_invoice};
use bipnip_ln::{BackendError, HoldInvoiceRequest, HoldState, LightningBackend, PaymentState};
use bitcoin::hashes::{sha256, Hash};
use mostro_core::bond::{payout_sat, routing_reserve_sat, BOND_CLAIM_WINDOW_SECS};
use mostro_core::node_binding::{
    latest_for_node, Action as BindingAction, Network, SignedStatement, Statement,
    KIND_NODE_BINDING, MAX_FUTURE_SKEW_SECS,
};
use mostro_core::prelude::*;
use nostr_sdk::prelude::{Event, FinalizeEvent, Keys};
use sqlx::{Row, SqliteConnection, SqliteExecutor, SqlitePool};
use std::str::FromStr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use uuid::Uuid;

/// A bond of a ring member.
pub const RING: &str = "ring";
/// The bond of a lease's buyer.
pub const LEASE: &str = "lease";

/// The invoice was sent; the payment has not arrived.
pub const REQUESTED: &str = "requested";
/// The payment is locked at this instance's node.
pub const LOCKED: &str = "locked";
/// Cancelled: the payment went back, or never came.
pub const RELEASED: &str = "released";
/// Taken, and owed to `recipient_identity`.
pub const SLASHED: &str = "slashed";
/// The recipient sent an invoice; the payout is under way.
pub const CLAIMED: &str = "claimed";
/// Paid on to the recipient.
pub const PAID: &str = "paid";
/// Taken and never claimed in time.
pub const FORFEITED: &str = "forfeited";

/// The longest a member has to pay its bond invoice. A ring with a short window gives less.
pub const BOND_PAY_WINDOW_SECS: u64 = 3_600;
/// Most payouts tried for one bond.
const MAX_PAYOUT_ATTEMPTS: i64 = 10;
/// A claim invoice must stay payable at least this long.
const MIN_CLAIM_INVOICE_LIFE_SECS: u64 = 600;
/// How long one housekeeping pass waits for a payout to finish.
const PAYOUT_WAIT_SECS: u32 = 20;

/// The `[liquidity]` section of `settings.toml`. Absent ≡ no bonds.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiquiditySettings {
    /// Take bonds on rings. Off by default: with it on, this instance's node holds members'
    /// payments for up to the ring's window.
    #[serde(default)]
    pub bonds: bool,
    /// The largest bond a ring on this instance may ask of each member, or a lease of its
    /// buyer, in satoshi.
    #[serde(default = "default_max_bond_sat")]
    pub max_bond_sat: u64,
    /// How long a lease buyer's bond may stay locked, in seconds, counted from the take: the
    /// time the lease has to become active. One minute to 48 hours; 48 hours by default, the
    /// longest a lease's own hold invoice lives.
    #[serde(default = "default_lease_bond_window_secs")]
    pub lease_bond_window_secs: u64,
    /// Lists a lease offer only when this instance's graph knows the seller's node. On by
    /// default: a seller's node is one others can see.
    #[serde(default = "default_true")]
    pub require_seller_in_graph: bool,
    /// How many blocks a bond verdict waits once its window has ended, before this instance's
    /// graph is read: a channel opened near the end is announced only after six confirmations,
    /// and gossip takes time to bring it. 0 to 144; 6 by default.
    #[serde(default = "default_bond_grace_blocks")]
    pub bond_grace_blocks: u32,
}

fn default_true() -> bool {
    true
}

fn default_bond_grace_blocks() -> u32 {
    6
}

fn default_max_bond_sat() -> u64 {
    1_000_000
}

fn default_lease_bond_window_secs() -> u64 {
    48 * 3_600
}

impl Default for LiquiditySettings {
    fn default() -> Self {
        LiquiditySettings {
            bonds: false,
            max_bond_sat: default_max_bond_sat(),
            lease_bond_window_secs: default_lease_bond_window_secs(),
            require_seller_in_graph: true,
            bond_grace_blocks: default_bond_grace_blocks(),
        }
    }
}

/// Only the section this module reads; every other section belongs to Mostro's own settings.
#[derive(serde::Deserialize)]
struct SettingsFile {
    #[serde(default)]
    liquidity: Option<LiquiditySettings>,
}

static SETTINGS: OnceLock<LiquiditySettings> = OnceLock::new();

/// Reads the `[liquidity]` section out of the text of `settings.toml`.
pub fn parse_settings(toml_text: &str) -> Result<LiquiditySettings, MostroError> {
    let file: SettingsFile = crate::config::util::parse_settings_text(toml_text, &[], |_| {})
        .map_err(|e| MostroInternalErr(ServiceError::IOError(format!("[liquidity]: {e}"))))?;
    let settings = file.liquidity.unwrap_or_default();
    if !(60..=default_lease_bond_window_secs()).contains(&settings.lease_bond_window_secs) {
        return Err(MostroInternalErr(ServiceError::IOError(
            "[liquidity]: lease_bond_window_secs must be 60 to 172800".to_string(),
        )));
    }
    if settings.bond_grace_blocks > 144 {
        return Err(MostroInternalErr(ServiceError::IOError(
            "[liquidity]: bond_grace_blocks must be 0 to 144".to_string(),
        )));
    }
    Ok(settings)
}

/// Reads and keeps the `[liquidity]` section. Called once, when the settings file is loaded.
pub fn load_settings(toml_text: &str) -> Result<(), MostroError> {
    let settings = parse_settings(toml_text)?;
    let _ = SETTINGS.set(settings);
    Ok(())
}

/// The liquidity settings in force: those loaded at startup, else the defaults (no bonds).
#[cfg(not(test))]
pub fn settings() -> LiquiditySettings {
    SETTINGS.get().cloned().unwrap_or_default()
}

/// In tests, bonds are on unless a test says otherwise, and sellers need not be in the
/// simulated graph (a test that checks it puts them there).
#[cfg(test)]
pub fn settings() -> LiquiditySettings {
    SETTINGS.get().cloned().unwrap_or(LiquiditySettings {
        bonds: testing::BONDS_OFF.try_with(|_| ()).is_err(),
        require_seller_in_graph: false,
        // Verdicts come at the window's end in tests; `grace_over` has tests of its own.
        bond_grace_blocks: 0,
        ..LiquiditySettings::default()
    })
}

/// True once a bond verdict on `kind`'s order `order_id` may be given at block `height`: the
/// first call records `height` as when the verdict fell due, and the verdict waits `grace`
/// blocks from there. With no grace, at once.
pub async fn grace_over(
    pool: &SqlitePool,
    kind: &str,
    order_id: Uuid,
    height: u32,
    grace: u32,
) -> Result<bool, MostroError> {
    if grace == 0 {
        return Ok(true);
    }
    sqlx::query(
        "INSERT OR IGNORE INTO liquidity_verdict_waits (kind, order_id, first_height) \
         VALUES (?, ?, ?)",
    )
    .bind(kind)
    .bind(order_id.to_string())
    .bind(i64::from(height))
    .execute(pool)
    .await
    .map_err(db_err)?;
    let first: i64 = sqlx::query_scalar(
        "SELECT first_height FROM liquidity_verdict_waits WHERE kind = ? AND order_id = ?",
    )
    .bind(kind)
    .bind(order_id.to_string())
    .fetch_one(pool)
    .await
    .map_err(db_err)?;
    Ok(i64::from(height) >= first.saturating_add(i64::from(grace)))
}

/// True when an order asking each member for `bond_sat` may be taken on under `settings`.
pub fn allowed(settings: &LiquiditySettings, bond_sat: u64) -> bool {
    bond_sat == 0 || (settings.bonds && bond_sat <= settings.max_bond_sat)
}

/// Chains on which this instance may take bonds while the bond code awaits its owner's read.
const BOND_TEST_NETWORKS: [&str; 4] = ["regtest", "testnet", "testnet4", "signet"];

/// Why this instance must not start, if `settings` turn bonds on and the node is on a chain
/// outside [`BOND_TEST_NETWORKS`]. `networks` are the node's chains (LND `GetInfo`); none
/// known (Cashu mode, no node asked) fails closed. Bonds put members' payments on this
/// instance's node, so until the bond code is read they stay on test chains.
pub fn bonds_startup_refusal(settings: &LiquiditySettings, networks: &[String]) -> Option<String> {
    if !settings.bonds {
        return None;
    }
    match networks.first() {
        Some(network) if BOND_TEST_NETWORKS.contains(&network.as_str()) => None,
        Some(network) => Some(format!(
            "[liquidity].bonds = true is refused on {network}: bonds run only on regtest, \
             testnet, testnet4 or signet until the bond code has been read. Set bonds = false."
        )),
        None => Some(
            "[liquidity].bonds = true is refused: the node's chain is not known, and bonds run \
             only on regtest, testnet, testnet4 or signet. Set bonds = false."
                .to_string(),
        ),
    }
}

#[cfg(not(test))]
static NODE: tokio::sync::OnceCell<Arc<dyn LightningBackend>> = tokio::sync::OnceCell::const_new();

/// This instance's node, for bonds. Connected on first use, so an instance that takes no bonds
/// never opens this connection.
#[cfg(not(test))]
pub async fn node() -> Result<Arc<dyn LightningBackend>, MostroError> {
    NODE.get_or_try_init(|| async {
        let ln = crate::config::settings::Settings::get_ln();
        let backend = bipnip_ln::lnd::LndBackend::connect(
            &ln.lnd_grpc_host,
            std::path::Path::new(&ln.lnd_cert_file),
            std::path::Path::new(&ln.lnd_macaroon_file),
        )
        .await
        .map_err(node_err)?;
        Ok::<Arc<dyn LightningBackend>, MostroError>(Arc::new(backend))
    })
    .await
    .cloned()
}

/// In tests, one simulated node shared by every test (each uses its own hashes and node keys).
#[cfg(test)]
pub async fn node() -> Result<Arc<dyn LightningBackend>, MostroError> {
    Ok(testing::shared())
}

fn db_err(e: sqlx::Error) -> MostroError {
    MostroInternalErr(ServiceError::DbAccessError(e.to_string()))
}

fn node_err(e: BackendError) -> MostroError {
    MostroInternalErr(ServiceError::LnNodeError(e.to_string()))
}

fn broken(what: &str) -> MostroError {
    MostroInternalErr(ServiceError::UnexpectedError(what.to_string()))
}

fn refuse(reason: CantDoReason) -> MostroError {
    MostroCantDo(reason)
}

/// A bond row. It has no `Debug`: it carries the hold invoice's preimage.
#[derive(Clone)]
pub struct Bond {
    pub id: Uuid,
    pub payer_identity: String,
    pub amount_sat: u64,
    pub payment_hash: String,
    preimage: String,
    pub state: String,
    /// False while the node call that goes with the state is still owed.
    pub node_done: bool,
    /// Outpoints that were already in the graph when the bond was locked.
    pub graph_before: Vec<String>,
    pub recipient_identity: Option<String>,
    payout_invoice: Option<String>,
    payout_hash: Option<String>,
    payout_expires_at: Option<i64>,
    pub payout_attempts: i64,
    pub created_at: i64,
}

impl Bond {
    /// True once the bond was taken, whatever became of it afterwards.
    pub fn was_taken(&self) -> bool {
        matches!(self.state.as_str(), SLASHED | CLAIMED | PAID | FORFEITED)
    }

    /// True once it is certain how the bond ended: given back, or settled by the node. While the
    /// node still has to settle it, its payment may turn out to have gone back.
    pub fn is_decided(&self) -> bool {
        match self.state.as_str() {
            REQUESTED | LOCKED => false,
            SLASHED => self.node_done,
            _ => true,
        }
    }
}

/// A `SELECT` of every column [`read`] wants, with `$tail` after the table name. The text is
/// fixed at compile time: no query here is built from data.
macro_rules! select_bonds {
    ($tail:literal) => {
        concat!(
            "SELECT id, payer_identity, amount_sat, payment_hash, preimage, state, node_done, \
             graph_before, recipient_identity, payout_invoice, payout_hash, payout_expires_at, \
             payout_attempts, created_at FROM liquidity_bonds ",
            $tail
        )
    };
}

fn read(row: &sqlx::sqlite::SqliteRow) -> Result<Bond, MostroError> {
    let id: String = row.try_get("id").map_err(db_err)?;
    let amount: i64 = row.try_get("amount_sat").map_err(db_err)?;
    let node_done: i64 = row.try_get("node_done").map_err(db_err)?;
    let before: Option<String> = row.try_get("graph_before").map_err(db_err)?;
    let graph_before = match before {
        Some(json) => serde_json::from_str(&json)
            .map_err(|_| broken("a stored graph snapshot does not parse"))?,
        None => Vec::new(),
    };
    Ok(Bond {
        id: Uuid::parse_str(&id).map_err(|_| broken("a bond has a malformed id"))?,
        payer_identity: row.try_get("payer_identity").map_err(db_err)?,
        amount_sat: u64::try_from(amount).map_err(|_| broken("a bond has a negative amount"))?,
        payment_hash: row.try_get("payment_hash").map_err(db_err)?,
        preimage: row.try_get("preimage").map_err(db_err)?,
        state: row.try_get("state").map_err(db_err)?,
        node_done: node_done != 0,
        graph_before,
        recipient_identity: row.try_get("recipient_identity").map_err(db_err)?,
        payout_invoice: row.try_get("payout_invoice").map_err(db_err)?,
        payout_hash: row.try_get("payout_hash").map_err(db_err)?,
        payout_expires_at: row.try_get("payout_expires_at").map_err(db_err)?,
        payout_attempts: row.try_get("payout_attempts").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
    })
}

/// The bonds of one order, oldest first.
pub async fn of_order(
    db: impl SqliteExecutor<'_>,
    kind: &str,
    order_id: Uuid,
) -> Result<Vec<Bond>, MostroError> {
    let rows = sqlx::query(select_bonds!(
        "WHERE kind = ? AND order_id = ? ORDER BY created_at, id"
    ))
    .bind(kind)
    .bind(order_id.to_string())
    .fetch_all(db)
    .await
    .map_err(db_err)?;
    rows.iter().map(read).collect()
}

async fn by_id(pool: &SqlitePool, id: Uuid) -> Result<Option<Bond>, MostroError> {
    let row = sqlx::query(select_bonds!("WHERE id = ?"))
        .bind(id.to_string())
        .fetch_optional(pool)
        .await
        .map_err(db_err)?;
    row.as_ref().map(read).transpose()
}

/// The invoice of `payer`'s bond on an order, if it has one.
async fn invoice_of(
    pool: &SqlitePool,
    kind: &str,
    order_id: Uuid,
    payer: &str,
) -> Result<Option<String>, MostroError> {
    let row = sqlx::query(
        "SELECT invoice FROM liquidity_bonds \
         WHERE kind = ? AND order_id = ? AND payer_identity = ?",
    )
    .bind(kind)
    .bind(order_id.to_string())
    .bind(payer)
    .fetch_optional(pool)
    .await
    .map_err(db_err)?;
    row.map(|row| row.try_get("invoice").map_err(db_err))
        .transpose()
}

/// The invoice of `payer`'s bond on an order, unless that bond was seen paid or is over.
pub async fn unpaid_invoice(
    pool: &SqlitePool,
    kind: &str,
    order_id: Uuid,
    payer: &str,
) -> Result<Option<String>, MostroError> {
    let bonds = of_order(pool, kind, order_id).await?;
    if !bonds
        .iter()
        .any(|bond| bond.payer_identity == payer && bond.state == REQUESTED)
    {
        return Ok(None);
    }
    invoice_of(pool, kind, order_id, payer).await
}

/// A fresh preimage and its payment hash, both in hex. The generator does not outlive the call.
fn new_secret() -> (String, String) {
    use bitcoin::hex::DisplayHex;
    use rand::Rng;
    let mut preimage = [0u8; 32];
    rand::rng().fill_bytes(&mut preimage);
    let hash = sha256::Hash::hash(&preimage);
    (preimage.to_lower_hex_string(), hash.to_string())
}

/// What a new bond is for.
pub struct Request<'a> {
    pub kind: &'a str,
    pub order_id: Uuid,
    pub payer_identity: &'a str,
    pub payer_trade_pubkey: &'a str,
    pub amount_sat: u64,
    /// Final CLTV delta of the hold invoice: how long the payment can stay locked, in blocks.
    pub cltv_delta: u32,
    /// How long the invoice can be paid, in seconds: at least 1, at most
    /// [`BOND_PAY_WINDOW_SECS`].
    pub expiry_secs: u64,
    /// Shown to the payer; no secrets.
    pub description: &'a str,
}

/// Makes `payer`'s bond on an order: a hold invoice on this node for a preimage only this
/// instance knows. Returns the invoice. A payer has one bond per order: asked again, this
/// returns the invoice it already has.
pub async fn request(
    pool: &SqlitePool,
    node: &dyn LightningBackend,
    req: &Request<'_>,
    now: u64,
) -> Result<String, MostroError> {
    if let Some(invoice) = invoice_of(pool, req.kind, req.order_id, req.payer_identity).await? {
        return Ok(invoice);
    }
    let amount_msat = req
        .amount_sat
        .checked_mul(1_000)
        .ok_or_else(|| broken("a bond amount overflows"))?;
    let amount = i64::try_from(req.amount_sat).map_err(|_| broken("a bond amount overflows"))?;
    let (preimage, payment_hash) = new_secret();
    let invoice = node
        .add_hold_invoice(&HoldInvoiceRequest {
            payment_hash: payment_hash.clone(),
            amount_msat,
            expiry_secs: req.expiry_secs.clamp(1, BOND_PAY_WINDOW_SECS) as u32,
            cltv_delta: req.cltv_delta,
            description: req.description.to_string(),
        })
        .await
        .map_err(node_err)?;
    // bipnip: sealed at rest (src/sealed.rs), for the row it goes in.
    let id = Uuid::new_v4();
    let sealed = crate::sealed::seal(&format!("liquidity_bonds/{id}"), &preimage)?;
    let inserted = sqlx::query(
        "INSERT OR IGNORE INTO liquidity_bonds \
         (id, kind, order_id, payer_identity, payer_trade_pubkey, amount_sat, payment_hash, \
          preimage, invoice, state, node_done, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
    )
    .bind(id.to_string())
    .bind(req.kind)
    .bind(req.order_id.to_string())
    .bind(req.payer_identity)
    .bind(req.payer_trade_pubkey)
    .bind(amount)
    .bind(&payment_hash)
    .bind(&sealed)
    .bind(&invoice)
    .bind(REQUESTED)
    .bind(now as i64)
    .execute(pool)
    .await
    .map_err(db_err)?;
    if inserted.rows_affected() == 1 {
        return Ok(invoice);
    }
    // Another task made this payer's bond first. Ours was never sent to anyone: drop it.
    if let Err(e) = node.cancel_hold_invoice(&payment_hash).await {
        tracing::warn!("liquidity bond: a spare hold invoice was not cancelled ({e})");
    }
    invoice_of(pool, req.kind, req.order_id, req.payer_identity)
        .await?
        .ok_or_else(|| broken("a bond vanished while it was being made"))
}

/// LND's words for an invoice it does not have. The second ones are those of a node that has not
/// made any yet.
const UNKNOWN_INVOICE: [&str; 2] = ["unable to locate invoice", "there are no existing invoices"];

/// Where a bond's hold invoice stands on the node. LND can be set to delete cancelled invoices,
/// so one the node does not know counts as cancelled: it can no longer be paid or settled, and
/// waiting for it would never end. That this is simply another node is ruled out at start-up:
/// `app::maintenance` refuses a switch while a bond is open, unless told the old node is gone.
async fn hold_state(node: &dyn LightningBackend, bond: &Bond) -> Result<HoldState, BackendError> {
    match node.hold_invoice_state(&bond.payment_hash).await {
        Err(BackendError::Rejected(e)) if UNKNOWN_INVOICE.iter().any(|text| e.contains(text)) => {
            Ok(HoldState::Canceled)
        }
        seen => seen,
    }
}

/// Asks the node where the bonds of an order stand and returns them. A paid `requested` bond
/// becomes `locked`. A bond whose invoice the node shows as cancelled (it expired unpaid, or the
/// locked payment ran into its timeout) becomes `released`: the money is back with the payer.
pub async fn refresh(
    pool: &SqlitePool,
    node: &dyn LightningBackend,
    kind: &str,
    order_id: Uuid,
) -> Result<Vec<Bond>, MostroError> {
    for bond in of_order(pool, kind, order_id).await? {
        if bond.state != REQUESTED && bond.state != LOCKED {
            continue;
        }
        match hold_state(node, &bond).await.map_err(node_err)? {
            HoldState::Accepted if bond.state == REQUESTED => {
                sqlx::query("UPDATE liquidity_bonds SET state = ? WHERE id = ? AND state = ?")
                    .bind(LOCKED)
                    .bind(bond.id.to_string())
                    .bind(REQUESTED)
                    .execute(pool)
                    .await
                    .map_err(db_err)?;
            }
            HoldState::Canceled => {
                sqlx::query(
                    "UPDATE liquidity_bonds SET state = ?, node_done = 1 \
                     WHERE id = ? AND state IN (?, ?)",
                )
                .bind(RELEASED)
                .bind(bond.id.to_string())
                .bind(REQUESTED)
                .bind(LOCKED)
                .execute(pool)
                .await
                .map_err(db_err)?;
            }
            _ => {}
        }
    }
    of_order(pool, kind, order_id).await
}

/// Records the announced channels that already exist between the payer's node and the node it
/// must open to. Written once, when the bond is locked and before anything is opened.
pub async fn note_graph_before(
    pool: &SqlitePool,
    id: Uuid,
    outpoints: &[String],
) -> Result<(), MostroError> {
    let json = serde_json::to_string(outpoints)
        .map_err(|_| MostroInternalErr(ServiceError::MessageSerializationError))?;
    sqlx::query(
        "UPDATE liquidity_bonds SET graph_before = ? WHERE id = ? AND graph_before IS NULL",
    )
    .bind(json)
    .bind(id.to_string())
    .execute(pool)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// Outpoints of the announced channels of exactly `capacity_sat` between nodes `a` and `b`, as
/// this instance's node sees the graph.
pub async fn channels_between(
    node: &dyn LightningBackend,
    a: &str,
    b: &str,
    capacity_sat: u64,
) -> Result<Vec<String>, MostroError> {
    let channels = node.graph_channels(a).await.map_err(node_err)?;
    Ok(channels
        .into_iter()
        .filter(|channel| channel.peer == b && channel.capacity_sat == capacity_sat)
        .map(|channel| channel.funding_outpoint)
        .collect())
}

/// Lets a bond go: the row first, then the node. Does nothing for a bond that is not
/// `requested` or `locked`. A node that cannot be reached leaves the cancel to the housekeeping
/// pass; only a database error is returned.
pub async fn release(
    pool: &SqlitePool,
    node: &dyn LightningBackend,
    id: Uuid,
) -> Result<(), MostroError> {
    let moved = sqlx::query(
        "UPDATE liquidity_bonds SET state = ?, node_done = 0 WHERE id = ? AND state IN (?, ?)",
    )
    .bind(RELEASED)
    .bind(id.to_string())
    .bind(REQUESTED)
    .bind(LOCKED)
    .execute(pool)
    .await
    .map_err(db_err)?;
    if moved.rows_affected() != 1 {
        return Ok(());
    }
    let bond = by_id(pool, id)
        .await?
        .ok_or_else(|| broken("a bond vanished while it was released"))?;
    finish_release(pool, node, &bond).await
}

/// Lets go every bond of an order that is still `requested` or `locked`.
pub async fn release_all(
    pool: &SqlitePool,
    node: &dyn LightningBackend,
    kind: &str,
    order_id: Uuid,
) -> Result<(), MostroError> {
    for bond in of_order(pool, kind, order_id).await? {
        release(pool, node, bond.id).await?;
    }
    Ok(())
}

/// The node half of a release: cancel the hold invoice, then mark the row done.
async fn finish_release(
    pool: &SqlitePool,
    node: &dyn LightningBackend,
    bond: &Bond,
) -> Result<(), MostroError> {
    let cancelled = match node.cancel_hold_invoice(&bond.payment_hash).await {
        Ok(()) => true,
        // Refused: fine if the invoice is already cancelled.
        Err(BackendError::Rejected(_)) => {
            matches!(hold_state(node, bond).await, Ok(HoldState::Canceled))
        }
        Err(_) => false,
    };
    if !cancelled {
        tracing::warn!(
            "liquidity bond {}: not cancelled on the node yet; housekeeping retries",
            bond.id
        );
        return Ok(());
    }
    sqlx::query("UPDATE liquidity_bonds SET node_done = 1 WHERE id = ? AND state = ?")
        .bind(bond.id.to_string())
        .bind(RELEASED)
        .execute(pool)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// Takes a locked bond and records who it is owed to: the row first, then the node settles the
/// hold invoice. Returns true only once the node has settled it. Returns false, and changes
/// nothing, for a bond that is not `locked`, and for a ring's bond when the ring is over or the
/// payer's channel was confirmed since the verdict. Also false if the payment had already gone
/// back (the bond ends as `released`), and if the node has not confirmed the settle: the
/// housekeeping pass repeats it, and the row then says how it ended.
pub async fn slash(
    pool: &SqlitePool,
    node: &dyn LightningBackend,
    id: Uuid,
    recipient_identity: &str,
    recipient_trade_pubkey: &str,
    now: u64,
) -> Result<bool, MostroError> {
    let moved = sqlx::query(
        "UPDATE liquidity_bonds SET state = ?, node_done = 0, recipient_identity = ?, \
         recipient_trade_pubkey = ?, slashed_at = ? WHERE id = ? AND state = ? \
         AND NOT EXISTS (SELECT 1 FROM ring_offers r WHERE r.id = liquidity_bonds.order_id \
         AND r.status != 'open') \
         AND NOT EXISTS (SELECT 1 FROM ring_members m \
         WHERE m.ring_offer_id = liquidity_bonds.order_id \
         AND m.identity = liquidity_bonds.payer_identity AND m.edge_verified = 1)",
    )
    .bind(SLASHED)
    .bind(recipient_identity)
    .bind(recipient_trade_pubkey)
    .bind(now as i64)
    .bind(id.to_string())
    .bind(LOCKED)
    .execute(pool)
    .await
    .map_err(db_err)?;
    if moved.rows_affected() != 1 {
        return Ok(false);
    }
    let bond = by_id(pool, id)
        .await?
        .ok_or_else(|| broken("a bond vanished while it was taken"))?;
    finish_slash(pool, node, &bond, now).await
}

/// The node half of taking a bond: settle the hold invoice, then mark the row done. If the
/// locked payment already ran into its timeout there is nothing to settle: the money is back
/// with the payer, so the bond ends as `released` and nobody is owed anything. Returns true when
/// the node has settled it: it can be claimed from then on, so its claim window starts at `now`.
async fn finish_slash(
    pool: &SqlitePool,
    node: &dyn LightningBackend,
    bond: &Bond,
    now: u64,
) -> Result<bool, MostroError> {
    // bipnip: sealed at rest (src/sealed.rs).
    let preimage = crate::sealed::open(&format!("liquidity_bonds/{}", bond.id), &bond.preimage)?;
    let seen = match node.settle_hold_invoice(&preimage).await {
        Ok(()) => Some(HoldState::Settled),
        Err(BackendError::Rejected(_)) => hold_state(node, bond).await.ok(),
        Err(_) => None,
    };
    let (to, what) = match seen {
        Some(HoldState::Settled) => (SLASHED, "settled"),
        Some(HoldState::Canceled) => (RELEASED, "timed out before it could be settled"),
        _ => {
            tracing::warn!(
                "liquidity bond {}: not settled on the node yet; housekeeping retries",
                bond.id
            );
            return Ok(false);
        }
    };
    tracing::info!("liquidity bond {}: {what}", bond.id);
    sqlx::query(
        "UPDATE liquidity_bonds SET state = ?, node_done = 1, slashed_at = ? \
         WHERE id = ? AND state = ? AND node_done = 0",
    )
    .bind(to)
    .bind(now as i64)
    .bind(bond.id.to_string())
    .bind(SLASHED)
    .execute(pool)
    .await
    .map_err(db_err)?;
    Ok(to == SLASHED)
}

/// The member a bond is owed to sends its invoice. Checked: `claimant` is the recorded
/// recipient of a taken bond on this order; the bond is settled on the node and no payout is
/// under way; the invoice is payable by this node, asks for exactly the payout amount and stays
/// valid long enough to be paid. The payout itself is made by the housekeeping pass.
pub async fn claim(
    pool: &SqlitePool,
    kind: &str,
    order_id: Uuid,
    claimant: &str,
    invoice: &str,
    now: u64,
) -> Result<(), MostroError> {
    let bonds = of_order(pool, kind, order_id).await?;
    let bond = bonds
        .iter()
        .find(|bond| bond.was_taken() && bond.recipient_identity.as_deref() == Some(claimant))
        .ok_or(refuse(CantDoReason::IsNotYourOrder))?;
    if bond.state != SLASHED || !bond.node_done || bond.payout_attempts >= MAX_PAYOUT_ATTEMPTS {
        return Err(refuse(CantDoReason::NotAllowedByStatus));
    }
    let parsed = decode_invoice(invoice).map_err(|_| refuse(CantDoReason::InvalidInvoice))?;
    validate_payout_invoice(&parsed).map_err(|_| refuse(CantDoReason::InvalidInvoice))?;
    let owed_msat = payout_sat(bond.amount_sat)
        .checked_mul(1_000)
        .ok_or_else(|| broken("a bond payout overflows"))?;
    if parsed.amount_milli_satoshis() != Some(owed_msat) {
        return Err(refuse(CantDoReason::InvalidAmount));
    }
    let expires_at = parsed
        .duration_since_epoch()
        .as_secs()
        .saturating_add(parsed.expiry_time().as_secs());
    if expires_at < now.saturating_add(MIN_CLAIM_INVOICE_LIFE_SECS) {
        return Err(refuse(CantDoReason::InvalidInvoice));
    }
    let moved = sqlx::query(
        "UPDATE liquidity_bonds SET state = ?, payout_invoice = ?, payout_hash = ?, \
         payout_expires_at = ?, payout_attempts = payout_attempts + 1 \
         WHERE id = ? AND state = ? AND node_done = 1",
    )
    .bind(CLAIMED)
    .bind(invoice)
    .bind(parsed.payment_hash().to_string())
    .bind(i64::try_from(expires_at).unwrap_or(i64::MAX))
    .bind(bond.id.to_string())
    .bind(SLASHED)
    .execute(pool)
    .await
    .map_err(db_err)?;
    if moved.rows_affected() != 1 {
        return Err(refuse(CantDoReason::NotAllowedByStatus));
    }
    Ok(())
}

/// Puts a claimed bond back to `slashed`, so its recipient can send another invoice.
async fn unclaim(pool: &SqlitePool, id: Uuid) -> Result<(), MostroError> {
    sqlx::query(
        "UPDATE liquidity_bonds SET state = ?, payout_invoice = NULL, payout_hash = NULL, \
         payout_expires_at = NULL WHERE id = ? AND state = ?",
    )
    .bind(SLASHED)
    .bind(id.to_string())
    .bind(CLAIMED)
    .execute(pool)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// One step of a payout. The node is asked about the invoice's payment first, and a payment is
/// sent only when the node has no record of one. `paid` follows a payment the node reports as
/// succeeded; a failed one puts the bond back to `slashed`; anything unclear waits.
async fn payout_step(
    pool: &SqlitePool,
    node: &dyn LightningBackend,
    bond: &Bond,
    now: u64,
) -> Result<(), MostroError> {
    let (Some(invoice), Some(hash)) = (&bond.payout_invoice, &bond.payout_hash) else {
        return unclaim(pool, bond.id).await;
    };
    let known = match node.payment_state(hash).await {
        Ok(state) => Some(state),
        // Refused: the node has no payment for this hash.
        Err(BackendError::Rejected(_)) => None,
        Err(e) => {
            tracing::warn!("liquidity bond {}: payout not checked ({e})", bond.id);
            return Ok(());
        }
    };
    let state = match known {
        Some(state) => state,
        None => {
            if bond.payout_expires_at.is_some_and(|at| at <= now as i64) {
                return unclaim(pool, bond.id).await;
            }
            let max_fee_msat = routing_reserve_sat(bond.amount_sat).saturating_mul(1_000);
            match node
                .pay_invoice(invoice, max_fee_msat, PAYOUT_WAIT_SECS)
                .await
            {
                Ok(state) => state,
                // Refused before anything was sent.
                Err(BackendError::Rejected(reason)) => PaymentState::Failed { reason },
                Err(e) => {
                    tracing::warn!("liquidity bond {}: payout not sent ({e})", bond.id);
                    return Ok(());
                }
            }
        }
    };
    match state {
        PaymentState::Succeeded { .. } => {
            sqlx::query("UPDATE liquidity_bonds SET state = ? WHERE id = ? AND state = ?")
                .bind(PAID)
                .bind(bond.id.to_string())
                .bind(CLAIMED)
                .execute(pool)
                .await
                .map_err(db_err)?;
            tracing::info!("liquidity bond {}: paid on to its recipient", bond.id);
            Ok(())
        }
        PaymentState::Failed { reason } => {
            tracing::warn!("liquidity bond {}: payout failed ({reason})", bond.id);
            unclaim(pool, bond.id).await
        }
        PaymentState::InFlight => Ok(()),
    }
}

/// Bonds whose node call (cancel or settle) is still owed.
async fn owing_a_node_call(pool: &SqlitePool) -> Result<Vec<Bond>, MostroError> {
    let rows = sqlx::query(select_bonds!(
        "WHERE node_done = 0 AND state IN ('released', 'slashed') ORDER BY created_at"
    ))
    .fetch_all(pool)
    .await
    .map_err(db_err)?;
    rows.iter().map(read).collect()
}

/// Bonds with a payout under way.
async fn being_paid_out(pool: &SqlitePool) -> Result<Vec<Bond>, MostroError> {
    let rows = sqlx::query(select_bonds!("WHERE state = 'claimed' ORDER BY created_at"))
        .fetch_all(pool)
        .await
        .map_err(db_err)?;
    rows.iter().map(read).collect()
}

/// How many bonds still need the node: one not yet ended, a node call still owed, or a payout
/// under way. A taken bond that waits for its recipient's invoice does not: any node can pay it.
pub async fn open_count(pool: &SqlitePool) -> Result<u32, MostroError> {
    let row = sqlx::query(
        "SELECT COUNT(*) AS n FROM liquidity_bonds \
         WHERE state IN ('requested', 'locked', 'claimed') OR node_done = 0",
    )
    .fetch_one(pool)
    .await
    .map_err(db_err)?;
    let n: i64 = row.try_get("n").map_err(db_err)?;
    Ok(n.max(0) as u32)
}

/// True when any bond still needs the node. An instance without such bonds never connects for
/// them.
pub async fn any_open(pool: &SqlitePool) -> Result<bool, MostroError> {
    Ok(open_count(pool).await? > 0)
}

/// One housekeeping pass over all bonds at `now`:
///
/// 1. node calls still owed (a cancel for a released bond, a settle for a taken one) are
///    repeated;
/// 2. payouts under way are moved on;
/// 3. taken bonds nobody claimed in time are forfeited.
pub async fn housekeeping(
    pool: &SqlitePool,
    node: &dyn LightningBackend,
    now: u64,
) -> Result<(), MostroError> {
    for bond in owing_a_node_call(pool).await? {
        if bond.state == RELEASED {
            finish_release(pool, node, &bond).await?;
        } else {
            finish_slash(pool, node, &bond, now).await?;
        }
    }
    for bond in being_paid_out(pool).await? {
        payout_step(pool, node, &bond, now).await?;
    }
    forfeit_unclaimed(pool, now).await
}

/// Starts the claim window of an order's taken bonds again, at `now`. For an order that has
/// refused every claim until now: in the transaction that ends that.
pub async fn restart_claim_window(
    tx: &mut SqliteConnection,
    kind: &str,
    order_id: Uuid,
    now: u64,
) -> Result<(), MostroError> {
    sqlx::query(
        "UPDATE liquidity_bonds SET slashed_at = ? WHERE kind = ? AND order_id = ? AND state = ?",
    )
    .bind(now as i64)
    .bind(kind)
    .bind(order_id.to_string())
    .bind(SLASHED)
    .execute(tx)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// Forfeits taken bonds whose claim window has passed. Needs no node. The bonds of a ring that
/// has not closed stay: nobody can claim them yet.
pub async fn forfeit_unclaimed(pool: &SqlitePool, now: u64) -> Result<(), MostroError> {
    sqlx::query(
        "UPDATE liquidity_bonds SET state = ? \
         WHERE state = ? AND node_done = 1 AND slashed_at + ? <= ? \
         AND NOT EXISTS (SELECT 1 FROM ring_offers r WHERE r.id = liquidity_bonds.order_id \
         AND r.status IN ('committing', 'open'))",
    )
    .bind(FORFEITED)
    .bind(SLASHED)
    .bind(BOND_CLAIM_WINDOW_SECS as i64)
    .bind(now as i64)
    .execute(pool)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// This instance's node binding: the node signs for the instance's Nostr key (kind 31735), so a
/// member can check that a bond invoice pays the instance's own node before paying it.
pub async fn node_binding_event(
    node: &dyn LightningBackend,
    keys: &Keys,
    now: u64,
) -> Result<Event, MostroError> {
    let info = node.node_info().await.map_err(node_err)?;
    let network = Network::from_str(&info.network)
        .map_err(|_| broken("the node is on a network bipnip does not know"))?;
    let node_pubkey = secp256k1::PublicKey::from_str(&info.node_pubkey)
        .map_err(|_| broken("the node reported a malformed public key"))?;
    let statement = Statement::new(
        BindingAction::Bind,
        network,
        &keys.public_key().to_hex(),
        node_pubkey,
        now,
    )
    .map_err(|_| broken("the instance's node binding could not be built"))?;
    let node_signature = node
        .sign_message(statement.text().as_bytes())
        .await
        .map_err(node_err)?;
    let signed = SignedStatement {
        statement,
        node_signature,
    };
    // The node must have signed with the key it reported.
    signed
        .verify()
        .map_err(|_| broken("the node's signature does not verify"))?;
    let event = signed
        .to_event_builder()
        .finalize(keys)
        .map_err(|e| MostroInternalErr(ServiceError::NostrError(e.to_string())))?;
    SignedStatement::from_event(&event)
        .map_err(|_| broken("the instance's node binding does not verify"))?;
    Ok(event)
}

/// How often the relays are asked whether this instance's node binding still stands.
const BINDING_LOOK_EVERY_SECS: u64 = 600;
/// How long such a look reads from one relay.
const BINDING_FETCH_TIMEOUT: Duration = Duration::from_secs(5);
/// How many events a look asks a relay for at a time.
const BINDING_PAGE: usize = 100;
/// A relay may give fewer than it was asked for, but not that few while it holds more.
const BINDING_PAGE_AT_LEAST: usize = 20;
/// How long a whole look, with what follows from it, may hold up the scheduler.
const BINDING_LOOK_TIMEOUT: Duration = Duration::from_secs(15);

/// This instance's node binding, as this run publishes it. The scheduler keeps one for the run.
#[derive(Default)]
pub struct OwnBinding {
    /// The event that stands for this run; none until the node has signed the first one.
    event: Option<Event>,
    /// The date of the first one.
    since: u64,
    /// True once a relay has taken it.
    sent: bool,
    /// When the first one was signed, and from then on when the relays were last asked.
    looked_at: u64,
    /// True once the node's owner was seen to have revoked: nothing more is published.
    revoked: bool,
}

/// What a look at the relays asks of this instance.
#[derive(Debug, PartialEq, Eq)]
enum AfterLook<'a> {
    /// Nothing.
    Leave,
    /// To send the event it already signed again.
    SendAgain,
    /// To sign a new binding: this statement took the place of its own.
    Renew(&'a SignedStatement),
    /// To publish nothing more: the node's owner took the node back with this statement.
    Stop(&'a SignedStatement),
}

/// Decides what follows from what the relays `held` about our node at `now`; `None` when they
/// could not be asked. The node's newest statement counts, as it does for members' agents, with
/// `ours` among them.
///
/// A revocation dated `since` this run's first binding or later ends the run whatever came after
/// it: another binding, or a new one of ours, signed before the revocation could be read.
fn after_look<'a>(
    held: Option<&'a [SignedStatement]>,
    ours: &'a SignedStatement,
    since: u64,
    now: u64,
) -> AfterLook<'a> {
    let Some(held) = held else {
        return AfterLook::Leave;
    };
    let own = &ours.statement;
    let revocations = held
        .iter()
        .filter(|signed| signed.statement.action == BindingAction::Revoke)
        .filter(|signed| signed.statement.created_at >= since);
    if let Some(revoked) = revocations.max_by_key(|signed| signed.statement.created_at) {
        return AfterLook::Stop(revoked);
    }
    let binds_us = |signed: &SignedStatement| {
        let says = &signed.statement;
        says.action == BindingAction::Bind
            && says.nostr_pubkey == own.nostr_pubkey
            && says.network == own.network
    };
    let newest_of = |all: Vec<&'a SignedStatement>| {
        let newest = latest_for_node(&own.node_pubkey, all.iter().copied(), now)?;
        // Of several of one second the one against us counts, whichever `latest_for_node` picks:
        // an agent with an older version of it may pick another one and hold its payments.
        let against_us = all.into_iter().find(|signed| {
            signed.statement.created_at == newest.statement.created_at && !binds_us(signed)
        });
        Some(against_us.unwrap_or(newest))
    };

    let all = std::iter::once(ours).chain(held).collect();
    match newest_of(all).filter(|newest| !binds_us(newest)) {
        Some(newest) if now > newest.statement.created_at => AfterLook::Renew(newest),
        // Dated ahead of our clock: a new one would lose to it. A later look can do it.
        Some(_) => AfterLook::Leave,
        // Ours stands. Members' agents must also find it: they see only what the relays hold.
        None => match newest_of(held.iter().collect()) {
            Some(shown) if binds_us(shown) => AfterLook::Leave,
            // Not a new one: its date would outrank a revocation we could not read.
            _ => AfterLook::SendAgain,
        },
    }
}

/// What the relays hold about `node` at `now`, whoever published it: every statement dated `since`
/// or later, fully verified, and maybe older ones. One that does not check is passed over. Once a
/// revocation of that time is found, the others may be missing: it decides alone ([`after_look`]).
/// `None` when no relay could be read that far back.
async fn binding_statements(
    client: &nostr_sdk::prelude::Client,
    node: &secp256k1::PublicKey,
    since: u64,
    now: u64,
) -> Option<Vec<SignedStatement>> {
    use nostr_sdk::prelude::RelayCapabilities;

    let relays = client
        .relays()
        .with_capabilities(RelayCapabilities::READ)
        .await;
    // Each relay on its own: the client's own fetch does not say which of them answered.
    let reads = relays
        .into_values()
        .map(|relay| async move { statements_on(&relay, node, since, now).await });
    let answers = futures::future::join_all(reads).await;
    let answers: Vec<_> = answers.into_iter().flatten().collect();
    (!answers.is_empty()).then(|| answers.concat())
}

/// What one relay holds, for [`binding_statements`]. `None` when it did not answer, or could not
/// be read as far back as needed.
///
/// Anyone can publish events that name the node, and a relay gives its newest ones first and only
/// so many at a time. So this reads on until what is left is older than `since`, also past newer
/// bindings: a revocation may be behind them.
async fn statements_on(
    relay: &nostr_sdk::prelude::Relay,
    node: &secp256k1::PublicKey,
    since: u64,
    now: u64,
) -> Option<Vec<SignedStatement>> {
    use nostr_sdk::prelude::{Filter, Kind, Timestamp};

    let asked = tokio::time::Instant::now();
    let mut held = Vec::new();
    // Nothing dated later counts yet, as in `latest_for_node`.
    let mut until = now.saturating_add(MAX_FUTURE_SKEW_SECS);
    for page in 0.. {
        let filter = Filter::new()
            .kind(Kind::Custom(KIND_NODE_BINDING))
            .identifier(node.to_string())
            .until(Timestamp::from(until))
            .limit(BINDING_PAGE);
        let left = BINDING_FETCH_TIMEOUT.saturating_sub(asked.elapsed());
        let events = relay.fetch_events(filter).timeout(left).await;
        // A relay that stays silent or hangs up gives no error, only what had come until then.
        let answered = asked.elapsed() < BINDING_FETCH_TIMEOUT && relay.status().is_connected();
        let events = match events {
            Ok(events) if answered || !events.is_empty() => events,
            _ if page == 0 => return None,
            _ => break,
        };
        held.extend(
            events
                .iter()
                .filter_map(|event| SignedStatement::from_event(event).ok())
                .filter(|signed| signed.statement.node_pubkey == *node),
        );
        let revoked = held.iter().any(|signed| {
            signed.statement.action == BindingAction::Revoke && signed.statement.created_at >= since
        });
        let dates = events.iter().map(|event| event.created_at.as_secs());
        let oldest = dates.min().unwrap_or(until);
        let all = answered && (events.len() < BINDING_PAGE_AT_LEAST || oldest < since);
        if revoked || all {
            return Some(held);
        }
        // The relay broke off, or this one second holds more than a page shows.
        if !answered || oldest >= until {
            break;
        }
        until = oldest;
    }
    tracing::warn!(
        "liquidity bonds: what {} holds about this instance's node could not be read to the end",
        relay.url()
    );
    None
}

/// Looks after `own` binding when a look is due, and publishes it while it has not gone out.
///
/// It is signed once: tried again with a new date, it would outrank a revocation made since the
/// first try.
async fn binding_step(
    own: &mut OwnBinding,
    client: &nostr_sdk::prelude::Client,
    node: &dyn LightningBackend,
    keys: &Keys,
    now: u64,
) -> Result<(), MostroError> {
    if own.revoked {
        return Ok(());
    }
    if own.event.is_none() {
        own.event = Some(node_binding_event(node, keys, now).await?);
        own.since = now;
        own.looked_at = now;
    }
    if now.abs_diff(own.looked_at) >= BINDING_LOOK_EVERY_SECS {
        own.looked_at = now;
        let look = look_after_binding(own, client, node, keys, now);
        return tokio::time::timeout(BINDING_LOOK_TIMEOUT, look)
            .await
            .map_err(|_| broken("a look at the relays took too long"))?;
    }
    if let (false, Some(event)) = (own.sent, &own.event) {
        crate::publish::send_event_first_ack(client, event, |_| {}).await?;
        own.sent = true;
        tracing::info!("liquidity bonds: this instance's node binding is published");
    }
    Ok(())
}

/// One look at the relays, and what follows from it. A new binding is dated `now`, which is
/// before the relays were asked: a revocation made in the meantime outranks it.
async fn look_after_binding(
    own: &mut OwnBinding,
    client: &nostr_sdk::prelude::Client,
    node: &dyn LightningBackend,
    keys: &Keys,
    now: u64,
) -> Result<(), MostroError> {
    let Some(event) = &own.event else {
        return Ok(());
    };
    let ours = SignedStatement::from_event(event)
        .map_err(|_| broken("the instance's node binding does not verify"))?;
    let held = binding_statements(client, &ours.statement.node_pubkey, own.since, now).await;
    match after_look(held.as_deref(), &ours, own.since, now) {
        AfterLook::Leave => {}
        AfterLook::SendAgain => {
            // No relay holds it: until one takes it back, the next passes send it. A revocation
            // made since then outranks it, by its first date.
            own.sent = false;
            crate::publish::send_event_first_ack(client, event, |_| {}).await?;
            own.sent = true;
            tracing::info!("liquidity bonds: the relays did not hold the node binding; sent again");
        }
        AfterLook::Renew(newest) => {
            tracing::warn!(
                "liquidity bonds: a binding of this instance's node to {} on {}, dated {}, took \
                 the place of its own; publishing a new one",
                newest.statement.nostr_pubkey,
                newest.statement.network.as_str(),
                newest.statement.created_at
            );
            // Ours from the moment it leaves: it can reach a relay although this look ends before
            // one says so. Until one does, the next passes send this same event.
            let event = own.event.insert(node_binding_event(node, keys, now).await?);
            own.sent = false;
            crate::publish::send_event_first_ack(client, event, |_| {}).await?;
            own.sent = true;
        }
        AfterLook::Stop(revoked) => {
            own.revoked = true;
            // Whether or not a relay said that it has ours.
            let outranked = ours.statement.created_at > revoked.statement.created_at;
            tracing::error!(
                "liquidity bonds: the owner of this instance's node revoked its binding to {}, \
                 dated {}. The binding is not published again in this run, and {}. Turn bonds \
                 off, or restart with them on to bind the node again",
                revoked.statement.nostr_pubkey,
                revoked.statement.created_at,
                if outranked {
                    "members may still pay bonds: a newer binding may have gone out before the \
                     revocation could be read, so revoke once more"
                } else {
                    "members will not pay bonds"
                }
            );
        }
    }
    Ok(())
}

/// On an instance that takes bonds, publishes its node binding to its relays, tried again until
/// it has gone out, and from then on looks about every ten minutes whether it still stands:
/// members' agents go by the node's newest statement, whoever published it.
///
/// - Another key or another network took its place: a new binding is published, one per look.
/// - The relays hold no statement at all, or only an older binding to another key or network:
///   the same event is sent again.
/// - The node's owner revoked since this run's first binding: nothing more is published in this
///   run, whatever was published after the revocation. It takes the node back, and undoing it
///   here would defeat it. Restarting the instance with bonds on
///   publishes a new binding: that is the operator's deliberate word.
///
/// Does nothing on an instance without bonds.
pub async fn publish_node_binding(ctx: &crate::app::context::AppContext, own: &mut OwnBinding) {
    if !settings().bonds {
        return;
    }
    let step = async {
        let node = node().await?;
        let now = u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0);
        binding_step(own, ctx.nostr_client(), &*node, ctx.keys(), now).await
    };
    if let Err::<(), MostroError>(e) = step.await {
        tracing::warn!("liquidity bonds: node binding not published yet ({e})");
    }
}

/// A simulated node for tests, here and in `app::ring`.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use async_trait::async_trait;
    use bipnip_ln::{ChannelView, GraphChannel, NodeInfo, OpenRequest};
    use mostro_core::node_binding::sign_ln_message;
    use secp256k1::{Secp256k1, SecretKey};
    use std::collections::{HashMap, HashSet};
    use std::sync::{LazyLock, Mutex};

    #[derive(Default)]
    struct Inner {
        holds: HashMap<String, HoldState>,
        /// True once the node has made an invoice.
        made: bool,
        payments: HashMap<String, PaymentState>,
        /// Every payment sent: (invoice, fee limit in msat).
        sent: Vec<(String, u64)>,
        /// How long each hold invoice can be paid, in seconds.
        expiries: HashMap<String, u32>,
        graph: HashMap<String, Vec<GraphChannel>>,
        /// Nodes the graph knows, with their public channels and capacity, set by a test.
        nodes: HashMap<String, (u32, u64)>,
        down: bool,
        /// How many seconds the node takes to make a hold invoice, to say where one stands and to
        /// read its graph, and how many went by with that. No test really waits.
        slow: u64,
        spent: u64,
        /// True when the node says it is not synced to chain and graph yet.
        unsynced: bool,
        /// True when settles are not answered, while everything else is.
        settle_unanswered: bool,
        /// Nodes whose channels cannot be asked for, while those of every other can.
        graph_fails_for: HashSet<String>,
        pay_outcome: Option<PaymentState>,
    }

    pub(crate) struct MockNode {
        key: SecretKey,
        inner: Mutex<Inner>,
    }

    static SHARED: LazyLock<Arc<MockNode>> = LazyLock::new(MockNode::new);

    tokio::task_local! {
        /// What runs in its scope is on an instance without bonds.
        pub(crate) static BONDS_OFF: ();
    }

    /// The node every handler-level test shares.
    pub(crate) fn shared() -> Arc<MockNode> {
        SHARED.clone()
    }

    fn down() -> BackendError {
        BackendError::Unavailable("the simulated node is down".into())
    }

    impl MockNode {
        pub(crate) fn new() -> Arc<Self> {
            let key = SecretKey::from_slice(&Keys::generate().secret_key().to_secret_bytes())
                .expect("a key");
            Arc::new(MockNode {
                key,
                inner: Mutex::new(Inner::default()),
            })
        }

        pub(crate) fn pubkey(&self) -> String {
            secp256k1::PublicKey::from_secret_key(&Secp256k1::signing_only(), &self.key).to_string()
        }

        /// The payer pays a hold invoice: it is locked.
        pub(crate) fn pay(&self, hash: &str) {
            let mut inner = self.inner.lock().expect("node");
            let state = inner.holds.get_mut(hash).expect("a hold invoice");
            assert_eq!(*state, HoldState::Open, "paid twice");
            *state = HoldState::Accepted;
        }

        /// The node lets a hold invoice go by itself: it expired, or its payment timed out.
        pub(crate) fn time_out(&self, hash: &str) {
            let mut inner = self.inner.lock().expect("node");
            inner.holds.insert(hash.to_string(), HoldState::Canceled);
        }

        /// The node deletes a cancelled invoice, as LND can be set to.
        pub(crate) fn forget(&self, hash: &str) {
            self.inner.lock().expect("node").holds.remove(hash);
        }

        pub(crate) fn hold(&self, hash: &str) -> Option<HoldState> {
            self.inner.lock().expect("node").holds.get(hash).copied()
        }

        /// Puts `node` in the simulated graph with so many public channels and that capacity.
        pub(crate) fn know(&self, node: &str, channels: u32, capacity_sat: u64) {
            self.inner
                .lock()
                .expect("node")
                .nodes
                .insert(node.to_string(), (channels, capacity_sat));
        }

        /// The node says it is not synced yet (it still answers).
        pub(crate) fn set_unsynced(&self, unsynced: bool) {
            self.inner.lock().expect("node").unsynced = unsynced;
        }

        pub(crate) fn set_slow(&self, secs: u64) {
            self.inner.lock().expect("node").slow = secs;
        }

        /// The seconds that went by while the node was asked something.
        pub(crate) fn spent(&self) -> u64 {
            self.inner.lock().expect("node").spent
        }

        pub(crate) fn set_down(&self, down: bool) {
            self.inner.lock().expect("node").down = down;
        }

        /// The node stops answering settles, or answers them again.
        pub(crate) fn set_settle_unanswered(&self, unanswered: bool) {
            self.inner.lock().expect("node").settle_unanswered = unanswered;
        }

        /// The node cannot say which channels `node` has.
        pub(crate) fn set_graph_fails_for(&self, node: &str) {
            let mut inner = self.inner.lock().expect("node");
            inner.graph_fails_for.insert(node.to_string());
        }

        /// What the next payments end as; `None` means they succeed.
        pub(crate) fn set_pay_outcome(&self, outcome: Option<PaymentState>) {
            self.inner.lock().expect("node").pay_outcome = outcome;
        }

        /// Changes what the node reports for a payment already sent.
        pub(crate) fn set_payment(&self, hash: &str, state: PaymentState) {
            let mut inner = self.inner.lock().expect("node");
            inner.payments.insert(hash.to_string(), state);
        }

        pub(crate) fn sent(&self) -> Vec<(String, u64)> {
            self.inner.lock().expect("node").sent.clone()
        }

        /// How long a hold invoice can be paid, in seconds from when it was made.
        pub(crate) fn expiry(&self, hash: &str) -> Option<u32> {
            let inner = self.inner.lock().expect("node");
            inner.expiries.get(hash).copied()
        }

        /// An announced channel between two nodes, seen from both.
        pub(crate) fn announce(&self, a: &str, b: &str, capacity_sat: u64, outpoint: &str) {
            let mut inner = self.inner.lock().expect("node");
            for (from, to) in [(a, b), (b, a)] {
                inner
                    .graph
                    .entry(from.to_string())
                    .or_default()
                    .push(GraphChannel {
                        peer: to.to_string(),
                        capacity_sat,
                        funding_outpoint: outpoint.to_string(),
                    });
            }
        }
    }

    fn unsupported<T>() -> Result<T, BackendError> {
        Err(BackendError::Unsupported("not simulated"))
    }

    #[async_trait]
    impl LightningBackend for MockNode {
        async fn node_info(&self) -> Result<NodeInfo, BackendError> {
            let unsynced = self.inner.lock().expect("node").unsynced;
            Ok(NodeInfo {
                node_pubkey: self.pubkey(),
                network: "regtest".into(),
                block_height: 100,
                synced: !unsynced,
            })
        }

        async fn sign_message(&self, msg: &[u8]) -> Result<String, BackendError> {
            if self.inner.lock().expect("node").down {
                return Err(down());
            }
            Ok(sign_ln_message(msg, &self.key))
        }

        async fn add_hold_invoice(&self, req: &HoldInvoiceRequest) -> Result<String, BackendError> {
            let mut inner = self.inner.lock().expect("node");
            inner.spent += inner.slow;
            if inner.down {
                return Err(down());
            }
            let expiries = &mut inner.expiries;
            expiries.insert(req.payment_hash.clone(), req.expiry_secs);
            inner
                .holds
                .insert(req.payment_hash.clone(), HoldState::Open);
            inner.made = true;
            Ok(format!("lnbcrt1{}", req.payment_hash))
        }

        async fn hold_invoice_state(&self, payment_hash: &str) -> Result<HoldState, BackendError> {
            let mut inner = self.inner.lock().expect("node");
            inner.spent += inner.slow;
            if inner.down {
                return Err(down());
            }
            inner
                .holds
                .get(payment_hash)
                .copied()
                // LND's own words, which are others until it has made its first invoice.
                .ok_or_else(|| {
                    let text = if inner.made {
                        "unable to locate invoice"
                    } else {
                        "there are no existing invoices"
                    };
                    BackendError::Rejected(text.into())
                })
        }

        async fn settle_hold_invoice(&self, preimage: &str) -> Result<(), BackendError> {
            use bitcoin::hex::FromHex;
            let mut inner = self.inner.lock().expect("node");
            if inner.down || inner.settle_unanswered {
                return Err(down());
            }
            let bytes = <[u8; 32]>::from_hex(preimage)
                .map_err(|_| BackendError::Rejected("preimage".into()))?;
            let hash = sha256::Hash::hash(&bytes).to_string();
            match inner.holds.get_mut(&hash) {
                Some(state @ HoldState::Accepted) => {
                    *state = HoldState::Settled;
                    Ok(())
                }
                Some(HoldState::Settled) => Ok(()),
                _ => Err(BackendError::Rejected("nothing to settle".into())),
            }
        }

        async fn cancel_hold_invoice(&self, payment_hash: &str) -> Result<(), BackendError> {
            let mut inner = self.inner.lock().expect("node");
            if inner.down {
                return Err(down());
            }
            match inner.holds.get_mut(payment_hash) {
                Some(HoldState::Settled) | None => {
                    Err(BackendError::Rejected("cannot cancel".into()))
                }
                Some(state) => {
                    *state = HoldState::Canceled;
                    Ok(())
                }
            }
        }

        async fn pay_invoice(
            &self,
            bolt11: &str,
            max_fee_msat: u64,
            _wait_secs: u32,
        ) -> Result<PaymentState, BackendError> {
            let mut inner = self.inner.lock().expect("node");
            if inner.down {
                return Err(down());
            }
            let hash = decode_invoice(bolt11)
                .map_err(|_| BackendError::Rejected("invoice".into()))?
                .payment_hash()
                .to_string();
            if matches!(
                inner.payments.get(&hash),
                Some(PaymentState::InFlight | PaymentState::Succeeded { .. })
            ) {
                return Err(BackendError::Rejected("already paid or in flight".into()));
            }
            inner.sent.push((bolt11.to_string(), max_fee_msat));
            let outcome = inner
                .pay_outcome
                .clone()
                .unwrap_or(PaymentState::Succeeded {
                    preimage: "00".repeat(32),
                });
            inner.payments.insert(hash, outcome.clone());
            Ok(outcome)
        }

        async fn payment_state(&self, payment_hash: &str) -> Result<PaymentState, BackendError> {
            let inner = self.inner.lock().expect("node");
            if inner.down {
                return Err(down());
            }
            inner
                .payments
                .get(payment_hash)
                .cloned()
                .ok_or(BackendError::Rejected("no such payment".into()))
        }

        async fn add_invoice(&self, _: u64, _: u32, _: &str) -> Result<String, BackendError> {
            unsupported()
        }

        async fn connect(&self, _: &str, _: &str) -> Result<(), BackendError> {
            unsupported()
        }

        async fn open_channel(&self, _: &OpenRequest) -> Result<String, BackendError> {
            unsupported()
        }

        async fn channels_with(&self, _: &str) -> Result<Vec<ChannelView>, BackendError> {
            unsupported()
        }

        async fn graph_node(&self, node: &str) -> Result<Option<(u32, u64)>, BackendError> {
            let inner = self.inner.lock().expect("node");
            if inner.down {
                return Err(down());
            }
            Ok(inner.nodes.get(node).copied())
        }

        async fn graph_channels(&self, node: &str) -> Result<Vec<GraphChannel>, BackendError> {
            let mut inner = self.inner.lock().expect("node");
            inner.spent += inner.slow;
            if inner.down || inner.graph_fails_for.contains(node) {
                return Err(down());
            }
            Ok(inner.graph.get(node).cloned().unwrap_or_default())
        }
    }

    /// A real regtest invoice for `amount_msat`, valid for `expiry_secs` from now, with a hash
    /// of its own. Returns the invoice and its payment hash.
    pub(crate) fn invoice(amount_msat: u64, expiry_secs: u64) -> (String, String) {
        use bitcoin::secp256k1::{Secp256k1 as BitcoinSecp, SecretKey as BitcoinKey};
        use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};
        use std::time::Duration;

        let (_, hash) = new_secret();
        let payment_hash = sha256::Hash::from_str(&hash).expect("a hash");
        let secp = BitcoinSecp::new();
        let key = BitcoinKey::from_slice(&[0x42; 32]).expect("a key");
        // Mainnet like every other test's: `claim` refuses an invoice of another chain than the
        // node's, and that one is global to all tests.
        let invoice = InvoiceBuilder::new(Currency::Bitcoin)
            .description("bond claim".into())
            .payment_hash(payment_hash)
            .payment_secret(PaymentSecret([7u8; 32]))
            .current_timestamp()
            .min_final_cltv_expiry_delta(80)
            .expiry_time(Duration::from_secs(expiry_secs))
            .amount_milli_satoshis(amount_msat)
            .build_signed(|digest| secp.sign_ecdsa_recoverable(digest, &key))
            .expect("an invoice")
            .to_string();
        (invoice, hash)
    }

    /// An empty database with every migration applied.
    pub(crate) async fn pool() -> SqlitePool {
        let _ = crate::config::MOSTRO_CONFIG.set(crate::app::context::test_utils::test_settings());
        // One connection: an in-memory SQLite database is per connection.
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("a database");
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .expect("migrations");
        pool
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{invoice, pool, MockNode};
    use super::*;
    use nostr_sdk::local_relay::{LocalRelay, WritePolicy, WritePolicyResult};
    use nostr_sdk::prelude::{Client, MachineReadablePrefix};
    use std::future::Future;
    use std::net::SocketAddr;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// One fixed "now" for the whole run: the real time, because claim invoices are real ones.
    static START: std::sync::LazyLock<u64> = std::sync::LazyLock::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("a clock")
            .as_secs()
    });

    fn now() -> u64 {
        *START
    }
    const BOND: u64 = 50_000;

    fn key() -> String {
        Keys::generate().public_key().to_hex()
    }

    fn cant_do(result: Result<(), MostroError>) -> CantDoReason {
        match result {
            Err(MostroCantDo(reason)) => reason,
            Err(other) => panic!("expected a cant-do, got {other:?}"),
            Ok(()) => panic!("expected a cant-do, got Ok"),
        }
    }

    /// One order with one bond of `payer`, as the handlers would make it.
    struct Case {
        pool: SqlitePool,
        node: Arc<MockNode>,
        order: Uuid,
        payer: String,
        recipient: String,
    }

    impl Case {
        async fn new() -> Self {
            let case = Case {
                pool: pool().await,
                node: MockNode::new(),
                order: Uuid::new_v4(),
                payer: key(),
                recipient: key(),
            };
            case.request().await;
            case
        }

        async fn request(&self) -> String {
            let trade = key();
            let req = Request {
                kind: RING,
                order_id: self.order,
                payer_identity: &self.payer,
                payer_trade_pubkey: &trade,
                amount_sat: BOND,
                cltv_delta: 300,
                expiry_secs: BOND_PAY_WINDOW_SECS,
                description: "test bond",
            };
            request(&self.pool, &*self.node, &req, now())
                .await
                .expect("a bond")
        }

        async fn bond(&self) -> Bond {
            let mut bonds = of_order(&self.pool, RING, self.order).await.expect("bonds");
            assert_eq!(bonds.len(), 1);
            bonds.remove(0)
        }

        async fn state(&self) -> (String, bool) {
            let bond = self.bond().await;
            (bond.state, bond.node_done)
        }

        /// The payer pays and the instance sees it.
        async fn lock(&self) -> Bond {
            self.node.pay(&self.bond().await.payment_hash);
            refresh(&self.pool, &*self.node, RING, self.order)
                .await
                .expect("refresh");
            let bond = self.bond().await;
            assert_eq!(bond.state, LOCKED);
            bond
        }

        async fn slash(&self) -> Bond {
            let bond = self.lock().await;
            let trade = key();
            let taken = slash(
                &self.pool,
                &*self.node,
                bond.id,
                &self.recipient,
                &trade,
                now(),
            )
            .await
            .expect("slash");
            assert!(taken);
            self.bond().await
        }

        async fn claim(&self, who: &str, invoice: &str) -> Result<(), MostroError> {
            claim(&self.pool, RING, self.order, who, invoice, now()).await
        }

        async fn pass(&self, now: u64) {
            housekeeping(&self.pool, &*self.node, now)
                .await
                .expect("housekeeping");
        }
    }

    fn owed_msat() -> u64 {
        payout_sat(BOND) * 1_000
    }

    #[test]
    fn every_secret_is_new_and_opens_its_own_hash() {
        use bitcoin::hex::FromHex;
        let mut seen = std::collections::HashSet::new();
        for _ in 0..64 {
            let (preimage, hash) = new_secret();
            let bytes = <[u8; 32]>::from_hex(&preimage).expect("32 bytes in hex");
            assert_ne!(bytes, [0u8; 32]);
            assert_eq!(sha256::Hash::hash(&bytes).to_string(), hash);
            // A half that repeats means that the generator did not fill the whole buffer.
            assert!(seen.insert(bytes[..16].to_vec()) && seen.insert(bytes[16..].to_vec()));
        }
    }

    #[tokio::test]
    async fn a_payer_has_one_bond_per_order_and_the_preimage_stays_here() {
        let case = Case::new().await;
        let bond = case.bond().await;
        assert_eq!(bond.state, REQUESTED);
        assert_eq!(bond.amount_sat, BOND);
        assert_eq!(case.node.hold(&bond.payment_hash), Some(HoldState::Open));
        // The invoice names the hash, never the preimage.
        let first = case.request().await;
        assert!(first.contains(&bond.payment_hash));
        assert!(!first.contains(&bond.preimage));
        // Asked again, the same invoice comes back and no second one exists.
        assert_eq!(case.request().await, first);
        assert_eq!(case.bond().await.payment_hash, bond.payment_hash);
    }

    #[tokio::test]
    async fn a_node_that_is_down_makes_no_bond() {
        let pool = pool().await;
        let node = MockNode::new();
        node.set_down(true);
        let (payer, trade) = (key(), key());
        let order = Uuid::new_v4();
        let req = Request {
            kind: RING,
            order_id: order,
            payer_identity: &payer,
            payer_trade_pubkey: &trade,
            amount_sat: BOND,
            cltv_delta: 300,
            expiry_secs: BOND_PAY_WINDOW_SECS,
            description: "test bond",
        };
        assert!(request(&pool, &*node, &req, now()).await.is_err());
        assert!(of_order(&pool, RING, order).await.unwrap().is_empty());
        assert!(!any_open(&pool).await.unwrap());
    }

    #[tokio::test]
    async fn a_paid_bond_is_locked_and_an_expired_one_is_released() {
        let case = Case::new().await;
        // Not paid yet: nothing changes.
        refresh(&case.pool, &*case.node, RING, case.order)
            .await
            .unwrap();
        assert_eq!(case.state().await.0, REQUESTED);
        assert!(any_open(&case.pool).await.unwrap());
        case.lock().await;

        let unpaid = Case::new().await;
        unpaid.node.time_out(&unpaid.bond().await.payment_hash);
        refresh(&unpaid.pool, &*unpaid.node, RING, unpaid.order)
            .await
            .unwrap();
        assert_eq!(unpaid.state().await, (RELEASED.to_string(), true));
        assert!(!any_open(&unpaid.pool).await.unwrap());

        // A locked payment that ran into its timeout is back with the payer: released too.
        let timed_out = Case::new().await;
        let bond = timed_out.lock().await;
        timed_out.node.time_out(&bond.payment_hash);
        refresh(&timed_out.pool, &*timed_out.node, RING, timed_out.order)
            .await
            .unwrap();
        assert_eq!(timed_out.state().await, (RELEASED.to_string(), true));

        // While the node is down nothing is decided.
        let blind = Case::new().await;
        blind.node.set_down(true);
        assert!(refresh(&blind.pool, &*blind.node, RING, blind.order)
            .await
            .is_err());
        assert_eq!(blind.state().await.0, REQUESTED);
    }

    #[tokio::test]
    async fn a_release_cancels_the_invoice_and_survives_a_node_that_is_down() {
        let case = Case::new().await;
        let bond = case.lock().await;
        release(&case.pool, &*case.node, bond.id).await.unwrap();
        assert_eq!(case.state().await, (RELEASED.to_string(), true));
        assert_eq!(
            case.node.hold(&bond.payment_hash),
            Some(HoldState::Canceled)
        );
        // Again: nothing happens, and a released bond cannot be taken.
        release(&case.pool, &*case.node, bond.id).await.unwrap();
        let taken = slash(&case.pool, &*case.node, bond.id, &key(), &key(), now())
            .await
            .unwrap();
        assert!(!taken);
        assert_eq!(case.state().await.0, RELEASED);

        // Node down: the row says released, the cancel is owed, and housekeeping makes it.
        let late = Case::new().await;
        let bond = late.lock().await;
        late.node.set_down(true);
        release(&late.pool, &*late.node, bond.id).await.unwrap();
        assert_eq!(late.state().await, (RELEASED.to_string(), false));
        assert!(any_open(&late.pool).await.unwrap());
        late.pass(now()).await;
        assert_eq!(late.state().await, (RELEASED.to_string(), false));
        late.node.set_down(false);
        assert_eq!(
            late.node.hold(&bond.payment_hash),
            Some(HoldState::Accepted)
        );
        late.pass(now()).await;
        assert_eq!(late.state().await, (RELEASED.to_string(), true));
        assert_eq!(
            late.node.hold(&bond.payment_hash),
            Some(HoldState::Canceled)
        );
        assert!(!any_open(&late.pool).await.unwrap());

        // An unpaid bond can be released as well.
        let unpaid = Case::new().await;
        release_all(&unpaid.pool, &*unpaid.node, RING, unpaid.order)
            .await
            .unwrap();
        assert_eq!(unpaid.state().await, (RELEASED.to_string(), true));
    }

    #[tokio::test]
    async fn only_a_locked_bond_is_taken_and_only_once() {
        // Not paid: there is nothing to take.
        let unpaid = Case::new().await;
        let bond = unpaid.bond().await;
        let taken = slash(&unpaid.pool, &*unpaid.node, bond.id, &key(), &key(), now())
            .await
            .unwrap();
        assert!(!taken);
        assert_eq!(unpaid.state().await.0, REQUESTED);
        assert_eq!(unpaid.node.hold(&bond.payment_hash), Some(HoldState::Open));

        let case = Case::new().await;
        let bond = case.slash().await;
        assert_eq!((bond.state.as_str(), bond.node_done), (SLASHED, true));
        assert!(bond.was_taken());
        assert_eq!(bond.recipient_identity.as_deref(), Some(&*case.recipient));
        assert_eq!(case.node.hold(&bond.payment_hash), Some(HoldState::Settled));
        // A second taker gets nothing, and the recipient does not change.
        let again = slash(&case.pool, &*case.node, bond.id, &key(), &key(), now())
            .await
            .unwrap();
        assert!(!again);
        assert_eq!(
            case.bond().await.recipient_identity.as_deref(),
            Some(&*case.recipient)
        );
        // Nor can it be released any more.
        release(&case.pool, &*case.node, bond.id).await.unwrap();
        assert_eq!(case.state().await.0, SLASHED);
        assert_eq!(case.node.hold(&bond.payment_hash), Some(HoldState::Settled));
    }

    #[tokio::test]
    async fn a_settle_that_could_not_reach_the_node_is_repeated() {
        let case = Case::new().await;
        let bond = case.lock().await;
        case.node.set_down(true);
        let taken = slash(
            &case.pool,
            &*case.node,
            bond.id,
            &case.recipient,
            &key(),
            now(),
        )
        .await
        .unwrap();
        assert!(!taken, "the node has not settled it yet");
        assert_eq!(case.state().await, (SLASHED.to_string(), false));
        // Not settled yet: a claim has to wait.
        let (claim_invoice, _) = invoice(owed_msat(), 3_600);
        assert_eq!(
            cant_do(case.claim(&case.recipient, &claim_invoice).await),
            CantDoReason::NotAllowedByStatus
        );
        case.node.set_down(false);
        case.pass(now()).await;
        assert_eq!(case.state().await, (SLASHED.to_string(), true));
        assert_eq!(case.node.hold(&bond.payment_hash), Some(HoldState::Settled));
        case.claim(&case.recipient, &claim_invoice).await.unwrap();
    }

    #[tokio::test]
    async fn a_bond_whose_payment_timed_out_before_the_settle_is_owed_to_nobody() {
        let case = Case::new().await;
        let bond = case.lock().await;
        case.node.set_down(true);
        slash(
            &case.pool,
            &*case.node,
            bond.id,
            &case.recipient,
            &key(),
            now(),
        )
        .await
        .unwrap();
        // The node let the payment go while it could not be reached.
        case.node.time_out(&bond.payment_hash);
        case.node.set_down(false);
        case.pass(now()).await;
        assert_eq!(case.state().await, (RELEASED.to_string(), true));
        let (claim_invoice, _) = invoice(owed_msat(), 3_600);
        assert_eq!(
            cant_do(case.claim(&case.recipient, &claim_invoice).await),
            CantDoReason::IsNotYourOrder
        );
        assert!(case.node.sent().is_empty());
    }

    #[tokio::test]
    async fn a_bond_is_not_taken_when_its_payment_had_already_gone_back() {
        let case = Case::new().await;
        let bond = case.lock().await;
        case.node.time_out(&bond.payment_hash);
        let taken = slash(&case.pool, &*case.node, bond.id, &key(), &key(), now())
            .await
            .unwrap();
        assert!(!taken);
        assert_eq!(case.state().await, (RELEASED.to_string(), true));
    }

    #[tokio::test]
    async fn a_settle_is_not_repeated_for_an_invoice_the_node_has_deleted() {
        let case = Case::new().await;
        let bond = case.lock().await;
        case.node.set_down(true);
        slash(&case.pool, &*case.node, bond.id, &key(), &key(), now())
            .await
            .unwrap();
        // The payment went back meanwhile, and this node deletes cancelled invoices.
        case.node.forget(&bond.payment_hash);
        case.node.set_down(false);
        case.pass(now()).await;
        assert_eq!(case.state().await, (RELEASED.to_string(), true));
    }

    #[tokio::test]
    async fn a_release_is_not_repeated_for_an_invoice_the_node_has_deleted() {
        let case = Case::new().await;
        let bond = case.lock().await;
        case.node.forget(&bond.payment_hash);
        release(&case.pool, &*case.node, bond.id).await.unwrap();
        assert_eq!(case.state().await, (RELEASED.to_string(), true));
    }

    #[tokio::test]
    async fn an_unpaid_bond_is_over_once_the_node_has_deleted_its_invoice() {
        let case = Case::new().await;
        case.node.forget(&case.bond().await.payment_hash);
        refresh(&case.pool, &*case.node, RING, case.order)
            .await
            .unwrap();
        assert_eq!(case.state().await, (RELEASED.to_string(), true));
    }

    #[tokio::test]
    async fn a_new_node_without_any_invoice_ends_the_bonds_of_the_old_one() {
        let case = Case::new().await;
        case.lock().await;
        let new = MockNode::new();
        refresh(&case.pool, &*new, RING, case.order).await.unwrap();
        assert_eq!(case.state().await, (RELEASED.to_string(), true));
    }

    #[tokio::test]
    async fn a_claim_is_paid_once_to_the_recipient_for_the_exact_amount() {
        let case = Case::new().await;
        let bond = case.slash().await;
        let (good, hash) = invoice(owed_msat(), 3_600);

        // Someone else, even the payer, is refused.
        assert_eq!(
            cant_do(case.claim(&key(), &good).await),
            CantDoReason::IsNotYourOrder
        );
        assert_eq!(
            cant_do(case.claim(&case.payer, &good).await),
            CantDoReason::IsNotYourOrder
        );
        // The whole bond, one satoshi more, one less, no amount: refused.
        for amount in [BOND * 1_000, owed_msat() + 1_000, owed_msat() - 1_000] {
            let (wrong, _) = invoice(amount, 3_600);
            assert_eq!(
                cant_do(case.claim(&case.recipient, &wrong).await),
                CantDoReason::InvalidAmount
            );
        }
        // Not an invoice, and one that expires too soon to be paid.
        assert_eq!(
            cant_do(case.claim(&case.recipient, "lnbcrt1notaninvoice").await),
            CantDoReason::InvalidInvoice
        );
        let (short, _) = invoice(owed_msat(), 60);
        assert_eq!(
            cant_do(case.claim(&case.recipient, &short).await),
            CantDoReason::InvalidInvoice
        );
        assert_eq!(case.state().await.0, SLASHED);
        assert!(case.node.sent().is_empty());

        case.claim(&case.recipient, &good).await.unwrap();
        assert_eq!(case.state().await.0, CLAIMED);
        assert!(any_open(&case.pool).await.unwrap());
        // While a payout is under way no other invoice is taken.
        let (second, _) = invoice(owed_msat(), 3_600);
        assert_eq!(
            cant_do(case.claim(&case.recipient, &second).await),
            CantDoReason::NotAllowedByStatus
        );

        case.pass(now()).await;
        assert_eq!(case.state().await.0, PAID);
        // One payment: that invoice, with the fee capped at the routing reserve.
        assert_eq!(
            case.node.sent(),
            vec![(good.clone(), routing_reserve_sat(BOND) * 1_000)]
        );
        assert!(matches!(
            case.node.payment_state(&hash).await,
            Ok(PaymentState::Succeeded { .. })
        ));
        // More passes and more claims pay nothing more.
        case.pass(now() + 60).await;
        assert_eq!(
            cant_do(case.claim(&case.recipient, &second).await),
            CantDoReason::NotAllowedByStatus
        );
        case.pass(now() + 120).await;
        assert_eq!(case.node.sent().len(), 1);
        assert_eq!(case.bond().await.payout_attempts, 1);
        assert_eq!(case.node.hold(&bond.payment_hash), Some(HoldState::Settled));
        assert!(!any_open(&case.pool).await.unwrap());
    }

    #[tokio::test]
    async fn a_payout_in_flight_is_never_sent_again() {
        let case = Case::new().await;
        case.slash().await;
        let (good, hash) = invoice(owed_msat(), 3_600);
        case.claim(&case.recipient, &good).await.unwrap();
        case.node.set_pay_outcome(Some(PaymentState::InFlight));
        case.pass(now()).await;
        assert_eq!(case.state().await.0, CLAIMED);
        assert_eq!(case.node.sent().len(), 1);
        // Still in flight on later passes, even past the invoice's expiry: nothing is sent and
        // no other invoice is taken.
        case.pass(now() + 60).await;
        case.pass(now() + 7_200).await;
        assert_eq!(case.state().await.0, CLAIMED);
        assert_eq!(case.node.sent().len(), 1);
        let (second, _) = invoice(owed_msat(), 3_600);
        assert_eq!(
            cant_do(case.claim(&case.recipient, &second).await),
            CantDoReason::NotAllowedByStatus
        );
        // The node cannot be asked: nothing is decided.
        case.node.set_down(true);
        case.pass(now() + 7_260).await;
        assert_eq!(case.state().await.0, CLAIMED);
        case.node.set_down(false);
        // It lands.
        case.node.set_payment(
            &hash,
            PaymentState::Succeeded {
                preimage: "11".repeat(32),
            },
        );
        case.pass(now() + 7_320).await;
        assert_eq!(case.state().await.0, PAID);
        assert_eq!(case.node.sent().len(), 1);
    }

    #[tokio::test]
    async fn a_failed_payout_lets_the_recipient_send_another_invoice() {
        let case = Case::new().await;
        case.slash().await;
        let (first, _) = invoice(owed_msat(), 3_600);
        case.claim(&case.recipient, &first).await.unwrap();
        case.node.set_pay_outcome(Some(PaymentState::Failed {
            reason: "no route".into(),
        }));
        case.pass(now()).await;
        assert_eq!(case.state().await.0, SLASHED);
        assert_eq!(case.bond().await.payout_attempts, 1);

        // A payout the node never started, and whose invoice has expired, is dropped too.
        let (second, _) = invoice(owed_msat(), 3_600);
        case.claim(&case.recipient, &second).await.unwrap();
        case.node.set_down(true);
        case.pass(now()).await;
        assert_eq!(case.state().await.0, CLAIMED);
        case.node.set_down(false);
        case.pass(now() + 3_700).await;
        assert_eq!(case.state().await.0, SLASHED);
        assert_eq!(case.node.sent().len(), 1);

        case.node.set_pay_outcome(None);
        let (third, _) = invoice(owed_msat(), 3_600);
        case.claim(&case.recipient, &third).await.unwrap();
        case.pass(now()).await;
        assert_eq!(case.state().await.0, PAID);
        let sent = case.node.sent();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[1].0, third);
        assert_eq!(case.bond().await.payout_attempts, 3);
    }

    #[tokio::test]
    async fn payouts_stop_after_too_many_attempts() {
        let case = Case::new().await;
        case.slash().await;
        case.node.set_pay_outcome(Some(PaymentState::Failed {
            reason: "no route".into(),
        }));
        for _ in 0..MAX_PAYOUT_ATTEMPTS {
            let (next, _) = invoice(owed_msat(), 3_600);
            case.claim(&case.recipient, &next).await.unwrap();
            case.pass(now()).await;
            assert_eq!(case.state().await.0, SLASHED);
        }
        let (one_more, _) = invoice(owed_msat(), 3_600);
        assert_eq!(
            cant_do(case.claim(&case.recipient, &one_more).await),
            CantDoReason::NotAllowedByStatus
        );
    }

    #[tokio::test]
    async fn an_unclaimed_bond_is_forfeited_after_the_claim_window() {
        let case = Case::new().await;
        case.slash().await;
        case.pass(now() + BOND_CLAIM_WINDOW_SECS - 1).await;
        assert_eq!(case.state().await.0, SLASHED);
        case.pass(now() + BOND_CLAIM_WINDOW_SECS).await;
        assert_eq!(case.state().await.0, FORFEITED);
        assert!(case.bond().await.was_taken());
        let (late, _) = invoice(owed_msat(), 3_600);
        assert_eq!(
            cant_do(case.claim(&case.recipient, &late).await),
            CantDoReason::NotAllowedByStatus
        );
        case.pass(now() + BOND_CLAIM_WINDOW_SECS + 60).await;
        assert!(case.node.sent().is_empty());

        // A payout under way is not cut off by the window.
        let busy = Case::new().await;
        busy.slash().await;
        let (good, _) = invoice(owed_msat(), 3_600);
        busy.claim(&busy.recipient, &good).await.unwrap();
        forfeit_unclaimed(&busy.pool, now() + BOND_CLAIM_WINDOW_SECS + 1)
            .await
            .unwrap();
        assert_eq!(busy.state().await.0, CLAIMED);
    }

    #[tokio::test]
    async fn the_claim_window_starts_once_the_node_has_settled_the_bond() {
        let case = Case::new().await;
        let bond = case.lock().await;
        case.node.set_down(true);
        slash(
            &case.pool,
            &*case.node,
            bond.id,
            &case.recipient,
            &key(),
            now(),
        )
        .await
        .unwrap();
        case.node.set_down(false);
        // Nobody could claim it before this pass.
        let settled = now() + BOND_CLAIM_WINDOW_SECS + 1;
        case.pass(settled).await;
        assert_eq!(case.state().await, (SLASHED.to_string(), true));
        case.pass(settled + BOND_CLAIM_WINDOW_SECS - 1).await;
        assert_eq!(case.state().await.0, SLASHED);
        case.pass(settled + BOND_CLAIM_WINDOW_SECS).await;
        assert_eq!(case.state().await.0, FORFEITED);
    }

    #[tokio::test]
    async fn the_graph_snapshot_is_written_once_and_only_matching_channels_count() {
        let case = Case::new().await;
        let bond = case.lock().await;
        let (a, b, c) = (key(), key(), key());
        case.node.announce(&a, &b, 1_000_000, "aa:0");
        case.node.announce(&a, &b, 2_000_000, "bb:1");
        case.node.announce(&a, &c, 1_000_000, "cc:0");
        let between = channels_between(&*case.node, &a, &b, 1_000_000)
            .await
            .unwrap();
        assert_eq!(between, vec!["aa:0".to_string()]);
        // Seen from the other end too, and nothing for a node the graph does not have.
        assert_eq!(
            channels_between(&*case.node, &b, &a, 1_000_000)
                .await
                .unwrap(),
            between
        );
        assert!(channels_between(&*case.node, &key(), &a, 1_000_000)
            .await
            .unwrap()
            .is_empty());

        note_graph_before(&case.pool, bond.id, &between)
            .await
            .unwrap();
        note_graph_before(&case.pool, bond.id, &["zz:9".to_string()])
            .await
            .unwrap();
        assert_eq!(case.bond().await.graph_before, between);
    }

    #[test]
    fn bonds_are_refused_off_test_chains() {
        let off = LiquiditySettings::default();
        let on = LiquiditySettings {
            bonds: true,
            ..LiquiditySettings::default()
        };
        let chain = |name: &str| vec![name.to_string()];
        for name in ["regtest", "testnet", "testnet4", "signet"] {
            assert_eq!(bonds_startup_refusal(&on, &chain(name)), None, "{name}");
        }
        for name in ["mainnet", "bitcoin", "Mainnet", "", "simnet"] {
            assert!(bonds_startup_refusal(&on, &chain(name)).is_some(), "{name}");
        }
        assert!(bonds_startup_refusal(&on, &[]).is_some());
        // Only the first chain counts, as for dev fees.
        assert!(bonds_startup_refusal(&on, &["mainnet".into(), "regtest".into()]).is_some());
        // Bonds off: nothing is refused anywhere.
        assert_eq!(bonds_startup_refusal(&off, &chain("mainnet")), None);
        assert_eq!(bonds_startup_refusal(&off, &[]), None);
    }

    #[test]
    fn bonds_are_off_unless_the_settings_turn_them_on() {
        let absent = parse_settings("[mostro]\nfee = 0.0\n").unwrap();
        assert_eq!(absent, LiquiditySettings::default());
        assert!(!absent.bonds);
        assert!(allowed(&absent, 0));
        assert!(!allowed(&absent, 1_000));

        let empty = parse_settings("[liquidity]\n").unwrap();
        assert!(!empty.bonds);

        let on = parse_settings("[liquidity]\nbonds = true\nmax_bond_sat = 20000\n").unwrap();
        assert!(on.bonds);
        assert!(allowed(&on, 20_000));
        assert!(!allowed(&on, 20_001));
        assert!(allowed(&on, 0));

        // A misspelt key is an error, not a silent default.
        assert!(parse_settings("[liquidity]\nbond = true\n").is_err());

        // The lease bond window: 48 hours unless set, and never outside a minute to 48 hours.
        assert_eq!(on.lease_bond_window_secs, 172_800);
        let short = parse_settings("[liquidity]\nlease_bond_window_secs = 120\n").unwrap();
        assert_eq!(short.lease_bond_window_secs, 120);
        assert!(parse_settings("[liquidity]\nlease_bond_window_secs = 59\n").is_err());
        assert!(parse_settings("[liquidity]\nlease_bond_window_secs = 172801\n").is_err());

        // The verdict's grace: six blocks unless set, at most a day's worth.
        assert_eq!(on.bond_grace_blocks, 6);
        let none = parse_settings("[liquidity]\nbond_grace_blocks = 0\n").unwrap();
        assert_eq!(none.bond_grace_blocks, 0);
        assert!(parse_settings("[liquidity]\nbond_grace_blocks = 145\n").is_err());
    }

    #[test]
    fn a_line_that_cannot_be_read_is_named_and_never_shown() {
        // Made of short words, as the name of a setting is.
        const SECRET: &str = "this_value_must_stay_unseen";
        for text in [
            // The whole file is read here, so the broken line can be one of another section.
            format!("[nostr]\nnsec_privkey = '{SECRET}\n"),
            format!("[nostr]\nnsec_privkey = {SECRET}\n"),
            format!("[liquidity]\nbonds = '{SECRET}'\n"),
            format!("[liquidity]\nmax_bond_sat = ['{SECRET}']\n"),
            // The value stands where its key belongs.
            format!("[liquidity]\n{SECRET} = 1\n"),
        ] {
            let error = parse_settings(&text).unwrap_err();
            let shown = error.to_string();
            assert!(!shown.contains(SECRET), "{shown}");
            assert!(!format!("{error:?}").contains(SECRET), "{error:?}");
            assert!(
                shown.contains("[liquidity]: settings.toml line 2, column "),
                "{shown}"
            );
        }
    }

    #[tokio::test]
    async fn a_verdict_waits_its_grace_from_the_block_it_first_fell_due() {
        let pool = pool().await;
        let ring = Uuid::new_v4();
        let lease = Uuid::new_v4();
        // Due at 100: not before 106, wherever it is asked from.
        assert!(!grace_over(&pool, RING, ring, 100, 6).await.unwrap());
        assert!(!grace_over(&pool, RING, ring, 105, 6).await.unwrap());
        assert!(grace_over(&pool, RING, ring, 106, 6).await.unwrap());
        assert!(grace_over(&pool, RING, ring, 200, 6).await.unwrap());
        // Each order counts from its own first call; a lease is not a ring of the same id.
        assert!(!grace_over(&pool, LEASE, ring, 106, 6).await.unwrap());
        assert!(!grace_over(&pool, LEASE, lease, 150, 6).await.unwrap());
        assert!(grace_over(&pool, LEASE, lease, 156, 6).await.unwrap());
        // No grace: at once, and nothing is recorded.
        let other = Uuid::new_v4();
        assert!(grace_over(&pool, RING, other, 1, 0).await.unwrap());
        let rows: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM liquidity_verdict_waits WHERE order_id = ?")
                .bind(other.to_string())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(rows, 0);
    }

    #[tokio::test]
    async fn the_instance_binding_is_signed_by_its_node_for_its_key() {
        let node = MockNode::new();
        let keys = Keys::generate();
        let event = node_binding_event(&*node, &keys, now()).await.unwrap();
        assert_eq!(event.pubkey, keys.public_key());
        let seen = SignedStatement::from_event(&event).expect("verifies");
        assert_eq!(seen.statement.node_pubkey.to_string(), node.pubkey());
        assert_eq!(seen.statement.network, Network::Regtest);
        assert_eq!(seen.statement.action, BindingAction::Bind);
    }

    #[tokio::test]
    async fn a_bond_invoice_can_be_paid_for_a_second_to_an_hour() {
        let pool = pool().await;
        let node = MockNode::new();
        for (asked, given) in [
            (0, 1),
            (1, 1),
            (1_800, 1_800),
            (3_600, 3_600),
            (u64::MAX, 3_600),
        ] {
            let order_id = Uuid::new_v4();
            let req = Request {
                kind: RING,
                order_id,
                payer_identity: &key(),
                payer_trade_pubkey: &key(),
                amount_sat: BOND,
                cltv_delta: 300,
                expiry_secs: asked,
                description: "test bond",
            };
            request(&pool, &*node, &req, now()).await.unwrap();
            let bonds = of_order(&pool, RING, order_id).await.unwrap();
            assert_eq!(node.expiry(&bonds[0].payment_hash), Some(given), "{asked}");
        }
    }

    // ---- the instance's node binding ---------------------------------------------------------

    /// What `node` signs about `of`, as `by` publishes it.
    async fn word(
        node: &MockNode,
        action: BindingAction,
        network: Network,
        (of, by): (&Keys, &Keys),
        at: u64,
    ) -> Event {
        let node_pubkey = secp256k1::PublicKey::from_str(&node.pubkey()).unwrap();
        let statement =
            Statement::new(action, network, &of.public_key().to_hex(), node_pubkey, at).unwrap();
        let node_signature = node
            .sign_message(statement.text().as_bytes())
            .await
            .unwrap();
        SignedStatement {
            statement,
            node_signature,
        }
        .to_event_builder()
        .finalize(by)
        .unwrap()
    }

    #[tokio::test]
    async fn the_nodes_newest_word_decides_what_becomes_of_our_binding() {
        use BindingAction::{Bind, Revoke};
        use Network::{Regtest, Signet};

        let node = MockNode::new();
        let (us, them) = (Keys::generate(), Keys::generate());
        let t = now();
        let says = |action, network, of: &Keys, at| {
            let (node, of) = (node.clone(), of.clone());
            async move {
                // Published by a stranger where that is allowed: it counts all the same.
                let by = match action {
                    Bind => of.clone(),
                    Revoke => Keys::generate(),
                };
                let event = word(&node, action, network, (&of, &by), at).await;
                SignedStatement::from_event(&event).unwrap()
            }
        };
        let ours = says(Bind, Regtest, &us, t).await;
        let look = t + 600;
        let decide = |held: &[&SignedStatement], at: u64| {
            let held: Vec<_> = held.iter().map(|signed| (*signed).clone()).collect();
            match after_look(Some(&held), &ours, t, at) {
                AfterLook::Leave => ("leave", 0),
                AfterLook::SendAgain => ("send again", 0),
                AfterLook::Renew(newest) => ("renew", newest.statement.created_at),
                AfterLook::Stop(newest) => ("stop", newest.statement.created_at),
            }
        };

        // Nothing could be asked, or there is nothing there.
        assert_eq!(after_look(None, &ours, t, look), AfterLook::Leave);
        assert_eq!(decide(&[], look), ("send again", 0));

        // Ours, or another one of our key.
        let ours_later = says(Bind, Regtest, &us, t + 60).await;
        let theirs_before = says(Bind, Regtest, &them, t - 60).await;
        assert_eq!(decide(&[&ours], look), ("leave", 0));
        assert_eq!(decide(&[&ours_later], look), ("leave", 0));
        assert_eq!(decide(&[&theirs_before, &ours], look), ("leave", 0));
        // Ours is the newest, and the relays do not show it: only an older one against us.
        let elsewhere_before = says(Bind, Signet, &us, t - 60).await;
        let ours_before = says(Bind, Regtest, &us, t - 90).await;
        assert_eq!(decide(&[&theirs_before], look), ("send again", 0));
        assert_eq!(decide(&[&elsewhere_before], look), ("send again", 0));
        let both_before = [&ours_before, &theirs_before];
        assert_eq!(decide(&both_before, look), ("send again", 0));
        assert_eq!(decide(&[&ours_before], look), ("leave", 0));

        // Another key, or another network.
        let theirs = says(Bind, Regtest, &them, t + 90).await;
        let elsewhere = says(Bind, Signet, &us, t + 90).await;
        assert_eq!(decide(&[&ours, &theirs], look), ("renew", t + 90));
        assert_eq!(decide(&[&theirs, &ours_later], look), ("renew", t + 90));
        assert_eq!(decide(&[&elsewhere, &ours], look), ("renew", t + 90));
        // Only once ours would be the newer one.
        assert_eq!(decide(&[&theirs], t + 90), ("leave", 0));
        assert_eq!(decide(&[&theirs], t + 91), ("renew", t + 90));
        let ahead = says(Bind, Regtest, &them, look + 300).await;
        assert_eq!(decide(&[&ours, &ahead], look), ("leave", 0));
        assert_eq!(decide(&[&ours, &ahead], look + 600), ("renew", look + 300));

        // A revocation since our first binding, of whichever key and whatever came after it.
        let revoked = says(Revoke, Regtest, &us, t + 80).await;
        let revoked_before = says(Revoke, Regtest, &us, t - 30).await;
        let revoked_with_ours = says(Revoke, Regtest, &them, t).await;
        assert_eq!(decide(&[&revoked], look), ("stop", t + 80));
        assert_eq!(decide(&[&ours_later, &revoked], look), ("stop", t + 80));
        assert_eq!(decide(&[&ours, &revoked_with_ours], look), ("stop", t));
        assert_eq!(decide(&[&revoked_before, &ours], look), ("leave", 0));
        assert_eq!(decide(&[&revoked, &theirs], look), ("stop", t + 80));
        assert_eq!(decide(&[&theirs, &revoked], look), ("stop", t + 80));
        // One from before this run was answered by starting it with bonds on.
        assert_eq!(decide(&[&revoked_before], look), ("send again", 0));
        assert_eq!(decide(&[&revoked_before, &theirs], look), ("renew", t + 90));
        // Ours is a later one of this run, signed before the revocation could be read.
        assert_eq!(
            after_look(
                Some(&[ours.clone(), revoked_before.clone()]),
                &ours,
                t - 60,
                look
            ),
            AfterLook::Stop(&revoked_before)
        );
    }

    #[tokio::test]
    async fn a_binding_of_the_same_second_counts_against_us_whichever_ranks_higher() {
        let node = MockNode::new();
        let t = now();
        let mut keys = [Keys::generate(), Keys::generate()];
        keys.sort_by_key(|keys| keys.public_key().to_hex());
        let [low, high] = &keys;
        let bind = |network, of: &Keys| {
            let (node, of) = (node.clone(), of.clone());
            async move {
                let event = word(&node, BindingAction::Bind, network, (&of, &of), t).await;
                SignedStatement::from_event(&event).unwrap()
            }
        };

        // `latest_for_node` ranks these by key, then by network: ours is once below, once above.
        let (regtest, signet) = (Network::Regtest, Network::Signet);
        for (ours, other) in [
            ((regtest, low), (regtest, high)),
            ((regtest, high), (regtest, low)),
            ((regtest, low), (signet, low)),
            ((signet, low), (regtest, low)),
        ] {
            let ours = bind(ours.0, ours.1).await;
            let other = bind(other.0, other.1).await;
            for held in [
                vec![ours.clone(), other.clone()],
                vec![other.clone(), ours.clone()],
                vec![other.clone()],
            ] {
                assert_eq!(
                    after_look(Some(&held), &ours, t, t + 600),
                    AfterLook::Renew(&other)
                );
                // A new one dated this same second would not settle it.
                assert_eq!(after_look(Some(&held), &ours, t, t), AfterLook::Leave);
            }
        }
    }

    async fn client_of(urls: &[nostr_sdk::prelude::RelayUrl]) -> Client {
        let client = Client::default();
        for url in urls {
            client.add_relay(url.clone()).await.unwrap();
        }
        client.connect().and_wait(Duration::from_secs(5)).await;
        client
    }

    /// A relay that gives at most a hundred events for one request.
    async fn relay() -> LocalRelay {
        let relay = LocalRelay::builder()
            .max_filter_limit(100)
            .default_filter_limit(100)
            .build();
        relay.run().await.unwrap();
        relay
    }

    /// What a relay answers while it is told to take nothing.
    #[derive(Debug, Clone, Default)]
    struct Refuses(Arc<AtomicBool>);

    impl WritePolicy for Refuses {
        fn admit_event<'a>(
            &'a self,
            _event: &'a Event,
            _addr: &'a SocketAddr,
        ) -> Pin<Box<dyn Future<Output = WritePolicyResult> + Send + 'a>> {
            let refuses = self.0.load(Ordering::SeqCst);
            Box::pin(async move {
                if refuses {
                    WritePolicyResult::reject(MachineReadablePrefix::Error, "not now")
                } else {
                    WritePolicyResult::Accept
                }
            })
        }
    }

    impl Refuses {
        fn set(&self, refuses: bool) {
            self.0.store(refuses, Ordering::SeqCst);
        }

        /// An empty relay that asks this before it takes an event.
        async fn relay(&self) -> LocalRelay {
            let relay = LocalRelay::builder().write_policy(self.clone()).build();
            relay.run().await.unwrap();
            relay
        }
    }

    /// What the relays of `client` hold of the node's word, oldest first.
    async fn said(client: &Client, node: &MockNode) -> Vec<Statement> {
        let node = secp256k1::PublicKey::from_str(&node.pubkey()).unwrap();
        let held = binding_statements(client, &node, 0, now()).await;
        let held = held.expect("the relay answers").into_iter();
        let mut said: Vec<_> = held.map(|signed| signed.statement).collect();
        said.sort_by_key(|says| says.created_at);
        said
    }

    /// An instance's binding on a relay of its own, already published at `start`.
    struct Bound {
        relay: LocalRelay,
        client: Client,
        node: Arc<MockNode>,
        keys: Keys,
        own: OwnBinding,
        start: u64,
    }

    impl Bound {
        /// The same before its first pass.
        async fn unpublished() -> Self {
            let relay = relay().await;
            Bound {
                client: client_of(&[relay.url().await]).await,
                relay,
                node: MockNode::new(),
                keys: Keys::generate(),
                own: OwnBinding::default(),
                start: now() - 86_400,
            }
        }

        async fn new() -> Self {
            let mut bound = Self::unpublished().await;
            // The first one is tried again at every pass until it is out.
            bound.node.set_down(true);
            assert!(bound.step(0).await.is_err());
            assert_eq!(bound.held().await, vec![]);
            bound.node.set_down(false);
            bound.start += 10;
            bound.step(0).await.unwrap();
            assert_eq!(bound.held().await, vec![bound.own_word(0)]);
            bound
        }

        /// One pass of the scheduler, so many seconds after the start.
        async fn step(&mut self, after: u64) -> Result<(), MostroError> {
            let (node, now) = (self.node.clone(), self.start + after);
            binding_step(&mut self.own, &self.client, &*node, &self.keys, now).await
        }

        /// Another program publishes something the node signed.
        async fn publish(&self, action: BindingAction, (of, by): (&Keys, &Keys), after: i64) {
            let at = self.start.strict_add_signed(after);
            let event = word(&self.node, action, Network::Regtest, (of, by), at).await;
            self.relay.add_event(event).await.unwrap();
        }

        /// A stranger publishes an event that names the node.
        async fn publish_noise(&self, after: u64) {
            use nostr_sdk::prelude::{EventBuilder, Kind, Tag, Timestamp};

            let event = EventBuilder::new(Kind::Custom(KIND_NODE_BINDING), "")
                .tag(Tag::identifier(self.node.pubkey()))
                .custom_created_at(Timestamp::from(self.start + after))
                .finalize(&Keys::generate())
                .unwrap();
            self.relay.add_event(event).await.unwrap();
        }

        /// The statements on the relay, oldest first: what, about which key, after how long.
        async fn held(&self) -> Vec<(BindingAction, String, i64)> {
            let after = |at: u64| at.checked_signed_diff(self.start).unwrap();
            said(&self.client, &self.node)
                .await
                .into_iter()
                .map(|says| (says.action, says.nostr_pubkey, after(says.created_at)))
                .collect()
        }

        fn own_word(&self, after: i64) -> (BindingAction, String, i64) {
            let key = self.keys.public_key().to_hex();
            (BindingAction::Bind, key, after)
        }
    }

    #[tokio::test]
    async fn a_binding_that_lost_its_place_is_published_anew_at_the_next_look() {
        let mut bound = Bound::new().await;
        let other = Keys::generate();
        let their_word = |after| (BindingAction::Bind, other.public_key().to_hex(), after);
        bound
            .publish(BindingAction::Bind, (&other, &other), 60)
            .await;

        // Not before ten minutes have passed.
        bound.step(70).await.unwrap();
        bound.step(599).await.unwrap();
        let before = vec![bound.own_word(0), their_word(60)];
        assert_eq!(bound.held().await, before);
        // A node that cannot sign now: nothing changes until the next look.
        bound.node.set_down(true);
        assert!(bound.step(600).await.is_err());
        bound.node.set_down(false);
        bound.step(610).await.unwrap();
        bound.step(1_199).await.unwrap();
        assert_eq!(bound.held().await, before);

        // One new binding, dated then, and no more while it stands.
        bound.step(1_200).await.unwrap();
        let after = vec![their_word(60), bound.own_word(1_200)];
        assert_eq!(bound.held().await, after);
        for at in [1_210, 1_800, 2_400] {
            bound.step(at).await.unwrap();
        }
        assert_eq!(bound.held().await, after);
        // It is replaced once more, and put back once more.
        bound
            .publish(BindingAction::Bind, (&other, &other), 2_500)
            .await;
        bound.step(3_000).await.unwrap();
        let again = vec![their_word(2_500), bound.own_word(3_000)];
        assert_eq!(bound.held().await, again);
    }

    #[tokio::test]
    async fn a_new_binding_no_relay_took_yet_is_sent_again_with_its_date() {
        let refuses = Refuses::default();
        let mut bound = Bound::unpublished().await;
        bound.relay = refuses.relay().await;
        bound.client = client_of(&[bound.relay.url().await]).await;
        bound.step(0).await.unwrap();
        let (other, stranger) = (Keys::generate(), Keys::generate());
        let ours = bound.keys.clone();
        bound
            .publish(BindingAction::Bind, (&other, &other), 60)
            .await;
        let theirs = (BindingAction::Bind, other.public_key().to_hex(), 60);

        refuses.set(true);
        assert!(bound.step(600).await.is_err());
        let signed = bound.own.event.clone();
        assert!(bound.step(610).await.is_err());
        let before = vec![bound.own_word(0), theirs.clone()];
        assert_eq!(bound.held().await, before);
        refuses.set(false);
        bound.step(620).await.unwrap();
        assert_eq!(bound.own.event, signed);
        assert_eq!(
            bound.held().await,
            vec![theirs.clone(), bound.own_word(600)]
        );

        // The owner revoked while it had not gone out: that is the newer word.
        bound
            .publish(BindingAction::Revoke, (&ours, &stranger), 610)
            .await;
        bound.step(1_200).await.unwrap();
        assert!(bound.own.revoked);
        let revoked = (BindingAction::Revoke, ours.public_key().to_hex(), 610);
        let held = vec![theirs, bound.own_word(600), revoked];
        assert_eq!(bound.held().await, held);
    }

    #[tokio::test]
    async fn a_revocation_is_final_for_the_run() {
        let mut bound = Bound::new().await;
        let (other, stranger) = (Keys::generate(), Keys::generate());
        let ours = bound.keys.clone();
        bound
            .publish(BindingAction::Revoke, (&ours, &stranger), 60)
            .await;
        bound.step(600).await.unwrap();
        assert!(bound.own.revoked);
        let revoked = (BindingAction::Revoke, ours.public_key().to_hex(), 60);
        assert_eq!(bound.held().await, vec![bound.own_word(0), revoked.clone()]);

        // Not even when something came after it that would be answered otherwise.
        bound
            .publish(BindingAction::Bind, (&other, &other), 700)
            .await;
        for at in [1_200, 1_800, 90_000] {
            bound.step(at).await.unwrap();
        }
        let theirs = (BindingAction::Bind, other.public_key().to_hex(), 700);
        assert_eq!(bound.held().await, vec![bound.own_word(0), revoked, theirs]);
    }

    #[tokio::test]
    async fn a_revocation_counts_whatever_was_published_after_it() {
        let (other, stranger) = (Keys::generate(), Keys::generate());
        let theirs = |after| (BindingAction::Bind, other.public_key().to_hex(), after);

        // Another binding came after it, before we looked.
        let mut bound = Bound::new().await;
        let ours = bound.keys.clone();
        let revoked = (BindingAction::Revoke, ours.public_key().to_hex(), 60);
        bound
            .publish(BindingAction::Revoke, (&ours, &stranger), 60)
            .await;
        bound
            .publish(BindingAction::Bind, (&other, &other), 90)
            .await;
        for at in [600, 1_200] {
            bound.step(at).await.unwrap();
        }
        assert!(bound.own.revoked);
        let held = vec![bound.own_word(0), revoked, theirs(90)];
        assert_eq!(bound.held().await, held);

        // It reaches the relay only after we have answered another binding with a new one.
        let mut bound = Bound::new().await;
        let ours = bound.keys.clone();
        bound
            .publish(BindingAction::Bind, (&other, &other), 60)
            .await;
        bound.step(600).await.unwrap();
        bound
            .publish(BindingAction::Revoke, (&ours, &stranger), 300)
            .await;
        bound
            .publish(BindingAction::Bind, (&other, &other), 900)
            .await;
        for at in [1_200, 1_800] {
            bound.step(at).await.unwrap();
        }
        assert!(bound.own.revoked);
        let revoked = (BindingAction::Revoke, ours.public_key().to_hex(), 300);
        let held = vec![revoked, bound.own_word(600), theirs(900)];
        assert_eq!(bound.held().await, held);
    }

    #[tokio::test]
    async fn a_binding_the_relays_lost_is_sent_again_unchanged() {
        let mut bound = Bound::new().await;
        let sent = bound.own.event.clone().unwrap();
        // The relay comes back without what it held.
        bound.relay = relay().await;
        bound.client = client_of(&[bound.relay.url().await]).await;
        bound.step(599).await.unwrap();
        assert_eq!(bound.held().await, vec![]);
        bound.step(600).await.unwrap();
        assert_eq!(bound.held().await, vec![bound.own_word(0)]);

        // It comes back with what the node said before ours.
        bound.relay = relay().await;
        bound.client = client_of(&[bound.relay.url().await]).await;
        let other = Keys::generate();
        bound
            .publish(BindingAction::Bind, (&other, &other), -60)
            .await;
        bound.step(1_200).await.unwrap();
        let theirs = (BindingAction::Bind, other.public_key().to_hex(), -60);
        assert_eq!(bound.held().await, vec![theirs, bound.own_word(0)]);
        assert_eq!(bound.own.event, Some(sent));
    }

    #[tokio::test]
    async fn a_lost_binding_that_no_relay_takes_back_yet_is_sent_at_the_next_pass() {
        let mut bound = Bound::new().await;
        let sent = bound.own.event.clone();
        // The relay comes back without what it held, and takes nothing at first.
        let refuses = Refuses::default();
        bound.relay = refuses.relay().await;
        bound.client = client_of(&[bound.relay.url().await]).await;
        refuses.set(true);
        assert!(bound.step(600).await.is_err());
        assert!(bound.step(610).await.is_err());
        assert_eq!(bound.held().await, vec![]);
        refuses.set(false);
        bound.step(620).await.unwrap();
        assert_eq!(bound.held().await, vec![bound.own_word(0)]);
        assert_eq!(bound.own.event, sent);
    }

    #[tokio::test]
    async fn a_binding_that_has_not_gone_out_keeps_its_first_date() {
        let stranger = Keys::generate();
        // No relay takes it at first, and the node's owner revokes. It goes out at the next pass,
        // or a look comes first.
        for (next, went_out) in [(100, true), (600, false)] {
            let mut bound = Bound::unpublished().await;
            let ours = bound.keys.clone();
            let online = std::mem::take(&mut bound.client);
            assert!(bound.step(0).await.is_err());
            bound
                .publish(BindingAction::Revoke, (&ours, &stranger), 60)
                .await;
            bound.client = online;
            bound.step(next).await.unwrap();
            let revoked = (BindingAction::Revoke, ours.public_key().to_hex(), 60);
            let mut held = vec![revoked];
            if went_out {
                held.insert(0, bound.own_word(0));
            }
            assert_eq!(bound.held().await, held);

            // The revocation counts, and nothing goes out after it.
            bound.step(next + 600).await.unwrap();
            assert!(bound.own.revoked);
            bound.step(next + 610).await.unwrap();
            assert_eq!(bound.held().await, held);
        }
    }

    #[tokio::test]
    async fn strangers_events_do_not_hide_what_the_node_says() {
        let mut bound = Bound::new().await;
        let other = Keys::generate();
        bound
            .publish(BindingAction::Bind, (&other, &other), 60)
            .await;
        // All newer than that, and more than the relay gives for one request.
        for after in 100..350 {
            bound.publish_noise(after).await;
        }
        bound.step(600).await.unwrap();
        assert_eq!(bound.held().await.last(), Some(&bound.own_word(600)));

        // When they cannot be read past, nothing is known, and nothing is sent.
        for _ in 0..100 {
            bound.publish_noise(700).await;
        }
        let node = secp256k1::PublicKey::from_str(&bound.node.pubkey()).unwrap();
        let held = binding_statements(&bound.client, &node, bound.start, now()).await;
        assert_eq!(held, None);
        let sent = bound.own.event.clone();
        bound
            .publish(BindingAction::Bind, (&other, &other), 650)
            .await;
        bound.step(1_200).await.unwrap();
        assert_eq!(bound.own.event, sent);
    }

    #[tokio::test]
    async fn a_revocation_counts_on_a_relay_that_cannot_be_read_to_the_end() {
        let mut bound = Bound::new().await;
        let (other, stranger) = (Keys::generate(), Keys::generate());
        let ours = bound.keys.clone();
        // Its second fills all that the relay gives for one request.
        bound
            .publish(BindingAction::Revoke, (&ours, &stranger), 500)
            .await;
        for _ in 1..BINDING_PAGE {
            bound.publish_noise(500).await;
        }
        // Another relay shows only what would call for a new binding.
        let second = relay().await;
        let (by, at) = ((&other, &other), bound.start + 550);
        let theirs = word(&bound.node, BindingAction::Bind, Network::Regtest, by, at).await;
        second.add_event(theirs).await.unwrap();
        bound.client = client_of(&[bound.relay.url().await, second.url().await]).await;

        let sent = bound.own.event.clone();
        bound.step(600).await.unwrap();
        assert!(bound.own.revoked);
        assert_eq!(bound.own.event, sent);
    }

    #[tokio::test]
    async fn a_revocation_behind_a_newer_binding_and_a_flood_is_found() {
        let mut bound = Bound::new().await;
        let (other, stranger) = (Keys::generate(), Keys::generate());
        let ours = bound.keys.clone();
        bound
            .publish(BindingAction::Revoke, (&ours, &stranger), 60)
            .await;
        for after in 100..350 {
            bound.publish_noise(after).await;
        }
        bound
            .publish(BindingAction::Bind, (&other, &other), 550)
            .await;
        let sent = bound.own.event.clone();
        bound.step(600).await.unwrap();
        assert!(bound.own.revoked);
        assert_eq!(bound.own.event, sent);
    }

    #[tokio::test]
    async fn a_relay_that_gives_less_than_asked_is_not_taken_as_read_to_the_end() {
        let mut bound = Bound::unpublished().await;
        bound.relay = LocalRelay::builder().max_filter_limit(50).build();
        bound.relay.run().await.unwrap();
        bound.client = client_of(&[bound.relay.url().await]).await;
        bound.step(0).await.unwrap();
        let (other, stranger) = (Keys::generate(), Keys::generate());
        let ours = bound.keys.clone();

        // It holds a revocation, behind more events of one second than it gives at a time.
        bound
            .publish(BindingAction::Revoke, (&ours, &stranger), 60)
            .await;
        for _ in 0..60 {
            bound.publish_noise(100).await;
        }
        bound
            .publish(BindingAction::Bind, (&other, &other), 550)
            .await;
        let sent = bound.own.event.clone();
        bound.step(600).await.unwrap();
        assert!(!bound.own.revoked);
        assert_eq!(bound.own.event, sent, "nothing is signed");
        let node = secp256k1::PublicKey::from_str(&bound.node.pubkey()).unwrap();
        let held = binding_statements(&bound.client, &node, bound.start, now()).await;
        assert_eq!(held, None);
    }

    #[tokio::test]
    async fn the_schedulers_call_publishes_the_binding_and_looks_after_it() {
        use crate::app::context::test_utils::{test_settings, TestContextBuilder};

        let relay = relay().await;
        let (us, them, node) = (Keys::generate(), Keys::generate(), testing::shared());
        let ctx = TestContextBuilder::new()
            .with_pool(Arc::new(pool().await))
            .with_settings(test_settings())
            .with_nostr_client(client_of(&[relay.url().await]).await)
            .with_keys(us.clone())
            .build();
        let client = ctx.nostr_client();
        let mut own = OwnBinding::default();

        testing::BONDS_OFF
            .scope((), publish_node_binding(&ctx, &mut own))
            .await;
        assert_eq!(said(client, &node).await, vec![], "no bonds, no binding");

        publish_node_binding(&ctx, &mut own).await;
        let ours = said(client, &node).await;
        assert_eq!(ours.len(), 1);
        assert_eq!(ours[0].nostr_pubkey, us.public_key().to_hex());

        // Another key takes its place. The next pass goes on from the last one: no look is due.
        let at = ours[0].created_at + 1;
        let (bind, regtest) = (BindingAction::Bind, Network::Regtest);
        let theirs = word(&node, bind, regtest, (&them, &them), at).await;
        relay.add_event(theirs).await.unwrap();
        while chrono::Utc::now().timestamp() <= at as i64 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        publish_node_binding(&ctx, &mut own).await;
        let held = said(client, &node).await;
        assert_eq!(held.len(), 2);
        assert_eq!(held[0], ours[0]);

        // Ten minutes later there is one.
        own.looked_at -= BINDING_LOOK_EVERY_SECS;
        publish_node_binding(&ctx, &mut own).await;
        let newest = said(client, &node).await.pop().unwrap();
        assert_eq!(newest.nostr_pubkey, us.public_key().to_hex());
        assert!(newest.created_at > at);
    }

    #[tokio::test]
    async fn relays_that_do_not_answer_are_not_empty_ones() {
        use nostr_sdk::local_relay::{MockRelay, QueryPolicy, QueryPolicyResult};
        use nostr_sdk::prelude::{Filter, RelayUrl};
        use std::future::Future;
        use std::net::SocketAddr;
        use std::pin::Pin;

        #[derive(Debug)]
        struct NeverAnswers;
        impl QueryPolicy for NeverAnswers {
            fn admit_query<'a>(
                &'a self,
                _query: &'a mut Filter,
                _addr: &'a SocketAddr,
            ) -> Pin<Box<dyn Future<Output = QueryPolicyResult> + Send + 'a>> {
                Box::pin(std::future::pending())
            }
        }

        let node = secp256k1::PublicKey::from_str(&MockNode::new().pubkey()).unwrap();
        let silent = LocalRelay::builder().query_policy(NeverAnswers).build();
        silent.run().await.unwrap();
        // Nothing listens on port 1.
        let nobody = RelayUrl::parse("ws://127.0.0.1:1").unwrap();
        let client = client_of(&[silent.url().await, nobody]).await;
        let asked = std::time::Instant::now();
        assert_eq!(binding_statements(&client, &node, 0, now()).await, None);
        assert!(
            asked.elapsed() < BINDING_LOOK_TIMEOUT,
            "it does not wait on"
        );

        // One relay that answers is enough, and this one holds nothing.
        let empty = MockRelay::run().await.unwrap();
        client.add_relay(empty.url().await).await.unwrap();
        client.connect().and_wait(Duration::from_secs(5)).await;
        assert_eq!(
            binding_statements(&client, &node, 0, now()).await,
            Some(vec![])
        );
    }
}
