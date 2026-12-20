-- bipnip: when a release claimed the order, and the status it came from.
--
-- The fork's release moves an order to `settled-hold-invoice` BEFORE it settles
-- the seller's hold invoice (issue #904), and writes `hold_settled_at` only once
-- the settle returns. A row in `settled-hold-invoice` with `hold_settled_at`
-- NULL is therefore either "settled, marker not yet written" or "claimed,
-- escrow not settled". The scheduler resolves such rows against LND once the
-- claim is older than a grace window (`release_claimed_at`), and hands an
-- unsettled claim back to the status it came from (`release_prior_status`).
--
-- NULL in both for orders claimed before this migration: the scheduler treats
-- them as old, looks them up, and only alerts where it cannot hand them back.
ALTER TABLE orders ADD COLUMN release_claimed_at integer;
ALTER TABLE orders ADD COLUMN release_prior_status varchar(32);
