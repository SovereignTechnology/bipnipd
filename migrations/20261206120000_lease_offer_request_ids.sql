-- The request id an offer came under, so that the same offer sent again gets its first order back
-- (bipnip #83), its 64 bits kept as a signed integer. Offers stored before it have none and are never
-- matched.
ALTER TABLE lease_offers ADD COLUMN request_id integer;
CREATE INDEX IF NOT EXISTS idx_lease_offers_resend
  ON lease_offers (seller_identity, seller_trade_pubkey, request_id);
