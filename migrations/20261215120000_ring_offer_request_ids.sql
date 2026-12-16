-- The request id a ring offer came under, so that the same offer sent again gets its first ring back
-- (bipnip #108), its 64 bits kept as a signed integer. Rings stored before it have none and are never
-- matched.
ALTER TABLE ring_offers ADD COLUMN request_id integer;
CREATE INDEX IF NOT EXISTS idx_ring_offers_resend ON ring_offers (creator_identity, request_id);
