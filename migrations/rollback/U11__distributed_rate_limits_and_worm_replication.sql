-- =============================================================================
-- Rollback: U11__distributed_rate_limits_and_worm_replication.sql
-- Inverse of V11__distributed_rate_limits_and_worm_replication.sql
-- =============================================================================

DROP TABLE IF EXISTS audit.worm_replication_checkpoints;
DROP TABLE IF EXISTS defense.distributed_rate_buckets;
