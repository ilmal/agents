-- Finished agents' pods, ServiceAccounts and NetworkPolicies are deleted a
-- while after the result arrives; the row and its audit trail stay.
ALTER TABLE agents ADD COLUMN reaped_at timestamptz;
