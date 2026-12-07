-- Why an attempt was refused. Without it the judge sees that a request was
-- denied but not what was wrong with it, and a perfectly ordinary task looks
-- like a refused one rephrased.
ALTER TABLE spawn_attempts ADD COLUMN deny_reason text;
