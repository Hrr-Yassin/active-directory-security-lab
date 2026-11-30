CREATE TABLE model_usage (
    id TEXT PRIMARY KEY,
    organization TEXT NOT NULL,
    project TEXT NOT NULL,
    actor TEXT NOT NULL,
    provider TEXT NOT NULL,
    day TEXT NOT NULL,
    status TEXT NOT NULL,
    reserved_tokens INTEGER NOT NULL CHECK (reserved_tokens >= 0),
    reserved_cost_micros INTEGER NOT NULL CHECK (reserved_cost_micros >= 0),
    input_tokens INTEGER,
    output_tokens INTEGER,
    cost_micros INTEGER
);
CREATE INDEX model_usage_daily ON model_usage (organization,project,provider,day);
