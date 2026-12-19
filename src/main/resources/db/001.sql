CREATE TABLE IF NOT EXISTS entries (
    kind VARCHAR(80) NOT NULL,
    entry_id VARCHAR(512) NOT NULL,
    payload BINARY LARGE OBJECT NOT NULL,
    PRIMARY KEY (kind, entry_id)
);
