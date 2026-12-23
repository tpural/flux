-- The honeypot's attackers. `events` is a lasting copy of what tremolo keeps for 30 days; the other
-- tables are worked out from it and can be rebuilt. Only campaigns.name and .notes are yours to edit.
CREATE TABLE IF NOT EXISTS sync_state (key text PRIMARY KEY, value text NOT NULL);

CREATE TABLE IF NOT EXISTS events (
    id      text PRIMARY KEY,           -- hash of the event, so reading it twice adds nothing
    at      timestamptz NOT NULL,
    session uuid NOT NULL,
    src_ip  inet NOT NULL,
    type    text NOT NULL,
    data    jsonb NOT NULL,
    pending boolean NOT NULL DEFAULT true
);
CREATE INDEX IF NOT EXISTS events_session ON events (session, at);
CREATE INDEX IF NOT EXISTS events_pending ON events (session) WHERE pending;

CREATE TABLE IF NOT EXISTS own_addresses (src_ip inet PRIMARY KEY);

CREATE TABLE IF NOT EXISTS visits (
    session        uuid PRIMARY KEY,
    src_ip         inet NOT NULL,
    persona        text,
    started_at     timestamptz NOT NULL,
    ended_at       timestamptz,
    client         text,
    hassh          text,
    attempts       int NOT NULL,
    logged_in      boolean NOT NULL,
    username       text,
    password       text,
    commands       int NOT NULL,
    typical_gap_ms int
);
CREATE INDEX IF NOT EXISTS visits_ip ON visits (src_ip, started_at);

CREATE TABLE IF NOT EXISTS commands (
    session uuid NOT NULL REFERENCES visits ON DELETE CASCADE,
    n       int NOT NULL,
    line    text NOT NULL,
    PRIMARY KEY (session, n)
);

CREATE TABLE IF NOT EXISTS signals (
    id    bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind  text NOT NULL,
    hash  text NOT NULL,
    value text NOT NULL,
    UNIQUE (kind, hash)
);

CREATE TABLE IF NOT EXISTS sightings (
    signal_id bigint NOT NULL REFERENCES signals,
    session   uuid NOT NULL REFERENCES visits ON DELETE CASCADE,
    PRIMARY KEY (signal_id, session)
);
CREATE INDEX IF NOT EXISTS sightings_session ON sightings (session);

CREATE TABLE IF NOT EXISTS links (
    a       inet NOT NULL,
    b       inet NOT NULL,
    score   real NOT NULL,
    reasons jsonb NOT NULL,
    PRIMARY KEY (a, b)
);

CREATE TABLE IF NOT EXISTS campaigns (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name       text,
    notes      text,
    active     boolean NOT NULL DEFAULT true,   -- false: nothing has linked them for 90 days
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS campaign_members (
    campaign_id bigint NOT NULL REFERENCES campaigns ON DELETE CASCADE,
    src_ip      inet NOT NULL,
    PRIMARY KEY (campaign_id, src_ip)
);

CREATE OR REPLACE VIEW campaign_summary AS
SELECT c.id, c.name, c.notes, c.active,
       count(DISTINCT m.src_ip) AS addresses,
       array_agg(DISTINCT host(m.src_ip)) AS members,
       count(v.session) AS visits,
       min(v.started_at) AS first_seen, max(v.started_at) AS last_seen,
       (SELECT jsonb_object_agg(kind, n) FROM (
            SELECT r.key AS kind, count(*) AS n
            FROM links l CROSS JOIN LATERAL jsonb_each(l.reasons) r
            WHERE l.a IN (SELECT src_ip FROM campaign_members WHERE campaign_id = c.id)
              AND l.b IN (SELECT src_ip FROM campaign_members WHERE campaign_id = c.id)
            GROUP BY r.key) k) AS linked_by
FROM campaigns c JOIN campaign_members m ON m.campaign_id = c.id LEFT JOIN visits v ON v.src_ip = m.src_ip
GROUP BY c.id;

-- What the members of a campaign have in common.
CREATE OR REPLACE VIEW campaign_signals AS
SELECT m.campaign_id, s.kind, s.value, count(DISTINCT m.src_ip) AS addresses,
       min(v.started_at) AS first_seen, max(v.started_at) AS last_seen
FROM campaign_members m JOIN visits v ON v.src_ip = m.src_ip
JOIN sightings x ON x.session = v.session JOIN signals s ON s.id = x.signal_id
GROUP BY m.campaign_id, s.id HAVING count(DISTINCT m.src_ip) > 1;

-- The reviewer (reviewer.py): gaps in the honeypot, each at most one GitHub issue.
CREATE TABLE IF NOT EXISTS gaps (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    key        text UNIQUE,             -- what code proves it by; null when the AI noticed it
    kind       text NOT NULL,
    serious    text NOT NULL,
    title      text NOT NULL,
    fact       text NOT NULL,
    why        text NOT NULL DEFAULT '',
    change     text NOT NULL DEFAULT '',
    test       text NOT NULL DEFAULT '',
    line       text NOT NULL,           -- the evidence: one command and its output
    output     text NOT NULL,
    session    uuid NOT NULL,
    command    int NOT NULL,
    status     text NOT NULL DEFAULT 'open',    -- open, fixed, not planned
    closed_at  timestamptz,
    issue      int,
    posted     text,                    -- hash of what the issue says now
    posted_at  timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS gap_sightings (
    gap_id  bigint NOT NULL REFERENCES gaps ON DELETE CASCADE,
    session uuid NOT NULL,
    src_ip  inet NOT NULL,
    at      timestamptz NOT NULL,
    note    text,                       -- what this visit added, for a comment
    noted   boolean NOT NULL DEFAULT false,
    PRIMARY KEY (gap_id, session)
);
CREATE TABLE IF NOT EXISTS reviews (
    session   uuid PRIMARY KEY,
    commands  int NOT NULL,             -- how many had run when it was checked
    ended     boolean NOT NULL,
    same      text NOT NULL,            -- equal for visits that went alike
    daily     boolean NOT NULL DEFAULT false,   -- the AI has seen it
    at        timestamptz NOT NULL DEFAULT now()
);

-- Who owns each address range (DB-IP's free ASN file, networks.py), and what each visitor's network is.
CREATE TABLE IF NOT EXISTS asn_ranges (
    first inet NOT NULL,
    last  inet NOT NULL,
    asn   bigint,
    owner text
);
CREATE INDEX IF NOT EXISTS asn_ranges_first ON asn_ranges (first);
CREATE TABLE IF NOT EXISTS networks (
    src_ip inet PRIMARY KEY,
    asn    bigint,
    owner  text,
    kind   text NOT NULL,               -- Cloud, Hosting, Mobile, ISP or other, Unknown
    source text NOT NULL,               -- the file's month and the rules' version it was looked up with
    at     timestamptz NOT NULL DEFAULT now()
);
-- Corrections to the guessed type of a network, by hand.
CREATE TABLE IF NOT EXISTS asn_kinds (
    asn     bigint PRIMARY KEY,
    kind    text NOT NULL,
    note    text,
    changed timestamptz NOT NULL DEFAULT now()
);

-- Wallets the honeypot's miners were set to pay, and what public pools say they earn (miners.py).
CREATE TABLE IF NOT EXISTS miner_wallets (
    wallet     text PRIMARY KEY,
    coin       text NOT NULL,
    pools      text[] NOT NULL DEFAULT '{}',      -- pool hosts seen with it
    addresses  text[] NOT NULL DEFAULT '{}',      -- visitors that set it
    first_seen timestamptz NOT NULL,
    last_seen  timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS wallet_stats (
    wallet      text NOT NULL,
    pool        text NOT NULL,                     -- the pool asked, by name
    hashrate    double precision NOT NULL,         -- H/s when asked
    paid_xmr    double precision NOT NULL,
    due_xmr     double precision NOT NULL,
    payments    integer NOT NULL,
    last_share  timestamptz,
    usd_per_xmr double precision,                  -- the price that day, when known
    at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS wallet_stats_wallet ON wallet_stats (wallet, pool, at DESC);
