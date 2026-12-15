CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS ai_settings (
    org_id uuid PRIMARY KEY REFERENCES organizations(id),
    chat_model text NOT NULL,
    embedding_model text NOT NULL,
    updated_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS ai_usage (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    operation text NOT NULL CHECK (operation IN ('chat', 'embed')),
    model text NOT NULL,
    prompt_tokens integer NOT NULL DEFAULT 0 CHECK (prompt_tokens >= 0),
    completion_tokens integer NOT NULL DEFAULT 0 CHECK (completion_tokens >= 0),
    duration_ms integer NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
    outcome text NOT NULL CHECK (outcome IN ('ok', 'error')),
    error text,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS ai_usage_org_time ON ai_usage (org_id, occurred_at DESC);

CREATE TABLE IF NOT EXISTS ai_audit (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    action text NOT NULL CHECK (action IN ('upload', 'delete', 'reindex', 'ask', 'settings')),
    document_id uuid,
    detail text NOT NULL DEFAULT '',
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS ai_audit_org ON ai_audit (org_id, id DESC);

CREATE TABLE IF NOT EXISTS knowledge_documents (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    title text NOT NULL,
    filename text NOT NULL,
    media_type text NOT NULL CHECK (media_type IN ('application/pdf', 'text/plain')),
    category text NOT NULL CHECK (category IN (
        'penetration_testing', 'network_engineering', 'system_administration',
        'cyber_defense', 'digital_forensics', 'ai_security', 'devsecops', 'programming',
        'vendor_documentation', 'vulnerability_intelligence', 'security_standards')),
    sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size_bytes integer NOT NULL CHECK (size_bytes > 0),
    page_count integer,
    chunk_count integer NOT NULL DEFAULT 0,
    flagged_chunks integer NOT NULL DEFAULT 0,
    status text NOT NULL CHECK (status IN ('processing', 'indexed', 'keyword_only')),
    error text,
    uploaded_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    uploaded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    indexed_at timestamptz,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, sha256)
);
CREATE INDEX IF NOT EXISTS knowledge_documents_recent ON knowledge_documents (org_id, uploaded_at DESC);

CREATE TABLE IF NOT EXISTS knowledge_chunks (
    org_id uuid NOT NULL,
    document_id uuid NOT NULL,
    ordinal integer NOT NULL,
    page integer,
    content text NOT NULL,
    flagged boolean NOT NULL DEFAULT false,
    tsv tsvector GENERATED ALWAYS AS (to_tsvector('simple'::regconfig, content)) STORED,
    embedding vector,
    embedding_model text,
    PRIMARY KEY (org_id, document_id, ordinal),
    FOREIGN KEY (org_id, document_id) REFERENCES knowledge_documents(org_id, id) ON DELETE CASCADE,
    CHECK ((embedding IS NULL) = (embedding_model IS NULL))
);
CREATE INDEX IF NOT EXISTS knowledge_chunks_tsv ON knowledge_chunks USING gin (tsv);
CREATE INDEX IF NOT EXISTS knowledge_chunks_model ON knowledge_chunks (org_id, embedding_model);
