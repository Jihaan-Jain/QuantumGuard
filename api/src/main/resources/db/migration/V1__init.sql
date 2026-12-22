create table code_repository (
    id                   uuid primary key,
    name                 varchar(120)  not null unique,
    local_path           varchar(1024) not null,
    owner_team           varchar(120),
    business_criticality varchar(16)   not null,
    data_sensitivity     varchar(16)   not null,
    internet_facing      boolean       not null,
    data_retention_years int           not null,
    created_at           timestamptz   not null,
    version              bigint        not null
);

create table scan (
    id             uuid primary key,
    repository_id  uuid          not null references code_repository (id) on delete cascade,
    status         varchar(16)   not null,
    source         varchar(16)   not null,
    requested_by   varchar(120)  not null,
    created_at     timestamptz   not null,
    started_at     timestamptz,
    finished_at    timestamptz,
    engine_version varchar(32),
    files_scanned  int,
    summary        jsonb,
    cbom           jsonb,
    engine_errors  jsonb,
    failure_reason varchar(2000)
);
create index idx_scan_repository_created on scan (repository_id, created_at desc);
create index idx_scan_status on scan (status);

create table finding (
    id             uuid primary key,
    scan_id        uuid             not null references scan (id) on delete cascade,
    finding_key    varchar(32)      not null,
    rule_id        varchar(80)      not null,
    path           varchar(1024)    not null,
    line           int              not null,
    language       varchar(16)      not null,
    usage_kind     varchar(32)      not null,
    code_context   varchar(16)      not null,
    algorithm      varchar(64),
    label          varchar(128),
    quantum_status varchar(32)      not null,
    operation      varchar(32),
    resolution     varchar(32),
    confidence     double precision not null,
    needs_review   boolean          not null,
    key_size       int,
    curve          varchar(64),
    api            varchar(256),
    symbol         varchar(256),
    evidence       varchar(512),
    details        jsonb            not null,
    constraint uq_finding_scan_key unique (scan_id, finding_key)
);
create index idx_finding_scan_status on finding (scan_id, quantum_status);

create table finding_triage (
    id            uuid primary key,
    repository_id uuid         not null references code_repository (id) on delete cascade,
    finding_key   varchar(32)  not null,
    state         varchar(24)  not null,
    comment       varchar(2000),
    updated_by    varchar(120) not null,
    updated_at    timestamptz  not null,
    version       bigint       not null,
    constraint uq_triage_repository_key unique (repository_id, finding_key)
);

create table audit_event (
    id          bigserial primary key,
    occurred_at timestamptz  not null,
    actor       varchar(120) not null,
    action      varchar(64)  not null,
    target_type varchar(32)  not null,
    target_id   varchar(64)  not null,
    details     jsonb
);
create index idx_audit_target on audit_event (target_type, target_id);
