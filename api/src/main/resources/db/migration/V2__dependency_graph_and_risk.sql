-- Phase 4: packages each scan says the repository publishes / depends on (from the engine's `project` inventory).
-- The repo-to-repo graph is a join: consumer.DEPENDENCY = provider.COMPONENT, over each repo's latest completed scan.
create table scan_package (
    scan_id uuid         not null references scan (id) on delete cascade,
    role    varchar(16)  not null check (role in ('COMPONENT', 'DEPENDENCY')),
    purl    varchar(512) not null,
    primary key (scan_id, role, purl)
);
create index idx_scan_package_lookup on scan_package (role, purl);

-- Optional per-repository estimate of how long a migration would take (Mosca's "y"); null = policy default.
alter table code_repository add column migration_years int check (migration_years between 0 and 30);
