-- Investigations run by the engineering agent (Phase 6). The agent owns the details (plan, patch, its own hash-chained
-- audit log); the API keeps who asked and who decided, so RBAC and the four-eyes rule are enforced here as well.
create table agent_investigation (
    id             varchar(40)  primary key,
    repository_id  uuid         not null references code_repository (id) on delete cascade,
    requested_by   varchar(120) not null,
    created_at     timestamptz  not null,
    decided_by     varchar(120),
    decision       varchar(16)  check (decision in ('APPROVED', 'REJECTED')),
    decided_at     timestamptz,
    check (decided_by is null or decided_by <> requested_by)
);
create index agent_investigation_repo_idx on agent_investigation (repository_id, created_at desc);
