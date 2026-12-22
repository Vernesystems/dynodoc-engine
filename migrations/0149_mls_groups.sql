-- RFC 9420 TreeKEM group key management (`group_key_mode = 'mls_v1'`) and Blind MLS
-- Delivery Service tables (Phase 4).
--
-- Strictly additive: existing projects keep group_key_mode='hpke_v1'. The service stores
-- signed KeyPackages, strictly monotonic epoch Commits, and encrypted Welcome envelopes
-- without ever holding any group or device secret.

alter table project_settings
    add column group_key_mode text not null default 'hpke_v1'
        check (group_key_mode in ('hpke_v1', 'mls_v1'));

-- 1. Member KeyPackages (consumed at most once; never modified otherwise).
create table project_mls_key_package (
    id           uuid        primary key default gen_random_uuid(),
    project_id   uuid        not null references project_settings (space_id),
    identity_id  uuid        not null references identity (id),
    signing_key  text        not null check (signing_key ~ '^[0-9a-f]{64}$'),
    init_key     text        not null check (init_key ~ '^[0-9a-f]{64}$'),
    package_hash text        not null check (package_hash ~ '^[0-9a-f]{64}$'),
    body         bytea       not null check (octet_length(body) between 1 and 8192),
    consumed_at  timestamptz,
    created_at   timestamptz not null default now(),
    unique (project_id, init_key),
    unique (project_id, package_hash)
);
create index project_mls_key_package_available
    on project_mls_key_package (project_id, created_at, id)
    where consumed_at is null;

create function project_mls_key_package_guard() returns trigger
language plpgsql set search_path = pg_catalog, public as $$
begin
    if (to_jsonb(new) - 'consumed_at') <> (to_jsonb(old) - 'consumed_at')
       or old.consumed_at is not null or new.consumed_at is null then
        raise exception 'key packages can only be marked consumed once'
            using errcode = '23514';
    end if;
    return new;
end $$;
create trigger project_mls_key_package_consume_only before update on project_mls_key_package
    for each row execute function project_mls_key_package_guard();
create trigger project_mls_key_package_no_delete before delete on project_mls_key_package
    for each row execute function event_immutable();
create trigger project_mls_key_package_no_truncate before truncate on project_mls_key_package
    for each statement execute function event_immutable();

-- 2. Strictly monotonic, hash-chained MLS Commits (append-only).
create table project_mls_commit (
    project_id       uuid        not null references project_settings (space_id),
    group_id         uuid        not null,
    epoch            bigint      not null check (epoch >= 1),
    commit_hash      text        not null check (commit_hash ~ '^[0-9a-f]{64}$'),
    prev_commit_hash text        check (prev_commit_hash ~ '^[0-9a-f]{64}$'),
    signer_key       text        not null check (signer_key ~ '^[0-9a-f]{64}$'),
    body             bytea       not null check (octet_length(body) between 1 and 524288),
    created_at       timestamptz not null default now(),
    primary key (project_id, epoch),
    unique (project_id, commit_hash),
    check ((epoch = 1) = (prev_commit_hash is null))
);

create function project_mls_commit_monotonic_guard() returns trigger
language plpgsql set search_path = pg_catalog, public as $$
declare
    last_epoch bigint;
    last_hash  text;
    last_group uuid;
begin
    select epoch, commit_hash, group_id
      into last_epoch, last_hash, last_group
      from public.project_mls_commit
     where project_id = new.project_id
     order by epoch desc
     limit 1;
    if last_epoch is null then
        if new.epoch <> 1 or new.prev_commit_hash is not null then
            raise exception 'first group key update must start at sequence 1'
                using errcode = '23514', constraint = 'mls_epoch_sequence';
        end if;
    else
        if new.epoch <> last_epoch + 1
           or new.prev_commit_hash is distinct from last_hash
           or new.group_id is distinct from last_group then
            raise exception 'group key updates must advance strictly in order'
                using errcode = '23514', constraint = 'mls_epoch_sequence';
        end if;
    end if;
    return new;
end $$;
create trigger project_mls_commit_monotonic before insert on project_mls_commit
    for each row execute function project_mls_commit_monotonic_guard();
create trigger project_mls_commit_immutable before update or delete on project_mls_commit
    for each row execute function event_immutable();
create trigger project_mls_commit_no_truncate before truncate on project_mls_commit
    for each statement execute function event_immutable();

-- 3. Encrypted Welcome envelopes (append-only, bound to a committed epoch).
create table project_mls_welcome (
    id                 uuid        primary key default gen_random_uuid(),
    project_id         uuid        not null,
    epoch              bigint      not null check (epoch >= 1),
    recipient_identity uuid        not null references identity (id),
    recipient_key      text        not null check (recipient_key ~ '^[0-9a-f]{64}$'),
    sender_key         text        not null check (sender_key ~ '^[0-9a-f]{64}$'),
    body               bytea       not null check (octet_length(body) between 1 and 524288),
    created_at         timestamptz not null default now(),
    foreign key (project_id, epoch) references project_mls_commit (project_id, epoch)
);
create index project_mls_welcome_recipient
    on project_mls_welcome (project_id, recipient_identity, epoch);

create trigger project_mls_welcome_immutable before update or delete on project_mls_welcome
    for each row execute function event_immutable();
create trigger project_mls_welcome_no_truncate before truncate on project_mls_welcome
    for each statement execute function event_immutable();

revoke all on project_mls_key_package, project_mls_commit, project_mls_welcome from public;
revoke execute on function project_mls_key_package_guard(),
    project_mls_commit_monotonic_guard() from public;
