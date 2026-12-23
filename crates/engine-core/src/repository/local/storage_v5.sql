-- Local SQLite schema 4 -> 5: local-only original base pinning and remote-transfer
-- exclusion tracking so original base documents never leave the local machine in
-- private delta-only sync mode.
create table if not exists local_base_pin (
    document text primary key,
    local_path text not null,
    base_manifest_root text not null check(length(base_manifest_root)=64),
    base_object text check(base_object is null or length(base_object)=64),
    local_only integer not null default 1 check(local_only in (0, 1)),
    pinned_at integer not null
);

create table if not exists local_only_objects (
    document text not null,
    address text not null check(length(address)=64),
    primary key(document, address)
);

update local_meta set version=5 where singleton=1;
