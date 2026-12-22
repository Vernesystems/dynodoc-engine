-- Zero-knowledge delta-only retention mode (Phase 2).
-- Original base documents stay strictly on clients' local devices. The server stores only
-- opaque DYNOSEAL containers, signed commits, receipts, and membership records.
--
-- Strictly additive: existing projects default to retention_mode='standard' and
-- allow_compression=true with zero behavioral change.

alter table project_settings
    add column retention_mode text not null default 'standard'
        check (retention_mode in ('standard', 'zk_delta_only')),
    add column allow_compression boolean not null default true;

-- Reject any base file upload, chunk, media asset, or plaintext snapshot for a document
-- belonging to a project with retention_mode='zk_delta_only'.
create function zk_delta_only_block_base_guard() returns trigger
language plpgsql set search_path = pg_catalog, public as $$
declare
    doc_id uuid;
begin
    if tg_table_name = 'upload_chunk' then
        select s.document_id into doc_id from public.upload_session s where s.id = new.session_id;
    else
        doc_id := new.document_id;
    end if;
    if doc_id is not null and exists (
        select 1
        from public.project_settings p
        where p.space_id = public.document_project(doc_id)
          and p.retention_mode = 'zk_delta_only'
    ) then
        raise exception 'original files stay on your computer only in this private project'
            using errcode = '23514', constraint = 'zk_delta_only';
    end if;
    return new;
end $$;

create trigger document_upload_zk_delta_only before insert or update on document_upload
    for each row execute function zk_delta_only_block_base_guard();
create trigger upload_chunk_zk_delta_only before insert or update on upload_chunk
    for each row execute function zk_delta_only_block_base_guard();
create trigger connector_media_zk_delta_only before insert or update on connector_media
    for each row execute function zk_delta_only_block_base_guard();
create trigger snapshot_zk_delta_only before insert or update on snapshot
    for each row execute function zk_delta_only_block_base_guard();

-- Reject plaintext events or unexpected extra plaintext keys in zk_delta_only projects
-- (even if document.encryption='none').
create function event_zk_delta_only_guard() returns trigger
language plpgsql set search_path = pg_catalog, public as $$
begin
    if exists (
        select 1
        from public.project_settings p
        where p.space_id = public.document_project(new.document_id)
          and p.retention_mode = 'zk_delta_only'
    ) and not (
        jsonb_typeof(new.payload) = 'object'
        and new.payload ? 'sealed'
        and new.payload->>'v' = '1'
        and jsonb_typeof(new.payload->'sealed') = 'string'
        and (new.payload - 'v' - 'sealed') = '{}'::jsonb
    ) then
        raise exception 'original files and plaintext edits cannot be stored on the server for this private project'
            using errcode = '23514', constraint = 'zk_delta_only';
    end if;
    return new;
end $$;

create trigger event_zk_delta_only before insert or update on event
    for each row execute function event_zk_delta_only_guard();

-- Reject any non-DYNOSEAL or non-Kind::Delta (byte 10 <> 10) checkpoint_object
-- when the owning project has retention_mode='zk_delta_only'.
-- Literal: 'DYNOSEAL' = \x44594e4f5345414c, Kind::Delta = 10.
create function checkpoint_object_zk_delta_only_guard() returns trigger
language plpgsql set search_path = pg_catalog, public as $$
begin
    if exists (
        select 1
        from public.project_settings p
        where p.space_id = public.document_project(new.document_id)
          and p.retention_mode = 'zk_delta_only'
    ) and (
        octet_length(new.bytes) < 11
        or substring(new.bytes from 1 for 8) <> '\x44594e4f5345414c'::bytea
        or get_byte(new.bytes, 10) <> 10
    ) then
        raise exception 'only encrypted change objects may be stored on the server for this private project'
            using errcode = '23514', constraint = 'zk_delta_only';
    end if;
    return new;
end $$;

create trigger checkpoint_object_zk_delta_only before insert or update on checkpoint_object
    for each row execute function checkpoint_object_zk_delta_only_guard();

-- Guard document inserts and space_id moves into a zk_delta_only project so plaintext
-- documents or documents with existing base uploads/snapshots/events/objects cannot bypass
-- retention_mode='zk_delta_only' via space relocation.
create function document_zk_delta_only_guard() returns trigger
language plpgsql set search_path = pg_catalog, public as $$
declare
    target_project uuid;
begin
    if new.space_id is null then
        return new;
    end if;
    with recursive ancestors as (
        select s.id, s.parent_id, s.kind
          from public.access_space s
         where s.id = new.space_id
        union
        select s.id, s.parent_id, s.kind
          from public.access_space s
          join ancestors a on a.parent_id = s.id
    )
    select id into target_project from ancestors where kind = 'project' limit 1;

    if target_project is not null and exists (
        select 1
          from public.project_settings p
         where p.space_id = target_project
           and p.retention_mode = 'zk_delta_only'
    ) then
        if new.encryption <> 'sealed' then
            raise exception 'only encrypted files may reside in this private project'
                using errcode = '23514', constraint = 'zk_delta_only';
        end if;
        if tg_op = 'UPDATE' and old.space_id is distinct from new.space_id then
            if exists (select 1 from public.document_upload u where u.document_id = new.id)
               or exists (select 1 from public.connector_media m where m.document_id = new.id)
               or exists (select 1 from public.snapshot s where s.document_id = new.id)
               or exists (
                   select 1
                     from public.event e
                    where e.document_id = new.id
                      and not (
                          jsonb_typeof(e.payload) = 'object'
                          and e.payload ? 'sealed'
                          and e.payload->>'v' = '1'
                          and jsonb_typeof(e.payload->'sealed') = 'string'
                          and (e.payload - 'v' - 'sealed') = '{}'::jsonb
                      )
               )
               or exists (
                   select 1
                     from public.checkpoint_object c
                    where c.document_id = new.id
                      and (
                          octet_length(c.bytes) < 11
                          or substring(c.bytes from 1 for 8) <> '\x44594e4f5345414c'::bytea
                          or get_byte(c.bytes, 10) <> 10
                      )
               ) then
                raise exception 'files with stored originals or plaintext history cannot be moved into this private project'
                    using errcode = '23514', constraint = 'zk_delta_only';
            end if;
        end if;
    end if;
    return new;
end $$;

create trigger document_zk_delta_only before insert or update of space_id, encryption on document
    for each row execute function document_zk_delta_only_guard();

revoke execute on function zk_delta_only_block_base_guard(),
    event_zk_delta_only_guard(),
    checkpoint_object_zk_delta_only_guard(),
    document_zk_delta_only_guard() from public;
