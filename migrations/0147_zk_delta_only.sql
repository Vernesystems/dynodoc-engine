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

create trigger document_upload_zk_delta_only before insert on document_upload
    for each row execute function zk_delta_only_block_base_guard();
create trigger upload_chunk_zk_delta_only before insert on upload_chunk
    for each row execute function zk_delta_only_block_base_guard();
create trigger connector_media_zk_delta_only before insert on connector_media
    for each row execute function zk_delta_only_block_base_guard();
create trigger snapshot_zk_delta_only before insert on snapshot
    for each row execute function zk_delta_only_block_base_guard();

-- Reject plaintext events in zk_delta_only projects (even if document.encryption='none').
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
    ) then
        raise exception 'original files and plaintext edits cannot be stored on the server for this private project'
            using errcode = '23514', constraint = 'zk_delta_only';
    end if;
    return new;
end $$;

create trigger event_zk_delta_only before insert on event
    for each row execute function event_zk_delta_only_guard();

-- Reject any non-DYNOSEAL checkpoint_object (including DYNOTYP\0\x04 structural node trees!)
-- when the owning project has retention_mode='zk_delta_only'.
-- Literal: 'DYNOSEAL' = \x44594e4f5345414c.
create function checkpoint_object_zk_delta_only_guard() returns trigger
language plpgsql set search_path = pg_catalog, public as $$
begin
    if exists (
        select 1
        from public.project_settings p
        where p.space_id = public.document_project(new.document_id)
          and p.retention_mode = 'zk_delta_only'
    ) and substring(new.bytes from 1 for 8) <> '\x44594e4f5345414c'::bytea then
        raise exception 'only encrypted change objects may be stored on the server for this private project'
            using errcode = '23514', constraint = 'zk_delta_only';
    end if;
    return new;
end $$;

create trigger checkpoint_object_zk_delta_only before insert on checkpoint_object
    for each row execute function checkpoint_object_zk_delta_only_guard();

revoke execute on function zk_delta_only_block_base_guard(),
    event_zk_delta_only_guard(),
    checkpoint_object_zk_delta_only_guard() from public;
