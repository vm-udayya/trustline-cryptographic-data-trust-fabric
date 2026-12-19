-- TRUSTLINE core schema for AWS Amplify Gen 3 (managed PostgreSQL + Data API).
--
-- Apply with the Gen 3 workflow, not by hand-editing an applied migration:
--   aws amplifygen3 local migration create --description "trustline core schema"
--   -- copy this file's contents into the migration the CLI creates, then:
--   aws amplifygen3 local run
--
-- Multi-tenancy model: every asset belongs to exactly one organisation.
-- Row-level security only exposes rows to members of that organisation.
-- auth.uid() returns text in Amplify Gen 3, so owner columns are text.
-- Signed payloads are stored verbatim (canonical JSON + signature) so the
-- backend can re-verify them and clients can export evidence unchanged.

create table public.organizations (
  id          uuid primary key default gen_random_uuid(),
  name        text not null check (char_length(name) between 1 and 160),
  owner_id    text not null default auth.uid()
              references auth."user"(id) on delete cascade,
  created_at  timestamptz not null default now()
);

create table public.organization_members (
  organization_id uuid not null references public.organizations(id) on delete cascade,
  user_id         text not null references auth."user"(id) on delete cascade,
  role            text not null default 'member' check (role in ('owner', 'admin', 'member', 'viewer')),
  created_at      timestamptz not null default now(),
  primary key (organization_id, user_id)
);

create table public.signing_keys (
  key_id          text primary key,
  organization_id uuid not null references public.organizations(id) on delete cascade,
  owner_id        text not null default auth.uid()
                  references auth."user"(id) on delete cascade,
  algorithm       text not null default 'ECDSA-P256-SHA256',
  public_key_spki text not null,
  status          text not null default 'active' check (status in ('active', 'rotated', 'revoked')),
  created_at      timestamptz not null default now(),
  revoked_at      timestamptz
);

create table public.assets (
  asset_id        text primary key,
  organization_id uuid not null references public.organizations(id) on delete cascade,
  created_by      text not null default auth.uid()
                  references auth."user"(id) on delete cascade,
  name            text not null,
  kind            text not null check (kind in ('document', 'image', 'json', 'software', 'ai-output', 'other')),
  media_type      text not null,
  size_bytes      bigint not null check (size_bytes >= 0),
  sha256          text not null check (sha256 ~ '^[0-9a-f]{64}$'),
  manifest        jsonb not null,
  manifest_signature text not null,
  signer_key_id   text not null references public.signing_keys(key_id),
  storage_key     text,
  registered_at   timestamptz not null,
  created_at      timestamptz not null default now()
);

create table public.provenance_events (
  asset_id        text not null references public.assets(asset_id) on delete cascade,
  seq             integer not null check (seq >= 0),
  event_type      text not null check (event_type in ('registered', 'transferred', 'verified', 'exported', 'note')),
  detail          text not null,
  prev_event_hash text check (prev_event_hash is null or prev_event_hash ~ '^[0-9a-f]{64}$'),
  event_hash      text not null check (event_hash ~ '^[0-9a-f]{64}$'),
  payload         jsonb not null,
  signature       text not null,
  signer_key_id   text not null references public.signing_keys(key_id),
  at              timestamptz not null,
  primary key (asset_id, seq)
);

create table public.checkpoints (
  asset_id        text not null references public.assets(asset_id) on delete cascade,
  event_count     integer not null check (event_count >= 0),
  merkle_root     text not null check (merkle_root ~ '^[0-9a-f]{64}$'),
  payload         jsonb not null,
  signature       text not null,
  signer_key_id   text not null references public.signing_keys(key_id),
  at              timestamptz not null,
  primary key (asset_id, event_count)
);

create index assets_organization_idx on public.assets (organization_id);
create index assets_sha256_idx on public.assets (sha256);
create index members_user_idx on public.organization_members (user_id);
create index signing_keys_organization_idx on public.signing_keys (organization_id);

-- Helper: is the caller a member of this organisation?
create or replace function public.is_org_member(org uuid)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.organization_members m
    where m.organization_id = org and m.user_id = (select auth.uid())
  );
$$;

alter table public.organizations enable row level security;
alter table public.organization_members enable row level security;
alter table public.signing_keys enable row level security;
alter table public.assets enable row level security;
alter table public.provenance_events enable row level security;
alter table public.checkpoints enable row level security;

-- Organisations: the owner creates; members can read.
create policy "organizations_insert_own" on public.organizations
  for insert to authenticated with check ((select auth.uid()) = owner_id);
create policy "organizations_select_member_or_owner" on public.organizations
  for select to authenticated
  using ((select auth.uid()) = owner_id or public.is_org_member(id));
create policy "organizations_update_owner" on public.organizations
  for update to authenticated
  using ((select auth.uid()) = owner_id) with check ((select auth.uid()) = owner_id);

-- Memberships: members can see the roster; the org owner manages it.
-- (The owner's own first membership row is inserted right after org creation.)
create policy "members_select_member" on public.organization_members
  for select to authenticated using (public.is_org_member(organization_id));
create policy "members_insert_owner_or_self_bootstrap" on public.organization_members
  for insert to authenticated
  with check (
    exists (select 1 from public.organizations o
            where o.id = organization_id and o.owner_id = (select auth.uid()))
  );
create policy "members_delete_owner" on public.organization_members
  for delete to authenticated
  using (
    exists (select 1 from public.organizations o
            where o.id = organization_id and o.owner_id = (select auth.uid()))
  );

-- Org-scoped tables: members read; members write; no cross-tenant access.
create policy "signing_keys_member_all" on public.signing_keys
  for all to authenticated
  using (public.is_org_member(organization_id))
  with check (public.is_org_member(organization_id) and (select auth.uid()) = owner_id);

create policy "assets_member_select" on public.assets
  for select to authenticated using (public.is_org_member(organization_id));
create policy "assets_member_insert" on public.assets
  for insert to authenticated
  with check (public.is_org_member(organization_id) and (select auth.uid()) = created_by);
-- Assets are evidence: no update/delete policies. Corrections are new
-- provenance events, never edits to a signed manifest.

create policy "events_member_select" on public.provenance_events
  for select to authenticated
  using (exists (select 1 from public.assets a
                 where a.asset_id = provenance_events.asset_id
                   and public.is_org_member(a.organization_id)));
create policy "events_member_insert" on public.provenance_events
  for insert to authenticated
  with check (exists (select 1 from public.assets a
                      where a.asset_id = provenance_events.asset_id
                        and public.is_org_member(a.organization_id)));
-- Events are append-only: no update/delete policies.

create policy "checkpoints_member_select" on public.checkpoints
  for select to authenticated
  using (exists (select 1 from public.assets a
                 where a.asset_id = checkpoints.asset_id
                   and public.is_org_member(a.organization_id)));
create policy "checkpoints_member_insert" on public.checkpoints
  for insert to authenticated
  with check (exists (select 1 from public.assets a
                      where a.asset_id = checkpoints.asset_id
                        and public.is_org_member(a.organization_id)));

-- Data API grants. No anon grants: signed-out visitors get nothing.
-- owner/creator columns come from auth.uid() defaults and are not writable.
grant select, update (name) on public.organizations to authenticated;
grant insert (name) on public.organizations to authenticated;
grant select, insert, delete on public.organization_members to authenticated;
grant select, insert, update (status, revoked_at) on public.signing_keys to authenticated;
grant select on public.assets to authenticated;
grant insert (asset_id, organization_id, name, kind, media_type, size_bytes, sha256,
              manifest, manifest_signature, signer_key_id, storage_key, registered_at)
  on public.assets to authenticated;
grant select, insert on public.provenance_events to authenticated;
grant select, insert on public.checkpoints to authenticated;
