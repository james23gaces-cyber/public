-- Run this once in Supabase: SQL Editor > New query > paste > Run.
-- STEP 1: change CHANGE-ME below to your own secret site code before running.

create table app_settings(key text primary key, value text not null);
insert into app_settings values ('signup_code','ArchiveZ');
alter table app_settings enable row level security; -- no policies: nobody can read it from the website

create table profiles(id uuid primary key references auth.users(id) on delete cascade, username text unique not null check (username ~ '^[a-z0-9_]{3,20}$'));
create table folders(id uuid primary key default gen_random_uuid(), name text not null check (char_length(name) <= 40), creator uuid not null default auth.uid() references profiles(id), created_at timestamptz default now());
create table members(folder_id uuid references folders(id) on delete cascade, user_id uuid references profiles(id) on delete cascade, primary key(folder_id,user_id));
create table posts(id uuid primary key default gen_random_uuid(), folder_id uuid not null references folders(id) on delete cascade, author uuid not null default auth.uid() references profiles(id), path text not null, caption text default '' check (char_length(caption) <= 140), filter text default 'n', created_at timestamptz default now());
create table reactions(post_id uuid references posts(id) on delete cascade, user_id uuid default auth.uid() references profiles(id) on delete cascade, kind text default 'heart', primary key(post_id,user_id,kind));
create table comments(id uuid primary key default gen_random_uuid(), post_id uuid not null references posts(id) on delete cascade, author uuid not null default auth.uid() references profiles(id), body text not null check (char_length(body) <= 500), created_at timestamptz default now());

-- Sign-up guard: wrong site code = no account. Also creates the profile.
create function handle_signup() returns trigger language plpgsql security definer set search_path=public as $$
begin
  if coalesce(new.raw_user_meta_data->>'code','') <> (select value from app_settings where key='signup_code') then
    raise exception 'Wrong site code';
  end if;
  insert into profiles(id,username) values (new.id, lower(new.raw_user_meta_data->>'username'));
  return new;
end $$;
create trigger on_signup after insert on auth.users for each row execute function handle_signup();

-- The person who makes a folder is automatically its first member.
create function add_creator() returns trigger language plpgsql security definer set search_path=public as $$
begin insert into members values (new.id, new.creator); return new; end $$;
create trigger on_folder after insert on folders for each row execute function add_creator();

-- Rules: everyone signed in can see everything and react/comment.
do $$ declare t text; begin
  foreach t in array array['profiles','folders','members','posts','reactions','comments'] loop
    execute format('alter table %I enable row level security', t);
    execute format('create policy "read %1$s" on %1$I for select to authenticated using (true)', t);
  end loop;
end $$;

-- Only the folder's creator can rename, delete, or invite.
create policy "make folder" on folders for insert to authenticated with check (creator = auth.uid());
create policy "edit folder" on folders for update to authenticated using (creator = auth.uid());
create policy "drop folder" on folders for delete to authenticated using (creator = auth.uid());
create policy "invite" on members for insert to authenticated with check (exists (select 1 from folders f where f.id = folder_id and f.creator = auth.uid()));
create policy "remove member" on members for delete to authenticated using (user_id = auth.uid() or exists (select 1 from folders f where f.id = folder_id and f.creator = auth.uid()));

-- Only members can add photos to a folder; you can only delete your own.
create policy "add post" on posts for insert to authenticated with check (author = auth.uid() and exists (select 1 from members m where m.folder_id = posts.folder_id and m.user_id = auth.uid()));
create policy "drop post" on posts for delete to authenticated using (author = auth.uid());
create policy "react" on reactions for insert to authenticated with check (user_id = auth.uid());
create policy "unreact" on reactions for delete to authenticated using (user_id = auth.uid());
create policy "comment" on comments for insert to authenticated with check (author = auth.uid());
create policy "uncomment" on comments for delete to authenticated using (author = auth.uid());

-- Photo storage
insert into storage.buckets(id,name,public) values ('photos','photos',true) on conflict do nothing;
create policy "upload photos" on storage.objects for insert to authenticated with check (bucket_id = 'photos');
create policy "delete own photos" on storage.objects for delete to authenticated using (bucket_id = 'photos' and owner = auth.uid());
