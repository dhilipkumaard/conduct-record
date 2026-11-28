-- Run ONCE in Supabase → SQL Editor (after supabase.sql and supabase-v2.sql)
-- Adds: class coordinators (course + year scope), PET Teacher, Assistant Warden, "last updated by" names.

alter table staff add column if not exists year text check (year in ('I','II','III'));
alter table staff drop constraint if exists staff_role_check;
alter table staff add constraint staff_role_check check (role in ('admin','principal','hod','committee','teacher','coordinator','pet','warden','staff'));
alter table students  add column if not exists updated_by_name text;
alter table audit_log add column if not exists user_name text;

create or replace function role_label(r text) returns text language sql immutable as $$
 select case r when 'admin' then 'Administrator' when 'principal' then 'Principal' when 'hod' then 'HOD'
  when 'committee' then 'Committee Member' when 'teacher' then 'Teacher' when 'coordinator' then 'Class Coordinator'
  when 'pet' then 'PET Teacher' when 'warden' then 'Assistant Warden' else r end $$;

create or replace function my_role() returns text language sql stable security definer set search_path=public as $$
 select case when exists(select 1 from staff where lower(email)=lower(auth.jwt()->>'email'))
   then (select role from staff where lower(email)=lower(auth.jwt()->>'email') and active
         and role in ('admin','principal','hod','committee','teacher','coordinator','pet','warden'))
   else (select role from profiles where id=auth.uid()) end $$;
create or replace function my_course() returns text language sql stable security definer set search_path=public as $$
 select case when exists(select 1 from staff where lower(email)=lower(auth.jwt()->>'email'))
   then (select course from staff where lower(email)=lower(auth.jwt()->>'email'))
   else (select course from profiles where id=auth.uid()) end $$;
create or replace function my_year() returns text language sql stable security definer set search_path=public as $$
 select (select year from staff where lower(email)=lower(auth.jwt()->>'email') and active) $$;
create or replace function me() returns json language sql stable security definer set search_path=public as $$
 select json_build_object('role',my_role(),'course',my_course(),'year',my_year(),'name',
  coalesce((select name from staff where lower(email)=lower(auth.jwt()->>'email')),(select name from profiles where id=auth.uid()))) $$;
create or replace function in_scope(c text, y text) returns boolean language sql stable security definer set search_path=public as $$
 select my_role() is not null and (my_course() is null or my_course()=c) and (my_year() is null or my_year()=y) $$;

-- who can see / add / edit / delete which students  (coordinator = own course AND year only)
drop policy if exists st_read on students; drop policy if exists st_ins on students;
drop policy if exists st_upd on students;  drop policy if exists st_del on students;
create policy st_read on students for select using (in_scope(course,year));
create policy st_ins  on students for insert with check (my_role() in ('admin','hod','teacher','coordinator','pet','warden') and in_scope(course,year));
create policy st_upd  on students for update using (my_role() in ('admin','hod','teacher','committee','coordinator','pet','warden') and in_scope(course,year))
                                            with check (my_role() in ('admin','hod','teacher','committee','coordinator','pet','warden') and in_scope(course,year));
create policy st_del  on students for delete using (my_role() in ('admin','hod') and in_scope(course,year));

-- field-level limits: coordinator / pet / warden have full edit inside their scope
create or replace function guard() returns trigger language plpgsql security definer set search_path=public as $$
declare r text := my_role(); o jsonb := coalesce(old.data->'cases','[]'); n jsonb := coalesce(new.data->'cases','[]'); i int;
begin
 if auth.uid() is null or r in ('admin','hod','coordinator','pet','warden') then return new; end if;
 if r='committee' then
   if (new.data-'cases') is distinct from (old.data-'cases') or jsonb_array_length(n)<>jsonb_array_length(o) then
     raise exception 'Committee may edit only the decision, action and follow-up sections of a case'; end if;
   for i in 0..jsonb_array_length(o)-1 loop
     if rp(o->i,false) is distinct from rp(n->i,false) then raise exception 'Committee may edit only the decision, action and follow-up sections of a case'; end if;
   end loop;
 elsif r='teacher' then
   if jsonb_array_length(n)<jsonb_array_length(o) then raise exception 'Teachers cannot delete cases'; end if;
   for i in 0..jsonb_array_length(n)-1 loop
     if rp(o->i,true) is distinct from rp(n->i,true) then raise exception 'Decision, action and follow-up are for the committee / HOD'; end if;
   end loop;
 else raise exception 'This role is read-only'; end if;
 return new;
end $$;

-- audit trail now records WHO (name · role) made each change
create or replace function log_change() returns trigger language plpgsql security definer set search_path=public as $$
declare nm text;
begin
  nm := coalesce((select name||' · '||role_label(role) from staff where lower(email)=lower(auth.jwt()->>'email')),
                 (select name||' · '||role_label(role) from profiles where id=auth.uid()));
  if tg_op<>'UPDATE' or not exists(select 1 from audit_log where student_id=old.id and user_id=auth.uid() and at>now()-interval '10 minutes') then
    insert into audit_log(student_id,user_id,user_name,action,old_data)
    values (coalesce(old.id,new.id),auth.uid(),nm,tg_op,case when tg_op='INSERT' then null else old.data end);
  end if;
  if tg_op='DELETE' then return old; end if;
  new.updated_at=now(); new.updated_by=auth.uid(); new.updated_by_name=nm; return new;
end $$;
