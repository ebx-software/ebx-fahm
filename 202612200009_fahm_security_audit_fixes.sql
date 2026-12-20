-- FAHM security audit fixes (migration 009, 2026-12-20).
-- Authorized local audit findings; apply AFTER 001-008. Defensive only.
-- Fixes: unverified-email owner bootstrap, instructor overreach (grades /
-- attendance / publish / broadcast), direct-write backdoors (attendance
-- sessions, guardian links, notification/profile column tampering),
-- payment idempotency mismatch + race, restore-restore privilege smuggling,
-- membership management without direct table writes (manage_membership RPC).

-- 1) Owner bootstrap: platform admin ONLY for a CONFIRMED owner email.
--    (007 granted on insert regardless of confirmation: if email confirmation
--    were off, registering the owner address first would seize the platform.)
create or replace function public.handle_new_fahm_user()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles(id, display_name)
  values (new.id, left(coalesce(new.raw_user_meta_data->>'full_name',
                                 new.raw_user_meta_data->>'name', ''), 120))
  on conflict (id) do nothing;
  if lower(coalesce(new.email,'')) = 'eissaabdalmwla7@gmail.com'
     and new.email_confirmed_at is not null then
    insert into public.platform_admins(user_id) values (new.id)
    on conflict (user_id) do nothing;
  end if;
  return new;
end $$;
revoke all on function public.handle_new_fahm_user() from public, anon, authenticated;

-- Grant at confirmation time too (email/password sign-up confirms later).
create or replace function public.handle_fahm_email_confirmed()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if lower(coalesce(new.email,'')) = 'eissaabdalmwla7@gmail.com'
     and new.email_confirmed_at is not null
     and old.email_confirmed_at is null then
    insert into public.platform_admins(user_id) values (new.id)
    on conflict (user_id) do nothing;
  end if;
  return new;
end $$;
revoke all on function public.handle_fahm_email_confirmed() from public, anon, authenticated;
drop trigger if exists on_auth_user_confirmed_fahm on auth.users;
create trigger on_auth_user_confirmed_fahm
  after update of email_confirmed_at on auth.users
  for each row execute function public.handle_fahm_email_confirmed();

-- 2) Audit log append-only, guaranteed here (003 file referenced audit_log).
create or replace function public.prevent_audit_mutation()
returns trigger language plpgsql set search_path = public
as $$ begin raise exception 'audit_logs is append-only'; end $$;
drop trigger if exists audit_no_update on public.audit_logs;
create trigger audit_no_update before update or delete on public.audit_logs
  for each row execute function public.prevent_audit_mutation();
revoke insert, update, delete on public.audit_logs from authenticated, anon;

-- 3) Column-level least privilege: clients may only flip read_at / edit name.
--    (RLS alone let a user rewrite notification title/body/institution_id.)
revoke update on public.notifications from authenticated;
grant update (read_at) on public.notifications to authenticated;
revoke insert, delete on public.notifications from authenticated, anon;
revoke update on public.profiles from authenticated;
grant update (display_name, updated_at) on public.profiles to authenticated;

-- 4) Attendance sessions: RPC only. Direct writes let an instructor hijack /
--    delete another instructor's session or mint a known-hash long-lived code.
drop policy if exists att_sess_write on public.attendance_sessions;
revoke insert, update, delete on public.attendance_sessions from authenticated, anon;
revoke insert, update, delete on public.attendance_records from authenticated, anon;

-- 5) Guardian links: RPC only (direct writes skipped role/consent checks).
drop policy if exists guardian_links_write on public.guardian_links;
revoke insert, update, delete on public.guardian_links from authenticated, anon;
create or replace function public.revoke_guardian_link(inst uuid, link uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.has_role(inst,'institution_admin') then
    raise exception 'forbidden' using errcode = '42501';
  end if;
  update public.guardian_links set status = 'revoked'
   where institution_id = inst and id = link;
  if not found then raise exception 'link not found' using errcode = 'P0002'; end if;
  perform public.fahm_audit(inst,'guardian.revoke','guardian_links',link);
end $$;
revoke all on function public.revoke_guardian_link(uuid,uuid) from public, anon;
grant execute on function public.revoke_guardian_link(uuid,uuid) to authenticated;

-- 6) Grades: instructor scope = teaching assignment for that course only;
--    score capped by assessment max; published grades locked; no deletes.
revoke delete on public.grades from authenticated, anon;
drop policy if exists grades_write on public.grades;
drop policy if exists grades_insert on public.grades;
create policy grades_insert on public.grades for insert to authenticated
  with check (
    (public.has_role(institution_id,'institution_admin')
     or exists (select 1 from public.assessments a
                join public.teaching_assignments ta
                  on ta.institution_id = a.institution_id and ta.course_id = a.course_id
                where a.institution_id = grades.institution_id and a.id = grades.assessment_id
                  and a.published_at is null
                  and ta.instructor_id = public.my_membership_id(institution_id)))
    and exists (select 1 from public.assessments a
                where a.institution_id = grades.institution_id and a.id = grades.assessment_id
                  and a.published_at is null and grades.score <= a.max_score));
drop policy if exists grades_update on public.grades;
create policy grades_update on public.grades for update to authenticated
  using (
    (public.has_role(institution_id,'institution_admin')
     or exists (select 1 from public.assessments a
                join public.teaching_assignments ta
                  on ta.institution_id = a.institution_id and ta.course_id = a.course_id
                where a.institution_id = grades.institution_id and a.id = grades.assessment_id
                  and ta.instructor_id = public.my_membership_id(institution_id)))
    and exists (select 1 from public.assessments a
                where a.institution_id = grades.institution_id and a.id = grades.assessment_id
                  and a.published_at is null))
  with check (
    exists (select 1 from public.assessments a
            where a.institution_id = grades.institution_id and a.id = grades.assessment_id
              and a.published_at is null and grades.score <= a.max_score));

-- Backstop trigger (also covers restore path): score cap + tenant match.
create or replace function public.validate_grade()
returns trigger language plpgsql set search_path = public as $$
declare mx numeric;
begin
  select max_score into mx from public.assessments
   where institution_id = new.institution_id and id = new.assessment_id;
  if mx is null then raise exception 'assessment not found in institution'; end if;
  if new.score < 0 or new.score > mx then raise exception 'score out of range'; end if;
  return new;
end $$;
drop trigger if exists grades_validate on public.grades;
create trigger grades_validate before insert or update on public.grades
  for each row execute function public.validate_grade();

-- Instructor reads scoped to own courses (was: every grade/attendance row
-- in the institution).
drop policy if exists grades_read on public.grades;
create policy grades_read on public.grades for select to authenticated
  using(public.has_role(institution_id,'institution_admin')
     or exists (select 1 from public.assessments a
                join public.teaching_assignments ta
                  on ta.institution_id = a.institution_id and ta.course_id = a.course_id
                where a.institution_id = grades.institution_id and a.id = grades.assessment_id
                  and ta.instructor_id = public.my_membership_id(institution_id))
     or ((student_id = public.my_membership_id(institution_id)
          or public.is_guardian_of(institution_id, student_id))
         and exists(select 1 from public.assessments a
                    where a.institution_id = grades.institution_id
                      and a.id = grades.assessment_id and a.published_at is not null)));
drop policy if exists att_rec_read on public.attendance_records;
create policy att_rec_read on public.attendance_records for select to authenticated
  using(public.has_role(institution_id,'institution_admin')
     or exists (select 1 from public.attendance_sessions ses
                join public.teaching_assignments ta
                  on ta.institution_id = ses.institution_id and ta.course_id = ses.course_id
                where ses.institution_id = attendance_records.institution_id
                  and ses.id = attendance_records.session_id
                  and ta.instructor_id = public.my_membership_id(institution_id))
     or student_id = public.my_membership_id(institution_id)
     or public.is_guardian_of(institution_id, student_id));

-- Assessments: students/guardians see published only (draft titles hidden).
drop policy if exists assessments_read on public.assessments;
create policy assessments_read on public.assessments for select to authenticated
  using(public.has_role(institution_id,'institution_admin')
     or exists (select 1 from public.teaching_assignments ta
                where ta.institution_id = assessments.institution_id
                  and ta.course_id = assessments.course_id
                  and ta.instructor_id = public.my_membership_id(institution_id))
     or (published_at is not null and exists (
           select 1 from public.course_enrollments e
           where e.institution_id = assessments.institution_id
             and e.course_id = assessments.course_id
             and (e.student_id = public.my_membership_id(institution_id)
                  or public.is_guardian_of(institution_id, e.student_id)))));

-- 7) RPC scope fixes -------------------------------------------------------
create or replace function public.create_attendance_session(inst uuid, course uuid, ttl_seconds int default 30)
returns table(session_id uuid, token text, expires_at timestamptz)
language plpgsql security definer set search_path = public, extensions as $$
declare raw text := encode(gen_random_bytes(24), 'hex'); sid uuid; exp timestamptz;
begin
  if not (public.has_role(inst,'institution_admin')
          or exists (select 1 from public.teaching_assignments ta
                     where ta.institution_id = inst and ta.course_id = course
                       and ta.instructor_id = public.my_membership_id(inst))) then
    raise exception 'forbidden' using errcode = '42501';
  end if;
  if not exists (select 1 from public.courses c where c.institution_id = inst and c.id = course) then
    raise exception 'course not found' using errcode = 'P0002';
  end if;
  exp := now() + make_interval(secs => least(greatest(ttl_seconds, 10), 120));
  insert into public.attendance_sessions(institution_id, course_id, created_by, token_hash, expires_at)
  values (inst, course, auth.uid(), encode(digest(raw, 'sha256'), 'hex'), exp)
  returning id into sid;
  perform public.fahm_audit(inst, 'attendance.session', 'attendance_sessions', sid);
  return query select sid, raw, exp;
end $$;

create or replace function public.publish_assessment(inst uuid, assessment uuid)
returns void language plpgsql security definer set search_path = public as $$
declare a public.assessments%rowtype;
begin
  select * into a from public.assessments
   where institution_id = inst and id = assessment for update;
  if not found then raise exception 'assessment not found' using errcode = 'P0002'; end if;
  if not (public.has_role(inst,'institution_admin')
          or exists (select 1 from public.teaching_assignments ta
                     where ta.institution_id = inst and ta.course_id = a.course_id
                       and ta.instructor_id = public.my_membership_id(inst))) then
    raise exception 'forbidden' using errcode = '42501';
  end if;
  if a.published_at is not null then
    raise exception 'already published' using errcode = 'P0001';
  end if;
  if not exists (select 1 from public.grades g
                 where g.institution_id = inst and g.assessment_id = assessment) then
    raise exception 'no grades to publish' using errcode = 'P0001';
  end if;
  update public.assessments set published_at = now()
   where institution_id = inst and id = assessment;
  perform public.fahm_audit(inst, 'assessment.publish', 'assessments', assessment);
end $$;

-- Payment: validate first, lock the fee row, then idempotency re-check
-- (mismatch = error, concurrent replay = same payment, never double charge).
create or replace function public.record_payment(inst uuid, student_fee uuid, amount numeric, idem text)
returns uuid language plpgsql security definer set search_path = public as $$
declare existing public.payments%rowtype; due numeric; paid numeric; pid uuid;
begin
  if not public.has_role(inst,'institution_admin') then
    raise exception 'forbidden' using errcode = '42501';
  end if;
  if idem is null or length(trim(idem)) = 0 or length(idem) > 200 then
    raise exception 'idempotency key required' using errcode = 'P0001';
  end if;
  if amount is null or amount <= 0 or amount > 10000000 then
    raise exception 'amount must be positive' using errcode = 'P0001';
  end if;
  select amount_egp into due from public.student_fee_items
   where institution_id = inst and id = student_fee for update;
  if due is null then raise exception 'student fee not found' using errcode = 'P0002'; end if;
  select * into existing from public.payments
   where institution_id = inst and idempotency_key = idem;
  if found then
    if existing.student_fee_item_id <> student_fee or existing.amount_egp <> amount then
      raise exception 'idempotency key reused for a different payment' using errcode = 'P0001';
    end if;
    return existing.id;
  end if;
  select coalesce(sum(amount_egp),0) into paid from public.payments
   where institution_id = inst and student_fee_item_id = student_fee;
  if paid + amount > due then
    raise exception 'amount exceeds remaining balance' using errcode = 'P0001';
  end if;
  insert into public.payments(institution_id, student_fee_item_id, amount_egp, idempotency_key, recorded_by)
  values (inst, student_fee, amount, idem, auth.uid())
  on conflict (institution_id, idempotency_key) do nothing
  returning id into pid;
  if pid is null then  -- concurrent replay won the race; return its payment
    select id into pid from public.payments
     where institution_id = inst and idempotency_key = idem
       and student_fee_item_id = student_fee and amount_egp = amount;
    if pid is null then
      raise exception 'idempotency key reused for a different payment' using errcode = 'P0001';
    end if;
    return pid;
  end if;
  perform public.fahm_audit(inst, 'payment.record', 'payments', pid);
  return pid;
end $$;

create or replace function public.reverse_payment(inst uuid, payment uuid)
returns uuid language plpgsql security definer set search_path = public as $$
declare orig public.payments%rowtype; pid uuid;
begin
  if not public.has_role(inst,'institution_admin') then
    raise exception 'forbidden' using errcode = '42501';
  end if;
  select * into orig from public.payments
   where institution_id = inst and id = payment for update;
  if not found then raise exception 'payment not found' using errcode = 'P0002'; end if;
  if orig.reversal_of is not null then
    raise exception 'cannot reverse a reversal' using errcode = 'P0001';
  end if;
  if orig.reversed_at is not null
     or exists (select 1 from public.payments where reversal_of = payment) then
    raise exception 'already reversed' using errcode = 'P0001';
  end if;
  insert into public.payments(institution_id, student_fee_item_id, amount_egp, idempotency_key, recorded_by, reversal_of)
  values (inst, orig.student_fee_item_id, -orig.amount_egp, 'rev:' || payment::text, auth.uid(), payment)
  returning id into pid;
  update public.payments set reversed_at = now() where id = payment;
  perform public.fahm_audit(inst, 'payment.reverse', 'payments', pid);
  return pid;
end $$;

-- Broadcast: instructor reaches students/guardians only, never staff.
create or replace function public.broadcast_notification(inst uuid, p_title text, p_body text default '', p_role public.fahm_role default null)
returns int language plpgsql security definer set search_path = public as $$
declare n int; is_admin boolean := public.has_role(inst,'institution_admin');
begin
  if not (is_admin or public.has_role(inst,'instructor')) then
    raise exception 'not authorized' using errcode = '42501';
  end if;
  if not is_admin and p_role in ('institution_admin','instructor') then
    raise exception 'instructor cannot broadcast to staff' using errcode = '42501';
  end if;
  if length(trim(coalesce(p_title,''))) = 0 or length(p_title) > 200
     or length(coalesce(p_body,'')) > 2000 then
    raise exception 'invalid notification' using errcode = 'P0001';
  end if;
  insert into public.notifications(institution_id,user_id,title,body)
  select inst, m.user_id, trim(p_title), coalesce(p_body,'')
  from public.institution_memberships m
  where m.institution_id = inst and m.status = 'active' and m.user_id <> auth.uid()
    and (p_role is null or m.role = p_role)
    and (is_admin or m.role::text in ('student','guardian'));
  get diagnostics n = row_count;
  perform public.fahm_audit(inst,'notification.broadcast','notifications',null);
  return n;
end $$;

-- Redeem: bound token input size (entropy already 24 random bytes).
create or replace function public.redeem_attendance(inst uuid, raw_token text)
returns uuid language plpgsql security definer set search_path = public, extensions as $$
declare sess public.attendance_sessions%rowtype; me uuid := public.my_membership_id(inst); rid uuid;
begin
  if raw_token is null or length(raw_token) > 200 then
    raise exception 'invalid token' using errcode = 'P0002';
  end if;
  if me is null or not public.has_role(inst,'student') then
    raise exception 'forbidden' using errcode = '42501';
  end if;
  select * into sess from public.attendance_sessions
   where institution_id = inst
     and token_hash = encode(digest(raw_token, 'sha256'), 'hex')
     and closed_at is null;
  if not found then raise exception 'invalid token' using errcode = 'P0002'; end if;
  if now() > sess.expires_at then raise exception 'token expired' using errcode = 'P0001'; end if;
  if not exists (select 1 from public.course_enrollments e
                  where e.institution_id = inst and e.course_id = sess.course_id
                    and e.student_id = me and e.status = 'enrolled') then
    raise exception 'not enrolled' using errcode = '42501';
  end if;
  insert into public.attendance_records(institution_id, session_id, student_id)
  values (inst, sess.id, me)
  on conflict (institution_id, session_id, student_id) do nothing
  returning id into rid;
  if rid is null then raise exception 'already recorded' using errcode = '23505'; end if;
  return rid;
end $$;

-- 8) Membership management RPC (direct table writes stay revoked by 008).
--    Institution admin manages own institution; platform admin any.
--    Self-demotion/suspension and removing the last admin are blocked.
create or replace function public.manage_membership(
  inst uuid, target_user uuid, p_role public.fahm_role, p_status public.fahm_status)
returns uuid language plpgsql security definer set search_path = public as $$
declare mid uuid; cur public.institution_memberships%rowtype;
begin
  if not (public.has_role(inst,'institution_admin') or public.is_platform_admin()) then
    raise exception 'forbidden' using errcode = '42501';
  end if;
  if target_user = auth.uid() and not public.is_platform_admin()
     and (p_status <> 'active' or p_role <> 'institution_admin') then
    raise exception 'cannot demote or suspend yourself' using errcode = 'P0001';
  end if;
  select * into cur from public.institution_memberships
   where institution_id = inst and user_id = target_user for update;
  if found and cur.role = 'institution_admin' and cur.status = 'active'
     and (p_role <> 'institution_admin' or p_status <> 'active')
     and (select count(*) from public.institution_memberships
          where institution_id = inst and role = 'institution_admin'
            and status = 'active') <= 1 then
    raise exception 'cannot remove the last active institution admin' using errcode = 'P0001';
  end if;
  insert into public.institution_memberships(institution_id, user_id, role, status)
  values (inst, target_user, p_role, p_status)
  on conflict (institution_id, user_id)
    do update set role = excluded.role, status = excluded.status
  returning id into mid;
  perform public.fahm_audit(inst,'membership.manage','institution_memberships',mid);
  return mid;
end $$;
revoke all on function public.manage_membership(uuid,uuid,public.fahm_role,public.fahm_status) from public, anon;
grant execute on function public.manage_membership(uuid,uuid,public.fahm_role,public.fahm_status) to authenticated;

-- 9) Restore guardrails: no smuggled admins, no forged notifications,
--    payment sign rules, audit entry carries inserted counts.
create or replace function public.restore_institution_backup(inst uuid, payload jsonb)
returns jsonb language plpgsql security definer set search_path = public as $$
declare
  t text; n int; n2 int; result jsonb := '{}'::jsonb; rows jsonb;
  tables text[] := array['institution_memberships','academic_years','departments',
    'courses','groups','rooms','course_enrollments','teaching_assignments',
    'timetable_entries','attendance_sessions','attendance_records',
    'assessments','grades','fee_items','student_fee_items'];
begin
  if not public.has_role(inst, 'institution_admin') then
    raise exception 'forbidden' using errcode = '42501';
  end if;
  if payload is null or jsonb_typeof(payload) <> 'object'
     or payload->>'format' <> 'ebx-fahm-backup'
     or (payload->>'version')::int is distinct from 1
     or payload->>'institution_id' is distinct from inst::text
     or jsonb_typeof(payload->'tables') <> 'object' then
    raise exception 'invalid backup payload' using errcode = 'P0001';
  end if;
  if pg_column_size(payload) > 10485760 then
    raise exception 'backup too large' using errcode = 'P0001';
  end if;
  for t in select jsonb_object_keys(payload->'tables') loop
    if t not in ('institutions','institution_memberships','academic_years','departments',
      'courses','groups','rooms','course_enrollments','teaching_assignments',
      'timetable_entries','attendance_sessions','attendance_records','assessments',
      'grades','fee_items','student_fee_items','payments','notifications','audit_logs') then
      raise exception 'unknown table in backup: %', t using errcode = 'P0001';
    end if;
  end loop;
  foreach t in array tables || array['payments'] loop
    rows := coalesce(payload->'tables'->t, '[]'::jsonb);
    if jsonb_typeof(rows) <> 'array' or jsonb_array_length(rows) > 20000 then
      raise exception 'invalid rows for %', t using errcode = 'P0001';
    end if;
    if exists (select 1 from jsonb_array_elements(rows) r
               where r->>'institution_id' is distinct from inst::text) then
      raise exception 'row for another institution in %', t using errcode = '42501';
    end if;
    if t = 'attendance_sessions' and exists (
      select 1 from jsonb_array_elements(rows) r where r ? 'token_hash' and r->'token_hash' <> 'null'::jsonb) then
      raise exception 'token_hash must not be restored' using errcode = 'P0001';
    end if;
    -- An institution admin must not mint (another) institution admin via
    -- restore; admin grants go through manage_membership / platform admin.
    if t = 'institution_memberships' and not public.is_platform_admin() and exists (
      select 1 from jsonb_array_elements(rows) r where r->>'role' = 'institution_admin') then
      raise exception 'restore cannot grant institution_admin' using errcode = '42501';
    end if;
    -- Payment sign rules: originals positive, reversals negative only.
    if t = 'payments' and exists (
      select 1 from jsonb_array_elements(rows) r
      where ((r->'reversal_of' is null or r->'reversal_of' = 'null'::jsonb)
             and coalesce((r->>'amount_egp')::numeric, 0) <= 0)
         or ((r->'reversal_of' is not null and r->'reversal_of' <> 'null'::jsonb)
             and coalesce((r->>'amount_egp')::numeric, 0) >= 0)) then
      raise exception 'invalid payment sign in backup' using errcode = 'P0001';
    end if;
  end loop;

  foreach t in array tables loop
    rows := coalesce(payload->'tables'->t, '[]'::jsonb);
    if t = 'attendance_sessions' then
      select coalesce(jsonb_agg(jsonb_set(r, '{token_hash}',
               to_jsonb(encode(sha256(gen_random_uuid()::text::bytea), 'hex')))), '[]'::jsonb)
        into rows from jsonb_array_elements(rows) r;
    end if;
    execute format(
      'insert into public.%I select * from jsonb_populate_recordset(null::public.%I, $1) on conflict do nothing', t, t)
      using rows;
    get diagnostics n = row_count;
    result := result || jsonb_build_object(t, n);
  end loop;

  rows := coalesce(payload->'tables'->'payments', '[]'::jsonb);
  insert into public.payments
    select * from jsonb_populate_recordset(null::public.payments,
      (select coalesce(jsonb_agg(r), '[]'::jsonb) from jsonb_array_elements(rows) r
        where r->'reversal_of' is null or r->'reversal_of' = 'null'::jsonb))
    on conflict do nothing;
  get diagnostics n = row_count;
  insert into public.payments
    select * from jsonb_populate_recordset(null::public.payments,
      (select coalesce(jsonb_agg(r), '[]'::jsonb) from jsonb_array_elements(rows) r
        where r->'reversal_of' is not null and r->'reversal_of' <> 'null'::jsonb))
    on conflict do nothing;
  get diagnostics n2 = row_count;
  result := result || jsonb_build_object('payments', n + n2);

  -- notifications are export-only now: restoring them would forge messages.
  insert into public.audit_logs(institution_id, actor_id, action, entity, entity_id, metadata)
  values (inst, auth.uid(), 'backup.restore', 'institutions', inst, result);
  return result || jsonb_build_object(
    'skipped_export_only', jsonb_build_array('institutions', 'audit_logs', 'notifications'));
end $$;
revoke all on function public.restore_institution_backup(uuid, jsonb) from public, anon;
grant execute on function public.restore_institution_backup(uuid, jsonb) to authenticated;

-- Re-assert RPC grants after replace (create-or-replace keeps them, be explicit).
revoke all on function public.create_attendance_session(uuid,uuid,int),
  public.redeem_attendance(uuid,text), public.publish_assessment(uuid,uuid),
  public.record_payment(uuid,uuid,numeric,text), public.reverse_payment(uuid,uuid),
  public.broadcast_notification(uuid,text,text,public.fahm_role)
  from public, anon;
grant execute on function public.create_attendance_session(uuid,uuid,int),
  public.redeem_attendance(uuid,text), public.publish_assessment(uuid,uuid),
  public.record_payment(uuid,uuid,numeric,text), public.reverse_payment(uuid,uuid),
  public.broadcast_notification(uuid,text,text,public.fahm_role)
  to authenticated;
