-- =====================================================================
-- 소비 노트 · 아이폰 카드 문자 연동 (Supabase SQL Editor에 그대로 붙여넣고 Run)
-- 이 파일에는 비밀값이 없어요. 프로젝트 주소·키·토큰은 각자 앱/단축어에만 넣어요.
--  · sn_inbox  : 문자에서 뽑은 '필요한 값'만 (카드사·금액·가맹점·일시·할부·누적). 원문은 저장하지 않아요.
--                앱이 가져가면 바로 지워요(남아 있어도 45일 뒤 자동 삭제).
--  · sn_seen   : 같은 문자 중복 방지용 해시만
--  · sn_log    : 등록 결과(성공/중복/인식 실패) — 금액·가맹점·문자 내용 없음
--  · sn_tokens : 단축어용 토큰의 해시만 (토큰 원문은 저장 안 함)
--  · sn_vault  : 앱 전체 데이터 — 기기에서 잠금 비밀번호로 암호화한 덩어리(서버는 못 읽어요)
-- =====================================================================

create table if not exists public.sn_tokens(
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  token_hash text not null unique,
  label text,
  created_at timestamptz not null default now(),
  last_used timestamptz,
  revoked boolean not null default false
);
create table if not exists public.sn_inbox(
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  dedupe text not null,
  brand text, ctype text, last4 text,
  kind text not null check (kind in ('approve','cancel')),
  partial boolean not null default false,
  amount bigint not null check (amount > 0),
  inst int not null default 1,
  merchant text,
  at timestamptz not null,
  cum bigint,
  received_at timestamptz not null default now(),
  unique(user_id, dedupe)
);
create table if not exists public.sn_seen(
  user_id uuid not null references auth.users(id) on delete cascade,
  dedupe text not null,
  seen_at timestamptz not null default now(),
  primary key(user_id, dedupe)
);
create table if not exists public.sn_log(
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users(id) on delete cascade,
  at timestamptz not null default now(),
  status text not null,
  brand text,
  src text
);
create table if not exists public.sn_vault(
  user_id uuid primary key references auth.users(id) on delete cascade,
  blob text not null,
  rev bigint not null default 0,
  updated_at timestamptz not null default now()
);
create index if not exists sn_log_user_at on public.sn_log(user_id, at desc);

alter table public.sn_tokens enable row level security;
alter table public.sn_inbox  enable row level security;
alter table public.sn_seen   enable row level security;
alter table public.sn_log    enable row level security;
alter table public.sn_vault  enable row level security;

-- 로그인한 본인 것만 (anon/공개 접근 정책은 없음 = 차단)
drop policy if exists sn_tokens_own on public.sn_tokens;
create policy sn_tokens_own on public.sn_tokens for select to authenticated using (user_id = auth.uid());
drop policy if exists sn_inbox_sel on public.sn_inbox;
create policy sn_inbox_sel on public.sn_inbox for select to authenticated using (user_id = auth.uid());
drop policy if exists sn_inbox_del on public.sn_inbox;
create policy sn_inbox_del on public.sn_inbox for delete to authenticated using (user_id = auth.uid());
drop policy if exists sn_log_sel on public.sn_log;
create policy sn_log_sel on public.sn_log for select to authenticated using (user_id = auth.uid());
drop policy if exists sn_vault_sel on public.sn_vault;
create policy sn_vault_sel on public.sn_vault for select to authenticated using (user_id = auth.uid());
drop policy if exists sn_vault_ins on public.sn_vault;
create policy sn_vault_ins on public.sn_vault for insert to authenticated with check (user_id = auth.uid());
drop policy if exists sn_vault_upd on public.sn_vault;
create policy sn_vault_upd on public.sn_vault for update to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());

revoke all on public.sn_tokens, public.sn_inbox, public.sn_seen, public.sn_log, public.sn_vault from anon;
grant select on public.sn_tokens, public.sn_log to authenticated;
grant select, delete on public.sn_inbox to authenticated;
grant select, insert, update on public.sn_vault to authenticated;

-- ---------------------------------------------------------------------
-- 문자 해석: 카드 승인/취소 문자에서 필요한 값만 뽑아요 (원문은 반환·저장하지 않음)
-- ---------------------------------------------------------------------
create or replace function public.sn_parse(p_text text, p_now timestamptz default now())
returns jsonb language plpgsql stable set search_path = public, pg_temp as $$
declare
  t text; rest text; m text[]; brand text; ctype text := 'credit'; kind text := 'approve'; part boolean := false;
  amt bigint; inst int := 1; cum bigint; last4 text; at timestamptz; nowk timestamp; yr int; mon int; dy int;
  dt_pos int; dt_txt text; merch text; ln text;
begin
  if p_text is null or length(p_text) = 0 or length(p_text) > 2000 then return null; end if;
  t := regexp_replace(p_text, '\[[^\]]{0,8}발신\]', ' ', 'g');
  t := translate(t, chr(13) || chr(160) || chr(9), E'\n  ');
  if t ~ '거절|미승인|승인\s*실패|한도\s*초과' then return null; end if;
  if t !~ '승인|취소|일시불|개월|할부' then return null; end if;
  brand := case when t ~ '신한' then 'shinhan' when t ~ '삼성' then 'samsung' when t ~ '(KB|국민)' then 'kb'
    when t ~ '현대' then 'hyundai' when t ~ '롯데' then 'lotte' when t ~ '하나' then 'hana' when t ~ '우리' then 'woori'
    when t ~ '(BC|비씨)' then 'bc' when t ~ '(NH|농협)' then 'nh' else 'etc' end;
  if t ~ '체크' then ctype := 'check'; end if;
  if t ~ '취소' then kind := 'cancel'; part := t ~ '부분\s*취소'; end if;
  m := regexp_match(t, '누적\s*:?\s*(-?[0-9][0-9,]*)\s*원?');
  if m is not null then cum := replace(m[1], ',', '')::bigint; end if;
  rest := regexp_replace(t, '누적\s*:?\s*-?[0-9][0-9,]*\s*원?', ' ', 'g');
  rest := regexp_replace(rest, '(잔액|한도|가능)\s*:?\s*-?[0-9][0-9,]*\s*원?', ' ', 'g');
  m := regexp_match(rest, '([0-9]{1,3}(,[0-9]{3})+|[0-9]+)\s*원');
  if m is null then return null; end if;
  amt := replace(m[1], ',', '')::bigint;
  if amt <= 0 or amt > 100000000 then return null; end if;
  m := regexp_match(rest, '([0-9]{1,2})\s*개월');
  if m is not null then inst := greatest(1, least(60, m[1]::int)); end if;
  nowk := p_now at time zone 'Asia/Seoul';
  m := regexp_match(rest, '(([0-9]{1,2})[/.-]([0-9]{1,2})\s+([0-9]{1,2}):([0-9]{2}))');
  if m is not null then
    mon := m[2]::int; dy := m[3]::int; yr := extract(year from nowk)::int;
    if mon between 1 and 12 and dy between 1 and 31 then
      if make_date(yr, mon, least(dy, 28)) > (nowk::date + 1) then yr := yr - 1; end if;
      begin
        at := make_timestamp(yr, mon, dy, m[4]::int, m[5]::int, 0) at time zone 'Asia/Seoul';
      exception when others then at := null; end;
    end if;
    dt_txt := m[1];
  end if;
  if at is null then at := date_trunc('minute', p_now); end if;
  m := regexp_match(rest, '\(([0-9*]{4})\)');
  if m is null then m := regexp_match(rest, '(신한|삼성|KB|국민|현대|롯데|하나|우리|BC|비씨|NH|농협)[^0-9\s]{0,6}([0-9]{4})');
    if m is not null then m := array[m[2]]; end if; end if;
  if m is not null then last4 := m[1]; end if;
  -- 가맹점: 일시 뒤 같은 줄 → 없으면 남은 줄 중 정보가 아닌 줄
  dt_pos := case when dt_txt is null then 0 else strpos(rest, dt_txt) end;
  if dt_pos > 0 then merch := split_part(substr(rest, dt_pos + length(dt_txt)), E'\n', 1); end if;
  merch := coalesce(merch, '');
  if btrim(regexp_replace(merch, '[\s.,·:/-]+', '', 'g')) = '' then
    merch := '';
    foreach ln in array regexp_split_to_array(rest, E'\n') loop
      if ln !~ '원|승인|취소|[0-9]{1,2}/[0-9]{1,2}|카드|님|\*' and btrim(ln) <> '' then merch := ln; end if;
    end loop;
  end if;
  merch := regexp_replace(merch, '(승인|부분\s*취소|취소|일시불|[0-9]{1,2}\s*개월|할부|체크)', ' ', 'g');
  merch := regexp_replace(merch, '([0-9]{1,3}(,[0-9]{3})+|[0-9]+)\s*원', ' ', 'g');
  merch := regexp_replace(merch, '\S*\*\S*', ' ', 'g');
  merch := btrim(regexp_replace(merch, '\s+', ' ', 'g'), ' ()[]·,.:');
  if merch = '' then merch := null; end if;
  return jsonb_build_object('brand', brand, 'ctype', ctype, 'kind', kind, 'partial', part, 'amount', amt, 'inst', inst,
    'merchant', left(merch, 40), 'at', at, 'last4', last4, 'cum', cum);
end $$;

-- 내부용: 파싱 → 중복 확인 → 받은편지함에 저장
create or replace function public.sn_store(p_uid uuid, p_text text, p_src text)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare r jsonb; d text; n int; b text;
begin
  select count(*) into n from sn_log where user_id = p_uid and at > now() - interval '1 hour';
  if n > 300 then return jsonb_build_object('ok', false, 'status', 'rate_limited', 'msg', '소비노트: 잠시 후 다시 보내 주세요'); end if;
  r := sn_parse(p_text, now());
  if r is null then
    b := case when p_text ~ '신한' then 'shinhan' when p_text ~ '삼성' then 'samsung' else 'etc' end;
    insert into sn_log(user_id, status, brand, src) values (p_uid, 'unparsed', b, p_src);
    return jsonb_build_object('ok', false, 'status', 'unparsed', 'msg', '소비노트: 카드 승인 문자 형식을 읽지 못했어요');
  end if;
  d := md5(concat_ws('|', r->>'brand', r->>'ctype', r->>'last4', r->>'kind', r->>'amount', r->>'inst', r->>'at', coalesce(r->>'merchant', '')));
  insert into sn_seen(user_id, dedupe) values (p_uid, d) on conflict do nothing;
  get diagnostics n = row_count;
  if n = 0 then
    insert into sn_log(user_id, status, brand, src) values (p_uid, 'duplicate', r->>'brand', p_src);
    return jsonb_build_object('ok', true, 'status', 'duplicate', 'msg', '소비노트: 이미 등록된 문자예요');
  end if;
  insert into sn_inbox(user_id, dedupe, brand, ctype, last4, kind, partial, amount, inst, merchant, at, cum)
  values (p_uid, d, r->>'brand', r->>'ctype', r->>'last4', r->>'kind', (r->>'partial')::boolean, (r->>'amount')::bigint,
          (r->>'inst')::int, r->>'merchant', (r->>'at')::timestamptz, (r->>'cum')::bigint);
  insert into sn_log(user_id, status, brand, src) values (p_uid, 'added', r->>'brand', p_src);
  delete from sn_inbox where user_id = p_uid and received_at < now() - interval '45 days';
  delete from sn_seen  where user_id = p_uid and seen_at < now() - interval '400 days';
  delete from sn_log   where user_id = p_uid and at < now() - interval '90 days';
  return jsonb_build_object('ok', true, 'status', 'added',
    'msg', '소비노트: ' || coalesce(r->>'merchant', '카드') || ' ' || to_char((r->>'amount')::bigint, 'FM999,999,999,999') || '원'
           || case when r->>'kind' = 'cancel' then ' 취소' else '' end
           || case when (r->>'inst')::int > 1 then ' ' || (r->>'inst') || '개월' else '' end || ' 등록');
end $$;

-- 단축어가 부르는 함수: 토큰으로 사용자를 찾아요 (로그인 없이 호출 가능, 토큰이 틀리면 아무것도 안 함)
create or replace function public.sn_ingest(p_token text, p_text text)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare uid uuid; h text;
begin
  h := encode(sha256(convert_to(coalesce(p_token, ''), 'UTF8')), 'hex');
  select user_id into uid from sn_tokens where token_hash = h and not revoked;
  if uid is null then
    perform pg_sleep(0.3);
    return jsonb_build_object('ok', false, 'status', 'bad_token', 'msg', '소비노트: 토큰이 맞지 않아요. 앱 설정에서 새 토큰을 만들어 주세요');
  end if;
  update sn_tokens set last_used = now() where token_hash = h;
  return sn_store(uid, p_text, 'shortcut');
end $$;

-- 앱에서 문자 붙여넣기로 등록(로그인 필요)
create or replace function public.sn_ingest_me(p_text text)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
begin
  if auth.uid() is null then raise exception 'login required'; end if;
  return sn_store(auth.uid(), p_text, 'app');
end $$;

-- 단축어용 토큰 만들기(원문은 이때 한 번만 보여 주고, 서버엔 해시만 남겨요)
create or replace function public.sn_new_token(p_label text default '아이폰 단축어')
returns text language plpgsql security definer set search_path = public, pg_temp as $$
declare tok text;
begin
  if auth.uid() is null then raise exception 'login required'; end if;
  tok := 'snk_' || replace(gen_random_uuid()::text, '-', '') || replace(gen_random_uuid()::text, '-', '');
  insert into sn_tokens(user_id, token_hash, label) values (auth.uid(), encode(sha256(convert_to(tok, 'UTF8')), 'hex'), left(coalesce(p_label, ''), 40));
  return tok;
end $$;

create or replace function public.sn_revoke_token(p_id uuid)
returns void language plpgsql security definer set search_path = public, pg_temp as $$
begin
  update sn_tokens set revoked = true where id = p_id and user_id = auth.uid();
end $$;

revoke all on function public.sn_parse(text, timestamptz) from public, anon, authenticated;
revoke all on function public.sn_store(uuid, text, text) from public, anon, authenticated;
revoke all on function public.sn_ingest(text, text) from public;
revoke all on function public.sn_ingest_me(text) from public, anon;
revoke all on function public.sn_new_token(text) from public, anon;
revoke all on function public.sn_revoke_token(uuid) from public, anon;
grant execute on function public.sn_ingest(text, text) to anon, authenticated;
grant execute on function public.sn_ingest_me(text) to authenticated;
grant execute on function public.sn_new_token(text) to authenticated;
grant execute on function public.sn_revoke_token(uuid) to authenticated;
