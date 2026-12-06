-- Huntedxgram gifts: secure purchase/send flow and admin catalog management.
-- Run once in Supabase SQL Editor after schema.sql and admin.sql.

create or replace function public.send_gift(p_to_username text, p_gift_id uuid)
returns bigint
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_sender uuid := auth.uid();
  v_recipient uuid;
  v_username text := lower(trim(coalesce(p_to_username, '')));
  v_price bigint;
  v_transfer_id bigint;
begin
  if v_sender is null then raise exception 'Authentication required'; end if;
  if v_username = '' or length(v_username) > 32 then raise exception 'Укажи корректный username получателя'; end if;
  if p_gift_id is null then raise exception 'Выбери подарок'; end if;

  select id into v_recipient
  from public.profiles
  where lower(username) = v_username;

  if v_recipient is null then raise exception 'Пользователь с таким username не найден'; end if;
  if v_recipient = v_sender then raise exception 'Нельзя отправить подарок самому себе'; end if;

  select price_stars into v_price
  from public.gifts
  where id = p_gift_id and active = true;

  if v_price is null then raise exception 'Подарок недоступен'; end if;

  insert into public.wallets(user_id) values(v_sender)
  on conflict(user_id) do nothing;

  perform 1 from public.wallets where user_id = v_sender for update;
  if not found then raise exception 'Не удалось открыть кошелёк отправителя'; end if;

  update public.wallets
  set stars = stars - v_price, updated_at = now()
  where user_id = v_sender and stars >= v_price;

  if not found then raise exception 'Недостаточно Stars'; end if;

  insert into public.wallet_transactions(user_id,currency,amount,description)
  values(v_sender,'stars',-v_price,'Подарок пользователю @' || v_username);

  insert into public.gift_transfers(from_user_id,to_user_id,gift_id)
  values(v_sender,v_recipient,p_gift_id)
  returning id into v_transfer_id;

  return v_transfer_id;
end;
$$;
revoke all on function public.send_gift(text,uuid) from public;
grant execute on function public.send_gift(text,uuid) to authenticated;

create or replace function public.admin_create_gift(p_name text,p_price_stars bigint,p_image_url text default null)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare v_id uuid; v_name text := trim(coalesce(p_name,''));
  v_image text := nullif(trim(coalesce(p_image_url,'')),'');
begin
  if auth.uid() is null or not exists(
    select 1 from public.huntedxgram_admins a where a.user_id = auth.uid()
  ) then raise exception 'Admin access required'; end if;
  if length(v_name) < 2 or length(v_name) > 80 or p_price_stars is null or p_price_stars < 0 then
    raise exception 'Название должно содержать 2–80 символов, цена — неотрицательное число';
  end if;
  if v_image is not null and (length(v_image) > 2048 or lower(v_image) not like 'https://%') then
    raise exception 'Ссылка на изображение должна начинаться с https://';
  end if;
  insert into public.gifts(name,price_stars,image_url,active)
  values(v_name,p_price_stars,v_image,true)
  returning id into v_id;
  return v_id;
end;
$$;
revoke all on function public.admin_create_gift(text,bigint,text) from public;
grant execute on function public.admin_create_gift(text,bigint,text) to authenticated;

create or replace function public.admin_toggle_gift(p_gift_id uuid,p_active boolean)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  if auth.uid() is null or not exists(
    select 1 from public.huntedxgram_admins a where a.user_id = auth.uid()
  ) then raise exception 'Admin access required'; end if;
  update public.gifts set active=p_active where id=p_gift_id;
  if not found then raise exception 'Gift not found'; end if;
end;
$$;
revoke all on function public.admin_toggle_gift(uuid,boolean) from public;
grant execute on function public.admin_toggle_gift(uuid,boolean) to authenticated;

insert into public.gifts(name,price_stars,active)
select v.name,v.price,true
from (values
 ('Плюшевый мишка',75::bigint),
 ('Букет тюльпанов',120::bigint),
 ('Кристалл',250::bigint),
 ('Королевская корона',750::bigint),
 ('Золотая звезда',1000::bigint),
 ('Ракета',1500::bigint),
 ('Алмазное сердце',2500::bigint),
 ('Лунный кот',3500::bigint)
) as v(name,price)
where not exists(select 1 from public.gifts g where g.name=v.name);


-- Пользователь может видеть данные подарка, который ему отправили или который он отправил,
-- даже если администратор позже скрыл этот подарок из каталога.
drop policy if exists "users can read gifts in own gift history" on public.gifts;
create policy "users can read gifts in own gift history" on public.gifts
for select to authenticated
using (exists (
  select 1 from public.gift_transfers gt
  where gt.gift_id = gifts.id
    and (gt.from_user_id = (select auth.uid()) or gt.to_user_id = (select auth.uid()))
));

drop policy if exists "admins can read all gifts" on public.gifts;
create policy "admins can read all gifts" on public.gifts
for select to authenticated
using (exists(select 1 from public.huntedxgram_admins a where a.user_id=(select auth.uid())));
