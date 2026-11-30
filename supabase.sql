-- Amigo secreto com sorteio NA HORA, feito dentro do banco.
-- Rodar uma vez no SQL Editor do Supabase (pode rodar de novo: não apaga dados).
--
-- Segurança:
--  * Tudo fica no schema "amigo", que o papel anon (a chave pública do site) não
--    consegue nem enxergar. RLS ligado e nenhuma policy.
--  * O site só chama 3 funções: amigo_status(), amigo_entrar(nome, senha) e
--    amigo_girar(nome, senha). As duas últimas conferem a senha (bcrypt) e
--    bloqueiam o nome por 10 min depois de 5 senhas erradas seguidas.
--  * Cada pessoa só recebe o próprio resultado.

create extension if not exists pgcrypto with schema extensions;

create schema if not exists amigo;
revoke all on schema amigo from public, anon, authenticated;

create table if not exists amigo.participantes (
  nome          text primary key,
  senha_hash    text not null,
  foto          text,                -- data URL (jpeg pequeno) ou null
  tirou         text references amigo.participantes(nome),
  girou_em      timestamptz,
  tentativas    int not null default 0,
  bloqueado_ate timestamptz
);
alter table amigo.participantes enable row level security;
revoke all on amigo.participantes from public, anon, authenticated;

create table if not exists amigo.config (
  id     int primary key default 1 check (id = 1),
  titulo text not null default 'Amigo Secreto',
  data   text,
  valor  text
);
alter table amigo.config enable row level security;
revoke all on amigo.config from public, anon, authenticated;
insert into amigo.config (id) values (1) on conflict do nothing;

-- Devolve null se a senha confere, ou a mensagem de erro.
-- Não usa RAISE de propósito: um erro desfaria a contagem de tentativas.
create or replace function amigo._conferir(p_nome text, p_senha text)
returns text
language plpgsql security definer set search_path = amigo, extensions, pg_temp
as $$
declare r amigo.participantes;
begin
  select * into r from amigo.participantes where nome = p_nome for update;
  if not found then return 'Nome ou senha incorretos.'; end if;
  if r.bloqueado_ate is not null and r.bloqueado_ate > now() then
    return 'Muitas tentativas erradas. Espere alguns minutos.';
  end if;
  if r.senha_hash <> crypt(upper(trim(coalesce(p_senha, ''))), r.senha_hash) then
    update amigo.participantes
       set tentativas = tentativas + 1,
           bloqueado_ate = case when tentativas + 1 >= 5 then now() + interval '10 minutes' end
     where nome = p_nome;
    return 'Nome ou senha incorretos.';
  end if;
  update amigo.participantes set tentativas = 0, bloqueado_ate = null where nome = p_nome;
  return null;
end $$;

-- Público: título, nomes e quem já girou (sem resultados e sem fotos).
create or replace function public.amigo_status()
returns json
language sql stable security definer set search_path = amigo, pg_temp
as $$
  select json_build_object(
    'titulo', c.titulo, 'data', c.data, 'valor', c.valor,
    'participantes', coalesce((select json_agg(json_build_object('nome', nome, 'girou', girou_em is not null) order by nome)
                               from amigo.participantes), '[]'::json))
  from amigo.config c where c.id = 1;
$$;

-- Com senha: fotos de todos (para a roleta) e o resultado, se já girou.
create or replace function public.amigo_entrar(p_nome text, p_senha text)
returns json
language plpgsql security definer set search_path = amigo, extensions, pg_temp
as $$
declare v_erro text;
begin
  v_erro := amigo._conferir(p_nome, p_senha);
  if v_erro is not null then return json_build_object('erro', v_erro); end if;
  return json_build_object(
    'eu', p_nome,
    'tirou', (select tirou from amigo.participantes where nome = p_nome),
    'fotos', (select json_object_agg(nome, foto) from amigo.participantes));
end $$;

-- Com senha: sorteia NA HORA (ou devolve o que já tinha saído).
create or replace function public.amigo_girar(p_nome text, p_senha text)
returns json
language plpgsql security definer set search_path = amigo, extensions, pg_temp
as $$
declare
  v_erro text;
  v_tirou text;
  v_faltam int;
  v_outro text;
begin
  v_erro := amigo._conferir(p_nome, p_senha);
  if v_erro is not null then return json_build_object('erro', v_erro); end if;

  -- um sorteio por vez: dois giros simultâneos não pegam a mesma pessoa
  perform pg_advisory_xact_lock(hashtext('amigo_girar'));

  select tirou into v_tirou from amigo.participantes where nome = p_nome;
  if v_tirou is not null then return json_build_object('tirou', v_tirou); end if;

  select count(*) into v_faltam from amigo.participantes where tirou is null;

  -- Se só faltam 2 para girar (eu e outro) e o outro ainda não foi tirado,
  -- eu PRECISO tirar o outro; senão ele sobraria só com ele mesmo.
  if v_faltam = 2 then
    select p.nome into v_outro from amigo.participantes p
     where p.tirou is null and p.nome <> p_nome
       and not exists (select 1 from amigo.participantes q where q.tirou = p.nome);
  end if;

  if v_outro is not null then
    v_tirou := v_outro;
  else
    select p.nome into v_tirou from amigo.participantes p
     where p.nome <> p_nome
       and not exists (select 1 from amigo.participantes q where q.tirou = p.nome)
     order by gen_random_uuid()
     limit 1;
  end if;

  if v_tirou is null then return json_build_object('erro', 'Não sobrou ninguém para sortear.'); end if;

  update amigo.participantes set tirou = v_tirou, girou_em = now() where nome = p_nome;
  return json_build_object('tirou', v_tirou);
end $$;

revoke all on function amigo._conferir(text, text) from public, anon, authenticated;
revoke all on function public.amigo_status() from public, anon, authenticated;
revoke all on function public.amigo_entrar(text, text) from public, anon, authenticated;
revoke all on function public.amigo_girar(text, text) from public, anon, authenticated;
grant execute on function public.amigo_status() to anon;
grant execute on function public.amigo_entrar(text, text) to anon;
grant execute on function public.amigo_girar(text, text) to anon;

-- ---------------------------------------------------------------------------
-- Administração (cadastro, fotos, zerar sorteio) — usada só pelo preparar.py.
-- Protegida por uma chave longa que fica em admin.secret (fora do GitHub).
-- A ação 'ver' só mostra contagens; NENHUMA ação mostra quem tirou quem.
-- Troque HASH_DA_CHAVE pelo hash bcrypt da chave antes de rodar.
create table if not exists amigo.admin (
  id int primary key default 1 check (id = 1),
  segredo_hash text not null
);
alter table amigo.admin enable row level security;
revoke all on amigo.admin from public, anon, authenticated;
insert into amigo.admin (id, segredo_hash) values (1, 'HASH_DA_CHAVE')
  on conflict (id) do update set segredo_hash = excluded.segredo_hash;

create or replace function public.amigo_admin(p_segredo text, p_acao text, p_dados json default null)
returns json
language plpgsql security definer set search_path = amigo, extensions, pg_temp
as $$
declare h text;
begin
  select segredo_hash into h from amigo.admin where id = 1;
  if h is null or p_segredo is null or h <> crypt(p_segredo, h) then
    perform pg_sleep(1);
    return json_build_object('erro', 'negado');
  end if;

  if p_acao = 'carga' then
    update amigo.participantes set tirou = null where true;
    delete from amigo.participantes where true;
    insert into amigo.participantes (nome, senha_hash, foto)
      select x->>'nome', x->>'senha_hash', nullif(x->>'foto', '')
        from json_array_elements(p_dados->'participantes') x;
    update amigo.config
       set titulo = coalesce(nullif(p_dados->>'titulo', ''), 'Amigo Secreto'),
           data = nullif(p_dados->>'data', ''), valor = nullif(p_dados->>'valor', '')
     where id = 1;
  elsif p_acao = 'zerar' then
    update amigo.participantes set tirou = null, girou_em = null, tentativas = 0, bloqueado_ate = null where true;
  elsif p_acao = 'foto' then
    update amigo.participantes set foto = nullif(p_dados->>'foto', '') where nome = p_dados->>'nome';
  elsif p_acao <> 'ver' then
    return json_build_object('erro', 'ação desconhecida');
  end if;

  return json_build_object('ok', true,
    'participantes', (select count(*) from amigo.participantes),
    'giraram', (select count(*) from amigo.participantes where girou_em is not null));
end $$;

revoke all on function public.amigo_admin(text, text, json) from public, anon, authenticated;
grant execute on function public.amigo_admin(text, text, json) to anon;
