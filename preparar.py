#!/usr/bin/env python3
"""Administra o amigo secreto no Supabase (roda no seu computador).

  python3 preparar.py            cadastra todo mundo de config.json + fotos/,
                                 gera senhas NOVAS e ZERA o sorteio.
                                 Senhas vão para senhas.txt (fora do GitHub).
  python3 preparar.py fotos      só atualiza as fotos (não mexe em senhas/sorteio)
  python3 preparar.py adicionar  inclui gente nova de config.json MANTENDO as senhas
                                 de quem já tem (só enquanto ninguém girou)
  python3 preparar.py zerar      zera o sorteio (mantém senhas e fotos)
  python3 preparar.py ver        mostra quantos já giraram

Precisa de: config.js (URL e chave pública) e admin.secret (chave de admin).
Nenhum comando mostra quem tirou quem.
"""
import base64
import io
import json
import re
import secrets
import unicodedata
import sys
import urllib.request
from pathlib import Path

import bcrypt
from PIL import Image, ImageOps

AQUI = Path(__file__).resolve().parent
ALFABETO = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'  # sem 0/O, 1/I/L
LADO = 256  # px da foto quadrada


def ler_config_js():
    txt = (AQUI / 'config.js').read_text(encoding='utf-8')
    url = re.search(r'supabaseUrl:\s*"([^"]*)"', txt).group(1).rstrip('/')
    chave = re.search(r'supabaseAnonKey:\s*"([^"]*)"', txt).group(1)
    if not url or not chave:
        raise SystemExit('Preencha supabaseUrl e supabaseAnonKey em config.js.')
    return url, chave


def admin(acao, dados=None):
    url, chave = ler_config_js()
    segredo = (AQUI / 'admin.secret').read_text().strip()
    corpo = json.dumps({'p_segredo': segredo, 'p_acao': acao, 'p_dados': dados}).encode()
    req = urllib.request.Request(
        f'{url}/rest/v1/rpc/amigo_admin', data=corpo, method='POST',
        headers={'apikey': chave, 'Authorization': f'Bearer {chave}', 'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            resp = json.loads(r.read())
    except urllib.error.HTTPError as e:
        raise SystemExit(f'Supabase respondeu {e.code}: {e.read().decode(errors="replace")[:500]}')
    if resp.get('erro'):
        raise SystemExit('Supabase recusou: ' + resp['erro'])
    return resp


def mesmo_nome(a, b):
    norm = lambda s: unicodedata.normalize('NFC', s).casefold()
    return norm(a) == norm(b)


def achar_foto(nome):
    pasta = AQUI / 'fotos'
    if not pasta.is_dir():
        return None
    for arq in sorted(pasta.iterdir()):
        if mesmo_nome(arq.stem, nome) and arq.suffix.lower() in {'.jpg', '.jpeg', '.png', '.webp'}:
            return arq
    return None


def foto_data_url(arq, zoom=1.0):
    img = ImageOps.exif_transpose(Image.open(arq)).convert('RGB')
    if zoom > 1:  # aproxima o rosto (recorta mais perto do topo-centro)
        w, h = img.size
        lado = int(min(w, h) / zoom)
        x, y = (w - lado) // 2, int((h - lado) * 0.25)
        img = img.crop((x, y, x + lado, y + lado))
    img = ImageOps.fit(img, (LADO, LADO), Image.LANCZOS, centering=(0.5, 0.4))
    buf = io.BytesIO()
    img.save(buf, 'JPEG', quality=82, optimize=True)
    return 'data:image/jpeg;base64,' + base64.b64encode(buf.getvalue()).decode()


def ler_nomes():
    cfg = json.loads((AQUI / 'config.json').read_text(encoding='utf-8'))
    nomes = [n.strip() for n in cfg['participantes'] if n.strip()]
    if len(nomes) < 3:
        raise SystemExit('Precisa de pelo menos 3 participantes.')
    if len({n.casefold() for n in nomes}) != len(nomes):
        raise SystemExit('Há nomes repetidos em config.json.')
    return cfg, nomes


def senhas_atuais():
    arq = AQUI / 'senhas.txt'
    if not arq.exists():
        return {}
    pares = (l.split(': ', 1) for l in arq.read_text(encoding='utf-8').splitlines()
             if ': ' in l and not l.startswith('Senhas'))
    return {n.strip(): s.strip() for n, s in pares}


def cadastrar(manter_senhas=False):
    cfg, nomes = ler_nomes()
    zooms = cfg.get('zoom', {})
    antigas = senhas_atuais() if manter_senhas else {}
    if manter_senhas:
        r = admin('ver')
        if r['giraram']:
            raise SystemExit(f"{r['giraram']} pessoa(s) já giraram. Recadastrar agora apagaria esses resultados; "
                             'me chame para adicionar sem zerar.')
    participantes, senhas, sem_foto = [], [], []
    novos = [n for n in nomes if n not in antigas]
    for nome in nomes:
        senha = antigas.get(nome) or ''.join(secrets.choice(ALFABETO) for _ in range(6))
        senhas.append(f'{nome}: {senha}')
        h = bcrypt.hashpw(senha.encode(), bcrypt.gensalt(rounds=10, prefix=b'2a')).decode()
        arq = achar_foto(nome)
        if not arq:
            sem_foto.append(nome)
        participantes.append({'nome': nome, 'senha_hash': h, 'foto': foto_data_url(arq, zooms.get(nome, 1)) if arq else ''})

    resp = admin('carga', {'titulo': cfg.get('titulo', ''), 'data': cfg.get('data', ''),
                           'valor': cfg.get('valor', ''), 'participantes': participantes})
    (AQUI / 'senhas.txt').write_text(
        f"Senhas do {cfg.get('titulo') or 'Amigo Secreto'} (mande para cada um em particular)\n\n"
        + '\n'.join(senhas) + '\n', encoding='utf-8')
    (AQUI / 'senhas.txt').chmod(0o600)
    print(f"Cadastrados {resp['participantes']} participantes; sorteio zerado. Senhas em senhas.txt.")
    if manter_senhas:
        print('Senhas mantidas; senha nova só para:', ', '.join(novos) or 'ninguém')
    if sem_foto:
        print('Sem foto (vai aparecer a inicial):', ', '.join(sem_foto))


def fotos():
    cfg, nomes = ler_nomes()
    zooms = cfg.get('zoom', {})
    for nome in nomes:
        arq = achar_foto(nome)
        admin('foto', {'nome': nome, 'foto': foto_data_url(arq, zooms.get(nome, 1)) if arq else ''})
        print(('📷 ' if arq else '—  ') + nome)


acao = sys.argv[1] if len(sys.argv) > 1 else 'cadastrar'
if acao == 'cadastrar':
    cadastrar()
elif acao == 'adicionar':
    cadastrar(manter_senhas=True)
elif acao == 'fotos':
    fotos()
elif acao in ('zerar', 'ver'):
    r = admin(acao)
    print(f"{r['giraram']} de {r['participantes']} já giraram." + (' (sorteio zerado)' if acao == 'zerar' else ''))
else:
    raise SystemExit(__doc__)
