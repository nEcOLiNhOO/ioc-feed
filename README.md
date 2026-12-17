# Agregador de feeds IOC de IPs maliciosos (protótipo)

Recolhe feeds abertos de IPs maliciosos, calcula um score por IP, aplica allowlists e guardas de
segurança, e publica a cada hora um TXT com **um IP ou CIDR por linha**, consumível pelo Check Point
(Network Feed / IoC Feed), Fortinet (External Threat Feed) e Palo Alto (EDL).

Só usa a biblioteca padrão do Python (3.11 ou superior). Não precisa de `pip install`.

> **Licenças.** Spamhaus e abuse.ch restringem o uso comercial dos seus dados. Este protótipo é para
> laboratório interno até haver confirmação escrita ou licença. Ver a proposta de arquitetura.

## Como funciona

1. **Recolha** (`fetch.py`, `parsers.py`): cada fonte é descarregada no máximo ao seu ritmo
   (`min_interval_minutes`), com cache e pedidos condicionais (ETag/If-Modified-Since). Se uma fonte
   falhar, usa-se a cache até `stale_after_hours`; depois disso os IPs dessa fonte começam a decair.
2. **Score** (`engine.py`, estado em `state/state.sqlite`): Tier A vale 100, Tier B vale 40 por fonte.
   +20 se o IP foi visto em recolhas separadas por 24 h. O peso cai para metade a cada 3 dias sem ser
   visto; ao fim de 7 dias a observação é apagada. Entra com score ≥ 100, sai abaixo de 60 (histerese).
   Fontes com `expire_on_removal` (DROP, Feodo) saem logo que a fonte retira o IP.
3. **Filtros**: allowlist (endereços especiais IANA sempre, mais `allowlists/*.txt`, Cloudflare,
   CloudFront, Google, Microsoft 365). Um CIDR que interseta a allowlist é recortado. CIDR mais largos
   que /16 vão para `review.txt` em vez de serem publicados. IPs já cobertos por um CIDR publicado são
   removidos.
4. **Guardas**: não publica se a lista ficar vazia, cair abaixo de 50 % ou mudar mais de 30 % face à
   anterior. Mantém a versão anterior e envia alerta (log + webhook opcional). `--force` ignora as guardas.
5. **Publicação** atómica (escreve temporário + `rename`) em `output/`, com arquivo das últimas 48 versões.

## Ficheiros publicados

| Ficheiro | Conteúdo | Uso |
| --- | --- | --- |
| `ioc-ip.txt` | IPs e CIDR, 1 por linha, sem comentários | Check Point Network Feed, FortiGate, Palo Alto |
| `ioc-ip-hosts.txt` | Só IPs isolados | Check Point IoC Feed (Custom CSV não aceita CIDR) |
| `ioc-net.txt` | Só CIDR | Objeto separado, se o limite de entradas o exigir |
| `metadata.json` | Contagens, SHA-256, estado das fontes, créditos, avisos | Monitorização |
| `review.txt` | Prefixos largos retidos para aprovação manual | Operação (não expor) |
| `allowlist-hits.txt` | O que a allowlist removeu ou recortou | Afinação (não expor) |

## Utilização

```bash
cp config.example.toml config.toml        # ajustar fontes, allowlists, webhook
python3 -m iocfeed -c config.toml run --dry-run   # calcula sem publicar
python3 -m iocfeed -c config.toml run             # publica em output/
python3 -m iocfeed -c config.toml explain 45.1.1.1   # porque é que este IP está (ou não) no feed
python3 -m iocfeed -c config.toml rollback          # repõe a versão anterior de ioc-ip.txt
python3 -m unittest discover -s tests              # testes
```

Códigos de saída: 0 publicado, 2 bloqueado pelas guardas (alertado), 1 erro.

## Publicação no GitHub (link raw)

O repositório já traz `.github/workflows/update-feed.yml`: corre a cada hora no GitHub Actions, gera o
feed com `config.github.toml` e faz commit de `feed/ioc-ip.txt`, `feed/ioc-ip-hosts.txt`,
`feed/ioc-net.txt` e `feed/metadata.json` só quando mudam. O estado (SQLite) fica na cache do Actions.

1. Criar um repositório no GitHub e fazer push desta pasta.
2. Settings > Actions > General > Workflow permissions: *Read and write*.
3. Actions > update-feed > *Run workflow* para a primeira execução.
4. Link para o firewall: `https://raw.githubusercontent.com/<conta>/<repo>/main/feed/ioc-ip.txt`.

Público ou privado:

- **Público**: o link raw funciona sem credenciais em qualquer fabricante. Mas está a redistribuir
  publicamente dados com licença restrita (abuse.ch, CINS, Blocklist.de) e qualquer pessoa vê o feed.
  Nunca pôr IPs do cliente em `allowlists/cliente.txt` num repositório público.
- **Privado**: o link raw exige um token. Usar um fine-grained PAT só com leitura de *Contents* desse
  repositório, como palavra-passe na autenticação básica do Network Feed (utilizador = conta GitHub).
  Validar em laboratório com *Test Feed*; se o Check Point não aceitar, usar o servidor interno.

Notas: o cron do GitHub pode atrasar-se em horas de carga e desativa-se ao fim de 60 dias sem commits no
repositório (os commits do feed contam). O CDN do link raw guarda cópias por cerca de 5 minutos.

## Instalação num servidor Linux

```bash
useradd --system --home /opt/ioc-feed iocfeed
cp -r . /opt/ioc-feed && cd /opt/ioc-feed
# em config.toml: output_dir = "/var/www/ioc-feed/cliente-x"
mkdir -p state /var/www/ioc-feed/cliente-x && chown -R iocfeed: state /var/www/ioc-feed
cp deploy/ioc-feed.service deploy/ioc-feed.timer /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now ioc-feed.timer
cp deploy/nginx-ioc-feed.conf /etc/nginx/conf.d/ && htpasswd -c /etc/nginx/ioc-feed/cliente-x.htpasswd checkpoint
```

Para vários clientes: um `config.toml` (com a sua `allowlists/cliente.txt` e `output_dir`) por cliente,
e uma instância do timer por cliente (`ioc-feed@cliente-x`), ou partilhar `state_dir` só entre clientes
com as mesmas fontes.

## Check Point

**Network Feed (bloqueio, R81.20+)**: Objects > New > Network Feed; URL
`https://feeds.exemplo.local/cliente-x/ioc-ip.txt`; Format *Flat List*; Data type *IP Address*;
delimitador quebra de linha; Advanced: credenciais e intervalo (60 min); *Test Feed*. Duas regras no topo:
feed → Any e Any → feed, Drop + Log. As atualizações seguintes não exigem instalar política.

**IoC Feed (Detect no piloto)**: Threat Prevention > Custom Policy Tools > Indicators > New IoC Feed;
URL de `ioc-ip-hosts.txt`; Custom CSV (ver sk132193); ação *Detect*; ativar *indicator scanning* no perfil.

A validar em laboratório: se o Network Feed aceita CIDR na flat list e se o limite de 50 000 conta
entradas ou endereços.

## Fontes do piloto

| Fonte | Tier | Estado na configuração |
| --- | --- | --- |
| Spamhaus DROP v4/v6 | A | ativa (máx. 1 download a cada 12 h) |
| abuse.ch Feodo Tracker recommended | A | ativa (hoje quase vazia) |
| abuse.ch ThreatFox (confiança ≥ 75) | A | desativada até configurar Auth-Key |
| Blocklist.de all | B | ativa |
| ET compromised-ips | B | ativa |
| CINS ci-badguys | B | ativa |

## Primeira execução real (17/12/2026)

1 672 entradas publicadas: 1 576 redes do Spamhaus DROP, 61 do DROPv6, 1 IP do Feodo e 26 IPs com
consenso das três fontes Tier B. Das ~42 000 entradas Tier B, só 6 % aparecem em duas fontes; essas
passam a entrar após 24 h de persistência. A allowlist da Google subtrai a GCP (`cloud.json`):
sem isso, 6 IPs de VMs GCP reportados pelas três fontes Tier B teriam sido removidos indevidamente.

Créditos às fontes ficam em `metadata.json` (`credits`).
