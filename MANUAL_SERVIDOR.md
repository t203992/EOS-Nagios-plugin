# Manual - Plugin Nagios Defender / EOS

## Objetivo
O plugin consulta o **Microsoft Defender for Endpoint (Advanced Hunting)** para coletar inventário de software em servidores e informações de fim de suporte (EOS). Quando o Defender não possui informação de EOS, o plugin consulta a API pública do **endoflife.date** para tentar enriquecer os dados.

O resultado é salvo em JSON para uso no Nagios.

## Fontes de dados e comunicação

### 1) Microsoft Defender for Endpoint (fonte principal)

**Tipo:** API REST da Microsoft (Advanced Hunting).  
**Autenticação:** OAuth2 Client Credentials (Azure Entra ID / Azure AD).

**Fluxo de comunicação:**
1. O plugin solicita token em:
   - `POST https://login.microsoftonline.com/{TENANT_ID}/oauth2/v2.0/token`
2. Corpo da requisição (form-urlencoded):
   - `client_id`
   - `client_secret`
   - `scope=https://api.security.microsoft.com/.default`
   - `grant_type=client_credentials`
3. Com o `access_token`, o plugin executa a query KQL em:
   - `POST https://api.security.microsoft.com/api/advancedhunting/run`
4. Header:
   - `Authorization: Bearer <token>`
   - `Content-Type: application/json`
5. Body:
   - `{ "Query": "<KQL>" }`

**Permissão necessária (Entra ID):**
- API: `Microsoft Threat Protection`
- Permissão de aplicativo: `AdvancedHunting.Read.All`
- Consentimento de administrador: obrigatório

**Dados obtidos do Defender (via KQL):**
- Inventário de software (`DeviceTvmSoftwareInventory`)
- Vulnerabilidades/CVEs (`DeviceTvmSoftwareVulnerabilities`)
- Identificação do servidor (`DeviceInfo`, grupo `Servidores`)
- Campos de EOS do Defender: `EndOfSupportStatus`, `EndOfSupportDate`
- Campos calculados: `DiasAposEOS`, etc.

**Observação:** o script usa a API Advanced Hunting do Microsoft 365 Defender (`api.security.microsoft.com`). As credenciais são lidas de variáveis de ambiente (`DEFENDER_TENANT_ID`, `DEFENDER_CLIENT_ID`, `DEFENDER_CLIENT_SECRET`).

### 2) endoflife.date (fonte de enriquecimento)

**Tipo:** API pública JSON (sem autenticação).  
**Base URL:** `https://endoflife.date/api`

#### Endpoints usados

1. **Listar produtos disponíveis (catálogo)**
   - `GET https://endoflife.date/api/all.json`
   - Resposta: lista JSON de slugs de produtos (ex.: `["windows", "ubuntu", "openssl", ...]`)
   - Uso no plugin: carregar o catálogo uma vez por execução para validar se existe produto correspondente.

2. **Consultar ciclos/versões de um produto**
   - `GET https://endoflife.date/api/{product}.json`
   - Exemplo: `GET https://endoflife.date/api/openssl.json`
   - Resposta: lista de objetos (um por ciclo/versão), com campos como:
     - `cycle` (ciclo/versão)
     - `eol` (data de fim de vida ou boolean)
     - `support` (fim de suporte ou boolean)
     - `latest` (última versão disponível no ciclo)
     - `latestReleaseDate`
     - `link`
     - `lts` (quando aplicável)

#### Quando o plugin chama a API
- Somente quando o item do Defender **não tem EOS útil** (`EndOfSupportDate`/status ausente ou não informativo).
- O plugin não consulta para itens que já possuem EOS do Defender.
- Pode ser desativado com `--skip-eol`.

#### Como o plugin faz o match (Defender -> endoflife.date)
1. Normaliza nome do software/fabricante.
2. Tenta aliases conhecidos (ex.: `.net framework` -> `dotnetfx`, `windows server` -> `windows-server`).
3. Gera candidatos de slug e procura no catálogo (`all.json`).
4. Se encontrar produto, baixa `/{product}.json`.
5. Escolhe o ciclo mais compatível com a versão instalada (heurística por major/minor).
6. Só enriquece se houver dados úteis (EOL/suporte/latest/link).

#### Campos gravados no JSON (enriquecimento)
- `FonteEOS` = `endoflife.date`
- `EOLProduct` (slug do produto)
- `EOLCycle`
- `EOLEndOfLife` (data ou boolean, conforme API)
- `EOLSupportEnd`
- `EOLLatest`
- `EOLLatestReleaseDate`
- `EOLLink`
- `EOLSourceURL` (`https://endoflife.date/{produto}`)

#### Limitações
- O mapeamento é heurístico; pode não encontrar correspondência para alguns nomes do Defender.
- A API pode não ter o produto/ciclo exato.
- Se não houver EOS no Defender nem no endoflife.date, o item é descartado do JSON final.

## Regra de inclusão no JSON
- Entra no JSON: item com EOS informado pelo Defender **ou** EOS encontrado no `endoflife.date`.
- Não entra no JSON: item sem EOS nas duas origens.

## Onde fica cada arquivo (direto)

**No servidor (tcesrvprmon01):**
- Plugin: `/usr/lib/nagios/plugins/check_defender_servers.py`
- Credenciais: `/opt/nagios/etc/defender.env`
- JSON gerado: `/opt/nagios/end_of_support/dados/defender_servidores.json`
- Pasta do JSON: `/opt/nagios/end_of_support/dados/`
- Config do check no Nagios: `/opt/nagios/etc/conf.d/defender.cfg`
- Config principal do Nagios: `/opt/nagios/etc/nagios.cfg`

**No seu PC (origem):**
- Projeto: `C:\Users\t203992\nagios-defender-plugin\`
- Script principal: `C:\Users\t203992\nagios-defender-plugin\check_defender_servers.py`

**No GitHub:**
- Repositório: `https://github.com/t203992/EOS-Nagios-plugin`

## Repositório
- GitHub: `https://github.com/t203992/EOS-Nagios-plugin`
- Arquivo principal: `check_defender_servers.py`

## Pré-requisitos
- Python 3.5+ (servidor validado com Python 3.5.3)
- Biblioteca `requests` instalada (`2.20.1` validada no servidor)
- Acesso de rede do servidor para:
  - `https://login.microsoftonline.com`
  - `https://api.security.microsoft.com`
  - `https://endoflife.date`
- App Registration no Entra com permissão de aplicativo:
  - API: **Microsoft Threat Protection**
  - Permissão: **`AdvancedHunting.Read.All`**
  - Consentimento de administrador concedido

## Credenciais (App Registration)
Valores usados no ambiente (IDs):
- `DEFENDER_TENANT_ID=9d1437b1-472c-4501-9439-dcfe9a41f2b0`
- `DEFENDER_CLIENT_ID=5e71a2d4-7c01-4e52-8764-899c48effc27`
- `DEFENDER_CLIENT_SECRET=<valor do segredo no Entra>`

> **Importante:** nunca versionar o segredo no GitHub, não colocar em linha de comando e não compartilhar em chat. Se o segredo for exposto, revogue e gere outro no Entra.

## Conteúdo do arquivo de credenciais
`/opt/nagios/etc/defender.env`:

```bash
DEFENDER_TENANT_ID=9d1437b1-472c-4501-9439-dcfe9a41f2b0
DEFENDER_CLIENT_ID=5e71a2d4-7c01-4e52-8764-899c48effc27
DEFENDER_CLIENT_SECRET=COLOQUE_O_VALOR_DO_SEGREDO
```

Permissões recomendadas:

```bash
sudo chown nagios:nagios /opt/nagios/etc/defender.env
sudo chmod 600 /opt/nagios/etc/defender.env
```

## Permissões do diretório de saída

```bash
sudo chown root:nagios /opt/nagios/end_of_support/dados
sudo chmod 775 /opt/nagios/end_of_support/dados
```

Se o JSON já existir com dono errado:

```bash
sudo chown nagios:nagios /opt/nagios/end_of_support/dados/defender_servidores.json
sudo chmod 664 /opt/nagios/end_of_support/dados/defender_servidores.json
```

## Instalação/atualização do plugin

### 1. Copiar do Windows para o servidor
No PowerShell (máquina local):

```powershell
scp "C:\Users\t203992\nagios-defender-plugin\check_defender_servers.py" t203992.adm@tcesrvprmon01:/tmp/check_defender_servers.py
```

### 2. Instalar no servidor
```bash
sudo install -o root -g root -m 755 /tmp/check_defender_servers.py /usr/lib/nagios/plugins/check_defender_servers.py
python3 -m py_compile /usr/lib/nagios/plugins/check_defender_servers.py
```

## Teste manual

### Teste como usuário `nagios` (recomendado)
```bash
sudo -u nagios /usr/bin/env bash -c '
  set -a; source /opt/nagios/etc/defender.env; set +a
  /usr/bin/python3 /usr/lib/nagios/plugins/check_defender_servers.py -d /opt/nagios/end_of_support/dados -v
'
echo "Exit code: $?"
```

### Teste sem consulta ao endoflife.date (debug)
```bash
sudo -u nagios /usr/bin/env bash -c '
  set -a; source /opt/nagios/etc/defender.env; set +a
  /usr/bin/python3 /usr/lib/nagios/plugins/check_defender_servers.py -d /opt/nagios/end_of_support/dados -v --skip-eol
'
```

## Códigos de saída (Nagios)
- `0` = OK
- `1` = WARNING
- `2` = CRITICAL
- `3` = UNKNOWN

## Configuração no Nagios

Arquivo: `/opt/nagios/etc/conf.d/defender.cfg`

```cfg
define command {
    command_name    check_defender_servers
    command_line    /usr/bin/env bash -c 'set -a; source /opt/nagios/etc/defender.env; set +a; exec /usr/bin/python3 /usr/lib/nagios/plugins/check_defender_servers.py -d /opt/nagios/end_of_support/dados'
}

define service {
    use                     generic-service
    host_name               localhost
    service_description     Defender - Inventario Servidores
    check_command           check_defender_servers
    check_interval          360
    retry_interval          30
    max_check_attempts      3
    check_period            24x7
    notification_interval   720
    notification_period     24x7
}
```

> Ajuste `host_name` conforme o host/serviço padrão do ambiente.

### Validar e recarregar
```bash
sudo /opt/nagios/bin/nagios -v /opt/nagios/etc/nagios.cfg
sudo systemctl reload nagios
```

## JSON gerado
Arquivo: `/opt/nagios/end_of_support/dados/defender_servidores.json`

Principais blocos:
- `metadata`: informações da execução
- `summary`: totais, incluindo `enriquecidos_eol` e `descartados_sem_eos`
- `critical` / `warning`: itens classificados
- `data`: linhas que possuem EOS (Defender ou endoflife.date)

Campos relevantes por item:
- Defender: `Fabricante`, `Software`, `VersaoInstalada`, `Maquinas`, `CVEsAssociados`, `EndOfSupportStatus`, `EndOfSupportDate`, `DiasAposEOS`
- Enriquecimento: `FonteEOS`, `EOLProduct`, `EOLCycle`, `EOLEndOfLife`, `EOLSupportEnd`, `EOLLatest`, `EOLLatestReleaseDate`, `EOLLink`

## Troubleshooting

### `DEFENDER UNKNOWN - Variável ... não configurada`
- Verificar se `/opt/nagios/etc/defender.env` existe e contém as 3 variáveis.
- Confirmar permissões de leitura pelo usuário que executa o plugin.

### `AADSTS7000215: Invalid client secret provided`
- O segredo está errado/expirado ou foi usado o **ID do segredo**.
- Criar novo segredo e usar o **Valor**.

### `403 Missing application roles ... AdvancedHunting.Read.All`
- Falta permissão `AdvancedHunting.Read.All` (Microsoft Threat Protection) com consentimento de administrador.

### `Permission denied` ao gravar JSON
- Ajustar dono/permissão do diretório `/opt/nagios/end_of_support/dados` e do arquivo JSON.

### Sem enriquecimento do endoflife.date
- Verificar saída com `-v`.
- Testar conectividade com `https://endoflife.date/api/all.json`.
- Alguns nomes do Defender não têm correspondência automática; incluir alias no script.

## Segurança
- Revogar segredos expostos.
- Não salvar segredo em histórico de comandos.
- Manter `defender.env` com permissão `600`.
- Não commitar `defender.env` ou segredos no repositório.