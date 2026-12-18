# Manual - Plugin Nagios Defender / EOS

## Objetivo
O plugin consulta o **Microsoft Defender for Endpoint (Advanced Hunting)** para coletar inventário de software em servidores e informações de fim de suporte (EOS). Quando o Defender não possui informação de EOS, o plugin consulta a API pública do **endoflife.date** para tentar enriquecer os dados.

**Versão documentada do plugin:** `202612181613`, no formato `AAAAMMDDHHMM`. O código contém essa versão no comentário inicial e a coleta a grava em `metadata.version` no JSON.

O resultado é salvo em JSON. No Nagios, cada grupo de fabricante/software/versão tem um serviço agregado sobre as máquinas afetadas, agrupado sob o host sintético **`EOS_DEFENDER`**. Uma coleta central atualiza o JSON; os serviços individuais só leem esse arquivo. A coluna Service identifica software e versão; Status Information contém apenas hostname(s), prazo EOS e duração.

### Tabela de estados EOS

Os limites são meses de calendário completos. EOS futuro não gera alerta antecipado; CVEs não afetam a severidade deste check EOS.

| Estado Nagios | Código | Critério EOS |
| --- | ---: | --- |
| **OK** | 0 | EOS futuro ou vencido há menos de 6 meses |
| **WARNING** | 1 | EOS vencido há 6 meses ou mais, mas há menos de 24 meses |
| **CRITICAL** | 2 | EOS vencido há 24 meses ou mais (2 anos completos) |
| **UNKNOWN** | 3 | Não foi possível determinar o estado, por exemplo servidor não encontrado ou JSON ausente/desatualizado |

`Status Information` usa o formato `MÁQs: ... / EOS: vence em ... / FONTE: ...` ou `MÁQs: ... / EOS: venceu há ... / FONTE: ...`; os rótulos em maiúsculas são destaque textual e não repetem a palavra EOS no valor. Nagios Core exibe texto simples: não interpreta negrito Markdown/HTML. A barra vertical `|` é reservada para separar performance data e não deve ser usada como delimitador. Lista todos os hostname(s) uma única vez, seguidos por uma duração e fonte uma única vez, sem data literal entre parênteses. Para EOS futuro ou vencido há pelo menos um mês, mostra apenas meses completos; abaixo de um mês, mostra somente dias. Não inclui CVEs, fabricante ou recomendações. Software/versão ficam em Service; outros detalhes ficam no JSON. Em serviços agregados, prevalece o pior estado EOS entre as máquinas do grupo.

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

## Política de filtro EOS (inventário e fontes)

O Defender é consultado para obter o inventário completo dos servidores do grupo `Servidores`. Esse inventário é o conjunto de candidatos, **não** a confirmação de EOS. Para entrar no JSON e gerar check Nagios, cada candidato precisa ter confirmação positiva de EOS em uma destas fontes:

1. **Defender:** `EndOfSupportDate` parseável ou status explicitamente relacionado a EOS/fim de suporte (por exemplo, `EOS Version`, `EOL` ou `Unsupported`). O status genérico `Supported` não conta como EOS.
2. **endoflife.date:** data em `eol`, `eol=true`, ou data de fim de suporte em `support` para o ciclo identificado. `eol=false`, `support=false`, `latest` ou `link` isoladamente não provam EOS.

Se o Defender não confirmar EOS, o plugin tenta identificar o produto/ciclo no endoflife.date. Se nenhuma fonte confirmar EOS, o software é excluído do JSON de EOS e dos serviços Nagios. O resumo JSON contabiliza `confirmados_defender_eos`, `confirmados_endoflife_eos` e `descartados_sem_eos` para auditoria.

Para analisar especificamente os inventários que não ganharam confirmação do endoflife.date, consulte `summary.produtos_sem_match_eol` no JSON, quando esse campo existir. Cada entrada informa fabricante/software/versão, máquinas, candidatos de slug, ciclo encontrado e motivo: produto fora do catálogo (`product_not_found`), ciclo da versão não localizado (`version_cycle_not_found`), ciclo sem data/indicador EOS (`cycle_has_no_eos_date`), falha/indisponibilidade da API ou enriquecimento desativado. Se nenhum item exigir diagnóstico, o campo é omitido. `product_not_found` é o grupo provável para revisar aliases; `version_cycle_not_found` pode indicar formato de versão não coberto pela heurística ou ciclo ausente. Com versão informada, o plugin não atribui automaticamente um ciclo único incompatível. Para linhas individuais no log, rode a coleta com `--verbose`.

## Onde fica cada arquivo (direto)

**No servidor (tcesrvprmon01):**
- Plugin: `/usr/lib/nagios/plugins/check_EOS_defender_servers.py`
- Credenciais: `/opt/nagios/etc/defender.env`
- JSON gerado: `/opt/nagios/end_of_support/dados/defender_servidores.json`
- Pasta do JSON: `/opt/nagios/end_of_support/dados/`
- Config base do check no Nagios: `/opt/nagios/etc/conf.d/check_EOS_defender.cfg`
- Config dos serviços individuais por software/servidor, gerada: `/opt/nagios/etc/conf.d/check_EOS_defender_machines.cfg`
- Wrapper da coleta: `/usr/lib/nagios/plugins/check_EOS_defender_collect.sh`
- Event handler de acknowledge EOS: `/usr/lib/nagios/plugins/ack_EOS_problem.sh`
- Command file externo do Nagios: `/opt/nagios/var/rw/nagios.cmd`
- Config principal do Nagios: `/opt/nagios/etc/nagios.cfg`

**No seu PC (origem):**
- Pasta local do projeto: `C:\Users\t203992\nagios-defender-plugin\`
- Script principal: `C:\Users\t203992\nagios-defender-plugin\check_EOS_defender_servers.py`

**No GitHub:**
- Repositório: `https://github.com/t203992/EOS-Nagios-plugin`

## Repositório
- GitHub: `https://github.com/t203992/EOS-Nagios-plugin`
- Arquivo principal: `check_EOS_defender_servers.py`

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
scp "C:\Users\t203992\nagios-defender-plugin\check_EOS_defender_servers.py" t203992.adm@tcesrvprmon01:/tmp/check_EOS_defender_servers.py
scp "C:\Users\t203992\nagios-defender-plugin\check_EOS_defender_collect.sh" t203992.adm@tcesrvprmon01:/tmp/check_EOS_defender_collect.sh
scp "C:\Users\t203992\nagios-defender-plugin\ack_EOS_problem.sh" t203992.adm@tcesrvprmon01:/tmp/ack_EOS_problem.sh
```

### 2. Instalar no servidor
```bash
sudo install -o root -g root -m 755 /tmp/check_EOS_defender_servers.py /usr/lib/nagios/plugins/check_EOS_defender_servers.py
sudo install -o root -g root -m 755 /tmp/check_EOS_defender_collect.sh /usr/lib/nagios/plugins/check_EOS_defender_collect.sh
sudo install -o root -g root -m 755 /tmp/ack_EOS_problem.sh /usr/lib/nagios/plugins/ack_EOS_problem.sh
sudo /usr/bin/python3 -m py_compile /usr/lib/nagios/plugins/check_EOS_defender_servers.py
```

No Debian 9, não compile bytecode como usuário `nagios` dentro de `/usr/lib/nagios/plugins`, pois o diretório é somente leitura. Use o `sudo` acima; isso valida a sintaxe e cria bytecode com permissões administrativas.

Antes de habilitar o handler, confirme que o Nagios pode escrever no command file:

```bash
sudo -u nagios test -w /opt/nagios/var/rw/nagios.cmd && echo "Nagios command file acessível" || echo "SEM ACESSO: pare e corrija permissões com o administrador"
```

Se o teste falhar, não altere permissões do pipe às cegas; solicite ajuste ao administrador do Nagios.

### Gerar serviços individuais a partir do JSON já coletado

Depois da primeira coleta, gere um objeto `service` por software com EOS em cada servidor. **Revise o resultado antes de incluí-lo no Nagios**; o arquivo é um rascunho:

```bash
sudo /usr/bin/python3 /usr/lib/nagios/plugins/check_EOS_defender_servers.py \
  -d /opt/nagios/end_of_support/dados \
  --services-config-only /opt/nagios/etc/conf.d/check_EOS_defender_machines.cfg
```

Depois de revisar e ajustar o rascunho, coloque os serviços em um arquivo `.cfg` carregado pelo Nagios. Confirme em `/opt/nagios/etc/nagios.cfg` que o arquivo/diretório está incluído. Valide antes de recarregar:

```bash
sudo /opt/nagios/bin/nagios -v /opt/nagios/etc/nagios.cfg
sudo systemctl reload nagios
```

O rascunho agrupa por **fabricante + software + versão instalada**: um serviço agrega o produto/versão entre servidores. A coluna Service identifica produto/versão, sem o sufixo `[xxxxxxxx]` do ID do grupo. `Status Information` usa `MÁQs: ... / EOS: vence em ... / FONTE: ...` ou `MÁQs: ... / EOS: venceu há ... / FONTE: ...`; o valor não repete a palavra EOS. Os rótulos em maiúsculas são destaque textual, não negrito renderizado. Não use `|`, reservado no Nagios para separar performance data. Para EOS futuro ou vencido há pelo menos um mês, mostra apenas meses completos; abaixo de um mês, somente dias. Não repete a data literal. Não inclui CVEs ou outros dados de inventário, que permanecem no JSON. Se a remoção do ID resultar em descrições Service duplicadas, a geração para e informa a colisão; ajuste os nomes do produto antes de ativar. A severidade usa o pior estado EOS das máquinas. Após instalar esta versão do plugin, execute nova coleta antes de regenerar os serviços.

Os serviços EOS gerados configuram `ack_EOS_problem` como event handler. Em uma transição para HARD WARNING/CRITICAL no host `EOS_DEFENDER`, o handler envia um acknowledge sticky para `/opt/nagios/var/rw/nagios.cmd`. Assim, saem de **Problems → Services (Unhandled)**, mas permanecem monitorados e visíveis em Services com seu estado real. Os problemas que já estavam HARD antes da instalação precisam de acknowledge inicial na interface; o event handler não é executado retroativamente. Verifique antes que o usuário Nagios pode escrever no command file; se não puder, não mude permissões sem o administrador. Com `notifications_enabled 0`, as notificações continuam desligadas.

### Configuração base do host e dos comandos

`check_EOS_defender.cfg` precisa definir os comandos `check_EOS_defender_collect`, `check_EOS_defender_item` e `ack_EOS_problem`, o host sintético `EOS_DEFENDER` e o serviço de coleta. Use `nagios_EOS_example.cfg` como base. O serviço de coleta é informativo e não deve gerar notificação EOS. O arquivo `check_EOS_defender_machines.cfg` gerado contém objetos `service` com `host_name EOS_DEFENDER`, portanto defina esse host uma única vez na configuração ativa.

## Teste manual

### Teste como usuário `nagios` (recomendado)
```bash
sudo -u nagios /usr/bin/env bash -c '
  set -a; source /opt/nagios/etc/defender.env; set +a
  /usr/bin/python3 /usr/lib/nagios/plugins/check_EOS_defender_servers.py -d /opt/nagios/end_of_support/dados -v
'
echo "Exit code: $?"
```

### Teste sem consulta ao endoflife.date (debug)
```bash
sudo -u nagios /usr/bin/env bash -c '
  set -a; source /opt/nagios/etc/defender.env; set +a
  /usr/bin/python3 /usr/lib/nagios/plugins/check_EOS_defender_servers.py -d /opt/nagios/end_of_support/dados -v --skip-eol
'
```

## Códigos de saída (Nagios)
- `0` = OK
- `1` = WARNING
- `2` = CRITICAL
- `3` = UNKNOWN

## Configuração no Nagios

Arquivo: `/opt/nagios/etc/conf.d/check_EOS_defender.cfg`

```cfg
define command {
    command_name    check_EOS_defender_collect
    command_line    /usr/lib/nagios/plugins/check_EOS_defender_collect.sh
}

define command {
    command_name    check_EOS_defender_item
    command_line    /usr/bin/python3 /usr/lib/nagios/plugins/check_EOS_defender_servers.py -d /opt/nagios/end_of_support/dados --check-item "$ARG1$"
}

define command {
    command_name    ack_EOS_problem
    command_line    /usr/lib/nagios/plugins/ack_EOS_problem.sh "$HOSTNAME$" "$SERVICEDESC$" "$SERVICESTATEID$" "$SERVICESTATETYPE$" "$SERVICEATTEMPT$"
}

define host {
    use                     generic-host
    host_name               EOS_DEFENDER
    alias                   EOS - Microsoft Defender
    address                 127.0.0.1
    check_command           return-ok
    notifications_enabled   0
}

define service {
    use                     generic-service
    host_name               EOS_DEFENDER
    service_description     Defender - Atualização do inventário EOS
    check_command           check_EOS_defender_collect
    check_interval          360
    retry_interval          30
    max_check_attempts      3
    notifications_enabled   0
}

# O arquivo check_EOS_defender_machines.cfg contém um serviço por produto/versão,
# agregando os servidores que compartilham a mesma versão.
# define service {
#     use                     generic-service
#     host_name               EOS_DEFENDER
#     service_description     EOS - fabricante software versão
#     check_command           check_EOS_defender_item!product-group-id
# }
```

Cada serviço EOS gerado deve incluir:

```cfg
    event_handler           ack_EOS_problem
    event_handler_enabled   1
```

`event_handler_enabled 1` habilita o handler para as transições do serviço; não é necessário ativar obsessão/OCD de serviços para executar um event handler local.

O serviço de coleta está agrupado sob `EOS_DEFENDER`; cada fabricante/software/versão gera um serviço agregado sob esse host. O comando lê o grupo de produto pelo `ProductGroupId` do JSON.

### Validar e recarregar
```bash
sudo /opt/nagios/bin/nagios -v /opt/nagios/etc/nagios.cfg
sudo systemctl reload nagios
```

Após carregar serviços recém-gerados com estados HARD WARNING/CRITICAL, reconheça uma vez os problemas existentes em `EOS_DEFENDER` pela interface. O event handler processa transições futuras, não é retroativo.

## JSON gerado
Arquivo: `/opt/nagios/end_of_support/dados/defender_servidores.json`

O campo `metadata.version` contém a versão temporal `AAAAMMDDHHMM` do plugin que gerou aquela coleta.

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
