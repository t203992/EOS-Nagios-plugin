# Nagios Plugin - check_EOS_defender_servers

**Versão do plugin:** `202612181613` (`AAAAMMDDHHMM`, data/hora em que a versão foi escrita). O mesmo valor é gravado em `metadata.version` no JSON de cada coleta.

Os serviços EOS gerados incluem o event handler `ack_EOS_problem` para reconhecer estados HARD WARNING/CRITICAL em transições sob `EOS_DEFENDER`. Isso os tira de `Services (Unhandled)` sem mudar o estado do check; problemas que já estavam HARD antes da instalação exigem acknowledge inicial pela interface. O usuário nagios precisa poder escrever no command file. Os serviços EOS mantêm notificações desligadas.

> Manual completo de instalação/operação no servidor: [MANUAL_EOS_SERVIDOR.md](MANUAL_EOS_SERVIDOR.md)

### Checks individuais por servidor

O fluxo recomendado faz uma coleta central e salva o JSON. Depois, agrupa por fabricante/software/versão e gera um serviço Nagios por grupo de produto/versão sob `EOS_DEFENDER`. Status Information usa o formato `MÁQs: ... / EOS: vence em ... / FONTE: ...` ou `MÁQs: ... / EOS: venceu há ... / FONTE: ...`; os rótulos em maiúsculas são destaque textual e não repetem a palavra EOS no valor. Não use `|`, reservado pelo Nagios para separar performance data. Lista todos os hostnames uma vez e apresenta duração e fonte uma única vez, sem repetir a data literal. Nagios Core mostra texto simples, portanto não interpreta negrito Markdown/HTML. Para EOS futuro ou vencido há pelo menos um mês, mostra apenas meses completos; abaixo de um mês, mostra somente dias.

#### Tabela de estados EOS

Os limites são meses de calendário completos. EOS futuro não gera alerta antecipado, e CVEs não alteram o estado deste check EOS.

| Estado Nagios | Código | Critério EOS |
| --- | ---: | --- |
| **OK** | 0 | EOS futuro ou vencido há menos de 6 meses |
| **WARNING** | 1 | EOS vencido há 6 meses ou mais, mas há menos de 24 meses |
| **CRITICAL** | 2 | EOS vencido há 24 meses ou mais (2 anos completos) |
| **UNKNOWN** | 3 | Não foi possível determinar o estado, por exemplo servidor não encontrado ou JSON ausente/desatualizado |

Serviços agregados usam o pior estado EOS entre as máquinas do grupo. CVEs permanecem nos dados JSON, mas não elevam a severidade EOS. Instale esta versão do plugin e execute nova coleta antes de gerar a configuração agrupada.

CVEs, versão, fabricante e recomendações ficam no JSON ou na identificação do Service, não em Status Information; a fonte EOS é exibida uma vez ao final de Status Information. O campo Service contém somente fabricante/software/versão; o gerador não acrescenta mais o sufixo `[xxxxxxxx]` com o ID do grupo. Se duas combinações produzirem a mesma descrição Service, a geração falha com diagnóstico em vez de criar serviços duplicados.

## Arquivos do projeto (nomes com EOS)

- `check_EOS_defender_servers.py`: coleta, enriquece, grava JSON e atende checks por item.
- `check_EOS_defender_collect.sh`: carrega `/opt/nagios/etc/defender.env` e inicia a coleta central.
- `ack_EOS_problem.sh`: reconhece WARNING/CRITICAL HARD sob `EOS_DEFENDER` para remover da lista Unhandled, mantendo os checks.
- `nagios_EOS_example.cfg`: exemplo dos comandos, host sintético e serviços.
- `MANUAL_EOS_SERVIDOR.md`: manual de instalação, operação e troubleshooting.
- `README_EOS.md`: visão geral do projeto.
- `requirements_EOS.txt`: dependência Python.
- `check_EOS_defender_servers.ps1`: implementação PowerShell alternativa.
- `.gitignore`: arquivo de regras reservado do Git (nome não renomeado).

Plugin Nagios que consulta o **Microsoft Defender for Endpoint** via API Advanced Hunting para obter inventário de software, vulnerabilidades e dados de fim de suporte dos servidores, salvando tudo em JSON para visualização.

## Funcionalidades

- ✅ Consulta o **DeviceTvmSoftwareInventory** dos servidores (MachineGroup == "Servidores") via Microsoft Defender Advanced Hunting
- ✅ Relaciona com **DeviceTvmSoftwareVulnerabilities** por CVE
- ✅ Enriquece com dados de EOS/atualização do **endoflife.date** quando o Defender não informa EOS
- ✅ Mantém no JSON apenas itens com EOS no Defender ou no endoflife.date
- ✅ Classifica o status EOS por duração: **OK** antes de seis meses vencido, **WARNING** de seis meses a menos de dois anos, **CRITICAL** após dois anos
- ✅ Gera **JSON estruturado** (`defender_servidores.json`) para dashboards/Nagios
- ✅ Performance data para gráficos (PNP4Nagios, Grafana, etc.)
- ✅ Versões em **PowerShell** e **Python**

## Fontes e comunicação (resumo)

- **Defender (principal):** OAuth2 client credentials no Entra ID (`login.microsoftonline.com`) para obter token com scope `https://api.security.microsoft.com/.default`; depois `POST https://api.security.microsoft.com/api/advancedhunting/run` com a query KQL.
- **endoflife.date (enriquecimento):** API pública sem autenticação (`GET /api/all.json` e `GET /api/{produto}.json`) para itens sem EOS no Defender.

Detalhes completos: [MANUAL_EOS_SERVIDOR.md](MANUAL_EOS_SERVIDOR.md).

O inventário do Defender é usado como conjunto de candidatos. A inclusão final exige confirmação positiva de EOS pelo campo/status do Defender ou por data EOS/suporte do ciclo correspondente no endoflife.date. Inventariar um software, `eol=false`, `latest` ou link não basta para afirmar EOS; sem confirmação em nenhuma origem, o item fica fora do JSON de EOS e dos serviços.

Itens descartados ficam listados em `summary.produtos_sem_match_eol`, agrupados por fabricante/software/versão, com motivo (`product_not_found`, `version_cycle_not_found`, ciclo sem data EOS, API indisponível ou enriquecimento desativado), candidatos de slug, ciclos disponíveis e máquinas. O campo só é incluído quando houver itens para mostrar; quando não houver, ele é omitido. Isso permite separar nomes que precisam de alias daqueles sem ciclo/EOS publicado. Se o inventário informar versão, o plugin não força um ciclo único incompatível. Consulte essa informação após uma coleta; use `--verbose` para exibi-la também no log.

## Requisitos

### Python (Linux/Windows)
| Item | Versão |
|------|--------|
| Python | 3.5+ (Debian 9 pode exigir atenção especial ao TLS/certificados) |
| requests | 2.25.1 para Python 3.5 |

```bash
python3 -m pip install requests==2.25.1
```

### PowerShell (Windows)
| Item | Versão |
|------|--------|
| PowerShell | 7.0+ |
| Módulos | Verifique o script PowerShell; a implementação principal/documentada é Python |

### Azure AD
- App Registration com permissão **Advanced Hunting.Read.All**
- Client Secret gerado
- Tenant ID, Client ID e Client Secret

## Instalação

Para operação no servidor, siga o [manual detalhado](MANUAL_EOS_SERVIDOR.md). O exemplo abaixo é legado e não substitui a configuração de coleta central + serviços individuais descrita no manual.

### 1. Copiar o plugin

```bash
# Linux (Nagios)
sudo cp check_EOS_defender_servers.py /usr/lib/nagios/plugins/
sudo chmod +x /usr/lib/nagios/plugins/check_EOS_defender_servers.py

# Windows (NSClient++ / NCPA)
copy check_EOS_defender_servers.ps1 C:\Program Files\NSClient++\scripts\
```

### 2. Configurar credenciais

Via variáveis de ambiente (recomendado para produção):

```bash
# /etc/profile.d/defender.sh
export DEFENDER_TENANT_ID="seu-tenant-id"
export DEFENDER_CLIENT_ID="seu-client-id"
export DEFENDER_CLIENT_SECRET="seu-client-secret"
```

Ou via arquivo de configuração do Nagios com argumentos `-t -c -s`.

### 3. Configurar o Nagios

Adicione ao `/etc/nagios/nagios.cfg` ou ao seu arquivo de configuração de comandos:

```cfg
# Comando
define command {
    command_name    check_EOS_defender_servers
    command_line    /usr/lib/nagios/plugins/check_EOS_defender_servers.py -d /var/lib/nagios/defender_json $ARG1$
}

# Serviço
define service {
    use                     generic-service
    host_name               localhost
    service_description     Defender - Inventário de Servidores
    check_command           check_EOS_defender_servers!
    check_interval          360          # a cada 6 horas
    retry_interval          30
}
```

### 4. Diretório de saída

Crie o diretório para os JSONs e torne acessível pelo Nagios:

```bash
sudo mkdir -p /var/lib/nagios/defender_json
sudo chown nagios:nagios /var/lib/nagios/defender_json
```

## JSON de Saída

O arquivo `defender_servidores.json` contém:

```json
{
  "metadata": {
    "plugin": "check_EOS_defender_servers",
    "version": "202612181613",
    "timestamp": "2026-11-25 16:30:00"
  },
  "summary": {
    "total_linhas": 284,
    "ok": 250,
    "warning": 30,
    "critical": 4,
    "softwares_com_cve": 28,
    "softwares_fora_de_suporte": 6
  },
  "critical": {
    "count": 4,
    "items": [
      {
        "Fabricante": "Microsoft",
        "Software": "Windows Server 2012 R2",
        "VersaoInstalada": "6.3.9600",
        "Maquinas": "SRV-01, SRV-02",
        "CVEsAssociados": "CVE-2024-XXXX, CVE-2024-YYYY",
        "AtualizacoesRecomendadas": ["Security Update KB123456"],
        "EndOfSupportStatus": "EOL",
        "EndOfSupportDate": "2023-10-10T00:00:00Z",
        "DiasAposEOS": 1142,
        "Severidade": "CRITICAL"
      }
    ]
  },
  "warning": { ... },
  "data": [ ... ]
}
```

## Dashboards

### Visualizar no Nagios Web

Use o **JSON Query** no **check_json** ou crie um **extinfo** customizado.

### Exemplo: extraindo dados com jq

```bash
# Total de softwares críticos
jq '.summary.critical' /var/lib/nagios/defender_json/defender_servidores.json

# Listar softwares com suporte expirado
jq -r '.critical.items[] | "\(.Software) v\(.VersaoInstalada) em \(.Maquinas) - \(.DiasAposEOS) dias EOS"' \
  /var/lib/nagios/defender_json/defender_servidores.json

# Top 10 softwares com mais CVEs
jq -r '.data[] | select(.CVEsAssociados != "") | "\(.Fabricante)/\(.Software): \(.CVEsAssociados)"' \
  /var/lib/nagios/defender_json/defender_servidores.json | head -10
```

## Teste Manual

```bash
# Teste direto
python3 check_EOS_defender_servers.py \
  -t "seu-tenant" \
  -c "seu-client" \
  -s "seu-secret" \
  -d /tmp \
  -v

# Deve retornar:
# DEFENDER OK - 250 softwares verificados, sem alertas | total=250 critical=0 warning=0 ok=250
```

## Agendamento (cron)

Se não usar Nagios diretamente, rode via cron:

```bash
# /etc/cron.d/defender-check
0 */6 * * * nagios /usr/lib/nagios/plugins/check_EOS_defender_servers.py -d /var/lib/nagios/defender_json 2>&1 | logger -t defender-check
```

## Licença

MIT
