# Manual - Plugin Nagios Defender / EOS

## Objetivo
O plugin consulta o Microsoft Defender for Endpoint (Advanced Hunting) para coletar inventário de software em servidores e informações de fim de suporte (EOS). Quando o Defender não possui informação de EOS, o plugin consulta o catálogo público do `https://endoflife.date/` para tentar enriquecer os dados.

O resultado é salvo em JSON para uso no Nagios.

## Regra de inclusão no JSON
- Entra no JSON: item com EOS informado pelo Defender **ou** EOS encontrado no `endoflife.date`.
- Não entra no JSON: item sem EOS nas duas origens.

## Arquivos no servidor (tcesrvprmon01)

| Item | Caminho | Observação |
|---|---|---|
| Plugin (executável) | `/usr/lib/nagios/plugins/check_defender_servers.py` | Script principal usado pelo Nagios |
| Arquivo de credenciais | `/opt/nagios/etc/defender.env` | Contém Tenant/Client/Secret. Permissão `600`, dono `nagios:nagios` |
| JSON gerado | `/opt/nagios/end_of_support/dados/defender_servidores.json` | Saída consumida pelo processo/Nagios |
| Diretório de dados | `/opt/nagios/end_of_support/dados/` | Deve ser gravável pelo `nagios` |
| Configuração Nagios (comando/serviço) | `/opt/nagios/etc/conf.d/defender.cfg` | Definição do check no Nagios |
| Config principal Nagios | `/opt/nagios/etc/nagios.cfg` | Usada na validação (`nagios -v`) |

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