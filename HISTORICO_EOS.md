# Histórico e continuidade da tarefa EOS Nagios

Este arquivo registra decisões e estado conhecido para que a manutenção do plugin possa ser retomada em uma sessão futura. **Não inserir segredos, tokens, senhas ou conteúdo de `defender.env` neste arquivo.**

Última atualização deste histórico: 2026-12-18.

## Objetivo do projeto

Plugin Nagios que coleta inventário de software do grupo `Servidores` no Microsoft Defender for Endpoint, enriquece com `endoflife.date` quando necessário, salva os dados em JSON e gera checks sob o host sintético `EOS_DEFENDER`.

## Decisões funcionais atuais

- O serviço EOS é agregado por **fabricante + software + versão instalada**; máquinas com a mesma combinação compartilham um serviço.
- O JSON preserva registros por máquina e CVEs detalhados. CVEs **não alteram** a severidade do check EOS e não aparecem em `Status Information`.
- `Status Information` enumera cada hostname do grupo uma vez, seguido por uma única duração EOS representativa e uma fonte (`Defender` ou `endoflife.date`), uma vez.
- Formato textual atual de `Status Information`: `MÁQs: ... / EOS: venceu há ... / FONTE: ...` (ou `EOS: vence em ...`). O valor após `EOS:` não deve repetir a palavra EOS. O separador é `/`; não usar `|` (Nagios reserva-o para performance data). Rótulos em maiúsculas são destaque textual, não negrito Markdown/HTML.
- A descrição `Service` exibe fabricante/software/versão sem o sufixo `[xxxxxxxx]` do identificador de grupo. Se descrições ficarem duplicadas, a geração da configuração para com diagnóstico em vez de criar serviços duplicados.
- O rótulo `MÁQs:` lista todos os hosts. Se todos tiverem sufixo DNS comum, pode abreviá-lo uma vez ao fim, por exemplo `host-a, host-b (.tce.es.gov.br)`, preservando todos os nomes.
- Não incluir a data EOS literal entre parênteses na mensagem agregada.
- Prazo futuro: meses completos apenas; quando faltar menos de um mês, exibir somente dias. Prazo vencido: meses completos apenas; se ainda não completou um mês, exibir somente dias.
- Política de estado EOS por meses de calendário: futuro ou vencido há menos de 6 meses = `OK`; vencido de 6 meses até menos de 24 meses = `WARNING`; vencido há 24 meses ou mais = `CRITICAL`.
- A documentação do README e do manual inclui tabela dos estados `OK`/`WARNING`/`CRITICAL`/`UNKNOWN`, com códigos de saída e critérios EOS.
- Se o ciclo de suporte não puder ser confirmado pelo Defender nem pelo `endoflife.date`, o item não entra nos serviços EOS. Diagnósticos ficam em `summary.produtos_sem_match_eol` somente quando houver dados; se vazio, a chave é omitida.
- Se o inventário tem versão informada incompatível, não atribuir automaticamente um ciclo único do `endoflife.date`.
- Configuração gerada é rascunho e precisa ser revisada e validada com `nagios -v` antes do reload.

## Arquivos e artefatos relevantes

Repositório local: `C:\Users\t203992\nagios-defender-plugin\`  
Remoto: `https://github.com/t203992/EOS-Nagios-plugin`, branch `main`.

- `check_EOS_defender_servers.py`: plugin de coleta e checks.
- `README_EOS.md`: overview e regras resumidas.
- `MANUAL_EOS_SERVIDOR.md`: instalação, operação, diagnóstico e comandos de administração.
- `nagios_EOS_example.cfg`: exemplo de configuração.
- `check_EOS_defender_collect.sh`: wrapper de coleta do servidor.
- `ack_EOS_problem.sh`: event handler de acknowledge.

## Histórico técnico resumido

1. Plugin migrado para nomes de arquivo com `EOS` (exceto `.gitignore`). Host sintético adotado: `EOS_DEFENDER`.
2. Evolução do check para agrupar serviços por fabricante/software/versão; fonte Defender ou `endoflife.date`; JSON mantém o detalhe por máquina.
3. Foi adicionada instrumentação diagnóstica para itens sem confirmação EOS, com razões como `product_not_found`, `version_cycle_not_found`, `cycle_has_no_eos_date` e problemas de API. A chave `produtos_sem_match_eol` é opcional e omitida se vazia.
4. Saída agrupada foi consolidada para listar máquinas uma vez, prazo uma vez e fonte uma vez; removida a data literal do texto.
5. Formatação temporal refinada: apenas a unidade maior — meses completos; dias somente quando ainda não completou um mês, tanto para EOS futuro como vencido.
6. Cron de coleta configurado no servidor em `/etc/cron.d/defender-eos`, a cada seis horas, com log em `/opt/nagios/end_of_support/dados/coleta.log`. Em 2026-12-17 foi observada coleta automática concluída por volta de 18:00; o JSON foi atualizado às 18:00:12 e o log mostrou `DEFENDER OK`.

## Estado do GitHub conhecido

- Repositório: `https://github.com/t203992/EOS-Nagios-plugin`, branch `main`.
- Commits recentes publicados: `f991123` (`Refine EOS status output and documentation`), `e5702bb` (`Add EOS task continuity history`), `82a5a6a` (`Format EOS status and service labels`) e `e54beb6` (`Update EOS chat continuity notes`).
- O commit `82a5a6a` publica plugin e documentação com versão `202612181613`; `e54beb6` atualiza este histórico para registrar o chat e pendências de instalação.
- Em uma máquina nova, clonar/atualizar `main`, ler este arquivo e `MANUAL_EOS_SERVIDOR.md`; conferir o commit atual com `git log -1 --oneline` e o estado da árvore com `git status --short`.
- O commit publicado foi validado com gramática Python 3.5, testes da saída agregada para EOS vencido/futuro, lista longa de hosts com sufixo DNS compartilhado e geração do `.cfg` sem `[ID]`. `git diff --check` passou antes da publicação.

## Estado do servidor conhecido

Servidor: `tcesrvprmon01`. Arquivos relevantes:

- Plugin: `/usr/lib/nagios/plugins/check_EOS_defender_servers.py`
- Wrapper: `/usr/lib/nagios/plugins/check_EOS_defender_collect.sh`
- JSON: `/opt/nagios/end_of_support/dados/defender_servidores.json`
- Log de coleta: `/opt/nagios/end_of_support/dados/coleta.log`
- Config agregada: `/opt/nagios/etc/conf.d/check_EOS_defender_machines.cfg`
- Command file: `/opt/nagios/var/rw/nagios.cmd`

Fatos observados:

- Cron em `/etc/cron.d/defender-eos`: `0 */6 * * * nagios ... check_EOS_defender_collect.sh`, lock via `flock`, log em `coleta.log`.
- `cron.service` estava ativo.
- Coleta manual como usuário `nagios` teve sucesso e atualizou o JSON.
- Execução agendada foi observada em 2026-12-17 18:00:12 (-03), com 82 servidores, 12696 linhas Defender, 361 itens EOS e 66 grupos de produto/versão.
- Uma instalação anterior do plugin foi testada com `--check-item` e produziu saída agregada no formato `máquinas: ... - EOS venceu há ... - fonte: endoflife.date`.
- Depois disso, o usuário conseguiu instalar uma versão intermediária: foi compartilhado output `MÁQs: dsnv11.tce.es.gov.br | EOS: EOS venceu há 14 meses | FONTE: endoflife.date`. Isso comprovou plugin atualizado naquela etapa, mas a saída ainda tinha `|` e repetia EOS.
- A versão atual publicada, `202612181613`, altera o formato para `/`, remove a repetição de EOS após o rótulo, comprime domínios DNS comuns e remove `[xxxxxxxx]` de Service na configuração gerada. **Não há confirmação de que esta versão final foi copiada para o servidor**, nem de que o arquivo `check_EOS_defender_machines.cfg` foi regenerado com descrições sem ID.
- SSH/SCP a partir do ambiente OpenCode falhou com `Permission denied (publickey,password)`; para deploy, o usuário precisa copiar via PowerShell/sessão SSH própria.
- Não recarregar Nagios só porque o plugin mudou. Quando `.cfg` muda, fazer backup, validar `sudo /opt/nagios/bin/nagios -v /opt/nagios/etc/nagios.cfg` e só então `sudo systemctl reload nagios`.

## Resumo deste trecho do chat e próximos passos

Pedidos recentes:

1. Reduzir texto EOS futuro/vencido para uma unidade: meses completos; se menos de um mês, somente dias.
2. Em serviços com vários servidores, mostrar todos os hosts e uma única informação EOS e fonte.
3. Destacar semanticamente com `MÁQs:`, `EOS:` e `FONTE:`. Nagios Core não renderiza negrito Markdown/HTML.
4. Não usar `|`; ficou decidido usar `/` como separador.
5. Não repetir a palavra EOS no valor: usar `EOS: venceu há 14 meses` ou `EOS: vence em 18 dias`.
6. Remover o sufixo `[xxxxxxxx]` da coluna `Service`. O gerador detecta descrições duplicadas e aborta em vez de emitir objetos conflitantes.
7. Com listas longas, compactar um sufixo DNS comum uma vez para aumentar espaço e preservar todos os hosts.
8. Incluir tabela de estados EOS em README/manual: `OK` futuro ou <6 meses vencido; `WARNING` de 6 a <24 meses vencido; `CRITICAL` >=24 meses; `UNKNOWN` para falha/estado não determinável. Meses de calendário; CVEs não alteram severidade EOS.

Estado corrente/ações pendentes:

1. O GitHub já contém o plugin/documentação no commit `82a5a6a` e este histórico atualizado no commit `e54beb6`; não refazer o push sem novas alterações.
2. Aplicar no servidor a versão `202612181613`: enviar `check_EOS_defender_servers.py` para `/tmp`, fazer backup do plugin, instalar e executar `py_compile`.
3. Testar um ProductGroupId real com `--check-item`; formato esperado, sem pipe e sem repetição de EOS, por exemplo `MÁQs: host-a, host-b (.tce.es.gov.br) / EOS: venceu há 14 meses / FONTE: endoflife.date`.
4. Gerar nova configuração de serviços em `/tmp/check_EOS_defender_machines.cfg`, revisar diff, confirmar ausência de `[xxxxxxxx]` e que não houve erro de colisão. Fazer backup antes de instalar o arquivo gerado.
5. Validar com `sudo /opt/nagios/bin/nagios -v /opt/nagios/etc/nagios.cfg`; só com zero erros recarregar Nagios. Depois forçar rechecagem dos serviços EOS.
6. Autenticação SSH/SCP do OpenCode para o host não estava disponível; fornecer comandos para a sessão autorizada do usuário, sem pedir ou registrar senhas.
7. A coleta de dados segue pelo cron existente a cada seis horas. Se alterar somente JSON, não precisa reload; se substituir configuração `.cfg`, precisa validar e reload.

## Observações de segurança e operação

- Não imprimir, registrar, commitar ou compartilhar `/opt/nagios/etc/defender.env`; contém segredo de aplicação.
- Não apagar backups `.bak*` sem autorização explícita e confirmação de que não são necessários.
- Não substituir a configuração ativa com o arquivo gerado antes de revisar o diff e preservar backup.
- Os serviços EOS têm notificações desativadas no modelo atual; estado e saída continuam visíveis no Nagios.
