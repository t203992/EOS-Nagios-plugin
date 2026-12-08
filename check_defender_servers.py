#!/usr/bin/env python3
"""
Nagios Plugin - check_defender_servers.py

Conecta ao Microsoft Defender for Endpoint via API, executa query KQL
para inventário de software em servidores com vulnerabilidades e dados
de fim de suporte, e salva resultado em JSON para visualização no Nagios.

Quando o Defender não informa EOS, consulta https://endoflife.date/api para
tentar enriquecer com dados de ciclo de vida/atualização.

Uso:
    check_defender_servers.py -d /var/lib/nagios/json -v

Requer:
    Python 3.5+ e requests (para Python 3.5, use requests 2.25.1)

Configuração (variáveis de ambiente):
    DEFENDER_TENANT_ID     Tenant ID do Azure AD
    DEFENDER_CLIENT_ID     Application (Client) ID
    DEFENDER_CLIENT_SECRET Client Secret
"""

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone

try:
    import requests
except ImportError:
    print("DEFENDER UNKNOWN - Biblioteca requests ausente: instale com pip")
    sys.exit(3)

# ==================== CONSTANTES NAGIOS ====================
STATE_OK = 0
STATE_WARNING = 1
STATE_CRITICAL = 2
STATE_UNKNOWN = 3

NAGIOS_STATES = {
    "OK": STATE_OK,
    "WARNING": STATE_WARNING,
    "CRITICAL": STATE_CRITICAL,
    "UNKNOWN": STATE_UNKNOWN,
}

EOL_API_BASE = "https://endoflife.date/api"
EOL_TIMEOUT = 20

# Aliases simples para melhorar match com endoflife.date (slug)
EOL_ALIASES = {
    "microsoft .net framework": "dotnetfx",
    ".net framework": "dotnetfx",
    "microsoft .net": "dotnet",
    ".net": "dotnet",
    "microsoft windows server": "windows-server",
    "windows server": "windows-server",
    "microsoft windows": "windows",
    "windows": "windows",
    "microsoft sql server": "mssqlserver",
    "sql server": "mssqlserver",
    "microsoft office": "office",
    "office": "office",
    "microsoft exchange server": "exchange",
    "exchange server": "exchange",
    "microsoft sharepoint server": "sharepoint",
    "sharepoint server": "sharepoint",
    "vmware esxi": "esxi",
    "vmware vcenter server": "vcenter",
    "oracle java": "oracle-jdk",
    "java": "oracle-jdk",
    "openjdk": "openjdk-builds-from-oracle",
    "red hat enterprise linux": "rhel",
    "centos linux": "centos",
    "centos": "centos",
    "debian gnu/linux": "debian",
    "debian": "debian",
    "ubuntu": "ubuntu",
    "oracle linux": "oracle-linux",
    "suse linux enterprise server": "sles",
    "opensuse": "opensuse",
    "postgresql": "postgresql",
    "mysql": "mysql",
    "mariadb": "mariadb",
    "mongodb": "mongodb",
    "apache tomcat": "tomcat",
    "tomcat": "tomcat",
    "apache http server": "apache",
    "httpd": "apache",
    "nginx": "nginx",
    "node.js": "nodejs",
    "nodejs": "nodejs",
    "python": "python",
    "php": "php",
    "docker": "docker-engine",
    "docker engine": "docker-engine",
    "kubernetes": "kubernetes",
    "openssl": "openssl",
    "openssh": "openssh",
    "git": "git",
    "go": "go",
    "golang": "go",
    "ruby": "ruby",
    "perl": "perl",
    "powershell": "powershell",
    "zabbix": "zabbix",
    "ansible": "ansible",
    "terraform": "terraform",
    "redis": "redis",
    "elasticsearch": "elasticsearch",
    "logstash": "logstash",
    "kibana": "kibana",
    "rabbitmq": "rabbitmq",
    "haproxy": "haproxy",
    "varnish": "varnish",
    "apache kafka": "kafka",
    "kafka": "kafka",
    "postgres": "postgresql",
    "microsoft visual studio": "visual-studio",
    "visual studio": "visual-studio",
    "internet explorer": "internet-explorer",
}

# ==================== QUERY KQL ====================
KQL_QUERY = """
let Servidores =
    DeviceInfo
    | summarize arg_max(Timestamp, *) by DeviceId
    | where MachineGroup == "Servidores"
    | project DeviceId, Maquina = DeviceName;
let Vulnerabilidades =
    DeviceTvmSoftwareVulnerabilities
    | project
        DeviceId,
        SoftwareVendor,
        SoftwareName,
        SoftwareVersion,
        CveId,
        RecommendedSecurityUpdate;
DeviceTvmSoftwareInventory
| join kind=inner (Servidores) on DeviceId
| join kind=leftouter (Vulnerabilidades)
    on DeviceId, SoftwareVendor, SoftwareName, SoftwareVersion
| summarize
    ListaMaquinas = make_set(Maquina),
    ListaCVEs = make_set_if(CveId, isnotempty(CveId)),
    AtualizacoesRecomendadas = make_set_if(
        RecommendedSecurityUpdate,
        isnotempty(RecommendedSecurityUpdate)
    )
    by
        SoftwareVendor,
        SoftwareName,
        SoftwareVersion,
        EndOfSupportStatus,
        EndOfSupportDate
| extend
    SemDataEOS = iff(isnull(EndOfSupportDate), 1, 0),
    DiasAposEOS = iff(
        EndOfSupportDate < now(),
        datetime_diff("day", now(), EndOfSupportDate),
        long(null)
    )
| order by
    SemDataEOS asc,
    EndOfSupportDate asc,
    SoftwareVendor asc,
    SoftwareName asc
| project
    Fabricante = SoftwareVendor,
    Software = SoftwareName,
    Maquinas = strcat_array(array_sort_asc(ListaMaquinas), ", "),
    VersaoInstalada = SoftwareVersion,
    CVEsAssociados = strcat_array(array_sort_asc(ListaCVEs), ", "),
    AtualizacoesRecomendadas,
    EndOfSupportStatus,
    EndOfSupportDate,
    DiasAposEOS
"""


# ==================== FUNÇÕES ====================
def get_env_or_die(var_name):
    """Retorna variável de ambiente ou aborta com UNKNOWN."""
    val = os.environ.get(var_name)
    if not val:
        print(
            "DEFENDER UNKNOWN - Variável {0} não configurada. "
            "Exporte {0} ou use o arquivo de configuração.".format(var_name)
        )
        sys.exit(STATE_UNKNOWN)
    return val


def get_token(tenant_id, client_id, client_secret):
    """Obtém token de acesso via OAuth2 client credentials."""
    token_url = "https://login.microsoftonline.com/{0}/oauth2/v2.0/token".format(
        tenant_id
    )
    form_data = {
        "client_id": client_id,
        "client_secret": client_secret,
        "scope": "https://api.security.microsoft.com/.default",
        "grant_type": "client_credentials",
    }
    try:
        response = requests.post(
            token_url,
            data=form_data,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            timeout=30,
        )
    except requests.exceptions.RequestException as exc:
        print("DEFENDER CRITICAL - Erro de rede na autenticação: {0}".format(exc))
        sys.exit(STATE_CRITICAL)

    try:
        result = response.json()
    except ValueError:
        print(
            "DEFENDER CRITICAL - Resposta inválida do serviço de autenticação "
            "(HTTP {0}).".format(response.status_code)
        )
        sys.exit(STATE_CRITICAL)

    if response.status_code != 200 or "access_token" not in result:
        error_desc = result.get(
            "error_description", str(result.get("error", "resposta HTTP inválida"))
        )
        print("DEFENDER CRITICAL - Falha na autenticação: {0}".format(error_desc))
        sys.exit(STATE_CRITICAL)
    return result["access_token"]


def run_query(token, query):
    """Executa Advanced Hunting query e retorna resultados."""
    url = "https://api.security.microsoft.com/api/advancedhunting/run"
    headers = {
        "Authorization": "Bearer {0}".format(token),
        "Content-Type": "application/json",
    }
    payload = {"Query": query}
    try:
        resp = requests.post(url, headers=headers, json=payload, timeout=120)
    except requests.exceptions.RequestException as exc:
        print("DEFENDER CRITICAL - Erro de rede ao consultar Defender: {0}".format(exc))
        sys.exit(STATE_CRITICAL)
    if resp.status_code != 200:
        print(
            "DEFENDER CRITICAL - API retornou HTTP {0}: {1}".format(
                resp.status_code, resp.text[:500]
            )
        )
        sys.exit(STATE_CRITICAL)
    try:
        data = resp.json()
    except ValueError:
        print("DEFENDER CRITICAL - API retornou JSON inválido.")
        sys.exit(STATE_CRITICAL)
    return data.get("Results", [])


def normalize_text(value):
    """Normaliza texto para comparação."""
    if not value:
        return ""
    value = value.lower().strip()
    value = re.sub(r"[^a-z0-9.+]+", " ", value)
    value = re.sub(r"\s+", " ", value).strip()
    return value


def parse_date_value(value):
    """Converte string/data para datetime timezone-aware (UTC) quando possível."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, (int, float)):
        # epoch ms/seconds (best effort)
        try:
            if value > 10 ** 12:
                return datetime.fromtimestamp(value / 1000.0, tz=timezone.utc)
            if value > 10 ** 9:
                return datetime.fromtimestamp(value, tz=timezone.utc)
        except Exception:
            return None
    if not isinstance(value, str):
        return None

    text = value.strip()
    if not text:
        return None

    # formatos comuns
    fmts = [
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
    ]
    for fmt in fmts:
        try:
            dt = datetime.strptime(text, fmt)
            return dt.replace(tzinfo=timezone.utc)
        except Exception:
            pass

    # ISO com timezone (+00:00)
    try:
        iso = text.replace("Z", "+00:00")
        dt = datetime.strptime(iso[:19], "%Y-%m-%dT%H:%M:%S")
        # tenta extrair offset simples
        m = re.search(r"([+-])(\d{2}):?(\d{2})$", iso)
        if m:
            sign = 1 if m.group(1) == "+" else -1
            hours = int(m.group(2))
            mins = int(m.group(3))
            offset = sign * (hours * 60 + mins)
            # ajusta para UTC manualmente
            from datetime import timedelta
            dt = dt - timedelta(minutes=offset)
        return dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def has_defender_eos(row):
    """Retorna True se Defender trouxe informação útil de EOS."""
    eos_date = row.get("EndOfSupportDate")
    eos_status = row.get("EndOfSupportStatus")

    parsed = parse_date_value(eos_date)
    if parsed is not None:
        return True

    if eos_status is None:
        return False
    if isinstance(eos_status, str):
        status = eos_status.strip().lower()
        if status in ("", "unknown", "none", "null", "n/a", "na"):
            return False
        # qualquer outro status é considerado informação
        return True
    return True


def eol_days_after(eos_date_str, now_utc):
    """Calcula dias após EOS (positivo = vencido)."""
    dt = parse_date_value(eos_date_str)
    if dt is None:
        return None
    delta = now_utc - dt
    return int(delta.total_seconds() // 86400)


def fetch_eol_products(session, verbose=False):
    """Busca lista de produtos suportados pelo endoflife.date."""
    url = "{0}/all.json".format(EOL_API_BASE)
    try:
        resp = session.get(url, timeout=EOL_TIMEOUT)
        if resp.status_code != 200:
            if verbose:
                print("[DEBUG] endoflife.date all.json HTTP {0}".format(resp.status_code))
            return []
        data = resp.json()
        if isinstance(data, list):
            return data
    except Exception as exc:
        if verbose:
            print("[DEBUG] Falha ao consultar endoflife.date all.json: {0}".format(exc))
    return []


def build_eol_slug_index(products):
    """Índice normalizado -> slug real."""
    index = {}
    for slug in products:
        if not isinstance(slug, str):
            continue
        norm = normalize_text(slug.replace("-", " "))
        if norm and norm not in index:
            index[norm] = slug
        # também indexa slug literal normalizado
        norm2 = normalize_text(slug)
        if norm2 and norm2 not in index:
            index[norm2] = slug
    return index


def slugify_name(value):
    """Cria slug candidato a partir de nome."""
    norm = normalize_text(value)
    if not norm:
        return ""
    return norm.replace(" ", "-")


def candidate_eol_slugs(vendor, software):
    """Gera candidatos de slug para lookup no endoflife.date."""
    candidates = []
    sw = (software or "").strip()
    ven = (vendor or "").strip()
    sw_norm = normalize_text(sw)
    ven_norm = normalize_text(ven)

    # aliases diretos
    for key in (sw_norm, "{0} {1}".format(ven_norm, sw_norm).strip()):
        if key in EOL_ALIASES:
            candidates.append(EOL_ALIASES[key])

    # heurísticas de nome
    raw_names = [
        sw,
        sw.replace("_", " "),
        re.sub(r"\bfor\s+(linux|windows|unix)\b", "", sw, flags=re.IGNORECASE).strip(),
        re.sub(r"\b\d+(\.\d+)*\b", "", sw).strip(),
        "{0} {1}".format(ven, sw).strip(),
        "{0}-{1}".format(ven, sw).strip(),
    ]
    for name in raw_names:
        slug = slugify_name(name)
        if slug:
            candidates.append(slug)

    # limpa e dedup
    seen = set()
    out = []
    for c in candidates:
        c = c.strip("-").lower()
        if not c or c in seen:
            continue
        seen.add(c)
        out.append(c)
    return out


def pick_eol_slug(vendor, software, product_index):
    """Escolhe melhor slug existente no endoflife.date."""
    candidates = candidate_eol_slugs(vendor, software)
    if not candidates:
        return None

    # match direto por índice normalizado
    for cand in candidates:
        norm = normalize_text(cand.replace("-", " "))
        if norm in product_index:
            return product_index[norm]
        norm2 = normalize_text(cand)
        if norm2 in product_index:
            return product_index[norm2]

    # match por prefixo simples
    normalized_index_keys = list(product_index.keys())
    for cand in candidates:
        norm = normalize_text(cand.replace("-", " "))
        for key in normalized_index_keys:
            if key == norm:
                return product_index[key]
    return None


def extract_version_cycle(version):
    """Extrai possíveis ciclos (major.minor, major) da versão."""
    if not version:
        return []
    v = str(version).strip().lower().replace("_", ".")
    # pega tokens numéricos
    m = re.findall(r"\d+", v)
    if not m:
        return [v]
    cycles = []
    if len(m) >= 2:
        cycles.append("{0}.{1}".format(m[0], m[1]))
        cycles.append("{0}.{1}.{2}".format(m[0], m[1], m[2]) if len(m) >= 3 else None)
    cycles.append(m[0])
    # também tenta versão completa reduzida
    if len(m) >= 3:
        cycles.append("{0}.{1}.{2}".format(m[0], m[1], m[2]))
    out = []
    seen = set()
    for c in cycles:
        if not c:
            continue
        if c in seen:
            continue
        seen.add(c)
        out.append(c)
    return out


def choose_eol_cycle(cycles, installed_version):
    """Escolhe ciclo do endoflife.date mais compatível com a versão instalada."""
    if not isinstance(cycles, list) or not cycles:
        return None

    version = str(installed_version or "").strip().lower()
    candidates = extract_version_cycle(version)

    # 1) match exato por cycle
    by_cycle = {}
    for item in cycles:
        if isinstance(item, dict) and item.get("cycle") is not None:
            by_cycle[str(item.get("cycle")).lower()] = item

    for cand in candidates:
        if cand in by_cycle:
            return by_cycle[cand]

    # 2) prefixo
    for cand in candidates:
        for item in cycles:
            if not isinstance(item, dict):
                continue
            cycle = str(item.get("cycle", "")).lower()
            if not cycle:
                continue
            if version.startswith(cycle) or cycle.startswith(cand):
                return item

    # 3) se só existe um ciclo
    if len(cycles) == 1 and isinstance(cycles[0], dict):
        return cycles[0]

    return None


def fetch_eol_product_cycles(session, slug, cache, verbose=False):
    """Busca ciclos de um produto no endoflife.date com cache."""
    if slug in cache:
        return cache[slug]
    url = "{0}/{1}.json".format(EOL_API_BASE, slug)
    try:
        resp = session.get(url, timeout=EOL_TIMEOUT)
        if resp.status_code != 200:
            if verbose:
                print("[DEBUG] endoflife.date {0} HTTP {1}".format(slug, resp.status_code))
            cache[slug] = None
            return None
        data = resp.json()
        cache[slug] = data if isinstance(data, list) else None
        return cache[slug]
    except Exception as exc:
        if verbose:
            print("[DEBUG] Falha endoflife.date {0}: {1}".format(slug, exc))
        cache[slug] = None
        return None


def lookup_endoflife_info(session, product_index, product_cache, vendor, software, version, verbose=False):
    """Tenta obter informações de EOS/atualização no endoflife.date."""
    slug = pick_eol_slug(vendor, software, product_index)
    if not slug:
        return None

    cycles = fetch_eol_product_cycles(session, slug, product_cache, verbose=verbose)
    if not cycles:
        return None

    cycle = choose_eol_cycle(cycles, version)
    if not cycle:
        # sem ciclo compatível, não inventa EOS
        return None

    eol_value = cycle.get("eol")
    support_value = cycle.get("support")
    latest = cycle.get("latest")
    latest_release = cycle.get("latestReleaseDate")
    link = cycle.get("link")
    cycle_name = cycle.get("cycle")

    # endoflife.date pode retornar eol=true/false
    eol_date = None
    eol_bool = None
    if isinstance(eol_value, bool):
        eol_bool = eol_value
    elif isinstance(eol_value, str) and eol_value.strip():
        # alguns produtos retornam "false" como string
        if eol_value.strip().lower() in ("false", "no"):
            eol_bool = False
        elif eol_value.strip().lower() in ("true", "yes"):
            eol_bool = True
        else:
            eol_date = eol_value.strip()

    support_date = None
    support_bool = None
    if isinstance(support_value, bool):
        support_bool = support_value
    elif isinstance(support_value, str) and support_value.strip():
        if support_value.strip().lower() in ("false", "no"):
            support_bool = False
        elif support_value.strip().lower() in ("true", "yes"):
            support_bool = True
        else:
            support_date = support_value.strip()

    # se não tem nenhuma info útil, ignora
    if not any([eol_date, eol_bool is not None, support_date, support_bool is not None, latest, link]):
        return None

    return {
        "EOLProduct": slug,
        "EOLCycle": cycle_name,
        "EOLEndOfLife": eol_date if eol_date else eol_bool,
        "EOLSupportEnd": support_date if support_date else support_bool,
        "EOLLatest": latest,
        "EOLLatestReleaseDate": latest_release,
        "EOLLink": link,
        "EOLSourceURL": "https://endoflife.date/{0}".format(slug),
    }


def classify_severity(row):
    """
    Classifica severidade:
      - CRITICAL: produto com suporte expirado (DiasAposEOS > 0)
      - WARNING: suporte não 'Supported' ou possui CVEs ou EOL sinalizado
      - OK: demais
    """
    try:
        dias_eos = row.get("DiasAposEOS")
        if dias_eos is not None and dias_eos > 0:
            return "CRITICAL"
    except (TypeError, ValueError):
        pass

    eol = row.get("EOLEndOfLife")
    if eol is True:
        return "CRITICAL"

    eos_status = row.get("EndOfSupportStatus")
    if eos_status and str(eos_status).strip().lower() not in ("supported", "ok", ""):
        return "WARNING"

    if row.get("FonteEOS") == "endoflife.date":
        # veio do endoflife.date: se tiver EOL boolean false mas sem data, manter atenção leve
        if eol is False:
            pass
        elif row.get("EOLSupportEnd") is True:
            pass
        elif row.get("EOLSupportEnd") is False:
            return "WARNING"

    cves = row.get("CVEsAssociados")
    if cves:
        return "WARNING"

    return "OK"


def format_row_for_output(row):
    """Converte uma linha do Defender para dict amigável."""
    return {
        "Fabricante": row.get("Fabricante", ""),
        "Software": row.get("Software", ""),
        "VersaoInstalada": row.get("VersaoInstalada", ""),
        "Maquinas": row.get("Maquinas", ""),
        "CVEsAssociados": row.get("CVEsAssociados", ""),
        "AtualizacoesRecomendadas": row.get("AtualizacoesRecomendadas"),
        "EndOfSupportStatus": row.get("EndOfSupportStatus"),
        "EndOfSupportDate": row.get("EndOfSupportDate"),
        "DiasAposEOS": row.get("DiasAposEOS"),
        "FonteEOS": row.get("FonteEOS"),
        "EOLProduct": row.get("EOLProduct"),
        "EOLCycle": row.get("EOLCycle"),
        "EOLEndOfLife": row.get("EOLEndOfLife"),
        "EOLSupportEnd": row.get("EOLSupportEnd"),
        "EOLLatest": row.get("EOLLatest"),
        "EOLLatestReleaseDate": row.get("EOLLatestReleaseDate"),
        "EOLLink": row.get("EOLLink"),
        "EOLSourceURL": row.get("EOLSourceURL"),
        "Severidade": row.get("Severidade"),
    }


def build_nagios_perfdata(summary):
    """Gera performance data no formato Nagios."""
    return (
        "total={total_linhas} critical={critical} warning={warning} ok={ok} "
        "com_cve={softwares_com_cve} fora_suporte={softwares_fora_de_suporte} "
        "enriquecidos_eol={enriquecidos_eol} descartados_sem_eos={descartados_sem_eos}".format(
            **summary
        )
    )


def main():
    parser = argparse.ArgumentParser(
        description="Nagios Plugin - Microsoft Defender for Endpoint (Servidores)"
    )
    parser.add_argument(
        "-d", "--output-dir",
        required=True,
        help="Diretório onde o JSON será salvo (ex: /var/lib/nagios/json)",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Exibe mensagens de debug",
    )
    parser.add_argument(
        "-t", "--tenant-id",
        help="Tenant ID (ou usa env DEFENDER_TENANT_ID)",
    )
    parser.add_argument(
        "-c", "--client-id",
        help="Client ID (ou usa env DEFENDER_CLIENT_ID)",
    )
    parser.add_argument(
        "-s", "--client-secret",
        help="Client Secret (ou usa env DEFENDER_CLIENT_SECRET)",
    )
    parser.add_argument(
        "--skip-eol",
        action="store_true",
        help="Não consulta endoflife.date (apenas dados do Defender)",
    )
    args = parser.parse_args()

    # Credenciais: argumento > variável de ambiente
    tenant_id = args.tenant_id or get_env_or_die("DEFENDER_TENANT_ID")
    client_id = args.client_id or get_env_or_die("DEFENDER_CLIENT_ID")
    client_secret = args.client_secret or get_env_or_die("DEFENDER_CLIENT_SECRET")
    output_dir = args.output_dir
    verbose = args.verbose

    # Garante diretório de saída
    os.makedirs(output_dir, exist_ok=True)

    if verbose:
        print("[DEBUG] Autenticando no tenant {0}...".format(tenant_id))

    token = get_token(tenant_id, client_id, client_secret)

    if verbose:
        print("[DEBUG] Executando query KQL...")

    results = run_query(token, KQL_QUERY)

    if verbose:
        print("[DEBUG] Resultados obtidos: {0} linhas".format(len(results)))

    # Prepara consulta endoflife.date
    eol_session = requests.Session()
    eol_product_index = {}
    eol_product_cache = {}
    eol_lookup_cache = {}
    if not args.skip_eol:
        if verbose:
            print("[DEBUG] Carregando catálogo endoflife.date...")
        products = fetch_eol_products(eol_session, verbose=verbose)
        eol_product_index = build_eol_slug_index(products)
        if verbose:
            print("[DEBUG] Produtos endoflife.date carregados: {0}".format(len(products)))

    # Processa resultados
    enriched = []
    critical_items = []
    warning_items = []
    critical_count = 0
    warning_count = 0
    ok_count = 0
    softwares_com_cve = 0
    softwares_fora_suporte = 0
    enriquecidos_eol = 0
    descartados_sem_eos = 0
    now_utc = datetime.now(timezone.utc)

    for row in results:
        item = {
            "Fabricante": row.get("Fabricante", ""),
            "Software": row.get("Software", ""),
            "VersaoInstalada": row.get("VersaoInstalada", ""),
            "Maquinas": row.get("Maquinas", ""),
            "CVEsAssociados": row.get("CVEsAssociados", ""),
            "AtualizacoesRecomendadas": row.get("AtualizacoesRecomendadas"),
            "EndOfSupportStatus": row.get("EndOfSupportStatus"),
            "EndOfSupportDate": row.get("EndOfSupportDate"),
            "DiasAposEOS": row.get("DiasAposEOS"),
        }

        defender_has_eos = has_defender_eos(item)
        item["FonteEOS"] = "Defender" if defender_has_eos else None

        eol_info = None
        if not defender_has_eos and not args.skip_eol and eol_product_index:
            lookup_key = (
                normalize_text(item.get("Fabricante")),
                normalize_text(item.get("Software")),
                str(item.get("VersaoInstalada") or "").strip().lower(),
            )
            if lookup_key in eol_lookup_cache:
                eol_info = eol_lookup_cache[lookup_key]
            else:
                eol_info = lookup_endoflife_info(
                    eol_session,
                    eol_product_index,
                    eol_product_cache,
                    item.get("Fabricante"),
                    item.get("Software"),
                    item.get("VersaoInstalada"),
                    verbose=verbose,
                )
                eol_lookup_cache[lookup_key] = eol_info

            if eol_info:
                item.update(eol_info)
                item["FonteEOS"] = "endoflife.date"
                enriquecidos_eol += 1

                # se endoflife.date trouxe data EOL, calcula dias
                eol_end = eol_info.get("EOLEndOfLife")
                if isinstance(eol_end, str):
                    dias = eol_days_after(eol_end, now_utc)
                    if dias is not None:
                        item["DiasAposEOS"] = dias
                # se EOL bool true e sem data, marca como vencido sem dia exato
                elif eol_end is True and item.get("DiasAposEOS") is None:
                    item["DiasAposEOS"] = 0

        # Regra: só entra no JSON se houver EOS no Defender OU no endoflife.date
        has_any_eos = defender_has_eos or bool(eol_info)
        if not has_any_eos:
            descartados_sem_eos += 1
            continue

        item["Severidade"] = classify_severity(item)
        enriched.append(format_row_for_output(item))

        sev = item["Severidade"]
        if sev == "CRITICAL":
            critical_count += 1
            critical_items.append(format_row_for_output(item))
        elif sev == "WARNING":
            warning_count += 1
            warning_items.append(format_row_for_output(item))
        else:
            ok_count += 1

        if item.get("CVEsAssociados"):
            softwares_com_cve += 1
        eos_status = item.get("EndOfSupportStatus")
        if eos_status and str(eos_status).strip().lower() not in ("supported", ""):
            softwares_fora_suporte += 1
        elif item.get("EOLEndOfLife") is True:
            softwares_fora_suporte += 1
        elif isinstance(item.get("EOLEndOfLife"), str) and item.get("DiasAposEOS") is not None and item.get("DiasAposEOS") > 0:
            softwares_fora_suporte += 1

    now = datetime.now(timezone.utc)

    # Monta JSON
    output = {
        "metadata": {
            "plugin": "check_defender_servers",
            "version": "1.1.0",
            "timestamp": now.strftime("%Y-%m-%d %H:%M:%S"),
            "timestamp_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source": "Microsoft Defender for Endpoint - Advanced Hunting + endoflife.date",
            "query": "DeviceTvmSoftwareInventory + DeviceTvmSoftwareVulnerabilities (Servidores)",
            "eol_enrichment": not args.skip_eol,
        },
        "summary": {
            "total_linhas": len(results),
            "linhas_no_json": len(enriched),
            "ok": ok_count,
            "warning": warning_count,
            "critical": critical_count,
            "softwares_com_cve": softwares_com_cve,
            "softwares_fora_de_suporte": softwares_fora_suporte,
            "enriquecidos_eol": enriquecidos_eol,
            "descartados_sem_eos": descartados_sem_eos,
        },
        "critical": {
            "count": critical_count,
            "items": critical_items,
        },
        "warning": {
            "count": warning_count,
            "items": warning_items,
        },
        "data": enriched,
    }

    json_path = os.path.join(output_dir, "defender_servidores.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(output, f, ensure_ascii=False, indent=2, default=str)

    if verbose:
        print("[DEBUG] JSON salvo em: {0}".format(json_path))

    # Performance data
    perfdata = build_nagios_perfdata(output["summary"])

    # Mensagem Nagios
    if critical_count > 0:
        top = critical_items[:5]
        examples = "; ".join(
            "{0} v{1} (+{2}d EOS)".format(
                i.get("Software"), i.get("VersaoInstalada"), i.get("DiasAposEOS")
            )
            for i in top
        )
        msg = (
            "DEFENDER CRITICAL - {0} softwares com suporte expirado "
            "(ex: {1}) | {2}".format(critical_count, examples, perfdata)
        )
        exit_code = STATE_CRITICAL
    elif warning_count > 0:
        top = warning_items[:3]
        examples = "; ".join(
            "{0} (CVEs ou sem suporte)".format(i.get("Software")) for i in top
        )
        msg = (
            "DEFENDER WARNING - {0} softwares em alerta "
            "(ex: {1}) | {2}".format(warning_count, examples, perfdata)
        )
        exit_code = STATE_WARNING
    else:
        msg = (
            "DEFENDER OK - {0} softwares verificados, sem alertas | {1}".format(
                ok_count, perfdata
            )
        )
        exit_code = STATE_OK

    print(msg)
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
