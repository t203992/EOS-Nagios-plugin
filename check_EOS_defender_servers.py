#!/usr/bin/env python3
"""
Nagios Plugin - check_EOS_defender_servers.py
Plugin version: 202612181613 (YYYYMMDDHHMM; timestamp assigned on 2026-12-18 16:13)

Conecta ao Microsoft Defender for Endpoint via API, executa query KQL
para inventário de software em servidores com vulnerabilidades e dados
de fim de suporte, e salva resultado em JSON para visualização no Nagios.

Quando o Defender não informa EOS, consulta https://endoflife.date/api para
tentar enriquecer com dados de ciclo de vida/atualização.

Uso:
    check_EOS_defender_servers.py -d /var/lib/nagios/json -v

Requer:
    Python 3.5+ e requests (para Python 3.5, use requests 2.25.1)

Configuração (variáveis de ambiente):
    DEFENDER_TENANT_ID     Tenant ID do Azure AD
    DEFENDER_CLIENT_ID     Application (Client) ID
    DEFENDER_CLIENT_SECRET Client Secret
"""

import argparse
import calendar
import hashlib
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
# This Nagios Core 4.3 deployment reads up to about 4 KiB per plugin result.
# Leave room for the summary and explicit truncation notice.
NAGIOS_OUTPUT_MAX_BYTES = 3800
# EOS age thresholds: six calendar months to WARNING, two calendar years to
# CRITICAL. Day thresholds remain CLI-compatible fallbacks for legacy callers.
# Calendar-month/year overdue policy: WARNING >= 6 months; CRITICAL >= 2 years.
DEFAULT_EOS_WARNING_DAYS = 183
DEFAULT_EOS_CRITICAL_DAYS = 730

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
        EndOfSupportDate,
        Maquina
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
    Maquinas = Maquina,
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
    """True somente quando o Defender confirma data ou status explícito de EOS."""
    eos_date = row.get("EndOfSupportDate")
    eos_status = row.get("EndOfSupportStatus")

    parsed = parse_date_value(eos_date)
    if parsed is not None:
        return True

    if eos_status is None:
        return False
    if isinstance(eos_status, str):
        status = eos_status.strip().lower()
        if status in (
            "", "unknown", "none", "null", "n/a", "na",
            "supported", "ok", "in support", "not eos", "not end of support",
        ):
            return False
        # Só aceitar estados explicitamente relacionados a fim de suporte.
        return any(marker in status for marker in (
            "eos", "eol", "unsupported", "not supported", "end of support",
            "support ended", "out of support",
        ))
    return False


def eol_days_after(eos_date_str, now_utc):
    """Calcula dias após EOS (positivo = vencido)."""
    dt = parse_date_value(eos_date_str)
    if dt is None:
        return None
    delta = now_utc - dt
    return int(delta.total_seconds() // 86400)


def get_best_eos_date(item):
    """Prioriza a data de suporte e usa data de EOL como fallback."""
    candidates = [
        item.get("EndOfSupportDate"),
        item.get("EOLSupportEnd"),
        item.get("EOLEndOfLife"),
    ]
    parsed = [(value, parse_date_value(value)) for value in candidates]
    dated = [(value, dt) for value, dt in parsed if dt is not None]
    if dated:
        # Data já vencida tem prioridade; caso contrário, retorna o próximo
        # vencimento mais próximo para não esconder suporte expirado.
        past = [(value, dt) for value, dt in dated if dt <= datetime.now(timezone.utc)]
        if past:
            past.sort(key=lambda pair: pair[1], reverse=True)
            return past[0][0]
        dated.sort(key=lambda pair: pair[1])
        return dated[0][0]
    for value in candidates:
        if isinstance(value, bool) and value is True:
            return value
    return None


def apply_eos_timing(item, now_utc):
    """Calcula dias até e desde o EOS usando a data disponível."""
    eos_date = get_best_eos_date(item)
    dt = parse_date_value(eos_date)
    if dt is None:
        item["DiasAteEOS"] = None
        item["EOSDataAtingida"] = None
        return item

    seconds_until = (dt - now_utc).total_seconds()
    item["EOSDataAtingida"] = seconds_until <= 0
    if seconds_until > 0:
        item["DiasAteEOS"] = int((seconds_until + 86399) // 86400)
        item["DiasAposEOS"] = 0
    else:
        item["DiasAteEOS"] = 0
        item["DiasAposEOS"] = int(abs(seconds_until) // 86400)
    return item


def is_eos_expired(item):
    """Indica explicitamente que o EOS já foi atingido."""
    eos_date = get_best_eos_date(item)
    parsed_eos = parse_date_value(eos_date)
    if parsed_eos is not None:
        # Uma data futura é mais precisa que um status genérico como "EOS Version".
        return parsed_eos <= datetime.now(timezone.utc)

    if item.get("EOSDataAtingida") is True:
        return True
    days_past = item.get("DiasAposEOS")
    if days_past is not None and days_past > 0:
        return True
    status = str(item.get("EndOfSupportStatus") or "").strip().lower()
    if status in (
        "eos", "eos version", "end of support", "end-of-support", "unsupported",
        "out of support", "end of life", "eol",
    ):
        return True
    return item.get("EOLEndOfLife") is True or item.get("EOLSupportEnd") is False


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

    # Sem versão instalada, um produto com ciclo único ainda pode ser
    # associado. Com versão informada e incompatível, não atribuir o ciclo
    # único por suposição: isso esconde divergências do inventário.
    if not version and len(cycles) == 1 and isinstance(cycles[0], dict):
        return cycles[0]

    return None


def fetch_eol_product_cycles(session, slug, cache, verbose=False, diagnostics=None):
    """Busca ciclos de um produto no endoflife.date com cache."""
    if slug in cache:
        if diagnostics is not None and cache[slug] is None:
            diagnostics["reason"] = "product_api_unavailable_or_no_cycles"
        return cache[slug]
    url = "{0}/{1}.json".format(EOL_API_BASE, slug)
    try:
        resp = session.get(url, timeout=EOL_TIMEOUT)
        if resp.status_code != 200:
            if diagnostics is not None:
                diagnostics["reason"] = "product_api_http_error"
                diagnostics["http_status"] = resp.status_code
            if verbose:
                print("[DEBUG] endoflife.date {0} HTTP {1}".format(slug, resp.status_code))
            cache[slug] = None
            return None
        data = resp.json()
        cache[slug] = data if isinstance(data, list) else None
        if diagnostics is not None and not isinstance(data, list):
            diagnostics["reason"] = "product_api_invalid_response"
        return cache[slug]
    except Exception as exc:
        if diagnostics is not None:
            diagnostics["reason"] = "product_api_error"
            diagnostics["error"] = str(exc)
        if verbose:
            print("[DEBUG] Falha endoflife.date {0}: {1}".format(slug, exc))
        cache[slug] = None
        return None


def lookup_endoflife_info(session, product_index, product_cache, vendor, software,
                          version, verbose=False, diagnostics=None):
    """Tenta obter informações de EOS/atualização no endoflife.date."""
    if diagnostics is not None:
        diagnostics.clear()
        diagnostics["reason"] = "product_not_found"
    candidates = candidate_eol_slugs(vendor, software)
    if diagnostics is not None:
        diagnostics["candidatos"] = candidates
    slug = pick_eol_slug(vendor, software, product_index)
    if not slug:
        return None
    if diagnostics is not None:
        diagnostics["slug"] = slug
        diagnostics["reason"] = "product_has_no_cycles"

    cycles = fetch_eol_product_cycles(
        session, slug, product_cache, verbose=verbose, diagnostics=diagnostics
    )
    if not cycles:
        if diagnostics is not None and diagnostics.get("reason") == "product_has_no_cycles":
            diagnostics["reason"] = "product_has_no_cycles_or_api_unavailable"
        return None
    if diagnostics is not None:
        diagnostics["cycles"] = [
            str(cycle.get("cycle")) for cycle in cycles
            if isinstance(cycle, dict) and cycle.get("cycle") is not None
        ]
        diagnostics["reason"] = "version_cycle_not_found"

    cycle = choose_eol_cycle(cycles, version)
    if not cycle:
        # sem ciclo compatível, não inventa EOS
        return None
    if diagnostics is not None:
        diagnostics["cycle"] = cycle.get("cycle")
        diagnostics["reason"] = "cycle_has_no_eos_date"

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

    # Confirmação endoflife.date: uma data eol, eol=true, ou uma data de fim
    # de suporte. eol=false/support=false, latest e link isolados não provam EOS.
    is_end_of_life = bool(eol_date) or eol_bool is True
    has_support_end = bool(support_date)
    if not (is_end_of_life or has_support_end):
        if diagnostics is not None:
            diagnostics["eol"] = eol_value
            diagnostics["support"] = support_value
        return None

    if diagnostics is not None:
        diagnostics["reason"] = "eos_confirmed"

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


def classify_severity(row, critical_days=DEFAULT_EOS_CRITICAL_DAYS,
                      warning_days=DEFAULT_EOS_WARNING_DAYS):
    """Legacy helper; delegates to the EOS-only service severity."""
    return classify_eos_severity(row, critical_days, warning_days)


def eos_overdue_days(eos_date, now_utc=None):
    """Dias completos de calendário decorridos depois da data EOS."""
    eos_dt = parse_date_value(eos_date)
    if eos_dt is None:
        return None
    now_utc = now_utc or datetime.now(timezone.utc)
    if eos_dt > now_utc:
        return 0
    return (now_utc.date() - eos_dt.date()).days


def eos_overdue_months(eos_date, now_utc=None):
    """Meses completos de calendário decorridos depois do EOS."""
    eos_dt = parse_date_value(eos_date)
    if eos_dt is None:
        return None
    now_utc = now_utc or datetime.now(timezone.utc)
    if eos_dt > now_utc:
        return 0
    months = (now_utc.year - eos_dt.year) * 12 + now_utc.month - eos_dt.month
    if now_utc.day < eos_dt.day:
        months -= 1
    return max(0, months)


def eos_overdue_duration(eos_date, now_utc=None):
    """Elapsed whole calendar months, or residual days if under one month."""
    eos_dt = parse_date_value(eos_date)
    if eos_dt is None:
        return None
    now_utc = now_utc or datetime.now(timezone.utc)
    months = eos_overdue_months(eos_dt, now_utc)
    month_index = eos_dt.year * 12 + (eos_dt.month - 1) + months
    year = month_index // 12
    month = month_index % 12 + 1
    day = min(eos_dt.day, calendar.monthrange(year, month)[1])
    anniversary = eos_dt.replace(year=year, month=month, day=day)
    days = max(0, (now_utc.date() - anniversary.date()).days)
    return months, days if months == 0 else 0


def classify_eos_severity(row, critical_days=DEFAULT_EOS_CRITICAL_DAYS,
                          warning_days=DEFAULT_EOS_WARNING_DAYS):
    """Future EOS is OK; elapsed EOS >=6 calendar months WARNING, >=24 CRITICAL."""
    eos_date = parse_date_value(get_best_eos_date(row))
    if eos_date is not None:
        now_utc = datetime.now(timezone.utc)
        if eos_date > now_utc:
            return "OK"
        overdue_months = eos_overdue_months(eos_date, now_utc)
        if overdue_months >= 24:
            return "CRITICAL"
        if overdue_months >= 6:
            return "WARNING"
        # EOS venceu, mas ainda não atingiu a janela de aviso de seis meses.
        return "OK"

    # Without a parseable EOS date, age-based EOS state is not measurable.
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
        "DiasAteEOS": row.get("DiasAteEOS"),
        "EOSDataAtingida": row.get("EOSDataAtingida"),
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
        "SeveridadeEOS": row.get("SeveridadeEOS"),
        "ItemId": row.get("ItemId"),
        "ProductGroupId": row.get("ProductGroupId"),
    }


def make_item_id(row):
    """Cria uma chave estável para localizar um produto específico no JSON."""
    key_fields = (
        row.get("Maquinas"),
        row.get("Fabricante"),
        row.get("Software"),
        row.get("VersaoInstalada"),
        row.get("EndOfSupportDate"),
        row.get("EOLProduct"),
        row.get("EOLCycle"),
        row.get("EOLEndOfLife"),
        row.get("EOLSupportEnd"),
    )
    # Normaliza nomes porque KQL/inventários podem variar caixa ou trim entre
    # coletas e a chave precisa continuar encontrando o item.
    raw_values = [str(value or "").strip().lower() for value in key_fields]
    raw = "\x1f".join(raw_values)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]


def make_item_id_legacy(row):
    """ItemId calculation used by the first per-product service generator."""
    key_fields = (
        row.get("Maquinas"), row.get("Fabricante"), row.get("Software"),
        row.get("VersaoInstalada"), row.get("EndOfSupportDate"),
        row.get("EOLProduct"), row.get("EOLCycle"),
        row.get("EOLEndOfLife"), row.get("EOLSupportEnd"),
    )
    raw = "\x1f".join([str(value or "") for value in key_fields])
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]


def make_item_identity(row):
    """Identidade de produto/versão dentro do inventário de uma máquina."""
    return tuple([
        str(row.get(key) or "").strip().lower()
        for key in ("Maquinas", "Fabricante", "Software", "VersaoInstalada")
    ])


def make_product_group_id(row):
    """Stable key for same vendor/software/installed version across servers."""
    fields = ("Fabricante", "Software", "VersaoInstalada")
    raw_values = [str(row.get(field) or "").strip().lower() for field in fields]
    raw = "\x1f".join(raw_values)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]


def split_cve_values(value):
    """Returns normalized CVE identifiers from API list or comma text."""
    if isinstance(value, list):
        values = value
    else:
        values = str(value or "").split(",")
    return set([str(item).strip() for item in values if str(item).strip()])


def aggregate_product_rows(rows):
    """Aggregate one installed product/version across all affected machines."""
    unique_machines = sorted(set([
        (row.get("Maquinas") or "").strip()
        for row in rows if (row.get("Maquinas") or "").strip()
    ]), key=lambda value: value.lower())
    cves = set()
    sources = set()
    eos_by_machine = {}
    for row in rows:
        cves.update(split_cve_values(row.get("CVEsAssociados")))
        row_sources = row.get("FontesEOS") or row.get("FonteEOS")
        if isinstance(row_sources, (list, tuple, set)):
            sources.update([str(value) for value in row_sources if value])
        elif row_sources:
            sources.add(str(row_sources))

        machine = (row.get("Maquinas") or "").strip()
        eos_by_machine[machine] = {
            "Maquina": machine,
            "EOSDate": get_best_eos_date(row),
            "SeveridadeEOS": classify_eos_severity(row),
            "FonteEOS": row.get("FonteEOS") or "não informada",
        }

    eos_severities = [
        details["SeveridadeEOS"] for details in eos_by_machine.values()
    ]
    severity_order = {"CRITICAL": 0, "WARNING": 1, "OK": 2}
    severity = min(eos_severities, key=lambda value: severity_order.get(value, 3))
    # Aggregate the same product/version across hosts. For EOS timing, if any
    # installation is already expired report the most recently expired date;
    # otherwise report the nearest future EOS date.
    dated_rows = [row for row in rows if parse_date_value(get_best_eos_date(row))]
    if dated_rows:
        expired_rows = [row for row in dated_rows if is_eos_expired(row)]
        if expired_rows:
            representative = max(
                expired_rows, key=lambda row: row.get("DiasAposEOS") or 0
            )
        else:
            representative = min(
                dated_rows,
                key=lambda row: row.get("DiasAteEOS")
                if row.get("DiasAteEOS") is not None else 10 ** 9,
            )
    else:
        representative = rows[0]

    item = dict(representative)
    item["Maquinas"] = unique_machines
    item["EOSPorMaquina"] = [
        eos_by_machine[host] for host in unique_machines if host in eos_by_machine
    ]
    item["CVEsAssociados"] = ", ".join(sorted(cves))
    item["CVEsCount"] = len(cves)
    item["FontesEOS"] = sorted(sources)
    item["FonteEOS"] = representative.get("FonteEOS") or "não informada"
    item["SeveridadeEOS"] = severity
    item["ProductGroupId"] = make_product_group_id(item)
    return item


def build_nagios_perfdata(summary):
    """Gera performance data no formato Nagios."""
    return (
        "total={total_linhas} eos_servers={servidores_com_eos} "
        "eos_expired={eos_expirados} eos_upcoming={eos_proximos} "
        "eos_due_30d={eos_criticos_proximos} "
        "critical={critical} warning={warning} ok={ok} "
        "com_cve={softwares_com_cve} fora_suporte={softwares_fora_de_suporte} "
        "enriquecidos_eol={enriquecidos_eol} descartados_sem_eos={descartados_sem_eos}".format(
            **summary
        )
    )


def format_eos_for_server(item):
    """Formata EOS sem data literal, conforme o formato dos serviços EOS."""
    return format_aggregate_eos(item)


def format_months_days(days):
    """Formata duração aproximada usando meses convencionais de 30 dias."""
    days = max(0, int(days))
    months, remaining_days = divmod(days, 30)
    parts = []
    if months:
        parts.append("{0} {1}".format(months, "mês" if months == 1 else "meses"))
    if remaining_days or not parts:
        parts.append("{0} {1}".format(
            remaining_days, "dia" if remaining_days == 1 else "dias"
        ))
    return " e ".join(parts)


def format_machine_item(item):
    """Formata detalhe completo, incluindo versão, EOS, fonte, update e CVEs."""
    product = "{0} {1}".format(
        item.get("Fabricante") or "",
        item.get("Software") or "software sem nome",
    ).strip()
    version = item.get("VersaoInstalada") or "não informada"
    latest = item.get("EOLLatest") or "não informada"
    parts = [
        "{0} v{1}".format(product, version),
        format_eos_for_server(item),
    ]
    if latest != "não informada":
        parts.append("versão mais recente={0}".format(latest))
    parts.append("fonte={0}".format(item.get("FonteEOS") or "não informada"))
    updates = item.get("AtualizacoesRecomendadas")
    if updates:
        if isinstance(updates, list):
            updates = ", ".join([str(value) for value in updates if value])
        parts.append("atualização recomendada={0}".format(updates))
    cves = item.get("CVEsAssociados")
    if cves:
        if len(cves) > 180:
            cves = cves[:177] + "..."
        parts.append("CVEs={0}".format(cves))
    return " | ".join(parts)


def format_aggregate_eos(item):
    """Format one representative EOS duration for an aggregate service."""
    eos_date = get_best_eos_date(item)
    parsed = parse_date_value(eos_date)
    if parsed is None:
        return "data não informada"
    now_utc = datetime.now(timezone.utc)
    if parsed > now_utc:
        return "vence em {0}".format(
            format_remaining_calendar_duration(parsed, now_utc)
        )
    duration = eos_overdue_duration(parsed, now_utc)
    if duration is None:
        return "venceu"
    months, days = duration
    if months >= 1:
        duration_text = "{0} {1}".format(
            months, "mês" if months == 1 else "meses"
        )
    else:
        duration_text = "{0} {1}".format(days, "dia" if days == 1 else "dias")
    return "venceu há {0}".format(duration_text)


def format_machine_eos_line(item, machine_name=None):
    """List affected hosts once, then one EOS duration and source."""
    machines = item.get("Maquinas") or []
    if isinstance(machines, str):
        machines = [machines]
    if machine_name:
        target = machine_name.strip().lower().rstrip(".")
        machines = [
            host for host in machines
            if str(host).strip().lower().rstrip(".") == target
        ]
    machines = sorted(set([
        str(host).strip() for host in machines if str(host).strip()
    ]), key=lambda value: value.lower())
    machine_text = format_machine_names_compact(machines)
    source = item.get("FonteEOS") or "não informada"
    return "MÁQs: {0} / EOS: {1} / FONTE: {2}".format(
        machine_text,
        format_aggregate_eos(item), source
    )


def format_machine_names_compact(machines):
    """Compress one shared DNS suffix while retaining every host label."""
    if not machines:
        return "não informadas"
    labels = [host.rstrip(".").split(".") for host in machines]
    common_suffix = []
    if all(len(parts) > 2 for parts in labels):
        for values in zip(*[list(reversed(parts)) for parts in labels]):
            normalized = set([value.lower() for value in values])
            if len(normalized) != 1:
                break
            common_suffix.append(values[0])
    # Keep at least two labels as a useful domain, and ensure each host retains
    # a non-empty unique prefix before abbreviating.
    if len(common_suffix) >= 2 and all(
        len(parts) > len(common_suffix) for parts in labels
    ):
        suffix = list(reversed(common_suffix))
        short_names = [".".join(parts[:-len(suffix)]) for parts in labels]
        return "{0} (.{1})".format(
            ", ".join(short_names), ".".join(suffix)
        )
    return ", ".join(machines)


def add_calendar_months(value, months):
    """Add whole calendar months, clamping the day to the target month."""
    month_index = value.year * 12 + value.month - 1 + months
    year = month_index // 12
    month = month_index % 12 + 1
    day = min(value.day, calendar.monthrange(year, month)[1])
    return value.replace(year=year, month=month, day=day)


def format_remaining_calendar_duration(target, now_utc=None):
    """Format future EOS using months only, or days when under one month."""
    now_utc = now_utc or datetime.now(timezone.utc)
    months = max(0, (target.year - now_utc.year) * 12 + target.month - now_utc.month)
    anniversary = add_calendar_months(now_utc, months)
    if anniversary > target:
        months = max(0, months - 1)
        anniversary = add_calendar_months(now_utc, months)
    days = max(0, (target.date() - anniversary.date()).days)
    if months >= 1:
        return "{0} {1}".format(months, "mês" if months == 1 else "meses")
    return "{0} {1}".format(days, "dia" if days == 1 else "dias")


def group_details_by_machine(items):
    """Gera uma linha por servidor, listando seus softwares e seus EOS."""
    grouped = {}
    severity_order = {"CRITICAL": 0, "WARNING": 1, "OK": 2}
    for item in items:
        machine = item.get("Maquinas") or "máquina não informada"
        grouped.setdefault(machine, []).append(item)

    lines = []
    for machine in sorted(grouped.keys(), key=lambda value: value.lower()):
        machine_items = sorted(
            grouped[machine],
            key=lambda item: (
                severity_order.get(item.get("SeveridadeEOS") or item.get("Severidade"), 3),
                -(item.get("DiasAposEOS") or 0),
                (item.get("Software") or "").lower(),
            ),
        )
        details = []
        for item in machine_items:
            details.append(format_machine_item(item))
        machine_state = machine_items[0].get("SeveridadeEOS") or "INFO"
        lines.append("{0} | {1} | {2}".format(machine_state, machine, "; ".join(details)))

    lines.sort(key=lambda line: (
        0 if line.startswith("CRITICAL") else 1 if line.startswith("WARNING") else 2,
        line.lower(),
    ))
    return lines


def build_nagios_output(state, summary, machine_lines, json_path):
    """Cria saída multilinha Nagios e limita-a ao tamanho lido pelo Core."""
    state_name = {
        STATE_OK: "OK",
        STATE_WARNING: "WARNING",
        STATE_CRITICAL: "CRITICAL",
        STATE_UNKNOWN: "UNKNOWN",
    }.get(state, "UNKNOWN")
    first_line = (
        "DEFENDER {0} - {1} servidores com software EOS; itens={2}; "
        "EOS expirados={3}; EOS até 30d={4}; EOS 31-90d={5}; "
        "detalhes por servidor abaixo | {6}"
    ).format(
        state_name,
        summary["servidores_com_eos"],
        summary["linhas_no_json"],
        summary.get("eos_expirados", 0),
        summary.get("eos_criticos_proximos", 0),
        summary.get("eos_proximos", 0),
        build_nagios_perfdata(summary),
    )

    output_lines = [first_line]
    used_bytes = len((first_line + "\n").encode("utf-8"))
    omitted = 0
    for line in machine_lines:
        line_bytes = len((line + "\n").encode("utf-8"))
        # Reserve space to report truncation and the JSON path.
        if used_bytes + line_bytes + 180 > NAGIOS_OUTPUT_MAX_BYTES:
            omitted += 1
            continue
        output_lines.append(line)
        used_bytes += line_bytes

    if omitted:
        tail = "... {0} itens omitidos pela capacidade de saída do Nagios; detalhes completos: {1}".format(
            omitted, json_path
        )
        while output_lines and used_bytes + len((tail + "\n").encode("utf-8")) > NAGIOS_OUTPUT_MAX_BYTES:
            removed = output_lines.pop()
            used_bytes -= len((removed + "\n").encode("utf-8"))
            if removed != first_line:
                omitted += 1
                tail = "... {0} itens omitidos pela capacidade de saída do Nagios; detalhes completos: {1}".format(
                    omitted, json_path
                )
        output_lines.append(tail)

    return "\n".join(output_lines)


def check_single_machine(machine_name, json_path, max_json_age_hours=12):
    """Emite um resultado Nagios independente para um servidor a partir do JSON."""
    try:
        with open(json_path, "r", encoding="utf-8") as json_file:
            document = json.load(json_file)
    except (IOError, ValueError) as exc:
        print("DEFENDER UNKNOWN - Não foi possível ler o JSON: {0}".format(exc))
        return STATE_UNKNOWN

    metadata = document.get("metadata", {})
    generated = parse_date_value(metadata.get("timestamp_utc"))
    if generated is None:
        print("EOS UNKNOWN - JSON sem timestamp válido: {0}".format(json_path))
        return STATE_UNKNOWN
    age_seconds = (datetime.now(timezone.utc) - generated).total_seconds()
    if age_seconds < -300 or age_seconds > max_json_age_hours * 3600:
        age_minutes = int(max(0, age_seconds) // 60)
        print(
            "EOS UNKNOWN - JSON desatualizado ({0} min); última coleta: {1}".format(
                age_minutes, metadata.get("timestamp_utc")
            )
        )
        return STATE_UNKNOWN

    target = machine_name.strip().lower().rstrip(".")
    all_rows = document.get("data", [])
    rows = [
        row for row in all_rows
        if (row.get("Maquinas") or "").strip().lower().rstrip(".") == target
    ]
    known_servers = metadata.get("servers_seen", [])
    if not rows:
        # Allow short hostname only if it uniquely identifies one inventoried host.
        matching_servers = [
            server for server in known_servers
            if (server or "").strip().lower().rstrip(".").split(".")[0]
            == target.split(".")[0]
        ]
        if len(matching_servers) == 1:
            matched = matching_servers[0].strip().lower().rstrip(".")
            rows = [
                row for row in all_rows
                if (row.get("Maquinas") or "").strip().lower().rstrip(".") == matched
            ]
    if not rows:
        known_match = any(
            (server or "").strip().lower().rstrip(".") == target
            for server in known_servers
        )
        if known_match:
            print("EOS OK - {0}: nenhum software com EOS identificado".format(machine_name))
            return STATE_OK
        print("EOS UNKNOWN - Servidor não encontrado na coleta Defender: {0}".format(machine_name))
        return STATE_UNKNOWN

    severity_order = {"CRITICAL": 0, "WARNING": 1, "OK": 2}
    rows.sort(key=lambda item: (
        severity_order.get(item.get("SeveridadeEOS"), 3),
        -(item.get("DiasAposEOS") or 0),
        (item.get("Software") or "").lower(),
    ))
    if any(row.get("SeveridadeEOS") == "CRITICAL" for row in rows):
        state = STATE_CRITICAL
    elif any(row.get("SeveridadeEOS") == "WARNING" for row in rows):
        state = STATE_WARNING
    else:
        state = STATE_OK

    # Uma linha compacta por software com EOS. O serviço já está associado à
    # máquina no Nagios; CVEs e recomendações ficam no JSON para evitar estourar
    # o limite de saída do Nagios e preservar uma linha para cada software.
    output_lines = []
    used = 0
    omitted = 0
    for row in rows:
        detail = format_machine_eos_line(row)
        size = len((detail + "\n").encode("utf-8"))
        if used + size + 120 > NAGIOS_OUTPUT_MAX_BYTES:
            omitted += 1
            continue
        output_lines.append(detail)
        used += size
    if omitted:
        output_lines.append(
            "... detalhes truncados pelo limite de saída do Nagios; itens omitidos={0}; JSON completo: {1}".format(
                omitted, json_path
            )
        )
    print("\n".join(output_lines))
    return state


def check_single_item(machine_name, item_id, json_path, max_json_age_hours=12):
    """Retorna um check para um produto/versão agregado em várias máquinas."""
    try:
        with open(json_path, "r", encoding="utf-8") as json_file:
            document = json.load(json_file)
    except (IOError, ValueError) as exc:
        print("UNKNOWN - não foi possível ler o inventário EOS: {0}".format(exc))
        return STATE_UNKNOWN

    metadata = document.get("metadata", {})
    generated = parse_date_value(metadata.get("timestamp_utc"))
    if generated is None:
        print("UNKNOWN - JSON sem timestamp de coleta válido")
        return STATE_UNKNOWN
    age_seconds = (datetime.now(timezone.utc) - generated).total_seconds()
    if age_seconds < -300 or age_seconds > max_json_age_hours * 3600:
        print("UNKNOWN - inventário EOS desatualizado ({0} minutos)".format(
            int(max(0, age_seconds) // 60)
        ))
        return STATE_UNKNOWN

    all_rows = document.get("data", [])
    group_id = item_id
    matches = [
        row for row in all_rows
        if (row.get("ProductGroupId") or make_product_group_id(row)) == group_id
    ]
    if not matches:
        print("UNKNOWN - grupo de software/versão não encontrado no inventário")
        return STATE_UNKNOWN

    item = aggregate_product_rows(matches)
    state_name = item.get("SeveridadeEOS") or classify_eos_severity(item)
    state = {
        "OK": STATE_OK,
        "WARNING": STATE_WARNING,
        "CRITICAL": STATE_CRITICAL,
    }.get(state_name, STATE_UNKNOWN)
    print(format_machine_eos_line(item))
    return state


def generate_services_from_json(path, json_path):
    """Gera serviços em arquivo separado a partir dos servidores do JSON.

    O arquivo emitido não é um arquivo de configuração Nagios válido por si só;
    ele é uma lista de objetos service para revisão/cópia após checar se os
    servidores estão representados pelo host sintético EOS_DEFENDER.
    """
    try:
        with open(json_path, "r", encoding="utf-8") as json_file:
            document = json.load(json_file)
    except (IOError, ValueError) as exc:
        print("DEFENDER UNKNOWN - Não foi possível ler inventário JSON: {0}".format(exc))
        return False
    rows = [
        row for row in document.get("data", [])
        if (row.get("Maquinas") or "").strip()
    ]
    if not rows:
        print("DEFENDER UNKNOWN - JSON sem produtos com EOS; nenhum serviço gerado.")
        return False
    grouped = {}
    for row in rows:
        grouped.setdefault(make_product_group_id(row), []).append(row)

    lines = [
        "# Um serviço Nagios por fabricante/software/versão, agregado entre servidores.",
        "# Status Information: MÁQs / EOS / FONTE (rótulos em maiúsculas para destaque).",
        "# Agrupados no host EOS_DEFENDER; revise antes de incluir no Nagios.",
        "",
    ]
    used_service_labels = {}
    for group_id in sorted(grouped.keys()):
        group_rows = grouped[group_id]
        row = aggregate_product_rows(group_rows)
        item_id = group_id
        vendor = (row.get("Fabricante") or "").strip()
        software = (row.get("Software") or "software").strip()
        version = (row.get("VersaoInstalada") or "sem-versao").strip()
        # Service shows only the product/version; no hash/group ID in brackets.
        if normalize_text(vendor) == normalize_text(software):
            product_label = software
        else:
            product_label = "{0} {1}".format(vendor, software).strip()
        service_label = "EOS - {0} v{1}".format(product_label, version).strip()
        service_label = re.sub(r"[^A-Za-z0-9._ -]+", "-", service_label)
        service_label = re.sub(r"\s+", " ", service_label).strip()
        service_label = service_label[:120]
        if service_label in used_service_labels:
            print(
                "DEFENDER UNKNOWN - descrições Service duplicadas após remover "
                "o sufixo [ID]: {0} (grupos {1} e {2}); ajuste os nomes "
                "Fabricante/Software/Versão antes de gerar a configuração.".format(
                    service_label, used_service_labels[service_label], group_id
                )
            )
            return False
        used_service_labels[service_label] = group_id
        lines.extend([
            "define service {",
            "    use                     generic-service",
            "    host_name               EOS_DEFENDER",
            "    service_description     {0}".format(service_label),
            "    check_command           check_EOS_defender_item!{0}".format(item_id),
            "    check_interval          360",
            "    retry_interval          30",
            "    max_check_attempts      3",
            "    notifications_enabled   0",
            "    event_handler           ack_EOS_problem",
            "    event_handler_enabled  1",
            "}",
            "",
        ])
    if not grouped:
        print("DEFENDER UNKNOWN - nenhum grupo de produto/versão para serviços Nagios")
        return False
    try:
        with open(path, "w", encoding="utf-8") as config_file:
            config_file.write("\n".join(lines))
    except IOError as exc:
        print("DEFENDER UNKNOWN - Não foi possível gravar lista de serviços: {0}".format(exc))
        return False
    return True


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
    parser.add_argument(
        "--critical-days", type=int, default=DEFAULT_EOS_CRITICAL_DAYS,
        help="Fallback de dias para EOS sem data de calendário (padrão: 730)",
    )
    parser.add_argument(
        "--warning-days", type=int, default=DEFAULT_EOS_WARNING_DAYS,
        help="Fallback de dias para EOS sem data de calendário (padrão: 183)",
    )
    parser.add_argument(
        "--check-machine", metavar="HOSTNAME",
        help="Lê o JSON existente e retorna um estado Nagios somente para esse servidor",
    )
    parser.add_argument(
        "--check-item", metavar="PRODUCT_GROUP_ID",
        help="Check Nagios de grupo de produto/versão lendo o JSON existente",
    )
    parser.add_argument(
        "--collect-only", action="store_true",
        help="Atualiza o JSON e retorna OK se a coleta foi concluída; erros de coleta continuam sendo alertados",
    )
    parser.add_argument(
        "--services-config-only", metavar="PATH",
        help="Gera lista de serviços individuais por software/servidor a partir do JSON existente",
    )
    parser.add_argument(
        "--json-file",
        help="Caminho completo do JSON (padrão: <output-dir>/defender_servidores.json)",
    )
    parser.add_argument(
        "--max-json-age-hours", type=int, default=12,
        help="Idade máxima permitida para JSON no check por servidor (padrão: 12h)",
    )
    args = parser.parse_args()

    output_dir = args.output_dir
    json_path = args.json_file or os.path.join(output_dir, "defender_servidores.json")
    if args.services_config_only:
        if not generate_services_from_json(args.services_config_only, json_path):
            sys.exit(STATE_UNKNOWN)
        print("DEFENDER OK - Lista de serviços por servidor gerada em {0}; revise antes de incluir no Nagios".format(
            args.services_config_only
        ))
        sys.exit(STATE_OK)
    if args.check_machine:
        sys.exit(check_single_machine(
            args.check_machine, json_path, args.max_json_age_hours
        ))
    if args.check_item:
        sys.exit(check_single_item(
            "", args.check_item, json_path, args.max_json_age_hours
        ))

    # Credenciais: argumento > variável de ambiente
    tenant_id = args.tenant_id or get_env_or_die("DEFENDER_TENANT_ID")
    client_id = args.client_id or get_env_or_die("DEFENDER_CLIENT_ID")
    client_secret = args.client_secret or get_env_or_die("DEFENDER_CLIENT_SECRET")
    verbose = args.verbose

    if args.warning_days < 1:
        print("DEFENDER UNKNOWN - Limite warning-days precisa ser maior que zero.")
        sys.exit(STATE_UNKNOWN)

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
    eol_unmatched_products = {}
    accepted_defender_eos = 0
    accepted_endoflife_eos = 0
    critical_count = 0
    warning_count = 0
    ok_count = 0
    softwares_com_cve = 0
    softwares_fora_suporte = 0
    enriquecidos_eol = 0
    descartados_sem_eos = 0
    now_utc = datetime.now(timezone.utc)
    servers_seen = sorted(set(
        (row.get("Maquinas") or "").strip()
        for row in results
        if (row.get("Maquinas") or "").strip()
    ))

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
        eol_diagnostics = None
        if not defender_has_eos and not args.skip_eol and eol_product_index:
            lookup_key = (
                normalize_text(item.get("Fabricante")),
                normalize_text(item.get("Software")),
                str(item.get("VersaoInstalada") or "").strip().lower(),
            )
            if lookup_key in eol_lookup_cache:
                eol_info, eol_diagnostics = eol_lookup_cache[lookup_key]
            else:
                eol_diagnostics = {}
                eol_info = lookup_endoflife_info(
                    eol_session,
                    eol_product_index,
                    eol_product_cache,
                    item.get("Fabricante"),
                    item.get("Software"),
                    item.get("VersaoInstalada"),
                    verbose=verbose,
                    diagnostics=eol_diagnostics,
                )
                eol_lookup_cache[lookup_key] = (eol_info, eol_diagnostics)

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

        apply_eos_timing(item, now_utc)

        # Apenas confirmação de ciclo de vida serve para publicar o item.
        # Inventário Defender completo é o conjunto de candidatos; não implica
        # por si só que o software tenha EOS.
        has_eol_confirmation = defender_has_eos or eol_info is not None
        if not has_eol_confirmation:
            descartados_sem_eos += 1
            if defender_has_eos:
                continue

            if args.skip_eol:
                eol_diagnostics = {"reason": "enrichment_disabled", "candidatos": []}
            elif not eol_product_index:
                eol_diagnostics = {"reason": "catalog_unavailable_or_empty", "candidatos": []}
            eol_diagnostics = eol_diagnostics or {"reason": "unknown", "candidatos": []}
            diagnostic_key = (
                eol_diagnostics.get("reason", "unknown"),
                eol_diagnostics.get("slug") or "",
                eol_diagnostics.get("cycle") or "",
                normalize_text(item.get("Fabricante")),
                normalize_text(item.get("Software")),
                str(item.get("VersaoInstalada") or "").strip().lower(),
            )
            entry = eol_unmatched_products.setdefault(diagnostic_key, {
                "motivo": diagnostic_key[0],
                "slug": diagnostic_key[1] or None,
                "ciclo": diagnostic_key[2] or None,
                "Fabricante": item.get("Fabricante") or "",
                "Software": item.get("Software") or "",
                "VersaoInstalada": item.get("VersaoInstalada") or "",
                "Maquinas": [],
                "candidatos_slug": eol_diagnostics.get("candidatos", []),
                "ciclos_disponiveis": eol_diagnostics.get("cycles", []),
                "eol": eol_diagnostics.get("eol"),
                "support": eol_diagnostics.get("support"),
            })
            machine = (item.get("Maquinas") or "").strip()
            if machine and machine not in entry["Maquinas"]:
                entry["Maquinas"].append(machine)
            continue

        if defender_has_eos:
            accepted_defender_eos += 1
        elif eol_info is not None:
            accepted_endoflife_eos += 1

        item["Severidade"] = classify_severity(
            item, args.critical_days, args.warning_days
        )
        item["SeveridadeEOS"] = classify_eos_severity(
            item, args.critical_days, args.warning_days
        )
        item["ItemId"] = make_item_id(item)
        item["ProductGroupId"] = make_product_group_id(item)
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
            "plugin": "check_EOS_defender_servers",
            "version": "202612181613",
            "timestamp": now.strftime("%Y-%m-%d %H:%M:%S"),
            "timestamp_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source": "Microsoft Defender for Endpoint - Advanced Hunting + endoflife.date",
            "query": "DeviceTvmSoftwareInventory + DeviceTvmSoftwareVulnerabilities (Servidores)",
            "eol_enrichment": not args.skip_eol,
            "eos_filter_policy": "Somente EOS confirmado pelo Defender ou endoflife.date",
            "nagios_grouping": "Fabricante + software + versão instalada; servidores agregados",
            "servers_seen": servers_seen,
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
            "confirmados_defender_eos": accepted_defender_eos,
            "confirmados_endoflife_eos": accepted_endoflife_eos,
            "itens_diagnosticados_endoflife": sum(
                len(entry["Maquinas"]) or 1
                for entry in eol_unmatched_products.values()
            ),
            "servidores_com_eos": len(set(
                (item.get("Maquinas") or "").strip()
                for item in enriched if (item.get("Maquinas") or "").strip()
            )),
            "grupos_produto_versao": len(set(
                make_product_group_id(item) for item in enriched
            )),
            "servidores_consultados": len(servers_seen),
            "eos_expirados": sum(
                1 for item in enriched
                if is_eos_expired(item)
            ),
            "eos_proximos": sum(
                1 for item in enriched
                if item.get("DiasAteEOS") is not None
                and args.critical_days < item.get("DiasAteEOS") <= args.warning_days
            ),
            "eos_criticos_proximos": sum(
                1 for item in enriched
                if item.get("DiasAteEOS") is not None
                and 0 < item.get("DiasAteEOS") <= args.critical_days
            ),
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

    if eol_unmatched_products:
        output["summary"]["produtos_sem_match_eol"] = sorted(
            eol_unmatched_products.values(),
            key=lambda entry: (
                entry["motivo"], entry["Software"].lower(),
                entry["Fabricante"].lower(),
                entry["VersaoInstalada"].lower(),
            ),
        )

    product_groups = {}
    for row in enriched:
        product_groups.setdefault(make_product_group_id(row), []).append(row)
    grouped_products = [aggregate_product_rows(group_rows) for group_rows in product_groups.values()]
    output["summary"]["grupos_produto_versao"] = len(grouped_products)
    output["data"] = enriched
    output["product_groups"] = grouped_products

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(output, f, ensure_ascii=False, indent=2, default=str)

    if verbose:
        print("[DEBUG] JSON salvo em: {0}".format(json_path))

    if args.collect_only:
        print(
            "DEFENDER OK - Coleta concluída; servidores={0}; linhas={1}; "
            "itens_com_eos={2}; sem_confirmacao_eol={3}; "
            "grupos_produto_versao={4}; JSON={5}".format(
                len(servers_seen), len(results), len(enriched),
                output["summary"]["itens_diagnosticados_endoflife"],
                output["summary"]["grupos_produto_versao"], json_path
            )
        )
        if verbose and eol_unmatched_products:
            print("[DEBUG] Itens sem confirmação EOS por motivo: {0}".format(
                json.dumps(output["summary"]["produtos_sem_match_eol"],
                           ensure_ascii=False, sort_keys=True)
            ))
        sys.exit(STATE_OK)

    # Performance data
    perfdata = build_nagios_perfdata(output["summary"])

    # Estado Nagios agregado; os checks por host consultam o JSON separadamente.
    if critical_count > 0:
        exit_code = STATE_CRITICAL
    elif warning_count > 0:
        exit_code = STATE_WARNING
    else:
        exit_code = STATE_OK

    machine_lines = group_details_by_machine(enriched)
    msg = build_nagios_output(exit_code, output["summary"], machine_lines, json_path)
    print(msg)
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
