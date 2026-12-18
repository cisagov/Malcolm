import dateparser
import json
import malcolm_utils
import platform
import psutil
import random
import re
import redis
import requests
import string
import traceback
import urllib3
import warnings

from collections import defaultdict, OrderedDict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from flask import Flask, jsonify, request
from requests.auth import HTTPBasicAuth
from urllib.parse import urljoin, urlparse
from malcolm_constants import DatabaseMode
from werkzeug.exceptions import BadRequest, HTTPException

# map categories of field names to OpenSearch dashboards
fields_to_urls = []
fields_to_urls.append(
    [
        r'^(event\.(risk|severity)\w*|(rule|vulnerability|threat)\.*)$',
        ['DASH:d2dd0180-06b1-11ec-8c6b-353266ade330', 'DASH:95479950-41f2-11ea-88fa-7151df485405'],
    ]
)
fields_to_urls.append([r'^related\.(user|password)$', ['DASH:95479950-41f2-11ea-88fa-7151df485405']])
fields_to_urls.append([r'^event\.(action|result)$', ['DASH:a33e0a50-afcd-11ea-993f-b7d8522a8bed']])
fields_to_urls.append([r'^event\.(dataset|provider)$', ['DASH:0ad3d7c2-3441-485e-9dfe-dbb22e84e576']])
fields_to_urls.append(
    [
        r'^(zeek\.conn\.|(source|destination|related).(oui|ip|port|mac|geo)|network\.(community_id|transport|protocol\w*))$',
        ['DASH:abdd7550-2c7c-40dc-947e-f6d186a158c4'],
    ]
)
fields_to_urls.append([r'^(suricata|rule)\.', ['DASH:5694ca60-cbdf-11ec-a50a-5fedd672f5c5']])
fields_to_urls.append(
    [r'^zeek\.bacnet.*\.', ['DASH:2bec1490-eb94-11e9-a384-0fcf32210194', 'DASH:4a4bde20-4760-11ea-949c-bbb5a9feecbf']]
)
fields_to_urls.append(
    [r'^zeek\.bestguess\.', ['DASH:12e3a130-d83b-11eb-a0b0-f328ce09b0b7', 'DASH:4a4bde20-4760-11ea-949c-bbb5a9feecbf']]
)
fields_to_urls.append(
    [r'^zeek\.bsap.*\.', ['DASH:ca5799a0-56b5-11eb-b749-576de068f8ad', 'DASH:4a4bde20-4760-11ea-949c-bbb5a9feecbf']]
)
fields_to_urls.append([r'^zeek\.dce_rpc\.', ['DASH:432af556-c5c0-4cc3-8166-b274b4e3a406']])
fields_to_urls.append([r'^zeek\.dhcp\.', ['DASH:2d98bb8e-214c-4374-837b-20e1bcd63a5e']])
fields_to_urls.append(
    [r'^zeek\.dnp3.*\.', ['DASH:870a5862-6c26-4a08-99fd-0c06cda85ba3', 'DASH:4a4bde20-4760-11ea-949c-bbb5a9feecbf']]
)
fields_to_urls.append(
    [r'^((source|destination)\.ip_reverse_dns|(zeek\.)?dns\.)', ['DASH:2cf94cd0-ecab-40a5-95a7-8419f3a39cd9']]
)
fields_to_urls.append(
    [r'^zeek\.ecat.*\.', ['DASH:4a073440-b286-11eb-a4d4-09fa12a6ebd4', 'DASH:4a4bde20-4760-11ea-949c-bbb5a9feecbf']]
)
fields_to_urls.append(
    [r'^zeek\.(cip|enip)\.', ['DASH:29a1b290-eb98-11e9-a384-0fcf32210194', 'DASH:4a4bde20-4760-11ea-949c-bbb5a9feecbf']]
)
fields_to_urls.append([r'^(related\.hash|(zeek\.)?files\.)', ['DASH:9ee51f94-3316-4fc5-bd89-93a52af69714']])
fields_to_urls.append([r'^zeek\.ftp\.', ['DASH:078b9aa5-9bd4-4f02-ae5e-cf80fa6f887b']])
fields_to_urls.append(
    [r'^zeek\.genisys.*\.', ['DASH:03207c00-d07e-11ec-b4a7-d1b4003706b7', 'DASH:4a4bde20-4760-11ea-949c-bbb5a9feecbf']]
)
fields_to_urls.append(
    [r'^zeek\.ge_srtp.*\.', ['DASH:e233a570-45d9-11ef-96a6-432365601033', 'DASH:4a4bde20-4760-11ea-949c-bbb5a9feecbf']]
)
fields_to_urls.append([r'^zeek\.gquic\.', ['DASH:11ddd980-e388-11e9-b568-cf17de8e860c']])
fields_to_urls.append(
    [r'^zeek\.hart_ip.*\.', ['DASH:3a9e3440-75e2-11ef-8138-03748f839a49', 'DASH:4a4bde20-4760-11ea-949c-bbb5a9feecbf']]
)
fields_to_urls.append([r'^zeek\.http\.', ['DASH:37041ee1-79c0-4684-a436-3173b0e89876']])
fields_to_urls.append([r'^zeek\.intel\.', ['DASH:36ed695f-edcc-47c1-b0ec-50d20c93ce0f']])
fields_to_urls.append([r'^zeek\.irc\.', ['DASH:76f2f912-80da-44cd-ab66-6a73c8344cc3']])
fields_to_urls.append([r'^zeek\.kerberos\.', ['DASH:82da3101-2a9c-4ae2-bb61-d447a3fbe673']])
fields_to_urls.append([r'^zeek\.ldap.*\.', ['DASH:05e3e000-f118-11e9-acda-83a8e29e1a24']])
fields_to_urls.append([r'^zeek\.login\.', ['DASH:c2549e10-7f2e-11ea-9f8a-1fe1327e2cd2']])
fields_to_urls.append(
    [
        r'^zeek\.(known_modbus|modbus).*\.',
        ['DASH:152f29dc-51a2-4f53-93e9-6e92765567b8', 'DASH:4a4bde20-4760-11ea-949c-bbb5a9feecbf'],
    ]
)
fields_to_urls.append([r'^zeek\.mqtt.*\.', ['DASH:87a32f90-ef58-11e9-974e-9d600036d105']])
fields_to_urls.append([r'^zeek\.mysql\.', ['DASH:50ced171-1b10-4c3f-8b67-2db9635661a6']])
fields_to_urls.append(
    [r'^zeek\.notice\.', ['DASH:f1f09567-fc7f-450b-a341-19d2f2bb468b', 'DASH:95479950-41f2-11ea-88fa-7151df485405']]
)
fields_to_urls.append([r'^zeek\.ntlm\.', ['DASH:543118a9-02d7-43fe-b669-b8652177fc37']])
fields_to_urls.append([r'^zeek\.ntp\.', ['DASH:af5df620-eeb6-11e9-bdef-65a192b7f586']])
fields_to_urls.append(
    [r'^zeek\.opcua.*\.', ['DASH:dd87edd0-796a-11ec-9ce6-b395c1ff58f4', 'DASH:4a4bde20-4760-11ea-949c-bbb5a9feecbf']]
)
fields_to_urls.append([r'^zeek\.ospf\.', ['DASH:1cc01ff0-5205-11ec-a62c-7bc80e88f3f0']])
fields_to_urls.append([r'^zeek\.pe\.', ['DASH:0a490422-0ce9-44bf-9a2d-19329ddde8c3']])
fields_to_urls.append(
    [r'^zeek\.profinet.*\.', ['DASH:a7514350-eba6-11e9-a384-0fcf32210194', 'DASH:4a4bde20-4760-11ea-949c-bbb5a9feecbf']]
)
fields_to_urls.append([r'^zeek\.radius\.', ['DASH:ae79b7d1-4281-4095-b2f6-fa7eafda9970']])
fields_to_urls.append([r'^zeek\.rdp\.', ['DASH:7f41913f-cba8-43f5-82a8-241b7ead03e0']])
fields_to_urls.append([r'^zeek\.rfb\.', ['DASH:f77bf097-18a8-465c-b634-eb2acc7a4f26']])
fields_to_urls.append(
    [
        r'^zeek\.(s7comm.*|(iso_)?cotp)\.',
        ['DASH:e76d05c0-eb9f-11e9-a384-0fcf32210194', 'DASH:4a4bde20-4760-11ea-949c-bbb5a9feecbf'],
    ]
)
fields_to_urls.append(
    [
        r'^(zeek\.signatures|rule)\.',
        [
            'DASH:665d1610-523d-11e9-a30e-e3576242f3ed',
            'DASH:95479950-41f2-11ea-88fa-7151df485405',
            'DASH:f1f09567-fc7f-450b-a341-19d2f2bb468b',
        ],
    ]
)
fields_to_urls.append([r'^zeek\.sip\.', ['DASH:0b2354ae-0fe9-4fd9-b156-1c3870e5c7aa']])
fields_to_urls.append([r'^zeek\.smb.*\.', ['DASH:42e831b9-41a9-4f35-8b7d-e1566d368773']])
fields_to_urls.append([r'^zeek\.smtp\.', ['DASH:bb827f8e-639e-468c-93c8-9f5bc132eb8f']])
fields_to_urls.append([r'^zeek\.snmp\.', ['DASH:4e5f106e-c60a-4226-8f64-d534abb912ab']])
fields_to_urls.append([r'^zeek\.software\.', ['DASH:87d990cc-9e0b-41e5-b8fe-b10ae1da0c85']])
fields_to_urls.append([r'^zeek\.ssh\.', ['DASH:caef3ade-d289-4d05-a511-149f3e97f238']])
fields_to_urls.append([r'^zeek\.stun.*\.', ['DASH:fa477130-2b8a-11ec-a9f2-3911c8571bfd']])
fields_to_urls.append(
    [
        r'^zeek\.synchrophasor.*\.',
        ['DASH:2cc56240-e460-11ed-a9d5-9f591c284cb4', 'DASH:4a4bde20-4760-11ea-949c-bbb5a9feecbf'],
    ]
)
fields_to_urls.append([r'^zeek\.syslog\.', ['DASH:92985909-dc29-4533-9e80-d3182a0ecf1d']])
fields_to_urls.append([r'^zeek\.tds\.', ['DASH:bed185a0-ef82-11e9-b38a-2db3ee640e88']])
fields_to_urls.append([r'^zeek\.tds_rpc\.', ['DASH:32587740-ef88-11e9-b38a-2db3ee640e88']])
fields_to_urls.append([r'^zeek\.tds_sql_batch\.', ['DASH:fa141950-ef89-11e9-b38a-2db3ee640e88']])
fields_to_urls.append([r'^zeek\.tftp\.', ['DASH:bf5efbb0-60f1-11eb-9d60-dbf0411cfc48']])
fields_to_urls.append([r'^zeek\.tunnel\.', ['DASH:11be6381-beef-40a7-bdce-88c5398392fc']])
fields_to_urls.append([r'^zeek\.weird\.', ['DASH:1fff49f6-0199-4a0f-820b-721aff9ff1f1']])
fields_to_urls.append(
    [
        r'^zeek\.(ssl|ocsp|known_certs|x509)\.',
        ['DASH:7f77b58a-df3e-4cc2-b782-fd7f8bad8ffb', 'DASH:024062a6-48d6-498f-a91a-3bf2da3a3cd3'],
    ]
)

# field type maps from our various field sources
field_type_map = defaultdict(lambda: 'string')
field_type_map['date'] = 'date'
field_type_map['datetime'] = 'date'
field_type_map['double'] = 'float'
field_type_map['float'] = 'float'
field_type_map['geo_point'] = 'geo'
field_type_map['integer'] = 'integer'
field_type_map['ip'] = 'ip'
field_type_map['long'] = 'integer'
field_type_map['time'] = 'date'
field_type_map['timestamp'] = 'date'

# field type maps to various supported "missing" values
# TODO: do I need to handle weird ones like "date" and "geo"?
missing_field_map = defaultdict(lambda: '-')
missing_field_map['double'] = 0.0
missing_field_map['float'] = 0.0
missing_field_map['integer'] = 0
missing_field_map['ip'] = '0.0.0.0'
missing_field_map['long'] = 0

urllib3.disable_warnings()
warnings.filterwarnings(
    "ignore",
    message="The localize method is no longer necessary, as this time zone supports the fold attribute",
)

app = Flask(__name__)
app.url_map.strict_slashes = False
app.config.from_object("project.config.Config")

debugApi = app.config["MALCOLM_API_DEBUG"] == "true"

arkimeHost = app.config["ARKIME_HOST"]
arkimePort = app.config["ARKIME_PORT"]
arkimeSsl = malcolm_utils.str2bool(app.config["ARKIME_SSL"])
arkimeStatusUrl = f'http{"s" if arkimeSsl else ""}://{arkimeHost}:{arkimePort}/_ns_/nstest.html'
dashboardsHelperHost = app.config["DASHBOARDS_HELPER_HOST"]
dashboardsMapsPort = app.config["DASHBOARDS_MAPS_PORT"]
dashboardsUrl = app.config["DASHBOARDS_URL"]
databaseMode = malcolm_utils.DatabaseModeStrToEnum(app.config["OPENSEARCH_PRIMARY"])
filebeatHost = app.config["FILEBEAT_HOST"]
filebeatTcpJsonPort = app.config["FILEBEAT_TCP_JSON_PORT"]
filescanHost = app.config["FILESCAN_HOST"]
filescanHealthPort = app.config["FILESCAN_HEALTH_PORT"]
filescanHttpServerPort = app.config["FILESCAN_HTTP_SERVER_PORT"]
freqUrl = app.config["FREQ_URL"]
logstashApiPort = app.config["LOGSTASH_API_PORT"]
logstashHost = app.config["LOGSTASH_HOST"]
logstashLJPort = app.config["LOGSTASH_LJ_PORT"]
logstashMapsPort = app.config["LOGSTASH_LJ_PORT"]
logstashUrl = f'http://{logstashHost}:{logstashApiPort}'
netboxToken = app.config["NETBOX_TOKEN"]
netboxUrl = malcolm_utils.remove_suffix(malcolm_utils.remove_suffix(app.config["NETBOX_URL"], '/'), '/api')
opensearchUrl = app.config["OPENSEARCH_URL"]
pcapMonitorHost = app.config["PCAP_MONITOR_HOST"]
pcapTopicPort = app.config["PCAP_TOPIC_PORT"]
redisCacheHost = app.config["VALKEY_CACHE_HOST"]
redisCachePort = app.config["VALKEY_CACHE_PORT"]
redisHost = app.config["VALKEY_HOST"]
redisPort = app.config["VALKEY_PORT"]
redisPassword = app.config["VALKEY_PASSWORD"]
strelkaHost = app.config["STRELKA_HOST"]
strelkaPort = app.config["STRELKA_PORT"]

# (connect, read) timeouts for outbound HTTP requests to other Malcolm services, so a stalled
#   dependency can't hold an API worker indefinitely
httpTimeout = (app.config["MALCOLM_API_HTTP_CONNECT_TIMEOUT_SEC"], app.config["MALCOLM_API_HTTP_READ_TIMEOUT_SEC"])
# timeout applied to each individual check performed by the readiness endpoint
readyTimeout = app.config["MALCOLM_API_READY_TIMEOUT_SEC"]

opensearchLocal = (databaseMode == DatabaseMode.OpenSearchLocal) or (opensearchUrl == 'https://opensearch:9200')
opensearchSslVerify = app.config["OPENSEARCH_SSL_CERTIFICATE_VERIFICATION"] == "true"
opensearchCreds = malcolm_utils.ParseCurlFile(app.config["OPENSEARCH_CREDS_CONFIG_FILE"])

# TLS certificate verification for the NetBox API. Only meaningful for NETBOX_MODE=remote over
#   https://; the bundled NetBox container is reached over plain HTTP on the internal container
#   network. Defaults to false to preserve existing behavior on upgrade. CA certificates placed
#   in ./nginx/ca-trust are installed into the container trust store at startup by
#   docker-uid-gid-setup.sh, so an internally-issued remote NetBox cert works with this enabled.
netboxSslVerify = app.config["NETBOX_SSL_CERTIFICATE_VERIFICATION"] == "true"
# scheme/host/port of the configured NetBox, used to bound which URLs we'll send the API token to
netboxOrigin = urlparse(netboxUrl)
# upper bound on pages netbox_sites() will request, so a NetBox that keeps returning a "next" link
#   can't hold an API worker indefinitely (at NetBox's default page size this is 50,000 sites)
NETBOX_SITES_MAX_PAGES = 1000

DatabaseInitArgs = {}
if urlparse(opensearchUrl).scheme == 'https':
    DatabaseInitArgs['verify_certs'] = opensearchSslVerify
    DatabaseInitArgs['ssl_assert_hostname'] = False
    DatabaseInitArgs['ssl_show_warn'] = False

if opensearchCreds['user'] is not None:
    opensearchHttpAuth = (opensearchCreds['user'], opensearchCreds['password'])
    opensearchReqHttpAuth = HTTPBasicAuth(opensearchCreds['user'], opensearchCreds['password'])
else:
    opensearchHttpAuth = None
    opensearchReqHttpAuth = None

if databaseMode == DatabaseMode.ElasticsearchRemote:
    import elasticsearch as DatabaseImport
    from elasticsearch_dsl import Search as SearchClass, A as AggregationClass, Q as QueryClass

    DatabaseClass = DatabaseImport.Elasticsearch
    if opensearchHttpAuth:
        DatabaseInitArgs['basic_auth'] = opensearchHttpAuth
else:
    import opensearchpy as DatabaseImport
    from opensearchpy import Search as SearchClass, A as AggregationClass, Q as QueryClass

    DatabaseClass = DatabaseImport.OpenSearch
    if opensearchHttpAuth:
        DatabaseInitArgs['http_auth'] = opensearchHttpAuth

databaseClient = DatabaseClass(
    hosts=[opensearchUrl],
    **DatabaseInitArgs,
)

# both client libraries expose their exception hierarchy under .exceptions, so the
#   handlers below work regardless of which backend was imported above
DatabaseNotFoundError = DatabaseImport.exceptions.NotFoundError


def doctype_is_host_logs(d):
    return any([str(d).lower().startswith(x) for x in ['host', 'beat', 'miscbeat']])


def random_id(length=20):
    return ''.join(random.choices(string.ascii_letters + string.digits, k=length))


def same_origin_as_netbox(url):
    """Return True if url has the same scheme/host/port as the configured NETBOX_URL.

    Used to bound where the NetBox API token is sent. NetBox paginates with an absolute
    "next" URL taken from the response body, so without this check a hostile or spoofed
    response could point the next request (and the Authorization header on it) at a host
    of the attacker's choosing.

    Host names are compared case-insensitively and without a trailing dot (netbox. and netbox
    are the same host). A URL carrying userinfo is refused unless it matches the configured
    URL's, since requests would turn it into HTTP Basic credentials in place of the token.
    """

    def effective_port(parsed):
        # urlparse().port is None when the URL omits an explicit port, so fill in the
        #   scheme default to keep https://host and https://host:443 comparable
        try:
            return parsed.port or {'http': 80, 'https': 443}.get(parsed.scheme.lower())
        except ValueError:
            # malformed port
            return False

    try:
        candidate = urlparse(url)
    except Exception:
        return False
    if candidate.scheme.lower() != netboxOrigin.scheme.lower():
        return False
    if (candidate.hostname or '').lower().rstrip('.') != (netboxOrigin.hostname or '').lower().rstrip('.'):
        return False
    if (candidate.username, candidate.password) != (netboxOrigin.username, netboxOrigin.password):
        return False
    candidatePort = effective_port(candidate)
    if (candidatePort is False) or (candidatePort != effective_port(netboxOrigin)):
        return False
    return True


def get_request_arguments(req):
    arguments = {}
    if 'GET' in malcolm_utils.get_iterable(req.method):
        arguments.update(req.args)
    if 'POST' in malcolm_utils.get_iterable(req.method):
        data = req.get_json(silent=True)
        if isinstance(data, dict):
            arguments.update(data)
        elif data is not None:
            arguments["_contents"] = data
        elif raw := (req.get_data(as_text=True) or "").strip():
            arguments["_raw"] = raw
    if debugApi:
        print(f"{req.method} {req.path} arguments: {json.dumps(arguments, default=str)}")
    return arguments


def is_internal_request(req):
    # heuristic for determining "internal" calls within Malcolm (e.g., from Dashboards Alerting)
    host = (req.headers.get("Host") or "").strip().lower()
    has_xff = "X-Forwarded-For" in req.headers
    return (host == f"api:{req.environ.get('SERVER_PORT', '5000')}") and (not has_xff)


def translate_roles(req):
    roles_map = defaultdict(lambda: False)
    try:
        client_roles = [role for role in map(str.strip, req.headers.get('X-Forwarded-Roles', '').split(',')) if role]
        roles_map['ping'] = True
        roles_map['version'] = True
        roles_map['event'] = any(
            role in client_roles
            for role in (
                app.config["ROLE_ADMIN"],
                app.config["ROLE_READ_WRITE_ACCESS"],
                app.config["ROLE_DASHBOARDS_READ_WRITE_ALL_APPS_ACCESS"],
            )
        )
        roles_map['aggregate'] = any(
            role in client_roles
            for role in (
                app.config["ROLE_ADMIN"],
                app.config["ROLE_READ_ACCESS"],
                app.config["ROLE_READ_WRITE_ACCESS"],
                app.config["ROLE_DASHBOARDS_READ_ACCESS"],
                app.config["ROLE_DASHBOARDS_READ_ALL_APPS_ACCESS"],
                app.config["ROLE_DASHBOARDS_READ_WRITE_ACCESS"],
                app.config["ROLE_DASHBOARDS_READ_WRITE_ALL_APPS_ACCESS"],
            )
        )
        roles_map['dashboard_export'] = any(
            role in client_roles
            for role in (
                app.config["ROLE_ADMIN"],
                app.config["ROLE_READ_ACCESS"],
                app.config["ROLE_READ_WRITE_ACCESS"],
                app.config["ROLE_DASHBOARDS_READ_ACCESS"],
                app.config["ROLE_DASHBOARDS_READ_ALL_APPS_ACCESS"],
                app.config["ROLE_DASHBOARDS_READ_WRITE_ACCESS"],
                app.config["ROLE_DASHBOARDS_READ_WRITE_ALL_APPS_ACCESS"],
            )
        )
        roles_map['document'] = any(
            role in client_roles
            for role in (
                app.config["ROLE_ADMIN"],
                app.config["ROLE_READ_ACCESS"],
                app.config["ROLE_READ_WRITE_ACCESS"],
                app.config["ROLE_DASHBOARDS_READ_ACCESS"],
                app.config["ROLE_DASHBOARDS_READ_ALL_APPS_ACCESS"],
                app.config["ROLE_DASHBOARDS_READ_WRITE_ACCESS"],
                app.config["ROLE_DASHBOARDS_READ_WRITE_ALL_APPS_ACCESS"],
            )
        )
        roles_map['fields'] = any(
            role in client_roles
            for role in (
                app.config["ROLE_ADMIN"],
                app.config["ROLE_READ_ACCESS"],
                app.config["ROLE_READ_WRITE_ACCESS"],
                app.config["ROLE_DASHBOARDS_READ_ACCESS"],
                app.config["ROLE_DASHBOARDS_READ_ALL_APPS_ACCESS"],
                app.config["ROLE_DASHBOARDS_READ_WRITE_ACCESS"],
                app.config["ROLE_DASHBOARDS_READ_WRITE_ALL_APPS_ACCESS"],
            )
        )
        roles_map['indices'] = any(
            role in client_roles
            for role in (
                app.config["ROLE_ADMIN"],
                app.config["ROLE_READ_ACCESS"],
                app.config["ROLE_READ_WRITE_ACCESS"],
                app.config["ROLE_DASHBOARDS_READ_ALL_APPS_ACCESS"],
                app.config["ROLE_DASHBOARDS_READ_WRITE_ALL_APPS_ACCESS"],
            )
        )
        roles_map['ingest_stats'] = any(
            role in client_roles
            for role in (
                app.config["ROLE_ADMIN"],
                app.config["ROLE_READ_ACCESS"],
                app.config["ROLE_READ_WRITE_ACCESS"],
            )
        )
        roles_map['redis_keyspace_info'] = any(
            role in client_roles
            for role in (
                app.config["ROLE_ADMIN"],
                app.config["ROLE_READ_ACCESS"],
                app.config["ROLE_READ_WRITE_ACCESS"],
            )
        )
        roles_map['ready'] = any(
            role in client_roles
            for role in (
                app.config["ROLE_ADMIN"],
                app.config["ROLE_READ_ACCESS"],
                app.config["ROLE_READ_WRITE_ACCESS"],
                app.config["ROLE_UPLOAD"],
            )
        )
        roles_map['netbox_sites'] = any(
            role in client_roles
            for role in (
                app.config["ROLE_ADMIN"],
                app.config["ROLE_READ_ACCESS"],
                app.config["ROLE_READ_WRITE_ACCESS"],
                app.config["ROLE_NETBOX_READ_ACCESS"],
                app.config["ROLE_NETBOX_READ_WRITE_ACCESS"],
                app.config["ROLE_UPLOAD"],
            )
        )
    except Exception as e:
        if debugApi:
            print(f"{type(e).__name__}: {str(e)} translating roles")

    return roles_map


def check_roles(req):
    if malcolm_utils.str2bool(app.config["ROLE_BASED_ACCESS"]):
        caller_name = malcolm_utils.get_function_name(depth=1)
        result = translate_roles(req)[caller_name]
        if debugApi and (caller_name != "ping"):
            client_roles = [
                role for role in map(str.strip, req.headers.get('X-Forwarded-Roles', '').split(',')) if role
            ]
            print(f"Role(s) satisfied for \"{caller_name}\" with {client_roles}: {result}")
        return result
    else:
        return True


def _parse_query_time(value):
    """Parse a query time, interpreting timezone-free inputs as UTC."""
    if not value:
        return None
    if isinstance(value, (int, float)) or str(value).isdigit():
        return datetime.fromtimestamp(int(value), timezone.utc)
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        dt = dateparser.parse(value, settings={'TIMEZONE': 'UTC', 'RETURN_AS_TIMEZONE_AWARE': True})
        if dt is None:
            raise BadRequest(f"Unable to parse time value: {value}")
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def gettimes(args):
    """Parses 'from' and 'to' times out of the provided dictionary, returning
    two datetime objects

    Parameters
    ----------
    args : dict
        The dictionary which should contain 'from' and 'to' times. Missing
        times are returned as None.
        Time can be UNIX time integers represented as strings or strings
        of various formats, in which case a "best guess" conversion is done.
        If no time zone information is provided, UTC is assumed.

    Returns
    -------
    return start_time, end_time
        datetime objects representing the start and end time for a query
    """
    return _parse_query_time(args.get("from")), _parse_query_time(args.get("to"))


def getfilters(args):
    """Parses 'filter' dictionary from the request args dictionary, returning
    the filters themselves as a dict()

    e.g.,

    https://localhost/mapi/agg?from=25 years ago&to=now&filter={"network.direction":"outbound"}

    Parameters
    ----------
    args : dict
        The dictionary which should contain 'filter'.

    Returns
    -------
    return filters
        dict containing the filters, e.g., { "fieldname1": "value", "fieldname2": 1234, "fieldname3": ["abc", "123"] }
    """
    try:
        if filters := args.get("filter"):
            if isinstance(filters, str):
                filters = json.loads(filters)
            if isinstance(filters, dict):
                return filters
            else:
                return None
        else:
            return None
    except ValueError as ve:
        if debugApi:
            print(f"Error {type(ve).__name__}: {str(ve)} for {type(filters).__name__} filter: {filters})")
        return None


def urls_for_field(fieldname, start_time=None, end_time=None):
    """looks up a list of URLs relevant to a particular database field

    Parameters
    ----------
    fieldname : string
        the name of the field to be mapped to URLs
    start_time : datetime
        the start time for the query
    end_time : datetime
        the end time for the query

    Returns
    -------
    return translated
        a list of URLs relevant to the field
    """
    start_time_str = (
        f"'{start_time.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')}'"
        if start_time is not None
        else 'now-1d'
    )
    end_time_str = (
        f"'{end_time.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')}'" if end_time is not None else 'now'
    )
    translated = []

    if databaseMode != DatabaseMode.ElasticsearchRemote:
        for field in malcolm_utils.get_iterable(fieldname):
            for url_regex_pair in fields_to_urls:
                if (len(url_regex_pair) == 2) and re.search(url_regex_pair[0], field, flags=re.IGNORECASE):
                    for url in url_regex_pair[1]:
                        if url.startswith('DASH:'):
                            translated.append(
                                f"/dashboards/app/dashboards#/view/{url[5:]}?_g=(filters:!(),refreshInterval:(pause:!t,value:0),time:(from:{start_time_str},to:{end_time_str}))"
                            )
                        else:
                            translated.append(url)

    return list(set(translated))


def doctype_from_args(args):
    """returns the value of the doctype field in the args dictionary

    Parameters
    ----------
    args : dict
        The dictionary which should contain 'doctype' value. Missing
        key returns value of app.config["DOCTYPE_DEFAULT"]

    Returns
    -------
    return doctype
        network|host
    """
    return str(malcolm_utils.deep_get(args, ["doctype"], app.config["DOCTYPE_DEFAULT"])).lower()


def index_from_args(args):
    """returns the appropriate index for searching the document type
    in the args dictionary

    Parameters
    ----------
    args : dict
        The dictionary which should contain 'doctype' value. Missing
        key returns value of app.config["MALCOLM_NETWORK_INDEX_PATTERN"]

    Returns
    -------
    return index
        app.config["MALCOLM_OTHER_INDEX_PATTERN"],
        app.config["ARKIME_NETWORK_INDEX_PATTERN"],
        app.config["MALCOLM_NETWORK_INDEX_PATTERN"],
    """
    index = None
    if dtype := doctype_from_args(args):
        if doctype_is_host_logs(dtype):
            index = app.config["MALCOLM_OTHER_INDEX_PATTERN"]
        elif dtype.startswith('arkime') or dtype.startswith('session'):
            index = app.config["ARKIME_NETWORK_INDEX_PATTERN"]
        else:
            index = app.config["MALCOLM_NETWORK_INDEX_PATTERN"]
    return index


def timefield_from_args(args):
    """returns the appropriate time field for searching the document type
    in the args dictionary

    Parameters
    ----------
    args : dict
        The dictionary which should contain 'doctype' value. Missing
        key returns value of app.config["MALCOLM_NETWORK_INDEX_PATTERN"]

    Returns
    -------
    timefield index
        app.config["MALCOLM_OTHER_INDEX_TIME_FIELD"],
        app.config["ARKIME_NETWORK_INDEX_TIME_FIELD"],
        app.config["MALCOLM_NETWORK_INDEX_TIME_FIELD"],
    """
    timefield = None
    if dtype := doctype_from_args(args):
        if doctype_is_host_logs(dtype):
            timefield = app.config["MALCOLM_OTHER_INDEX_TIME_FIELD"]
        elif dtype.startswith('arkime') or dtype.startswith('session'):
            timefield = app.config["ARKIME_NETWORK_INDEX_TIME_FIELD"]
        else:
            timefield = app.config["MALCOLM_NETWORK_INDEX_TIME_FIELD"]
    return timefield


def filtertime(search, args, default_from="1 day ago", default_to="now"):
    """Applies a time filter (inclusive; extracted from request arguments) to an OpenSearch query and
    returns the range as a tuple of integers representing the milliseconds since EPOCH. If
    either end of the range is unspecified, the start and end times default to "1 day ago" and "now",
    respectively.

    Parameters
    ----------
    search : opensearchpy.Search
        The object representing the OpenSearch Search query
    args : dict
        The dictionary which should contain 'from' and 'to' times (see gettimes) and 'doctype'

    Returns
    -------
    start_time,
    end_time,
        integers representing the start and end times for the query, in milliseconds since the epoch
    search.filter(...)
        filtered search object
    """
    start_time, end_time = gettimes(args)
    start_time_ms = int(
        start_time.timestamp() * 1000 if start_time is not None else _parse_query_time(default_from).timestamp() * 1000
    )
    end_time_ms = int(
        end_time.timestamp() * 1000 if end_time is not None else _parse_query_time(default_to).timestamp() * 1000
    )
    return (
        start_time_ms,
        end_time_ms,
        (
            search.filter(
                "range",
                **{
                    timefield_from_args(args): {
                        "gte": start_time_ms,
                        "lte": end_time_ms,
                        "format": "epoch_millis",
                    }
                },
            )
            if search
            else None
        ),
    )


def filtervalues(search, args):
    """Applies field value filters (logically AND-ing them) to an OpenSearch query. Using a !
    effectively negates/excludes the filter. Using a 'null' value implies "does not exist."

    Parameters
    ----------
    search : opensearchpy.Search
        The object representing the OpenSearch Search query
    args : dict
        The dictionary which should contain 'filter' (see getfilters)

    Returns
    -------
    filters
        dict containing the filters, e.g., { "fieldname1": "value", "fieldname2": 1234, "fieldname3": ["abc", "123"] }
    search.filter(...)
        filtered search object
    """
    if (s := search) and (filters := getfilters(args)) and isinstance(filters, dict):
        # loop over filters, AND'ing all of them
        for fieldname, filtervalue in filters.items():
            if fieldname.startswith('!'):
                # AND NOT filter
                if filtervalue is not None:
                    # field != value
                    s = s.exclude(
                        "terms",
                        **{fieldname[1:]: malcolm_utils.get_iterable(filtervalue)},
                    )
                else:
                    # field exists ("is not null")
                    s = s.filter("exists", field=fieldname[1:])
            else:
                # AND filter
                if filtervalue is not None:
                    # field == value
                    s = s.filter(
                        "terms",
                        **{fieldname: malcolm_utils.get_iterable(filtervalue)},
                    )
                else:
                    # field does not exist ("is null")
                    s = s.filter('bool', must_not=DatabaseImport.helpers.query.Q('exists', field=fieldname))

    if debugApi:
        print(f'filtervalues: {json.dumps(s.to_dict(), default=str)}')
    return (filters, s)


def nonnegative_integer_argument(args, name, default=None):
    """Parse an integer without silently truncating floats or accepting booleans."""
    value = args.get(name, default)
    if type(value) is int and value >= 0:
        return value
    if isinstance(value, str) and re.fullmatch(r'[0-9]+', value.strip()):
        try:
            return int(value.strip())
        except ValueError:
            pass
    raise BadRequest(f"'{name}' must be a nonnegative integer")


def document_sort(args):
    """Normalize a comma-separated string or JSON array of field sort expressions."""
    if 'sort' not in args:
        return []
    expressions = args['sort']
    if isinstance(expressions, str):
        expressions = expressions.split(',')
    if not isinstance(expressions, list) or not expressions:
        raise BadRequest("'sort' must be a nonempty string or array of strings")

    sorts = []
    for expression in expressions:
        if not isinstance(expression, str) or not (expression := expression.strip()):
            raise BadRequest("Each sort expression must be a nonempty string")
        direction = 'asc'
        field = expression
        if ':' in expression:
            field, direction = expression.rsplit(':', 1)
            field, direction = field.strip(), direction.strip().lower()
        elif expression.startswith('-'):
            field, direction = expression[1:], 'desc'
        if (
            not field
            or field.startswith(('-', '+'))
            or any(char.isspace() or char in ',:' for char in field)
            or direction not in ('asc', 'desc')
        ):
            raise BadRequest("Sort expressions must use 'field', '-field', or 'field:asc|desc'")
        sorts.append({field: {'order': direction}})
    return sorts


def document_track_total_hits(args):
    """Accept a boolean or nonnegative counting threshold, preserving backend defaults."""
    if 'track_total_hits' not in args:
        return None
    value = args['track_total_hits']
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in ('true', 'false'):
        return value.strip().lower() == 'true'
    return nonnegative_integer_argument(args, 'track_total_hits')


def search_response_metadata(response):
    """Preserve search status; absent metadata remains unknown (JSON null)."""
    return {'shards': response.get('_shards'), 'timed_out': response.get('timed_out')}


def debug_search_response(endpoint, response, **details):
    """Log a compact search summary and any shard failures when API debugging is enabled."""
    if debugApi:
        shards = response.get('_shards') or {}
        details.update(
            timed_out=response.get('timed_out'),
            shards_total=shards.get('total'),
            shards_successful=shards.get('successful'),
            shards_skipped=shards.get('skipped'),
            shards_failed=shards.get('failed'),
            took_ms=response.get('took'),
        )
        print(f"{endpoint}: {json.dumps(details, default=str)}")
        if failures := shards.get('failures'):
            print(f"{endpoint} shard failures: {json.dumps(failures, default=str)}")


def bucket_missing_value(fieldname, idx):
    """Return the bucket 'missing' (empty bucket) label to use for fieldname in index idx.

    Looks up the field's mapping type to pick a type-appropriate placeholder. The
    mapping is only a cosmetic hint, so any failure to retrieve it falls back to the
    default placeholder instead of failing the whole aggregation. The backend answers
    404 when the index pattern matches nothing at all, which happens routinely before
    the first documents have been indexed.
    """
    try:
        mapping = databaseClient.indices.get_field_mapping(
            fields=fieldname,
            index=idx,
        )
    except DatabaseNotFoundError:
        # index/pattern doesn't exist yet (e.g., Malcolm is still initializing)
        if debugApi:
            print(f"agg: no mapping for '{fieldname}', index '{idx}' does not exist yet")
        return missing_field_map[None]
    except Exception as e:
        if debugApi:
            print(f"agg: {type(e).__name__}: {str(e)} getting mapping for '{fieldname}' in '{idx}'")
        return missing_field_map[None]

    if (not mapping) or (not isinstance(mapping, dict)):
        return missing_field_map[None]

    return missing_field_map[
        next(
            iter(
                malcolm_utils.dictsearch(
                    mapping[next(iter(OrderedDict(sorted(mapping.items(), reverse=True))))], 'type'
                )
            ),
            None,
        )
    ]


def aggfields(fieldnames, args, urls=None):
    """Returns a bucket aggregation for a particular field over a given time range

    Parameters
    ----------
    fieldname : string or Array of string
        The name of the field(s) on which to perform the aggregation
    args : dict
        Parsed request arguments (see gettimes/filtertime and getfilters/filtervalues).
        Uses 'from', 'to', 'limit', 'filter', and 'doctype'.

    Returns
    -------
    values
        list of dicts containing key and doc_count for each bucket
    range
        start_time (seconds since EPOCH) and end_time (seconds since EPOCH) of query
    filter
        dict containing the filters, e.g., { "fieldname1": "value", "fieldname2": 1234, "fieldname3": ["abc", "123"] }
    fields
        the name of the field(s) on which the aggregation was performed
    """
    top_bucket_name = next(iter(malcolm_utils.get_iterable(fieldnames)))
    if top_bucket_name in ('range', 'filter', 'fields', 'urls', 'shards', 'timed_out'):
        raise BadRequest(f"Aggregation field '{top_bucket_name}' conflicts with a reserved response key")

    idx = index_from_args(args)
    s = SearchClass(
        using=databaseClient,
        index=idx,
    ).extra(size=0)
    start_time_ms, end_time_ms, s = filtertime(s, args)
    filters, s = filtervalues(s, args)
    bucket_limit = nonnegative_integer_argument(args, 'limit', app.config['RESULT_SET_LIMIT'])
    if bucket_limit == 0:
        raise BadRequest("Aggregation 'limit' must be greater than zero")
    last_bucket = s.aggs

    for fname in malcolm_utils.get_iterable(fieldnames):
        # chain on the aggregation for the next field, labelling documents where the
        #   field is absent with a type-appropriate "missing" value
        last_bucket = last_bucket.bucket(
            fname,
            "terms",
            field=fname,
            size=bucket_limit,
            missing=bucket_missing_value(fname, idx),
        )

    try:
        response = s.execute().to_dict()
    except DatabaseNotFoundError:
        # index/pattern doesn't exist and the backend rejected the search outright
        if debugApi:
            print(f"agg: index '{idx}' does not exist yet, returning empty aggregation")
        response = {}

    # When the index pattern matches no indices the backend answers 200 with zero
    #   shards and omits 'aggregations' entirely, so normalize the bucket container
    #   here. Callers can then always iterate result[field]['buckets'].
    top_bucket = response.get('aggregations', {}).get(top_bucket_name) or {}
    top_bucket.setdefault('buckets', [])

    result_dict = {
        top_bucket_name: top_bucket,
        'range': (start_time_ms // 1000, end_time_ms // 1000),
        'filter': filters,
        'fields': malcolm_utils.get_iterable(fieldnames),
        **search_response_metadata(response),
    }
    if (urls is not None) and (len(urls) > 0):
        result_dict['urls'] = urls

    if debugApi:
        buckets = result_dict[top_bucket_name].get('buckets')
        debug_search_response(
            'agg',
            response,
            fields=result_dict['fields'],
            buckets=len(buckets) if buckets is not None else None,
        )

    return jsonify(result_dict)


@app.route(
    f"{('/' + app.config['MALCOLM_API_PREFIX']) if app.config['MALCOLM_API_PREFIX'] else ''}/agg",
    defaults={'fieldname': 'event.provider'},
    methods=['GET', 'POST'],
)
@app.route(
    f"{('/' + app.config['MALCOLM_API_PREFIX']) if app.config['MALCOLM_API_PREFIX'] else ''}/agg/<fieldname>",
    methods=['GET', 'POST'],
)
def aggregate(fieldname):
    """Returns the aggregated values and counts for a given field name, see aggfields

    Parameters
    ----------
    fieldname : string
        the name of the field(s) to be bucketed (comma-separated if multiple fields)
    request : Request
        see aggfields

    Returns
    -------
    values
        list of dicts containing key and doc_count for each bucket
    range
        start_time (seconds since EPOCH) and end_time (seconds since EPOCH) of query
    """
    if not check_roles(request):
        raise PermissionError("Not authorized to perform this action")

    args = get_request_arguments(request)
    start_time, end_time = gettimes(args)
    fields = fieldname.split(",")
    return aggfields(
        fields,
        args,
        urls=urls_for_field(fields, start_time=start_time, end_time=end_time),
    )


@app.route(
    f"{('/' + app.config['MALCOLM_API_PREFIX']) if app.config['MALCOLM_API_PREFIX'] else ''}/document",
    methods=['GET', 'POST'],
)
def document():
    """Returns the matching document(s) from the specified index

    Parameters
    ----------
    request : Request
        Uses 'from', 'to', 'limit', 'filter', 'doctype', 'sort', 'offset', and
        'track_total_hits' from request arguments

    Returns
    -------
    filter
        dict containing the filters, e.g., {"_id":"210301-Cgnjsc2Tkdl38g25D6-cotp-5485"}
    results
        array of the documents retrieved (up to 'limit')
    total
        backend hit count and relation, or None if counting is disabled
    shards, timed_out
        backend search status, or None when unavailable
    """
    if not check_roles(request):
        raise PermissionError("Not authorized to perform this action")

    args = get_request_arguments(request)
    limit = nonnegative_integer_argument(args, 'limit', app.config['RESULT_SET_LIMIT'])
    offset = nonnegative_integer_argument(args, 'offset', 0)
    sorts = document_sort(args)
    track_total_hits = document_track_total_hits(args)
    s = SearchClass(
        using=databaseClient,
        index=index_from_args(args),
    ).extra(**{'size': limit, 'from': offset})
    if sorts:
        s = s.sort(*sorts)
    if track_total_hits is not None:
        s = s.extra(track_total_hits=track_total_hits)
    start_time_ms, end_time_ms, s = filtertime(s, args, default_from="0", default_to="now")
    filters, s = filtervalues(s, args)
    response = s.execute().to_dict()
    if debugApi:
        hits = response.get('hits', {})
        total = hits.get('total')
        debug_search_response(
            'document',
            response,
            returned=len(hits.get('hits', [])),
            offset=offset,
            total=total.get('value') if isinstance(total, dict) else total,
            relation=total.get('relation') if isinstance(total, dict) else None,
        )
    return jsonify(
        results=response.get('hits', {}).get('hits', []),
        total=response.get('hits', {}).get('total'),
        range=(start_time_ms // 1000, end_time_ms // 1000),
        filter=filters,
        **search_response_metadata(response),
    )


@app.route(
    f"{('/' + app.config['MALCOLM_API_PREFIX']) if app.config['MALCOLM_API_PREFIX'] else ''}/index", methods=['GET']
)
@app.route(
    f"{('/' + app.config['MALCOLM_API_PREFIX']) if app.config['MALCOLM_API_PREFIX'] else ''}/indexes", methods=['GET']
)
@app.route(
    f"{('/' + app.config['MALCOLM_API_PREFIX']) if app.config['MALCOLM_API_PREFIX'] else ''}/indices", methods=['GET']
)
def indices():
    """Provide a list of indices in the OpenSearch data store

    Parameters
    ----------

    Returns
    -------
    indices
        A dict where "indices" contains the array from output of _cat/indices?format=json from the OpenSearch API,
        and malcolm_network_index_pattern, malcolm_other_index_pattern, and arkime_network_index_pattern contain
        their respective index pattern names
    """
    if not check_roles(request):
        raise PermissionError("Not authorized to perform this action")

    result = {}
    result["indices"] = requests.get(
        f'{opensearchUrl}/_cat/indices?format=json',
        auth=opensearchReqHttpAuth,
        verify=opensearchSslVerify,
        timeout=httpTimeout,
    ).json()
    result["malcolm_network_index_pattern"] = app.config["MALCOLM_NETWORK_INDEX_PATTERN"]
    result["malcolm_other_index_pattern"] = app.config["MALCOLM_OTHER_INDEX_PATTERN"]
    result["arkime_network_index_pattern"] = app.config["ARKIME_NETWORK_INDEX_PATTERN"]

    return jsonify(result)


@app.route(
    f"{('/' + app.config['MALCOLM_API_PREFIX']) if app.config['MALCOLM_API_PREFIX'] else ''}/fields",
    methods=['GET', 'POST'],
)
def fields():
    """Provide a list of fields Malcolm "knows about" merged from Arkime's field table, Malcolm's
    OpenSearch template for the sessions indices, and Kibana's field list

    Parameters
    ----------
    request : Request
        template - template name (default is app.config["MALCOLM_TEMPLATE"])
        doctype - network|host
    Returns
    -------
    fields
        A dict of dicts where key is the field name and value may contain 'description' and 'type'
    """
    if not check_roles(request):
        raise PermissionError("Not authorized to perform this action")

    args = get_request_arguments(request)

    template_name = malcolm_utils.deep_get(args, ["template"], app.config["MALCOLM_TEMPLATE"])
    if not re.fullmatch(r'[A-Za-z0-9_*-]+', template_name):
        return jsonify(error="Invalid template name"), 400

    doctype = doctype_from_args(args)
    include_arkime = (template_name == app.config["MALCOLM_TEMPLATE"]) and (doctype == "network")

    fields = defaultdict(dict)

    if include_arkime:
        merge_fields(fields, get_arkime_fields(args))

    merge_fields(fields, get_opensearch_template_fields(template_name))
    merge_fields(fields, get_dashboards_fields(args))

    clean_fields(fields)

    return jsonify(fields=fields, total=len(fields))


def merge_fields(base_fields, new_fields):
    for name, data in new_fields.items():
        if name not in base_fields:
            base_fields[name] = data
        else:
            base_fields[name].update(data)


def get_arkime_fields(args):
    result = {}
    try:
        s = SearchClass(using=databaseClient, index=app.config["ARKIME_FIELDS_INDEX"]).extra(size=10000)
        for hit in [x['_source'] for x in s.execute().to_dict().get('hits', {}).get('hits', [])]:
            fieldname = malcolm_utils.deep_get(hit, ['dbField2'])
            if not fieldname:
                continue
            if debugApi:
                hit['source'] = 'arkime'
            info = {
                'description': malcolm_utils.deep_get(hit, ['help']),
                'type': field_type_map[malcolm_utils.deep_get(hit, ['type'])],
            }
            if debugApi:
                info['original'] = [hit]
            result[fieldname] = info
    except Exception as e:
        if debugApi:
            print(f"{type(e).__name__}: {e} getting Arkime fields")
    return result


def get_opensearch_template_fields(template_name):
    result = {}
    try:
        response = requests.get(
            f"{opensearchUrl}/_index_template/{template_name}",
            auth=opensearchReqHttpAuth,
            verify=opensearchSslVerify,
            timeout=httpTimeout,
        ).json()

        for template in malcolm_utils.deep_get(response, ["index_templates"], []):
            # top-level fields
            result.update(
                extract_field_info(
                    malcolm_utils.deep_get(template, ["index_template", "template", "mappings", "properties"], {}),
                    source=f"opensearch.{template_name}",
                )
            )
            # composed components
            for comp_name in malcolm_utils.get_iterable(
                malcolm_utils.deep_get(template, ["index_template", "composed_of"])
            ):
                comp_resp = requests.get(
                    f"{opensearchUrl}/_component_template/{comp_name}",
                    auth=opensearchReqHttpAuth,
                    verify=opensearchSslVerify,
                    timeout=httpTimeout,
                ).json()
                for component in malcolm_utils.get_iterable(malcolm_utils.deep_get(comp_resp, ["component_templates"])):
                    result.update(
                        extract_field_info(
                            malcolm_utils.deep_get(
                                component, ["component_template", "template", "mappings", "properties"], {}
                            ),
                            source=f"opensearch.{template_name}.{comp_name}",
                        )
                    )
    except Exception as e:
        if debugApi:
            print(f"{type(e).__name__}: {e} getting OpenSearch index template fields")
    return result


def get_dashboards_fields(args):
    result = {}
    try:
        resp = requests.get(
            f"{dashboardsUrl}/api/index_patterns/_fields_for_wildcard",
            params={
                'pattern': index_from_args(args),
                'meta_fields': ["_source", "_id", "_type", "_index", "_score"],
            },
            auth=opensearchReqHttpAuth,
            verify=opensearchSslVerify,
            timeout=httpTimeout,
        ).json()

        for field in resp.get('fields', []):
            fieldname = malcolm_utils.deep_get(field, ['name'])
            if not fieldname:
                continue
            if debugApi:
                field['source'] = 'dashboards'
            types = malcolm_utils.deep_get(field, ['esTypes'], [])
            info = {
                'type': field_type_map[
                    types[0] if types else malcolm_utils.deep_get(result.get(fieldname, {}), ['type'])
                ]
            }
            if debugApi:
                info['original'] = result.get(fieldname, {}).get('original', []) + [field]
            result[fieldname] = info
    except Exception as e:
        if debugApi:
            print(f"{type(e).__name__}: {e} getting OpenSearch Dashboards fields")
    return result


def extract_field_info(properties, source=None):
    """Convert a mapping properties dict into the internal field format."""
    fields = {}
    for name, info in properties.items():
        # Include object descendants using their fully qualified field names.
        if 'properties' in info:
            fields.update(
                (f'{name}.{child}', entry) for child, entry in extract_field_info(info['properties'], source).items()
            )
            if 'type' not in info:
                continue
        entry = {}
        if debugApi:
            info['source'] = source
        if 'type' in info:
            entry['type'] = field_type_map[malcolm_utils.deep_get(info, ['type'])]
        if debugApi:
            entry['original'] = entry.get('original', []) + [info]

        fields[name] = entry
    return fields


def clean_fields(fields):
    for name in ("@version", "_source", "_id", "_type", "_index", "_score", "type"):
        fields.pop(name, None)


@app.route(f"{('/' + app.config['MALCOLM_API_PREFIX']) if app.config['MALCOLM_API_PREFIX'] else ''}/", methods=['GET'])
@app.route(
    f"{('/' + app.config['MALCOLM_API_PREFIX']) if app.config['MALCOLM_API_PREFIX'] else ''}/version", methods=['GET']
)
def version():
    """Provides version information about Malcolm and the underlying OpenSearch instance

    Parameters
    ----------

    Returns
    -------
    version
        a string containing the Malcolm version (e.g., "5.2.0")
    machine
        the platform machine (e.g., x86_64)
    boot_time
        the UTC system boot time in ISO format
    built
        a string containing the Malcolm build timestamp (e.g., "2021-12-22T14:13:26Z")
    sha
        a string containing the last commit sha from the Malcolm source repository (e.g., "11540a7")
    opensearch
        a JSON structure containing basic OpenSearch version information
    opensearch_health
        a JSON structure containing OpenSearch cluster health
    """
    if not check_roles(request):
        raise PermissionError("Not authorized to perform this action")

    opensearchStats = requests.get(
        opensearchUrl,
        auth=opensearchReqHttpAuth,
        verify=opensearchSslVerify,
        timeout=httpTimeout,
    ).json()
    if isinstance(opensearchStats, dict):
        opensearchStats['health'] = dict(databaseClient.cluster.health())

    return jsonify(
        version=app.config["MALCOLM_VERSION"],
        built=app.config["BUILD_DATE"],
        sha=app.config["VCS_REVISION"],
        mode=malcolm_utils.DatabaseModeEnumToStr(databaseMode),
        machine=platform.machine(),
        boot_time=datetime.fromtimestamp(psutil.boot_time(), tz=timezone.utc).isoformat().replace('+00:00', 'Z'),
        opensearch=opensearchStats,
    )


@app.route(
    f"{('/' + app.config['MALCOLM_API_PREFIX']) if app.config['MALCOLM_API_PREFIX'] else ''}/ready", methods=['GET']
)
def ready():
    """Return ready status (true or false) for various Malcolm components

    Parameters
    ----------

    Returns
    -------
    arkime
        true or false, the ready status of Arkime
    dashboards
        true or false, the ready status of Dashboards (or Kibana)
    dashboards_maps
        true or false, the ready status of the dashboards-helper offline map server
    extracted_files
        true or false, the ready status of the extracted files server
    filebeat_tcp
        true or false, the ready status of Filebeat's JSON-OVER-TCP
    filescan
        true or false, the health status of the filescan process
    freq
        true or false, the ready status of freq
    logstash_lumberjack
        true or false, the ready status of Logstash's lumberjack protocol listener
    logstash_pipelines
        true or false, the ready status of Logstash's pipelines
    netbox
        true or false, the ready status of NetBox
    opensearch
        true or false, the ready status of OpenSearch (or Elasticsearch)
    pcap_monitor
        true or false, the ready status of the PCAP monitoring process
    redis
        true or false, the ready status of the redis process
    redis_cache
        true or false, the ready status of the redis cache process
    strelka:
        true or false, the ready status of the strelka-frontend container
    """
    if not check_roles(request):
        raise PermissionError("Not authorized to perform this action")

    def redis_accessible(host, port, password=None, timeout=2):
        try:
            r = redis.Redis(
                host=host,
                port=port,
                password=password,
                socket_connect_timeout=timeout,
                socket_timeout=timeout,
            )
            return r.ping()
        except Exception:
            return False

    def filescan_healthy(host, port, timeout=2):
        """
        Returns True if:
          - top-level state == "running"
          - all programs[*][*].healthy is True
          - all programs[*][*].state == "running"
        Otherwise returns False.
        """
        url = f"http://{host}:{port}/health"
        try:
            resp = requests.get(url, timeout=timeout)
            resp.raise_for_status()
            data = resp.json()
        except Exception:
            return False

        if data.get("state") != "running":
            return False

        programs = data.get("programs", {})
        if not isinstance(programs, dict):
            return False

        try:
            for group in programs.values():
                for p in group:
                    if p.get("healthy") is not True:
                        return False
                    if p.get("state") != "running":
                        return False
        except Exception:
            return False

        return True

    def safe_check(name, func, default=False):
        """Run a check safely, returning `default` if it fails."""
        try:
            return func()
        except Exception as e:
            if debugApi:
                print(f"{type(e).__name__}: {e} getting {name} status")
            return default

    # Each component's check becomes a small lambda. Every check is bounded by readyTimeout so a
    #   stalled dependency can't hold the request open.
    checks = {
        "arkime": (
            lambda: requests.get(arkimeStatusUrl, verify=False, timeout=readyTimeout).raise_for_status() or True,
            False,
        ),
        "dashboards": (
            lambda: requests.get(
                f"{dashboardsUrl}/api/status",
                auth=opensearchReqHttpAuth,
                verify=opensearchSslVerify,
                timeout=readyTimeout,
            ).json(),
            {},
        ),
        "dashboards_maps": (
            lambda: malcolm_utils.check_socket(dashboardsHelperHost, dashboardsMapsPort, timeout=readyTimeout),
            False,
        ),
        "extracted_files": (
            lambda: malcolm_utils.check_socket(filescanHost, filescanHttpServerPort, timeout=readyTimeout),
            False,
        ),
        "filebeat_tcp": (
            lambda: malcolm_utils.check_socket(filebeatHost, filebeatTcpJsonPort, timeout=readyTimeout),
            False,
        ),
        "filescan": (lambda: filescan_healthy(filescanHost, filescanHealthPort, timeout=readyTimeout), False),
        "freq": (lambda: requests.get(freqUrl, timeout=readyTimeout).raise_for_status() or True, False),
        "logstash_health": (
            lambda: requests.get(f"{logstashUrl}/_health_report", timeout=readyTimeout).json(),
            {},
        ),
        "logstash_lumberjack": (
            lambda: malcolm_utils.check_socket(logstashHost, logstashLJPort, timeout=readyTimeout),
            False,
        ),
        "netbox": (
            lambda: requests.get(
                f"{netboxUrl}/api/?format=json",
                headers={"Authorization": f"Token {netboxToken}"} if netboxToken else None,
                verify=netboxSslVerify,
                timeout=readyTimeout,
                allow_redirects=False,
            ).json(),
            {},
        ),
        "opensearch": (lambda: dict(databaseClient.cluster.health()), {}),
        "pcap_monitor": (
            lambda: malcolm_utils.check_socket(pcapMonitorHost, pcapTopicPort, timeout=readyTimeout),
            False,
        ),
        "redis": (lambda: redis_accessible(redisHost, redisPort, redisPassword, timeout=readyTimeout), False),
        "redis_cache": (
            lambda: redis_accessible(redisCacheHost, redisCachePort, redisPassword, timeout=readyTimeout),
            False,
        ),
        "strelka": (
            lambda: malcolm_utils.check_socket(strelkaHost, strelkaPort, timeout=readyTimeout),
            False,
        ),
    }

    # run the checks concurrently so the total time is bounded by the slowest single check
    #   rather than the sum of all of them
    with ThreadPoolExecutor(max_workers=len(checks)) as executor:
        futures = {name: executor.submit(safe_check, name, func, default) for name, (func, default) in checks.items()}
        results = {name: future.result() for name, future in futures.items()}

    return jsonify(
        arkime=results["arkime"],
        dashboards=(
            malcolm_utils.deep_get(
                results["dashboards"],
                [
                    "status",
                    "overall",
                    "level" if databaseMode == DatabaseMode.ElasticsearchRemote else "state",
                ],
                "red",
            )
            != "red"
        ),
        dashboards_maps=results["dashboards_maps"],
        extracted_files=results["extracted_files"],
        filebeat_tcp=results["filebeat_tcp"],
        freq=results["freq"],
        filescan=results["filescan"],
        logstash_lumberjack=results["logstash_lumberjack"],
        logstash_pipelines=(
            malcolm_utils.deep_get(results["logstash_health"], ["status"], "red") != "red"
            and malcolm_utils.deep_get(results["logstash_health"], ["indicators", "pipelines", "status"], "red")
            != "red"
        ),
        netbox=isinstance(results["netbox"], dict) and bool(results["netbox"].get("core")),
        opensearch=malcolm_utils.deep_get(results["opensearch"], ["status"], "red") != "red",
        pcap_monitor=results["pcap_monitor"],
        redis=results["redis"],
        redis_cache=results["redis_cache"],
        strelka=results["strelka"],
    )


@app.route(
    f"{('/' + app.config['MALCOLM_API_PREFIX']) if app.config['MALCOLM_API_PREFIX'] else ''}/dashboard-export/<dashid>",
    methods=['GET', 'POST'],
)
def dashboard_export(dashid):
    """Uses the opensearch dashboards API to export a dashboard. Also handles the _REPLACER strings
    as described in "Adding new visualizations and dashboards" at
    https://idaholab.github.io/Malcolm/docs/contributing-dashboards.html#DashboardsNewViz

    Parameters
    ----------
    dashid : string
        the ID of the dashboard to export
    request : Request
        Uses 'replace' from requests arguments, true (default) or false; indicates whether or not to do
        MALCOLM_NETWORK_INDEX_PATTERN_REPLACER, MALCOLM_NETWORK_INDEX_TIME_FIELD_REPLACER,
        MALCOLM_OTHER_INDEX_PATTERN_REPLACER, MALCOLM_OTHER_INDEX_TIME_FIELD_REPLACER,
        MALCOLM_NAVIGATION_MARKDOWN_REPLACER

    Returns
    -------
    content
        The JSON of the exported dashboard
    """
    if not check_roles(request):
        raise PermissionError("Not authorized to perform this action")

    args = get_request_arguments(request)
    try:
        if databaseMode != DatabaseMode.ElasticsearchRemote:
            # TODO: this is deprecated, but still works in OpenSearch. Need to replace with "api/saved_objects/_export",
            #   but that exports NDJSON instead of JSON so we'd need to do a little more than just change the API.
            # call the API to get the dashboard JSON
            response = requests.get(
                f"{dashboardsUrl}/api/{'kibana' if (databaseMode == DatabaseMode.ElasticsearchRemote) else 'opensearch-dashboards'}/dashboards/export",
                params={
                    'dashboard': dashid,
                },
                auth=opensearchReqHttpAuth,
                verify=opensearchSslVerify,
                timeout=httpTimeout,
            )
            response.raise_for_status()

            if doReplacers := malcolm_utils.str2bool(args.get('replace', 'true')):
                # replace references to index pattern names with the _REPLACER strings, which will allow other Malcolm
                #   instances that use different index pattern names to import them and substitute their own names
                replacements = {
                    app.config['MALCOLM_NETWORK_INDEX_PATTERN']: 'MALCOLM_NETWORK_INDEX_PATTERN_REPLACER',
                    app.config['MALCOLM_NETWORK_INDEX_TIME_FIELD']: 'MALCOLM_NETWORK_INDEX_TIME_FIELD_REPLACER',
                    app.config['MALCOLM_OTHER_INDEX_PATTERN']: 'MALCOLM_OTHER_INDEX_PATTERN_REPLACER',
                    app.config['MALCOLM_OTHER_INDEX_TIME_FIELD']: 'MALCOLM_OTHER_INDEX_TIME_FIELD_REPLACER',
                }
                pattern = re.compile('|'.join(re.escape(key) for key in replacements))
                responseText = pattern.sub(lambda match: replacements[match.group(0)], response.text)
                # handle the navigation panel's markdown content, so we don't duplicate it in all of our dashboards
                responseText = re.sub(
                    r'("visState":\s*"{\\?"title\\?":\\?"Navigation\\?",\\?"type\\?":\\?"markdown\\?",\\?"params\\?":{\\?"markdown\\?":\\?")(.+?)(\\?"\,\\?"type\\?":\\?"markdown\\?")',
                    r'\1MALCOLM_NAVIGATION_MARKDOWN_REPLACER\3',
                    responseText,
                    flags=re.DOTALL,
                )

            else:
                # ... or just return it as-is
                responseText = response.text

            # remove index pattern definition from exported dashboard as they get created programmatically
            #   on Malcolm startup and we don't want them to come in with imported dashboards
            if responseParsed := malcolm_utils.LoadStrIfJson(responseText):
                if 'objects' in responseParsed and isinstance(responseParsed['objects'], list):
                    responseParsed['objects'] = [
                        o
                        for o in responseParsed['objects']
                        if not (
                            (o.get("type") == "index-pattern")
                            and (
                                o.get("id")
                                in [
                                    (
                                        "MALCOLM_NETWORK_INDEX_PATTERN_REPLACER"
                                        if doReplacers
                                        else app.config['MALCOLM_NETWORK_INDEX_PATTERN']
                                    ),
                                    (
                                        "MALCOLM_OTHER_INDEX_PATTERN_REPLACER"
                                        if doReplacers
                                        else app.config['MALCOLM_OTHER_INDEX_PATTERN']
                                    ),
                                    app.config['ARKIME_STATS_INDEX_PATTERN'],
                                ]
                            )
                        )
                    ]
                return jsonify(responseParsed)

            else:
                # what we got back from the API wasn't valid JSON, so sad
                return jsonify(error=f'Could not process export response for {dashid}')
        else:
            return jsonify(
                error=f'dashboard-export not implemented for {malcolm_utils.DatabaseModeEnumToStr(databaseMode)}'
            )

    except Exception as e:
        # Log the full exception detail server-side only; the caller just gets a generic
        # message so internal hostnames, URLs, and library/version info aren't leaked.
        if debugApi:
            print(f"{type(e).__name__}: {str(e)} exporting OpenSearch Dashboard {dashid}")
            print(traceback.format_exc())
        return jsonify(error=f'Could not export OpenSearch Dashboard {dashid}')


@app.route(
    f"{('/' + app.config['MALCOLM_API_PREFIX']) if app.config['MALCOLM_API_PREFIX'] else ''}/ingest-stats",
    methods=['GET'],
)
def ingest_stats():
    """Provide an aggregation of each log source (host.name) with it's latest event.ingested
    time. This can be used to know the most recent time a document was written from each
    network sensor.

    Parameters
    ----------
    request : Request
        Uses 'doctype' from request arguments
    Returns
    -------
    fields
        A dict where "sources" contains a sub-dict where key is host.name and value is max(event.ingested)
        for that host, and "latest_ingest_age_seconds" is the age (in seconds) of the most recently
        ingested log
    """
    if not check_roles(request):
        raise PermissionError("Not authorized to perform this action")

    result = {}
    result['latest_ingest_age_seconds'] = 0
    try:
        # do the aggregation bucket query for the max event.ingested value for each data source
        request_args = get_request_arguments(request)
        s = (
            SearchClass(
                using=databaseClient,
                index=index_from_args(request_args),
            ).extra(size=0)
            # Exclusions:
            #   NGINX access and error logs: we want to exclude nginx error and
            #       access logs; otherwise, the very act of accessing Malcolm will
            #       update the latest ingest time returned from this function.
            #   event() webhook: we want to exclude alerts written by the event()
            #       webhook API (see below) and limit our results to actual
            #       network logs ingested via PCAP, etc.
            .query(
                QueryClass(
                    'bool',
                    must_not=[
                        QueryClass(
                            'term',
                            **{
                                'event.module': (
                                    'nginx' if doctype_is_host_logs(doctype_from_args(request_args)) else 'alerting'
                                )
                            },
                        )
                    ],
                )
            )
        )

        hostAgg = AggregationClass('terms', field='host.name')
        maxIngestAgg = AggregationClass('max', field='event.ingested')
        s.aggs.bucket('host_names', hostAgg).metric('max_event_ingested', maxIngestAgg)
        response = s.execute()

        # put the result array together while tracking the most recent ingest time
        nowTime = datetime.now().astimezone(timezone.utc)
        maxTime = None
        result['sources'] = {}
        for bucket in response.aggregations.host_names.buckets:
            sourceTime = datetime.fromtimestamp(bucket.max_event_ingested.value / 1000, timezone.utc)
            result['sources'][bucket.key] = sourceTime.replace(microsecond=0).isoformat()
            if (maxTime is None) or (sourceTime > maxTime):
                maxTime = sourceTime

        # calculate the age of the most recent ingest time
        if maxTime:
            diffTime = nowTime - maxTime
            result['latest_ingest_age_seconds'] = max(round(diffTime.total_seconds()), 0)

    except Exception as e:
        if debugApi:
            print(f"{type(e).__name__}: \"{str(e)}\" getting ingest stats")

    return jsonify(result)


@app.route(
    f"{('/' + app.config['MALCOLM_API_PREFIX']) if app.config['MALCOLM_API_PREFIX'] else ''}/netbox-sites",
    methods=['GET'],
)
def netbox_sites():
    """Query the NetBox API and return its sites

    Parameters
    ----------

    Returns
    -------
    sites
        A dict where the key is the netbox site ID and the value is a dict containing 'name', 'display', and 'slug'.
        Example:
            {
                231: {"name": "Site1", "display": "Site One", "slug": "site1"},
                232: {"name": "Site2", "display": "Site Two", "slug": "site2"},
                ...
            }

    """
    if not check_roles(request):
        raise PermissionError("Not authorized to perform this action")

    result = {}
    try:
        headers = {"Authorization": f"Token {netboxToken}"} if netboxToken else None
        url = f'{netboxUrl}/api/dcim/sites/?format=json'
        # Pagination is bounded three ways: redirects are not followed (NetBox's API doesn't
        #   redirect pagination, and every URL the token is sent to has to pass
        #   same_origin_as_netbox), a "next" URL already requested ends the loop, and so does
        #   reaching NETBOX_SITES_MAX_PAGES.
        requested = set()
        while url:
            if (url in requested) or (len(requested) >= NETBOX_SITES_MAX_PAGES):
                if debugApi:
                    print(f"Stopping NetBox sites pagination after {len(requested)} pages at {url}")
                break
            requested.add(url)
            try:
                response = requests.get(
                    url, headers=headers, verify=netboxSslVerify, timeout=httpTimeout, allow_redirects=False
                )
                response.raise_for_status()
            except Exception as e:
                if debugApi:
                    print(f"{type(e).__name__}: \"{str(e)}\" getting NetBox sites")
                break
            if response.is_redirect:
                if debugApi:
                    print(f"Not following NetBox redirect from {url} to {response.headers.get('Location')}")
                break
            if response and (data := response.json()):
                result.update(
                    {
                        site["id"]: {"name": site.get("name"), "display": site.get("display"), "slug": site.get("slug")}
                        for site in data.get("results", [])
                    }
                )
                # The "next" pagination URL comes from the NetBox response body, and we re-send the
                #   API token with it. Only follow it if it points back at the configured NetBox
                #   origin, so a hostile or spoofed response can't redirect the token elsewhere.
                #   Resolved against the current URL first so a relative "next" still works.
                nextUrl = urljoin(url, data["next"]) if data.get("next") else None
                if nextUrl and not same_origin_as_netbox(nextUrl):
                    if debugApi:
                        print(f"Refusing to follow NetBox pagination URL outside {netboxUrl}: {nextUrl}")
                    break
                url = nextUrl
            else:
                break

    except Exception as e:
        if debugApi:
            print(f"{type(e).__name__}: \"{str(e)}\" getting NetBox sites")

    return jsonify(result)


@app.route(
    f"{('/' + app.config['MALCOLM_API_PREFIX']) if app.config['MALCOLM_API_PREFIX'] else ''}/redis-keyspace-info",
    methods=['GET'],
)
@app.route(
    f"{('/' + app.config['MALCOLM_API_PREFIX']) if app.config['MALCOLM_API_PREFIX'] else ''}/valkey-keyspace-info",
    methods=['GET'],
)
def redis_keyspace_info():
    """Query the redis endpoints and return keyspace info

    Parameters
    ----------

    Returns
    -------
    keyspace_info
        Example:
            {
              "redis": {
                "db0": {
                  "avg_ttl": 92624,
                  "expires": 4,
                  "keys": 11,
                  "subexpiry": 0
                }
              },
              "redis_cache": {
                "db1": {
                  "avg_ttl": 2455456,
                  "expires": 6901,
                  "keys": 6902,
                  "subexpiry": 0
                },
                "db2": {
                  "avg_ttl": 2916254,
                  "expires": 3289,
                  "keys": 3289,
                  "subexpiry": 0
                }
              }
            }

    """

    def keyspace_info(host, port, password=None, timeout=2):
        try:
            r = redis.Redis(
                host=host,
                port=port,
                password=password,
                socket_connect_timeout=timeout,
                socket_timeout=timeout,
                decode_responses=True,
            )
            return r.info("keyspace")
        except Exception:
            return {}

    if not check_roles(request):
        raise PermissionError("Not authorized to perform this action")

    try:
        result = {
            "redis": keyspace_info(redisHost, redisPort, redisPassword),
            "redis_cache": keyspace_info(redisCacheHost, redisCachePort, redisPassword),
        }
    except Exception as e:
        if debugApi:
            print(f"{type(e).__name__}: \"{str(e)}\" getting Redis keyspace info")

    return jsonify(result)


def deep_merge(base, overlay, conflicts=None):
    if conflicts is None:
        conflicts = {}
    for key, value in overlay.items():
        if key in base:
            if isinstance(base[key], dict) and isinstance(value, dict):
                deep_merge(base[key], value, conflicts.setdefault(key, {}))
            else:
                conflicts[key] = value
        else:
            base[key] = value
    return conflicts


@app.route(
    f"{('/' + app.config['MALCOLM_API_PREFIX']) if app.config['MALCOLM_API_PREFIX'] else ''}/ping", methods=['GET']
)
def ping():
    """Says 'pong' (for a simple health check)

    Parameters
    ----------

    Returns
    -------
    pong
        a string containing 'pong'
    """
    if not check_roles(request):
        raise PermissionError("Not authorized to perform this action")

    return jsonify(ping="pong")


@app.route(
    f"{('/' + app.config['MALCOLM_API_PREFIX']) if app.config['MALCOLM_API_PREFIX'] else ''}/alert", methods=['POST']
)
@app.route(
    f"{('/' + app.config['MALCOLM_API_PREFIX']) if app.config['MALCOLM_API_PREFIX'] else ''}/event", methods=['POST']
)
def event():
    """Webhook that accepts alert data (like that from the OpenSearch Alerting API) to be
    reindexed into OpenSearch as session records for viewing in Malcolm's default visualizations.

    See Malcolm's malcolm_api_loopback_monitor.json and malcolm_api_loopback_destination.json
    for formatting template examples.

    Parameters
    ----------
    HTTP POST data in JSON format
    e.g.:
        {
          "alert": {
            "monitor": {
              "name": "Malcolm API Loopback Monitor"
            },
            "trigger": {
              "name": "Malcolm API Loopback Trigger",
              "severity": 4
            },
            "period": {
              "start": "2022-03-08T18:03:30.576Z",
              "end": "2022-03-08T18:04:30.576Z"
            },
            "results": [
              {
                "_shards": {
                  "total": 5,
                  "failed": 0,
                  "successful": 5,
                  "skipped": 0
                },
                "hits": {
                  "hits": [],
                  "total": {
                    "value": 697,
                    "relation": "eq"
                  },
                  "max_score": null
                },
                "took": 1,
                "timed_out": false
              }
            ],
            "body": "",
            "alert": "PLauan8BaL6eY1yCu9Xj",
            "error": ""
          }
        }

    Returns
    -------
    status
        the JSON-formatted OpenSearch response from indexing/updating the alert record
    """
    internal_request = is_internal_request(request)
    if (not internal_request) and (not check_roles(request)):
        raise PermissionError("Not authorized to perform this action")

    alert = {}
    idxResponse = {}
    data = get_request_arguments(request)
    nowTimeStr = datetime.now().astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')
    if any(s in data for s in {'alert', '_raw', '_contents'}):
        alert[app.config["MALCOLM_NETWORK_INDEX_TIME_FIELD"]] = malcolm_utils.deep_get(
            data,
            [
                'alert',
                'period',
                'start',
            ],
            nowTimeStr,
        )
        alert['firstPacket'] = alert[app.config["MALCOLM_NETWORK_INDEX_TIME_FIELD"]]
        alert['lastPacket'] = malcolm_utils.deep_get(
            data,
            [
                'alert',
                'period',
                'end',
            ],
            nowTimeStr,
        )
        alert['ecs'] = {}
        alert['ecs']['version'] = '1.6.0'
        alert['event'] = {}
        alert['event']['kind'] = 'alert'
        alert['event']['start'] = alert['firstPacket']
        alert['event']['end'] = alert['lastPacket']
        alert['event']['ingested'] = nowTimeStr
        alert['event']['provider'] = 'malcolm'
        alert['event']['dataset'] = 'alerting'
        alert['event']['module'] = 'alerting'
        alert['event']['url'] = '/dashboards/app/alerting#/dashboard'
        alertId = malcolm_utils.deep_get(
            data,
            [
                'alert',
                'alert',
            ],
        )
        alert['event']['id'] = alertId if alertId else random_id()

        alertBody = malcolm_utils.deep_get(data, ['alert', 'body'])
        if (not alertBody) and '_contents' in data:
            alertBody = data.get('_contents')
        if (not alertBody) and '_raw' in data:
            alertBody = data.get('_raw')
        if alertBody:
            try:
                if alertBodyParsed := (
                    alertBody if isinstance(alertBody, dict) else malcolm_utils.LoadStrIfJson(alertBody)
                ):
                    conflicts = deep_merge(alert, alertBodyParsed)
                    if conflicts:
                        alert['conflicts'] = conflicts
                else:
                    alert['event']['original'] = alertBody
            except Exception:
                alert['event']['original'] = alertBody

        if triggerName := malcolm_utils.deep_get(
            data,
            [
                'alert',
                'trigger',
                'name',
            ],
        ):
            alert['event']['reason'] = triggerName
        if monitorName := malcolm_utils.deep_get(
            data,
            [
                'alert',
                'monitor',
                'name',
            ],
        ):
            alert['rule'] = {}
            alert['rule']['name'] = monitorName
        if alertSeverity := str(
            malcolm_utils.deep_get(
                data,
                [
                    'alert',
                    'trigger',
                    'severity',
                ],
            )
        ):
            # isdecimal rather than isdigit: some digit characters (e.g., superscripts) pass isdigit but
            #   int() rejects them, which would turn a malformed submission into a 500
            sevnum = 100 - ((int(alertSeverity) - 1) * 20) if alertSeverity.isdecimal() else 40
            alert['event']['risk_score'] = sevnum
            alert['event']['risk_score_norm'] = sevnum
            alert['event']['severity'] = sevnum
            alert['event']['severity_tags'] = 'Alert'
        # Alerting sends results as a list of search responses; take the hit count from the first one.
        #   Anything else (a dict, a scalar, a non-numeric count) is ignored rather than raising a 500.
        alertResults = malcolm_utils.deep_get(
            data,
            [
                'alert',
                'results',
            ],
        )
        if isinstance(alertResults, list) and alertResults:
            hitCount = malcolm_utils.deep_get(alertResults[0], ['hits', 'total', 'value'], 0)
            if isinstance(hitCount, int) and not isinstance(hitCount, bool) and hitCount:
                alert['event']['hits'] = hitCount

        # Record who submitted this document. It's set after the merge so the submitted body can't supply it.
        alert['event']['submitter'] = (
            'internal' if internal_request else (request.headers.get('X-Forwarded-User') or 'unknown')
        )

        docDateStr = (
            _parse_query_time(alert[app.config["MALCOLM_NETWORK_INDEX_TIME_FIELD"]])
            .astimezone(timezone.utc)
            .strftime('%y%m%d')
        )
        # The "alert." namespace keeps caller-supplied IDs from colliding with (and overwriting) pipeline
        # records in the same index: Arkime IDs are URL-safe base64 and Zeek UIDs are alphanumeric, so
        # neither ever contains a '.'.
        idxResponse = databaseClient.index(
            index=f"{app.config['MALCOLM_NETWORK_INDEX_PATTERN'].rstrip('*')}{docDateStr}",
            id=f"{docDateStr}-alert.{alert['event']['id']}",
            body=alert,
        )

    if debugApi:
        print(json.dumps(data, default=str))
        print(json.dumps(alert, default=str))
        print(json.dumps(idxResponse, default=str))
    return jsonify(result=idxResponse)


@app.errorhandler(PermissionError)
def permission_error(e):
    """Return HTTP 403 for authorization failures."""
    return jsonify(error="Not authorized to perform this action"), 403


@app.errorhandler(Exception)
def basic_error(e):
    """General exception handler for the app

    Parameters
    ----------

    Returns
    -------
    error
        Generic error message; exception details are logged server-side only.
    """
    # Let HTTP exceptions return their proper status codes
    if isinstance(e, HTTPException):
        return jsonify(error=e.description), e.code

    errorStr = f"{type(e).__name__}: {str(e)}"
    if debugApi:
        print(errorStr)
        print(traceback.format_exc())
    return jsonify(error="Internal server error"), 500
