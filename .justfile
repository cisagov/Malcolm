# .envrc and .justfile can be used by direnv (https://github.com/direnv/direnv) and
#   just (https://github.com/casey/just) for quicker turnaround for ./scripts/install.py
#   and ./scripts/auth_setup. This will all likely be made obsolete when cisagov/Malcolm#395
#   is complete. This hasn't been exhaustively tested, so it's recommended more for
#   development convenience than it is for production use.

call_recipe := just_executable() + " --justfile=" + justfile()

_base_config +CAPTURE_FLAG:
  #!/usr/bin/env bash

  SETTINGS_FILE="$(mktemp --suffix=.json)"
  JQ_FILE="$(mktemp --suffix=.jq)"
  ( [[ -n "${VERBOSE}" ]] && [[ "${VERBOSE}" != "false" ]] && [[ "${VERBOSE}" != "0" ]] ) && DEBUG=true || DEBUG=false

  # the configuration only: authentication is just auth-setup's (a config-scope import keeps it as it is)
  python3 ./scripts/install.py --verbose "${DEBUG}" --configure --dry-run --non-interactive --defaults \
    --settings-scope config \
    --configure-file "${MALCOLM_COMPOSE_FILE:-docker-compose.yml}" \
    --environment-dir-input "${MALCOLM_CONFIG_DIR:-config}" \
    --environment-dir-output "${MALCOLM_CONFIG_DIR:-config}" \
    --export-malcolm-config-file "${SETTINGS_FILE}"
  [[ -s "${SETTINGS_FILE}" ]] || { echo "The configuration wasn't exported" >&2; rm -f "${SETTINGS_FILE}" "${JQ_FILE}"; exit 1; }

  if [[ "{{CAPTURE_FLAG}}" == "true" ]]; then
    CAPTURE_LIVE=true
    if [[ "${LIVE_CAPTURE_IFACE:-primary}" == "primary" ]]; then
        command -v ip >/dev/null 2>&1 && CAPTURE_IFACE=$(ip route get 255.255.255.255 2>/dev/null | awk '/dev/ {print $4}') || CAPTURE_IFACE='lo'
    else
        CAPTURE_IFACE="${LIVE_CAPTURE_IFACE}"
    fi
    CAPTURE_FILTER="${LIVE_CAPTURE_FILTER}"
    CAPTURE_IFACE_TWEAK=${LIVE_CAPTURE_IFACE_TWEAK:-true}
    CAPTURE_STATS=${LIVE_CAPTURE_STATS:-true}
    CAPTURE_NETSNIFF=${LIVE_CAPTURE_NETSNIFF:-true}
    CAPTURE_TCPDUMP=${LIVE_CAPTURE_TCPDUMP:-false}
    CAPTURE_ARKIME=${LIVE_CAPTURE_ARKIME:-false}
    CAPTURE_ZEEK=${LIVE_CAPTURE_ZEEK:-true}
    CAPTURE_SURICATA=${LIVE_CAPTURE_SURICATA:-true}
    CAPTURE_ARKIME_NODE_HOST="${LIVE_CAPTURE_ARKIME_NODE_HOST}"
  else
    CAPTURE_LIVE=false
    CAPTURE_IFACE=lo
    CAPTURE_FILTER=
    CAPTURE_IFACE_TWEAK=false
    CAPTURE_STATS=false
    CAPTURE_NETSNIFF=false
    CAPTURE_TCPDUMP=false
    CAPTURE_ARKIME=false
    CAPTURE_ZEEK=false
    CAPTURE_SURICATA=false
    CAPTURE_ARKIME_NODE_HOST=
  fi

  ( [[ "${ZEEK_INTEL_ON_STARTUP:-false}" == "true" ]] || [[ -n "${ZEEK_INTEL_CRON_EXPRESSION}" ]] ) && ZEEK_INTEL=true || ZEEK_INTEL=false
  ( [[ -z "${OPENSEARCH_PATH}" ]] || [[ -z "${OPENSEARCH_SNAPSHOT_PATH}" ]] || [[ -z "${FILESCAN_PATH}" ]] || [[ -z "${PCAP_PATH}" ]] || [[ -z "${SURICATA_PATH}" ]] || [[ -z "${ZEEK_PATH}" ]] ) && \
    DEFAULT_PATHS=true || DEFAULT_PATHS=false
  # services are only exposed when the open ports selection isn't "no"
  if [[ -n "${OPEN_PORTS}" ]]; then
    OPEN_PORTS_SELECTION="${OPEN_PORTS}"
  elif [[ "${LOGSTASH_EXPOSE:-false}" == "true" ]] || [[ "${OPENSEARCH_EXPOSE:-false}" == "true" ]] || \
       [[ "${FILEBEAT_TCP_EXPOSE:-false}" == "true" ]] || [[ "${SFTP_EXPOSE:-false}" == "true" ]] || \
       [[ "${SYSLOG_PORT_TCP:-0}" != "0" ]] || [[ "${SYSLOG_PORT_UDP:-0}" != "0" ]]; then
    OPEN_PORTS_SELECTION=customize
  else
    OPEN_PORTS_SELECTION=no
  fi
  [[ -n "${OPENSEARCH_SECONDARY}" ]] && SECONDARY_STORE=true || SECONDARY_STORE=false

  tee "${JQ_FILE}" >/dev/null <<EOF
    .configuration.runtimeBin = "${MALCOLM_CONTAINER_RUNTIME:-docker}"
    | .configuration.arkimeAllowWiseConfig = ${ARKIME_ALLOW_WISE_GUI_CONFIG:-false}
    | .configuration.arkimeExposeWise = ${ARKIME_EXPOSE_WISE_GUI:-false}
    | .configuration.arkimeFreeSpaceG = "${DELETE_PCAP_THRESHOLD:-1%}"
    | .configuration.arkimeManagePCAP = ${DELETE_OLD_PCAP:-false}
    | .configuration.arkimeWiseUrl = "${ARKIME_WISE_SERVICE_URL:-http://arkime:8081}"
    | .configuration.autoArkime = ${AUTO_ARKIME:-true}
    | .configuration.autoFreq = ${AUTO_FREQ:-true}
    | .configuration.autoOui = ${AUTO_OUI:-true}
    | .configuration.autoZeekCommunityID = ${AUTO_COMMUNITY_ID:-true}
    | .configuration.autoSuricata = ${AUTO_SURICATA:-true}
    | .configuration.autoZeek = ${AUTO_ZEEK:-true}
    | .configuration.auxFwAide = ${AUX_FW_AIDE:-false}
    | .configuration.auxFwAuditlog = ${AUX_FW_AUDITLOG:-false}
    | .configuration.auxFwCPU = ${AUX_FW_CPU:-false}
    | .configuration.auxFwDf = ${AUX_FW_DF:-false}
    | .configuration.auxFwDisk = ${AUX_FW_DISK:-false}
    | .configuration.auxFwKmsg = ${AUX_FW_KMSG:-false}
    | .configuration.auxFwMem = ${AUX_FW_MEM:-false}
    | .configuration.auxFwNetwork = ${AUX_FW_NETWORK:-false}
    | .configuration.auxFwSystemd = ${AUX_FW_SYSTEMD:-false}
    | .configuration.auxFwThermal = ${AUX_FW_THERMAL:-false}
    | .configuration.captureLiveNetworkTraffic = ${CAPTURE_LIVE}
    | .configuration.captureStats = ${CAPTURE_STATS}
    | .configuration.cleanUpOldIndices = ${DELETE_OLD_INDICES:-false}
    | .configuration.containerNetworkName = "${NETWORK_NAME}"
    | .configuration.dashboardsDarkMode = ${DARK_MODE:-true}
    | .configuration.dashboardsUrl = "${DASHBOARDS_URL:-http://dashboards:5601/dashboards}"
    | .configuration.exposeFilebeatTcp = ${FILEBEAT_TCP_EXPOSE:-false}
    | .configuration.exposeLogstash = ${LOGSTASH_EXPOSE:-false}
    | .configuration.exposeOpenSearch = ${OPENSEARCH_EXPOSE:-false}
    | .configuration.exposeSFTP = ${SFTP_EXPOSE:-false}
    | .configuration.extractedFileMaxPercentThreshold = ${EXTRACTED_FILE_TOTAL_DISK_USAGE_PERCENT_THRESHOLD:-100}
    | .configuration.extractedFileMaxSizeThreshold = "${EXTRACTED_FILE_MAX_SIZE_THRESHOLD:-1T}"
    | .configuration.extraTags = (
        "${EXTRA_TAGS:-}"
        | split(",")
        | map(gsub("^[[:space:]]+|[[:space:]]+$"; ""))
        | map(select(length > 0))
      )
    | .configuration.filebeatTcpDefaults = ${FILEBEAT_TCP_EXPOSE:-false}
    | .configuration.filebeatTcpLogFormat = "${FILEBEAT_TCP_LOG_FORMAT:-json}"
    | if "${FILEBEAT_TCP_PARSE_DROP_FIELD}" == "" then . else .configuration.filebeatTcpParseDropField = "${FILEBEAT_TCP_PARSE_DROP_FIELD}" end
    | if "${FILEBEAT_TCP_PARSE_SOURCE_FIELD}" == "" then . else .configuration.filebeatTcpParseSourceField = "${FILEBEAT_TCP_PARSE_SOURCE_FIELD}" end
    | if "${FILEBEAT_TCP_PARSE_TARGET_FIELD}" == "" then . else .configuration.filebeatTcpParseTargetField = "${FILEBEAT_TCP_PARSE_TARGET_FIELD}" end
    | .configuration.filebeatTcpTag = "${FILEBEAT_TCP_TAG:-_malcolm_beats}"
    | .configuration.fileCarveHttpServeEncryptKey = "${EXTRACTED_FILE_SERVER_PASSWORD:-infected}"
    | .configuration.fileCarveHttpServer = ${EXTRACTED_FILE_SERVER:-true}
    | .configuration.fileCarveHttpServerZip = ${EXTRACTED_FILE_SERVER_ZIP:-true}
    | .configuration.fileCarveMode = "${FILE_EXTRACTION:-interesting}"
    | .configuration.filePreserveMode = "${FILE_PRESERVATION:-quarantined}"
    | .configuration.filescanLogDir = "${FILESCAN_PATH}"
    | .configuration.fileScanRuleUpdate = ${FILE_SCAN_RULE_UPDATE:-false}
    | .configuration.indexDir = "${OPENSEARCH_PATH}"
    | .configuration.indexManagementHistoryInWeeks = ${INDEX_MANAGEMENT_WEEKS_OF_HISTORY:-13}
    | .configuration.indexManagementHotWarm = ${INDEX_MANAGEMENT_HOT_WARM_ENABLE:-false}
    | if "${INDEX_MANAGEMENT_OPTIMIZATION_TIME_PERIOD}" == "" then . else .configuration.indexManagementOptimizationTimePeriod = "${INDEX_MANAGEMENT_OPTIMIZATION_TIME_PERIOD}" end
    | .configuration.indexManagementOptimizeSessionSegments = ${INDEX_MANAGEMENT_SEGMENTS:-1}
    | .configuration.indexManagementPolicy = ${INDEX_MANAGEMENT_ENABLE:-false}
    | .configuration.indexManagementReplicas = ${INDEX_MANAGEMENT_REPLICAS:-0}
    | if "${INDEX_MANAGEMENT_SPI_DATA_RETENTION}" == "" then . else .configuration.indexManagementSpiDataRetention = "${INDEX_MANAGEMENT_SPI_DATA_RETENTION}" end
    | .configuration.indexPruneNameSort = ${DELETE_INDEX_BY_NAME:-false}
    | if ${DELETE_OLD_INDICES:-false} then .configuration.indexPruneThreshold = "${DELETE_INDEX_THRESHOLD:-10T}" else . end
    | .configuration.indexSnapshotDir = "${OPENSEARCH_SNAPSHOT_PATH}"
    | .configuration.liveArkime = ${CAPTURE_ARKIME}
    | .configuration.liveArkimeCompressionLevel = ${LIVE_CAPTURE_ARKIME_COMPRESSION_LEVEL:-0}
    | .configuration.liveArkimeCompressionType = "${LIVE_CAPTURE_ARKIME_COMPRESSION:-none}"
    | .configuration.liveArkimeNodeHost = "${CAPTURE_ARKIME_NODE_HOST}"
    | .configuration.liveSuricata = ${CAPTURE_SURICATA}
    | .configuration.liveZeek = ${CAPTURE_ZEEK}
    | .configuration.logstashHost = "${LOGSTASH_HOST:-logstash:5044}"
    | .configuration.lsMemory = "${LOGSTASH_MEMORY}"
    | .configuration.lsWorkers = ${LOGSTASH_WORKERS}
    | .configuration.malSysPruneLogs = ${PRUNE_OLDEST_LOGS:-false}
    | .configuration.malSysPrunePcap = ${PRUNE_OLDEST_PCAP:-false}
    | .configuration.malcolmIcs = ${ZEEK_ICS:-true}
    | .configuration.malcolmProfile = "${MALCOLM_PROFILE:-malcolm}"
    | .configuration.malcolmRestartPolicy = "${RESTART_MALCOLM:-no}"
    | .configuration.netboxAutoPopulate = ${NETBOX_AUTOPOPULATE:-false}
    | .configuration.netboxAutoPopulateSubnetFilter = "${NETBOX_AUTO_POPULATE_SUBNETS}"
    | .configuration.netboxLogstashAutoCreatePrefix = ${NETBOX_AUTO_PREFIXES:-false}
    | .configuration.netboxLogstashEnrich = ${NETBOX_ENRICH:-true}
    | .configuration.netboxMode = "${NETBOX:-local}"
    | .configuration.netboxSiteName = "${NETBOX_SITE_NAME:-Malcolm}"
    | .configuration.netboxSslVerify = ${NETBOX_SSL_VERIFY:-false}
    | .configuration.netboxUrl = "${NETBOX_URL}"
    | .configuration.logstashNetBoxEnrichedDatasets = (
        "${LOGSTASH_NETBOX_ENRICHMENT_DATASETS:-default}"
        | split(",")
        | map(gsub("^[[:space:]]+|[[:space:]]+$"; ""))
        | map(select(length > 0))
      )
    | .configuration.nginxResolverIpv4 = ${NGINX_RESOLVER_IPV4:-true}
    | .configuration.nginxResolverIpv6 = ${NGINX_RESOLVER_IPV6:-false}
    | .configuration.nginxSSL = ${HTTPS:-true}
    | .configuration.openPortsSelection = "${OPEN_PORTS_SELECTION}"
    | .configuration.opensearchPrimaryMode = "${OPENSEARCH:-opensearch-local}"
    | .configuration.opensearchPrimarySslVerify = ${OPENSEARCH_SSL_VERIFY:-false}
    | .configuration.opensearchPrimaryUrl = "${OPENSEARCH_URL:-https://opensearch:9200}"
    | .configuration.opensearchSecondaryMode = "${OPENSEARCH_SECONDARY:-<MALCOLM_CONFIG_NONE>}"
    | .configuration.opensearchSecondarySslVerify = ${OPENSEARCH_SECONDARY_SSL_VERIFY:-false}
    | .configuration.opensearchSecondaryUrl = "${OPENSEARCH_SECONDARY_URL}"
    | .configuration.osMemory = "${OPENSEARCH_MEMORY}"
    | .configuration.pcapDir = "${PCAP_PATH}"
    | .configuration.pcapFilter = "${CAPTURE_FILTER}"
    | .configuration.pcapIface = (
        "${CAPTURE_IFACE:-}"
        | split(",")
        | map(gsub("^[[:space:]]+|[[:space:]]+$"; ""))
        | map(select(length > 0))
      )
    | .configuration.pcapNetSniff = ${CAPTURE_NETSNIFF}
    | .configuration.pcapNodeName = "${NODE_NAME:-$(hostname -s)}"
    | .configuration.pcapTcpDump = ${CAPTURE_TCPDUMP}
    | .configuration.pipelineEnabled = ${PIPELINE_ENABLED:-true}
    | .configuration.pipelineScanners = (
        "${STRELKA_SCANNERS:-}"
        | split(",")
        | map(gsub("^[[:space:]]+|[[:space:]]+$"; ""))
        | map(select(length > 0))
      )
    | .configuration.pipelineWorkers = ${PIPELINE_WORKERS:-1}
    | .configuration.processGroupId = ${PGID:-$(id -g)}
    | .configuration.processUserId = ${PUID:-$(id -u)}
    | if "${REACHBACK_REQUEST_ACL}" == "" then . else .configuration.reachbackRequestAcl = (
        "${REACHBACK_REQUEST_ACL}"
        | split(",")
        | map(gsub("^[[:space:]]+|[[:space:]]+$"; ""))
        | map(select(length > 0))
      ) end
    | .configuration.remoteMalcolmHost = "${REMOTE_MALCOLM_HOST}"
    | .configuration.reverseDns = ${REVERSE_DNS:-false}
    | .configuration.secondaryDocumentStore = ${SECONDARY_STORE}
    | .configuration.suricataLogDir = "${SURICATA_PATH}"
    | .configuration.suricataRuleUpdate = ${SURICATA_RULE_UPDATE:-false}
    | .configuration.suricataDisableSids = (
        "${SURICATA_DISABLE_SIDS:-}"
        | split(",")
        | map(gsub("^[[:space:]]+|[[:space:]]+$"; ""))
        | map(select(length > 0))
      )
    | .configuration.syslogTcpPort = ${SYSLOG_PORT_TCP:-0}
    | .configuration.syslogUdpPort = ${SYSLOG_PORT_UDP:-0}
    | .configuration.traefikEntrypoint = "${TRAEFIK_ENTRYPOINT}"
    | .configuration.traefikHost = "${TRAEFIK_HOST}"
    | .configuration.traefikLabels = ${REVERSE_PROXIED:-false}
    | .configuration.traefikOpenSearchHost = "${TRAEFIK_HOST_OPENSEARCH}"
    | .configuration.traefikResolver = "${TRAEFIK_RESOLVER}"
    | .configuration.tweakIface = ${CAPTURE_IFACE_TWEAK}
    | .configuration.useDefaultStorageLocations = ${DEFAULT_PATHS}
    | .configuration.zeekICSBestGuess = ${ZEEK_ICS_BEST_GUESS:-true}
    | .configuration.zeekIntelCronExpression = "${ZEEK_INTEL_CRON_EXPRESSION}"
    | .configuration.zeekIntelFeedSince = "${ZEEK_INTEL_FEED_SINCE:-24 hours ago}"
    | .configuration.zeekIntelFeedSslVerify = ${ZEEK_INTEL_FEED_SSL_VERIFY:-false}
    | .configuration.zeekIntelItemExpiration = "${ZEEK_INTEL_ITEM_EXPIRATION:-1min}"
    | .configuration.zeekIntelOnStartup = ${ZEEK_INTEL_ON_STARTUP}
    | .configuration.zeekLogDir = "${ZEEK_PATH}"
    | .configuration.zeekPullIntelligenceFeeds = ${ZEEK_INTEL}
    | .configuration.zeekIntelLive = ${ZEEK_INTEL_LIVE}
    | .configuration.zeekIntelOffline = ${ZEEK_INTEL_OFFLINE}
  EOF

  jq -f "${JQ_FILE}" "${SETTINGS_FILE}" | sponge "${SETTINGS_FILE}"

  [[ "$DEBUG" == "true" ]] && jq < "${SETTINGS_FILE}" >&2

  python3 ./scripts/install.py --verbose "${DEBUG}" --configure --non-interactive \
    --settings-scope config \
    --configure-file "${MALCOLM_COMPOSE_FILE:-docker-compose.yml}" \
    --environment-dir-output "${MALCOLM_CONFIG_DIR:-config}" \
    --import-malcolm-config-file "${SETTINGS_FILE}" \
    --extra \
          "arkime-offline.env:ARKIME_AUTO_ANALYZE_PCAP_THREADS=${ARKIME_AUTO_ANALYZE_PCAP_THREADS:-2}" \
          "arkime.env:ARKIME_ROTATE_INDEX=${ARKIME_ROTATE_INDEX:-daily}" \
          "arkime.env:ARKIME_SPI_DATA_MAX_INDICES=${ARKIME_SPI_DATA_MAX_INDICES:-7}" \
          "filebeat.env:FILEBEAT_PREPARE_PROCESS_COUNT=${FILEBEAT_PREPARE_PROCESS_COUNT:-2}" \
          "logstash.env:LOGSTASH_ZEEK_IGNORED_LOGS=${LOGSTASH_ZEEK_IGNORED_LOGS:-loaded_scripts,png,stderr,stdout}" \
          "netbox-common.env:NETBOX_ENRICHMENT_DEBUG=${NETBOX_ENRICHMENT_DEBUG:-false}" \
          "netbox-common.env:NETBOX_ENRICHMENT_DEBUG_TIMINGS=${NETBOX_ENRICHMENT_DEBUG_TIMINGS:-false}" \
          "netbox.env:CSRF_TRUSTED_ORIGINS=${CSRF_TRUSTED_ORIGINS:-https://*}" \
          "nginx.env:NGINX_ERROR_LOG_LEVEL=${NGINX_ERROR_LOG_LEVEL}" \
          "nginx.env:NGINX_KEYCLOAK_BASIC_AUTH=${NGINX_KEYCLOAK_BASIC_AUTH:-false}" \
          "nginx.env:NGINX_LOG_ACCESS_AND_ERRORS=${NGINX_LOG_ACCESS_AND_ERRORS:-true}" \
          "opensearch.env:MALCOLM_NETWORK_INDEX_ALIAS=${MALCOLM_NETWORK_INDEX_ALIAS:-malcolm_network}" \
          "opensearch.env:MALCOLM_NETWORK_INDEX_SUFFIX=${MALCOLM_NETWORK_INDEX_SUFFIX:-'%{%y%m%d}'}" \
          "opensearch.env:MALCOLM_OTHER_INDEX_ALIAS=${MALCOLM_OTHER_INDEX_ALIAS:-malcolm_other}" \
          "opensearch.env:MALCOLM_OTHER_INDEX_SUFFIX=${MALCOLM_OTHER_INDEX_SUFFIX:-'%{%y%m%d}'}" \
          "suricata-offline.env:SURICATA_AUTO_ANALYZE_PCAP_PROCESSES=${SURICATA_AUTO_ANALYZE_PCAP_PROCESSES:-2}" \
          "suricata-offline.env:SURICATA_AUTO_ANALYZE_PCAP_THREADS=${SURICATA_AUTO_ANALYZE_PCAP_THREADS:-0}" \
          "upload-common.env:MALCOLM_API_DEBUG=${MALCOLM_API_DEBUG:-false}" \
          "upload-common.env:PCAP_PIPELINE_IGNORE_PREEXISTING=${PCAP_PIPELINE_IGNORE_PREEXISTING:-false}" \
          "zeek-offline.env:ZEEK_AUTO_ANALYZE_PCAP_THREADS=${ZEEK_AUTO_ANALYZE_PCAP_THREADS:-2}" \
          "zeek.env:FILESCAN_HTTP_SERVER_MAGIC=${FILESCAN_HTTP_SERVER_MAGIC:-true}" \
          "zeek.env:ZEEK_DISABLE_ICS_GE_SRTP=${ZEEK_DISABLE_ICS_GE_SRTP:-false}" \
          "zeek.env:ZEEK_DISABLE_ICS_GENISYS=${ZEEK_DISABLE_ICS_GENISYS:-true}" \
          "zeek.env:ZEEK_SYNCHROPHASOR_DETAILED=${ZEEK_SYNCHROPHASOR_DETAILED:-false}"

  rm -f "${SETTINGS_FILE}" "${JQ_FILE}"

config:
  {{call_recipe}} _base_config "true"

config-nocap:
  {{call_recipe}} _base_config "false"

auth-setup:
  #!/usr/bin/env bash

  # the authentication settings only: exported, changed from the environment, and imported (the rest of
  #   the configuration, which is just config's, is left as it is)
  set -o pipefail
  SETTINGS_FILE="$(mktemp --suffix=.json)"
  trap 'rm -f "${SETTINGS_FILE}"' EXIT
  ( [[ -n "${VERBOSE}" ]] && [[ "${VERBOSE}" != "false" ]] && [[ "${VERBOSE}" != "0" ]] ) && DEBUG=true || DEBUG=false

  python3 ./scripts/install.py --verbose "${DEBUG}" --auth --dry-run --non-interactive \
    --settings-scope auth \
    --configure-file "${MALCOLM_COMPOSE_FILE:-docker-compose.yml}" \
    --environment-dir-input "${MALCOLM_CONFIG_DIR:-config}" \
    --environment-dir-output "${MALCOLM_CONFIG_DIR:-config}" \
    --export-malcolm-config-file "${SETTINGS_FILE}" || exit 1
  [[ -s "${SETTINGS_FILE}" ]] || { echo "The authentication settings weren't exported" >&2; exit 1; }

  # certificates and passwords to replace (anything missing is created regardless). The database
  #   passwords (PostgreSQL, NetBox, Keycloak's) are never replaced here, since a database that
  #   already has data can't be reached with new ones.
  REGENERATE=()
  [[ "${AUTH_GENERATE_WEBCERTS:-false}" == "true" ]] && REGENERATE+=(webcerts)
  [[ "${AUTH_GENERATE_FWCERTS:-false}" == "true" ]] && REGENERATE+=(fwcerts)
  [[ "${AUTH_GENERATE_OPENSEARCH_CREDS:-false}" == "true" ]] && REGENERATE+=(localos)
  [[ "${AUTH_GENERATE_VALKEY_PASSWORD:-false}" == "true" ]] && REGENERATE+=(valkey)

  # values are passed with --arg so they're kept as they are. A blank administrator username or
  #   password, or a blank secret (Arkime's, the WISE code, Keycloak's client secret and bootstrap
  #   password, the NetBox token), leaves the current one in place.
  jq \
    --arg method "${AUTH_METHOD:-basic}" \
    --arg adminUsername "${AUTH_ADMIN_USERNAME}" \
    --arg adminPassword "${AUTH_ADMIN_PASSWORD}" \
    --arg ldapServerType "${AUTH_LDAP_SERVER_TYPE:-winldap}" \
    --argjson ldapStartTls "${AUTH_LDAP_START_TLS:-false}" \
    --arg arkimePassword "${AUTH_ARKIME_PASSWORD}" \
    --arg arkimeWisePin "${AUTH_ARKIME_WISE_PIN}" \
    --arg keycloakRealm "${AUTH_KEYCLOAK_REALM:-master}" \
    --arg keycloakRedirectUri "${AUTH_KEYCLOAK_REDIRECT_URI:-/index.html}" \
    --arg keycloakUrl "${AUTH_KEYCLOAK_URL}" \
    --argjson keycloakSslVerify "${AUTH_KEYCLOAK_SSL_VERIFY:-false}" \
    --arg keycloakClientId "${AUTH_KEYCLOAK_CLIENT_ID}" \
    --arg keycloakClientSecret "${AUTH_KEYCLOAK_CLIENT_SECRET}" \
    --arg keycloakBootstrapUser "${AUTH_KEYCLOAK_BOOTSTRAP_USERNAME}" \
    --arg keycloakBootstrapPassword "${AUTH_KEYCLOAK_BOOTSTRAP_PASSWORD}" \
    --arg requireGroup "${AUTH_REQUIRE_GROUP}" \
    --arg requireRole "${AUTH_REQUIRE_ROLE}" \
    --argjson rbac "${ROLE_BASED_ACCESS:-false}" \
    --arg netboxToken "${NETBOX_TOKEN}" \
    --argjson regenerate "$(jq -cn '$ARGS.positional' --args "${REGENERATE[@]}")" \
    'def set_unless_blank($key; $value): if $value == "" then . else .configuration[$key] = $value end;
     .configuration.authMode = $method
     | set_unless_blank("authAdminUsername"; $adminUsername)
     | set_unless_blank("authAdminPassword"; $adminPassword)
     | .configuration.authLdapServerType = $ldapServerType
     | .configuration.authLdapStartTls = $ldapStartTls
     | set_unless_blank("authArkimePasswordSecret"; $arkimePassword)
     | set_unless_blank("authArkimeWisePin"; $arkimeWisePin)
     | .configuration.authKeycloakRealm = $keycloakRealm
     | .configuration.authKeycloakRedirectUri = $keycloakRedirectUri
     | .configuration.authKeycloakUrl = $keycloakUrl
     | .configuration.authKeycloakSslVerify = $keycloakSslVerify
     | .configuration.authKeycloakClientId = $keycloakClientId
     | set_unless_blank("authKeycloakClientSecret"; $keycloakClientSecret)
     | .configuration.authKeycloakBootstrapUser = $keycloakBootstrapUser
     | set_unless_blank("authKeycloakBootstrapPassword"; $keycloakBootstrapPassword)
     | .configuration.authRequireGroup = $requireGroup
     | .configuration.authRequireRole = $requireRole
     | .configuration.authRoleBasedAccess = $rbac
     | set_unless_blank("netboxToken"; $netboxToken)
     | .regenerate = $regenerate' \
    "${SETTINGS_FILE}" | sponge "${SETTINGS_FILE}" || exit 1

  python3 ./scripts/install.py --verbose "${DEBUG}" --auth --non-interactive \
    --settings-scope auth \
    --configure-file "${MALCOLM_COMPOSE_FILE:-docker-compose.yml}" \
    --environment-dir-input "${MALCOLM_CONFIG_DIR:-config}" \
    --environment-dir-output "${MALCOLM_CONFIG_DIR:-config}" \
    --import-malcolm-config-file "${SETTINGS_FILE}"

logs *SERVICES:
  #!/usr/bin/env bash
  ( [[ -n "${VERBOSE}" ]] && [[ "${VERBOSE}" != "false" ]] && [[ "${VERBOSE}" != "0" ]] ) && DEBUG='-vvvv' || DEBUG=''
  ./scripts/logs $DEBUG \
    --file "${MALCOLM_COMPOSE_FILE:-docker-compose.yml}" \
    --environment-dir "${MALCOLM_CONFIG_DIR:-config}" \
    --runtime "${MALCOLM_CONTAINER_RUNTIME:-docker}" \
    --profile "${MALCOLM_PROFILE:-malcolm}" \
    -s {{SERVICES}}

status *SERVICES:
  #!/usr/bin/env bash
  ( [[ -n "${VERBOSE}" ]] && [[ "${VERBOSE}" != "false" ]] && [[ "${VERBOSE}" != "0" ]] ) && DEBUG='-vvvv' || DEBUG=''
  ./scripts/status $DEBUG \
    --file "${MALCOLM_COMPOSE_FILE:-docker-compose.yml}" \
    --environment-dir "${MALCOLM_CONFIG_DIR:-config}" \
    --runtime "${MALCOLM_CONTAINER_RUNTIME:-docker}" \
    --profile "${MALCOLM_PROFILE:-malcolm}" \
    -s {{SERVICES}}

wipe:
  #!/usr/bin/env bash
  ( [[ -n "${VERBOSE}" ]] && [[ "${VERBOSE}" != "false" ]] && [[ "${VERBOSE}" != "0" ]] ) && DEBUG='-vvvv' || DEBUG=''
  ./scripts/wipe $DEBUG \
    --file "${MALCOLM_COMPOSE_FILE:-docker-compose.yml}" \
    --environment-dir "${MALCOLM_CONFIG_DIR:-config}" \
    --runtime "${MALCOLM_CONTAINER_RUNTIME:-docker}" \
    --profile "${MALCOLM_PROFILE:-malcolm}"

nuke:
  {{call_recipe}} wipe
  rm -rf ./postgres/*
  rm -rf ./valkey/*

stop:
  #!/usr/bin/env bash
  ( [[ -n "${VERBOSE}" ]] && [[ "${VERBOSE}" != "false" ]] && [[ "${VERBOSE}" != "0" ]] ) && DEBUG='-vvvv' || DEBUG=''
  ./scripts/stop $DEBUG \
    --file "${MALCOLM_COMPOSE_FILE:-docker-compose.yml}" \
    --environment-dir "${MALCOLM_CONFIG_DIR:-config}" \
    --runtime "${MALCOLM_CONTAINER_RUNTIME:-docker}" \
    --profile "${MALCOLM_PROFILE:-malcolm}"

start:
  #!/usr/bin/env bash
  ( [[ -n "${VERBOSE}" ]] && [[ "${VERBOSE}" != "false" ]] && [[ "${VERBOSE}" != "0" ]] ) && DEBUG='-vvvv' || DEBUG=''
  ./scripts/start $DEBUG \
    --quiet \
    --file "${MALCOLM_COMPOSE_FILE:-docker-compose.yml}" \
    --environment-dir "${MALCOLM_CONFIG_DIR:-config}" \
    --runtime "${MALCOLM_CONTAINER_RUNTIME:-docker}" \
    --profile "${MALCOLM_PROFILE:-malcolm}"

restart *SERVICES:
  #!/usr/bin/env bash
  ( [[ -n "${VERBOSE}" ]] && [[ "${VERBOSE}" != "false" ]] && [[ "${VERBOSE}" != "0" ]] ) && DEBUG='-vvvv' || DEBUG=''
  ./scripts/restart $DEBUG \
    --quiet \
    --file "${MALCOLM_COMPOSE_FILE:-docker-compose.yml}" \
    --environment-dir "${MALCOLM_CONFIG_DIR:-config}" \
    --runtime "${MALCOLM_CONTAINER_RUNTIME:-docker}" \
    --profile "${MALCOLM_PROFILE:-malcolm}" \
    -s {{SERVICES}}

build *SERVICES:
  #!/usr/bin/env bash
  ./scripts/build.sh {{SERVICES}}

pull:
  #!/usr/bin/env bash
  [[ -x ./scripts/github_image_helper.sh ]] && \
    ./scripts/github_image_helper.sh "$(./scripts/github_image_helper.sh 99999 2>&1 | grep PullAndTagGithubWorkflowImages | awk '{print $1}')" || \
    "${MALCOLM_CONTAINER_RUNTIME:-docker}" compose --file "${MALCOLM_COMPOSE_FILE:-docker-compose.yml}" --profile "${MALCOLM_PROFILE:-malcolm}" pull

[positional-arguments]
upload *args='':
  #!/usr/bin/env bash

  PCAPS=()
  TAGS=()
  NETBOX_SITE_ID=0

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --tag)
        TAGS+=("$2")
        shift 2
        ;;
      --site)
        NETBOX_SITE_ID="$2"
        shift 2
        ;;
      --) # explicit end of options
        shift
        break
        ;;
      -*)
        echo "Unknown option: $1"
        exit 1
        ;;
      *)  # Start of PCAP list
        break
        ;;
      esac
  done

  # remaining arguments are PCAP files
  PCAPS+=("$@")

  if [[ -n "$MALCOLM_URL" ]]; then
    TAG_STRING=$(IFS=','; echo "${TAGS[*]}")
    for PCAP in "${PCAPS[@]}"; do
      if [[ -f "${PCAP}" ]]; then
        curl -sSL -XPOST -u "${AUTH_ADMIN_USERNAME}:${AUTH_ADMIN_PASSWORD}" \
          -F "filepond=@${PCAP}" \
          -F "tags=${TAG_STRING}" \
          -F "site-dropdown=${NETBOX_SITE_ID}" \
          "${MALCOLM_URL}/upload/server/php/submit.php"
      fi
    done
  fi
