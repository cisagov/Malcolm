#!/bin/bash

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

sleep ${1:-0}
/usr/local/bin/opensearch_status.sh -w

# arkime_stats_* has no template to wait on or merge, and isn't session data, so it gets
#   its field list populated (TSVB needs one) but no Arkime/NetBox drilldown field formatting
INDEX_PATTERNS=(MALCOLM_NETWORK_INDEX_PATTERN MALCOLM_OTHER_INDEX_PATTERN 'arkime_stats_*')
TEMPLATES=(malcolm_template malcolm_beats_template '')
FIELD_FORMATS=(true true false)

for i in "${!INDEX_PATTERNS[@]}"; do
  TEMPLATE_ARGS=()
  if [[ -n "${TEMPLATES[$i]}" ]]; then
    /usr/local/bin/opensearch_status.sh -t "${TEMPLATES[$i]}"
    TEMPLATE_ARGS=(--template "${TEMPLATES[$i]}")
  fi
  /usr/local/bin/index-refresh.py -vvv \
    --dashboards "${DASHBOARDS_URL}" \
    --opensearch "${OPENSEARCH_URL}" \
    --opensearch-mode "${OPENSEARCH_PRIMARY}" \
    --opensearch-curlrc "${OPENSEARCH_CREDS_CONFIG_FILE}" \
    --opensearch-ssl-verify "${OPENSEARCH_SSL_CERTIFICATE_VERIFICATION}" \
    --index "${INDEX_PATTERNS[$i]}" \
    "${TEMPLATE_ARGS[@]}" \
    --field-formats "${FIELD_FORMATS[$i]}" \
    --unassigned
done
