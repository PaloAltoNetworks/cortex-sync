# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Public API endpoint paths, kept in one place."""

# Served on the api- host; ``config check`` falls back to CORRELATIONS_GET if it is not served.
API_KEYS_VALIDATE = "/api_keys/validate/"

CORRELATIONS_GET = "/public_api/v1/correlations/get/"
CORRELATIONS_INSERT = "/public_api/v1/correlations/insert/"
CORRELATIONS_DELETE = "/public_api/v1/correlations/delete/"
# Checks up to 10 rules the way insert would, without writing anything (XSIAM 6.1.0 or later).
CORRELATIONS_VERIFY = "/public_api/v1/correlations/verify/"

XQL_START_QUERY = "/public_api/v1/xql/start_xql_query/"
XQL_GET_RESULTS = "/public_api/v1/xql/get_query_results/"
XQL_GET_RESULTS_STREAM = "/public_api/v1/xql/get_query_results_stream/"
