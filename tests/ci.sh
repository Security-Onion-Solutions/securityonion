#!/bin/bash
# Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
# or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
# https://securityonion.net/license; you may not use this file except in compliance with the
# Elastic License 2.0.

set -euo pipefail

cd "$(dirname "$0")/.."

python3 -m venv .venv
# shellcheck source=/dev/null
source .venv/bin/activate
pip install jinja2
find . -name requirements.txt -not -path "./.venv/*" -exec pip install -r {} \;

# Python modules: lint, tests, and full coverage.
for dir in salt/sensoroni/files/analyzers salt/manager/tools/sbin salt/_beacons salt/elastalert/files/modules/so; do
  PYTHONPATH="$dir" ./pyci.sh "$dir"
done

# so-container-stats is a jinja template rather than an importable module:
# its test renders it the way salt does.
flake8 salt/telegraf/tools/sbin_jinja/so-container-stats_test.py --config=pytest.ini
pytest salt/telegraf/tools/sbin_jinja/so-container-stats_test.py -v

# The image version manifest's readers: shell scripts, and a Python script
# with no .py extension.
tests/image-versions-test.sh
python3 -m unittest tests/so-docker-prune_test.py -v
