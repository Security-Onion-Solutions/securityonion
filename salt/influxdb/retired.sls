# Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
# or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at 
# https://securityonion.net/license; you may not use this file except in compliance with the
# Elastic License 2.0.

{% from 'allowed_states.map.jinja' import allowed_states %}
{% if sls.split('.')[0] in allowed_states %}

include:
  - influxdb.disabled

influxdb_data_purged:
  file.directory:
    - name: /nsm/influxdb
    - clean: True
    - require:
      - docker_container: so-influxdb

influxdb_conf_purged:
  file.absent:
    - name: /opt/so/conf/influxdb
    - require:
      - docker_container: so-influxdb

{% else %}

{{sls}}_state_not_allowed:
  test.fail_without_changes:
    - name: {{sls}}_state_not_allowed

{% endif %}
