# Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
# or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at 
# https://securityonion.net/license; you may not use this file except in compliance with the
# Elastic License 2.0.

{% from 'allowed_states.map.jinja' import allowed_states %}
{% if sls.split('.')[0] in allowed_states %}
{%   from 'vars/globals.map.jinja' import GLOBALS %}
{%   from 'ca/trust.map.jinja' import CATRUST %}
{%   from 'docker/docker.map.jinja' import DOCKERMERGED %}
{%   from 'telegraf/map.jinja' import TELEGRAFMERGED %}

include:
  - ca
  - telegraf.ssl
  - telegraf.config
  - telegraf.sostatus

so-telegraf:
  docker_container.running:
    - image: {{ GLOBALS.registry_host }}:5000/{{ GLOBALS.image_repo }}/so-telegraf:{{ GLOBALS.image_tags['so-telegraf'] }}
    - restart_policy: unless-stopped
    - user: 939:939
    - environment:
      - HOST_ETC=/host/etc
      - HOST_SYS=/host/sys
      - HOST_PROC=/host/proc
      - HOST_PROC_MOUNTINFO=/proc/1
      - HOST_MOUNT_PREFIX=/host
      - GODEBUG=x509ignoreCN=0
      {% if DOCKERMERGED.containers['so-telegraf'].extra_env %}
        {% for XTRAENV in DOCKERMERGED.containers['so-telegraf'].extra_env %}
      - {{ XTRAENV }}
        {% endfor %}
      {% endif %}
    - network_mode: host
    - init: True
    - binds:
      - {{ CATRUST.pem }}:/etc/ssl/certs/ca-certificates.crt:ro
      - /opt/so/log/telegraf:/var/log/telegraf:rw
      - /opt/so/conf/telegraf/etc/telegraf.conf:/etc/telegraf/telegraf.conf:ro
      - /opt/so/conf/telegraf/node_config.json:/etc/telegraf/node_config.json:ro
      - /var/run/utmp:/var/run/utmp:ro
      - /:/host:ro
      - /sys:/host/sys:ro
      - /proc:/host/proc:ro
      - /nsm:/host/nsm:ro
      - /etc:/host/etc:ro
      - /etc/pki/tls/certs/intca.crt:/etc/telegraf/ca.crt:ro
      - /etc/pki/telegraf.crt:/etc/telegraf/telegraf.crt:ro
      - /etc/pki/telegraf.key:/etc/telegraf/telegraf.key:ro
      - /opt/so/conf/telegraf/scripts:/scripts:ro
      - /opt/so/log/suricata:/var/log/suricata:ro
      - /opt/so/log/raid:/var/log/raid:ro
      - /opt/so/log/sostatus:/var/log/sostatus:ro
      - /opt/so/log/somon:/var/log/somon:ro
      - /opt/so/log/salt/lasthighstate:/var/log/salt/lasthighstate:ro
      - /opt/so/log/agents:/var/log/agents:ro
      {% if GLOBALS.is_manager or GLOBALS.role == 'so-heavynode' %}
      - /opt/so/conf/telegraf/etc/escurl.config:/etc/telegraf/elasticsearch.config:ro
      {% endif %}
      {% if DOCKERMERGED.containers['so-telegraf'].custom_bind_mounts %}
        {% for BIND in DOCKERMERGED.containers['so-telegraf'].custom_bind_mounts %}
      - {{ BIND }}
        {% endfor %}
      {% endif %}
    {% if DOCKERMERGED.containers['so-telegraf'].extra_hosts %}
    - extra_hosts:
      {% for XTRAHOST in DOCKERMERGED.containers['so-telegraf'].extra_hosts %}
      - {{ XTRAHOST }}
      {% endfor %}
    {% endif %}
    {% if DOCKERMERGED.containers['so-telegraf'].ulimits %}
    - ulimits:
    {%   for ULIMIT in DOCKERMERGED.containers['so-telegraf'].ulimits %}
      - {{ ULIMIT.name }}={{ ULIMIT.soft }}:{{ ULIMIT.hard }}
    {%   endfor %}
    {% endif %}
    - watch:
      - cmd: ca_trust_extract
      - file: tgraf_sbin_jinja
      - file: lasthighstate_placeholder
      - file: trusttheca
      - x509: telegraf_crt
      - x509: telegraf_key
      - file: tgrafconf
      - file: node_config
    {% for script in TELEGRAFMERGED.scripts[GLOBALS.role.split('-')[1]] %}
      - file: tgraf_sync_script_{{script}}
    {% endfor %}
    - require:
      - file: lasthighstate_placeholder
      - file: somonlogdir
      - file: trusttheca
      - x509: telegraf_crt
      - x509: telegraf_key
      - file: tgrafconf
      - file: node_config

delete_so-telegraf_so-status.disabled:
  file.uncomment:
    - name: /opt/so/conf/so-status/so-status.conf
    - regex: ^so-telegraf$

{% else %}

{{sls}}_state_not_allowed:
  test.fail_without_changes:
    - name: {{sls}}_state_not_allowed

{% endif %}
