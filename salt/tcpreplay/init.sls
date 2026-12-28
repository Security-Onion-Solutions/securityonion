{% from 'allowed_states.map.jinja' import allowed_states %}
{% if sls in allowed_states %}

{% from 'vars/globals.map.jinja' import GLOBALS %}
{% from 'ca/trust.map.jinja' import CATRUST %}

include:
  - ca.trust

so-tcpreplay:
  docker_container.running:
    - network_mode: "host"
    - image: {{ GLOBALS.registry_host }}:5000/{{ GLOBALS.image_repo }}/so-tcpreplay:{{ GLOBALS.image_tags['so-tcpreplay'] }}
    - restart_policy: unless-stopped
    - name: so-tcpreplay
    - user: root
    - interactive: True
    - tty: True
    - binds:
      - {{ CATRUST.dir }}
      - /opt/so/samples:/opt/so/samples:ro
    - watch:
      - cmd: ca_trust_extract


{% else %}

{{sls}}_state_not_allowed:
  test.fail_without_changes:
    - name: {{sls}}_state_not_allowed

{% endif %}
