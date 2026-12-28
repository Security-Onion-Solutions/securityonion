# Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
# or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at 
# https://securityonion.net/license; you may not use this file except in compliance with the
# Elastic License 2.0.

{% from 'allowed_states.map.jinja' import allowed_states %}
{% if sls in allowed_states %}
{%   from 'vars/globals.map.jinja' import GLOBALS %}

{# Each image's current tag is kept, though no container may use it. #}
prune_images:
  cmd.run:
    - name: so-docker-prune{% for image, tag in GLOBALS.image_tags.items() %} {{ image }}:{{ tag }}{% endfor %}
    - onlyif: command -v /usr/sbin/so-docker-prune >/dev/null 2>&1
    - order: 9000

{% else %}

{{sls}}_state_not_allowed:
  test.fail_without_changes:
    - name: {{sls}}_state_not_allowed

{% endif %}
