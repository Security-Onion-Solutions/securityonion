# Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
# or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at 
# https://securityonion.net/license; you may not use this file except in compliance with the
# Elastic License 2.0.

{% from 'influxdb/map.jinja' import INFLUXMERGED %}
{% from 'telegraf/map.jinja' import INFLUX_RETIRED %}

include:
{% if INFLUX_RETIRED %}
  - influxdb.retired
{% elif INFLUXMERGED.enabled %}
  - influxdb.enabled
{% else %}
  - influxdb.disabled
{% endif %}
