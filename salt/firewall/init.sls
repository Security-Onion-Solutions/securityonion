{% from 'allowed_states.map.jinja' import allowed_states %}
{% if sls in allowed_states %}
{%   from 'firewall/ipt.map.jinja' import iptmap %}
{%   from 'firewall/map.jinja' import FIREWALL_MERGED %}

install_iptables:
  pkg.installed:
    - name: {{ iptmap.iptpkg }}

iptables_persist:
  pkg.installed:
    - name: {{ iptmap.persistpkg }}

iptables_service:
  service.running:
    - name: {{ iptmap.service }}
    - enable: True

create_sysconfig_iptables:
  file.touch:
    - name: {{ iptmap.configfile }}
    - makedirs: True
    - unless: 'ls {{ iptmap.configfile }}'

iptables_config:
  file.managed:
    - name: {{ iptmap.configfile }}
    - source: salt://firewall/iptables.jinja
    - template: jinja

disable_firewalld:
  service.dead:
    - name: firewalld
    - enable: False
    - require:
      - file: iptables_config

iptables_restore:
  cmd.run:
    - name: iptables-restore < {{ iptmap.configfile }}
    - require:
      - file: iptables_config
    - onlyif:
      - iptables-restore --test {{ iptmap.configfile }}

enable_firewalld:
  service.running:
    - name: firewalld
    - enable: True
    - onfail:
      - file: iptables_config
      - cmd: iptables_restore

{%   if FIREWALL_MERGED.ipv6.enabled %}
ip6tables_config:
  file.managed:
    - name: {{ iptmap.configfile6 }}
    - source: salt://firewall/ip6tables
    - backup: minion
    - require:
      - pkg: iptables_persist

ip6tables_service:
  service.running:
    - name: {{ iptmap.service6 }}
    - enable: True
    - onlyif:
      - test -d /proc/sys/net/ipv6
    # firewalld conflicts with this service, so starting it would stop the enable_firewalld fallback
    - require:
      - file: ip6tables_config
      - cmd: iptables_restore

ip6tables_restore:
  cmd.run:
    - name: ip6tables-restore < {{ iptmap.configfile6 }}
    - require:
      - service: ip6tables_service
    - onlyif:
      - test -d /proc/sys/net/ipv6
      - ip6tables-restore --test {{ iptmap.configfile6 }}

{%   else %}
# Stopping the service clears the rules. Leave it alone if the admin has supplied their own rules file.
ip6tables_service_disabled:
  service.dead:
    - name: {{ iptmap.service6 }}
    - enable: False
    - onlyif:
      - head -1 {{ iptmap.configfile6 }} | grep -q '^# Managed by Security Onion$'

{%   endif %}
{% else %}

{{sls}}_state_not_allowed:
  test.fail_without_changes:
    - name: {{sls}}_state_not_allowed

{% endif %}
