#!/bin/bash
# Coleta centralizada. Agende este check com baixa frequência (por exemplo, 6h).
set -a
. /opt/nagios/etc/defender.env
set +a
exec /usr/bin/python3 /usr/lib/nagios/plugins/check_EOS_defender_servers.py \
    -d /opt/nagios/end_of_support/dados --collect-only
