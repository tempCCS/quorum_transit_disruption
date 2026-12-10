#!/bin/bash
set -euo pipefail
cd /opt/quorum-scion
chmod 700 /opt/quorum-scion /opt/quorum-scion/bin
chmod +x bin/*
mkdir -p db

cat > apply-firewall <<'SCRIPT'
#!/bin/bash
set -euo pipefail
# Flush and replace the experiment chain atomically. Other INPUT rules keep their order.
iptables-restore --wait 5 --noflush < /opt/quorum-scion/iptables.rules
iptables -w -C INPUT -p udp --dport 51001:51008 -j QSCION-IN 2>/dev/null ||
    iptables -w -I INPUT 1 -p udp --dport 51001:51008 -j QSCION-IN
SCRIPT
chmod 700 apply-firewall
cat > /etc/systemd/system/quorum-scion-firewall.service <<'UNIT'
[Unit]
Description=Allow only the configured SCION underlay peers
After=network-online.target
Before=quorum-scion-router.service
[Service]
Type=oneshot
ExecStart=/opt/quorum-scion/apply-firewall
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
UNIT

for svc in dispatcher router control daemon; do
    cat > "/etc/systemd/system/quorum-scion-$svc.service" <<UNIT
[Unit]
Description=Regional SCION $svc
Requires=quorum-scion-firewall.service
After=network-online.target quorum-scion-firewall.service
[Service]
WorkingDirectory=/opt/quorum-scion
Environment=GOMAXPROCS=1
ExecStart=/opt/quorum-scion/bin/$svc --config /opt/quorum-scion/etc/$svc.toml
Restart=on-failure
RestartSec=2s
[Install]
WantedBy=multi-user.target
UNIT
done
systemctl daemon-reload
systemctl enable quorum-scion-{firewall,dispatcher,router,control,daemon}.service
systemctl restart quorum-scion-firewall.service
systemctl restart quorum-scion-{dispatcher,router,control,daemon}.service
