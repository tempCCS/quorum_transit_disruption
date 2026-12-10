FROM scion/clab-node:latest
RUN chmod 1777 /tmp && apt-get update && apt-get install -y --no-install-recommends python3 python3-cryptography tcpdump iproute2 && rm -rf /var/lib/apt/lists/*
