# 2026-12-19 00:00:00 by RouterOS 7.16
# model = CCR2216-1G-12XS-2XQ
/interface bridge
add name=bridge-mgmt
/system identity
set name="Edge-POP-Gamma-CCR"
/ip address
add address=10.20.0.30/24 interface=bridge-mgmt network=10.20.0.0
/ip service
set telnet disabled=yes
set ftp disabled=yes
set www disabled=yes
set api disabled=yes
set winbox disabled=yes
set ssh port=22 address=192.0.2.0/24
/ip ssh
set strong-crypto=yes host-key-type=ed25519
/user aaa
set use-radius=yes
/system ntp client
set enabled=yes
/system logging action
set remote remote=192.0.2.50
/snmp
set enabled=yes
/snmp community
set [ find default=yes ] name=seralis-v3 security=private
