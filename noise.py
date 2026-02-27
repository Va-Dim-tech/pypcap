import argparse
from scapy.all import *

parse = argparse.ArgumentParser()
parse.add_argument("file", help=".pcap file")
parse.add_argument("-i", help="ignore addres", nargs='*', default=['127.0.0.1'])
parse.add_argument("--invert", help="invert output", action='store_true', default=False)
args = parse.parse_args()

pcap = PcapReader(args.file)
class addr:
    def __init__(self):
        self.addr = None
        self.port = None
        self.type = 'udp'

addresses = []

for packet in pcap:
    dat = addr()
    if IP not in packet:
        continue
    if UDP in packet:
        dat.addr = packet[IP].dst
        dat.port = packet[UDP].dport
        dat.type = 'udp'
    elif TCP in packet:
        dat.addr = packet[IP].dst
        dat.port = packet[TCP].dport
        dat.type = 'tcp'
    if dat.addr == None or dat.port == None:
        continue 
    if dat.addr in args.i:
        continue

    if dat not in addresses:
        addresses.append(dat)

res_str= '(udp || tcp) && '
rules_mas = []

for i in addresses:
    if i.type == 'tcp':
        rules_mas.append(f'(tcp.port == {i.port} && ip.addr == {i.addr})')
    elif i.type == 'udp':
        rules_mas.append(f'(udp.port == {i.port} && ip.addr == {i.addr})')

if not args.invert:
    res_str += '!'
res_str += '('
res_str += ' || '.join(rules_mas)
res_str += ')'
print(res_str)