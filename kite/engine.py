from scapy.all import IP, TCP
from kite.detectors.port_scan import PortScanDetector
from kite.detectors.syn_flood import SynFloodDetector
from kite.detectors.distributed_scan import DistributedScanDetector
from kite.alerts import console

# Starts empty and main.py fills it. If it stays empty, Kite runs but detects nothing
detectors = []
# Every alert goes to each listener in this list
listeners = [console]

# Config key names must match the detectors' __init__ parameters, because **cfg[...] passes them staright in
def build_detectors(cfg):
    return [
        PortScanDetector(**cfg['scan']),
        SynFloodDetector(**cfg['flood']),
        DistributedScanDetector(**cfg['distributed']),
    ]

# Takes one alert and hands it to the listeners 
def emit(alert):
    for listener in listeners:
        listener(alert)

def handle(pkt):
    now = float(pkt.time)

    for d in detectors:
        # tick runs before the filter so every packet moves time forward and idle scans close
        for alert in d.tick(now):
            emit(alert)
    if IP not in pkt or TCP not in pkt:
        return
    flags = pkt[TCP].flags
    # Keeps only SYNs. Packets with ACK (including SYN-ACKs) are ignored
    if not (flags & 0x02) or (flags & 0x10):
        return

    src = pkt[IP].src
    dst = pkt[IP].dst
    port = pkt[TCP].dport

    for d in detectors:
        alert = d.inspect(now, src, dst, port)
        if alert is not None:
            emit(alert)