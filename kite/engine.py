from scapy.all import IP, TCP
from kite.detectors.port_scan import PortScanDetector
from kite.detectors.syn_flood import SynFloodDetector
from kite.detectors.distributed_scan import DistributedScanDetector
from kite.detectors.slow_scan import SlowScanDetector
from kite.alerts import console

# Starts empty and main.py fills it. If it stays empty, Kite runs but detects nothing
detectors = []
# Every alert goes to each listener in this list
listeners = [console]

# Config key names must match the detectors' __init__ parameters, because **cfg[...] passes them staright in
def build_detectors(cfg):
    global flood 
    flood = SynFloodDetector(**cfg['flood'])
    return [
        PortScanDetector(**cfg['scan']),
        flood,
        DistributedScanDetector(**cfg['distributed']),
        SlowScanDetector(**cfg['slow']),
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
    
    flags = int(pkt[TCP].flags)
    src = pkt[IP].src
    dst = pkt[IP].dst
    sport = pkt[TCP].sport
    dport = pkt[TCP].dport

    # true only for a SYN without an ACK (a new connection attempt)
    is_syn = bool(flags & 0x02) and not (flags & 0x10)

    for d in detectors:
        if isinstance(d, SynFloodDetector):
            # flood detector gets every packet
            alert = d.process(now, src, sport, dst, dport, flags)
        elif is_syn:
            alert = d.inspect(now, src, dst, dport)
        else:
            continue 
        if alert is not None:
            emit(alert)