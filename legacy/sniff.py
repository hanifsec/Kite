# Legacy: the original single-file version of Kite, beforeit was split into modules
# Detcction, printing and sniffing all live here
from collections import defaultdict, deque, Counter
from scapy.all import sniff, conf, IP, TCP

SCAN_IDLE = 10 # seconds of silence
active = {}    # (src, dst) scan in progress
WINDOW  = 5    # seconds to look back
THRESHOLD = 15 # number of distinct ports that count as a scan
COOLDOWN = 30  # seconds before the same pair can raise another flood alert

FLOOD_WINDOW = 1           # seconds to look back for a SYN flood
FLOOD_THRESHOLD = 100      # SYNs from one pair that count as flood
CLEAN_EVERY = 60           # time between each memory cleans
last_clean = 0             # when the last memory cleanup ran
syn_times = defaultdict(deque) # (sender, target) -> deque of SYN timestamps
last_flood_alert = {}      # time of the last floodalert

recent = defaultdict(deque) # (sender, target) -> deque of (time, port)
port_count = defaultdict(Counter)

def close_idle(now):
    for key in list(active):
        ep = active[key]
        if now - ep['last'] > SCAN_IDLE:
            print('SCAN ENDED: ', key[0], '->', key[1], len(ep['ports']), 'ports in', round(ep['last'] - ep['start'], 1), 'secs') # prints sendong and receiving ports, exact num ber of ports, amd the time taken in seconds (rpunffded to one decimal)
            del active[key]

def cleanup(now):
    global last_clean
    if now - last_clean < CLEAN_EVERY:
        return
    last_clean = now
    for key in list(recent):
        dq = recent[key]
        if not dq or now - dq[-1][0] > WINDOW: # removes pairs whose  newest entry is older than the window
            del recent[key]
            port_count.pop(key, None) # removes the key and returns its value. if key is missing it returns none and carries on
        for key in list(syn_times):
            dq = syn_times[key]
            if not dq or now - dq [-1] > FLOOD_WINDOW:
                del syn_times[key]
        for key in list(last_flood_alert):
            if now - last_flood_alert[key] >= COOLDOWN:
                del last_flood_alert[key]

def handle(pkt):
    if IP not in pkt or TCP not in pkt:
        return
    flags = pkt[TCP].flags
    if not (flags & 0x02) or (flags & 0x10): # Flags for SYN and for ACK respectively
        return
        
    src = pkt[IP].src        # Sender IP
    dst = pkt[IP].dst        # Target IP
    key = (src, dst)         # Bundle of both sender and target
    now = float(pkt.time)    # The moment a packet is capture
    close_idle(now)          # Prints alert of finished scans
    cleanup(now)             # Deletes stale entries

    dq, counts = recent[key], port_count[key]
    dq.append((now, pkt[TCP].dport))
    counts[pkt[TCP].dport] += 1
    while dq and now - dq[0][0] > WINDOW:
        old = dq.popleft()[1]
        counts[old] -= 1
        if counts[old] == 0:
            del counts[old]
    if key in active:
        active[key]['last'] = now
        active[key]['ports'].add(pkt[TCP].dport)
    elif len(counts) >= THRESHOLD:
        active[key] = {'start': now, 'last': now, 'ports': set(counts)}
        print('ALERT: Possible port scan from', src, 'to', dst, '-', len(counts), 'ports so far')
    times = syn_times[key]
    
    times.append(now)
    while times and now - times[0] > FLOOD_WINDOW:
        times.popleft()
    if len(times) >= FLOOD_THRESHOLD and now - last_flood_alert.get(key, 0) >= COOLDOWN: # Ensures SYN flood alerts only print after cooldown to avoid repeat alerts
        last_flood_alert[key] = now
        print('ALERT: Possible SYN flood from', src, '-', len(times), 'SYNs in', FLOOD_WINDOW, 's')

iface, my_ip, gateway = conf.route.route('0.0.0.0') # grabs interface, IP and gateway
print('Listening on', iface, '| My IP:', my_ip, '| gateway:', gateway )
sniff(iface=iface, prn=handle, store=False, filter='tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn') # Calls handle and drops anything with ack before python sees it