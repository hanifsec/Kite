from datetime import datetime

COLORS = {
    'PORT_SCAN' : '\033[93m',
    'SYN_FLOOD' : '\033[91m',
    'SCAN_ENDED' : '\033[92m',
    'DISTRIBUTED_SCAN': '\033[95m',
    'SLOW_SCAN': '\033[93m',
    'SLOW_SCAN_ENDED': '\033[92m'
}
RESET = '\033[0m'

# A listener takes one Alert and displays it. The only place that Kite prints alerts.
def console(alert):
    color = COLORS.get(alert.kind, '')
    stamp = datetime.fromtimestamp(alert.time).strftime('%H:%M:%S')
    print(stamp, color + '[' + alert.kind + ']' + RESET, alert.src, '->', alert.dst, '-', alert.detail)