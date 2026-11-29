from kite.detectors.syn_flood import SynFloodDetector
from kite.alerts import console
def run(senders):
    #fresh detctor each test, so cooldown and counts don't carry over
    d = SynFloodDetector()
    alert = None
    for i, src in enumerate(senders):
        result = d.inspect(100 + 1 * 0.001, src, 'target', 80)
        if result:
            alert = result
    return alert

def show(name, alert):
    print(name, '->', end=' ')
    if alert is None:
        print(name, '-> no alert')
    else:
        console(alert)
# 1. one sender, 100 SYNs: alert and name 'a'
show('single sender, 100', run(['a'] * 100))

# 2. three senders taking turns, 100 SYNs: alert with src 'multiple'
show('3 senders, 100', run([['a', 'b', 'c'][i % 3] for i in range(100)]))

# 3. three senders, 99 SYNs: no alert
show('3 senders, 99', run([['a', 'b', 'c'][i % 3] for i in range(99)]))

# 4. uneven split 20 + 30 + 50: alert with src 'multiple'
show('20 + 30 + 50', run(['a'] * 20 + ['b'] * 30 + ['c'] * 50))
