import time
from kite.agent import Agent
from kite.models import Alert


class GoodClient:
    def chat(self, system, user):
        print('   (fake provider received ' + str(len(user)) + ' characters)')
        return 'Possible slow scan from 10.0.0.5 against 10.0.0.9. Worth checking.'


class BadClient:
    def chat(self, system, user):
        raise ConnectionError('no internet')


def alert(kind, port):
    return Alert(kind, time.time(), '10.0.0.5', '10.0.0.9', str(port) + ' ports in 2.0 min')


# Working client: one summary after the interval, one more when stopping
print('--- working client ---')
a = Agent('medium', GoodClient(), interval=2)
for i in range(30):
    a(alert('SLOW_SCAN', i))
time.sleep(4)
a(alert('SLOW_SCAN_ENDED', 30))
a.stop()

# Broken client: three failure lines, then the agent turns itself off and nothing crashes
print('--- broken client ---')
b = Agent('medium', BadClient(), interval=1)
b(alert('SYN_FLOOD', 1))
time.sleep(8)
b(alert('SYN_FLOOD', 2))
b.stop()
print('Kite still running.')
