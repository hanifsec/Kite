from collections import OrderedDict
from  kite.models import Alert
SYN, RST, ACK = 0x02, 0x04, 0x10

class SynFloodDetector:
    def __init__(self, threshold, total_threshold, timeout, cooldown, max_entries=20000):
        self.threshold = threshold                # number of unanswered SYNs to one port to trigger laert
        self.total_threshold = total_threshold    # alerts when this many SYNs to one target(all ports) are unanswered
        self.timeout = timeout                    # seconds before unanswered SYNs aee forgotten                   
        self.cooldown = cooldown                  # without cooldown every SYN past the threshold would fire another alert     
        self.max_entries = max_entries            # max unanswered SYNs: stored, so a food doeasn't eat too much memory
        self._pending = OrderedDict()             # unanswered SYNs (src, sport, dst, dport)  -> time seen, oldest first
        self._by_port = {}                        # unanswered SYN count per (target, port)
        self._by_target = {}                      # unanswered SYN count per target
        self._last_alert = {}                     # time of the last alert per target

    # sends a new SYN to on_syn and every other packet to on_reply
    def process(self, now, src, sport, dst, dport, flags):
        if flags & SYN and not flags & ACK:
            return self.on_syn(now, src, sport, dst, dport)
        self.on_reply(now, src, sport, dst, dport, flags)
        return None 

    # called for every new SYN
    def on_syn(self, now, src, sport, dst, dport):
        self._expire(now)
        key = (src, sport, dst, dport)
        # retransmitted SYN is not counted twice
        if key in self._pending:   
            return None
        self._pending[key] = now
        self._by_port[(dst, dport)] = self._by_port.get((dst, dport), 0) + 1
        self._by_target[dst] = self._by_target.get(dst, 0) + 1

        # table full: drops the oldest entry and alert 
        if len(self._pending) > self.max_entries:
            self._drop(next(iter(self._pending))) # evict the oldest
            return self._alert(now, dst, 'state table full')

        port_n = self._by_port[(dst, dport)]
        total_n = self._by_target[dst]
        if port_n >= self.threshold:
            return self._alert(now, dst, str(port_n) + ' unanswered SYN to port ' + str(dport))
        if total_n >= self.total_threshold:
            return self._alert(now, dst, str(total_n) + 'unanswered SYN across ports')
        return None

    # called for every packet that is not a new SYN
    def on_reply(self, now, src, sport, dst, dport, flags):
        # A SYN-ACK means the handshake is not finished yet
        if flags & SYN:
            return
        # A reset from either side ends the connection attempt
        if flags & RST:
            self._drop((src, sport, dst, dport))
            self._drop((dst, dport, src, sport))
        # An ACK from the client completes the handshake
        elif flags & ACK:                  
            self._drop((src, sport, dst, dport))

    # Engine calls tick on every detector
    def tick(self, now):
        self._expire(now)
        # forget cooldown entries that have run out
        stale = [d for d, t in self._last_alert.items() if now - t >= self.cooldown]
        for d in stale:
            del self._last_alert[d]
        return []

    # removes SYNs older than the timeout
    def _expire(self, now):
        cutoff = now - self.timeout
        while self._pending:
            key = next(iter(self._pending))
            if self._pending[key] > cutoff:
                break
            self._drop(key)

    # removes one SYN and lowers both counts
    def _drop(self, key):
        if self._pending.pop(key, None) is None:
            return
        _, _, dst, dport = key
        self._dec(self._by_port, (dst, dport))
        self._dec(self._by_target, dst)

    # lowers a count by one and deletes it at zero
    @staticmethod
    def _dec(table, k):
        n = table[k] - 1
        if n <= 0:
            del table[k]
        else:
            table[k] = n

    # builds the alert, unless the target is still on cooldown
    def _alert(self, now, dst, reason): 
        last = self._last_alert.get(dst)
        if last is not None and now - last < self.cooldown:
            return None
        self._last_alert[dst] = now
        # distinct senders with unanswered SYNs to this target
        sources = {k[0] for k in self._pending if k[2] == dst}
        if len(sources) == 1:
            src = next(iter(sources))
        else:
            src = 'multiple'
            reason = reason + ' from ' + str(len(sources)) + ' sources'
        return Alert('SYN_FLOOD', now, src, dst, reason)