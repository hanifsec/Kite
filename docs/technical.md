# Kite technical documentation

## Overview
Kite is a passive network IDS. It watches the TCP traffic, detects scans and floods, and reports them as alerts. It never blocks or changes traffic.

How a packet moves through Kite
1. main.py loads the choosen preset, builds the detectors into engine.detectors, and starts an AsyncSniffer filtered to TCP. every captured packet is handed to engine.handle().
2. handle() first calls tick() on every detector. This moves time forward and lets detectors close idle scans and expired old state, even when the packet is irrelevant.
3. Anything that is not IP abd TCP is dropped. For the rest, handle() extracts the sender, target, ports and flags and works out whether the packet is a new SYN.
4. The flood detector receives every TCP packet through process, because it needs ACKs and RSTs to see handshakes resolve. The scan and distributed scan detectors receive new SYNs only, through inspect().
5. A detector returns an Alert (kind, time, src, dst, detail) or NOne. handle() passes each alert to emit(), which sends it to every listener. The only listener today is the coloured printer in alerts.py.

Detector contract
inspect(now, src, dst, dport) is called for each new SYN. It returns an Alert if that packet pushes a threshold over, otherwise None.
tick(now) is called for every packet, before any filtering. It returns a list of Alerts for things that ended because time passed, for example a scan that went idle. The list is empty if nothing ended. It must always return a list, because the engine loops over the result. Detectors also use tick to clean up old state.
The flood detector is the exception. It uses process(now, src, sport, dst, dport, flags) instead of inspect(), because it needs the sender's port and the flags.

Time
Detectors never read the system clock. They use the packet's own timestamp, passed in as now. This keeps tests exact and lets recorded traffic be replayed later with the same results.

Sniff.py
What: The original single-file Kite. Detection for port scans and SYN floods,  alert printing and the sniffing all live here, using the same module-level dictionaries (`recent`, `port_count`, `active`, `syn_times`, `last_foold_alert`). It works and is kept as a fallback
Why it was split: Everyting was tangled together. Detectors printed their own alerts, the settings were hardcoded, and nothing could be tested without live sniffing. Adding a detector or new output meant editing the one file. Splitting it into modules gave each part one job.
Problems I hit: SYN-ACK packets were counted as SYNs, which inflated the counts, fixed with a kernel filter on line 86 `(tcp[tcpflags])`. Normal traffic also inflated scans, fixed by counting per (sender, target) pair.

models.py
what: Defines a @dataclass with 5 fields function and declares a class `Alert`. Inside the `Alert` class contains all the the different parts that will make up the alert, seperated as different data types.
why: Detectors, the engine and listeners all share this one shape so it lives on its own file. Nothing has to import a detector just to read an alert.

alerts.py
What: `console(alert)` is a listener: it takes an `alert` as a parameter and displays it on the console.
Why: The detector code stays clean and makes it possible to add new listeners (JSON log and dashboard) without touching a single detector.
Problems I hit: Early on, my detectors printed their own alerts. It worked but adding the JSON log or dashboard would have meant editing every detector. That's why it made sense to return an alert and moved all printing into `console`.

port_scan.py
What: Detects port scans by counting the distinct ports one IP probes on one target wtthin a 5 second window, by using `defaultdict(Counter)` keyed by the (sender, target) to keep count. It raises an alert once the count reaches threshold of 15. tick() closes a scan after 5 idle seconds and returns a `SCAN_ENDED` alert with the exact number of ports scanned.
Why: A port scan is usually the first step of an attack, when the attacker checks which ports are open. Catching it in real time gives a warning before the attack goes far.
Problems I hit:
    1. Normal traffic inflated port scan counts (I would scan 15 ports but the alert would count 17 due to regular network traffic). Now Kite counts per (sender, target) pair instead. That way, scan counts are not mistaken for regular traffic
    2. I also used `>`instead of `>=` so a scan of exactly 15 ports was not detected.

distributed_scan.py
What: Detects scans split across several senders. It keeps (time, sender, port) entries per target (destination IP) in a defaultdict(deque) and counts the distinct ports hit on that target within the window. It alerts when the distinct ports reach the threshold, more than one sender is involved, and no single sender reached the threshold alone. Tick clears expired entries and cooldown records once per window.
Why: port_scan .py counts per (sender, target) pair, so 3 senders probing 5 ports each (15 ports on one target) stayed under the threshold. Counting per target adds them up . Single-sender scans are left to port_scan.py so one scab never raises two  alerts.
Problems I hit:
    1. A single scan plus one harmless on the same target raised a DISTRIBUTED_SCAN alertmon top of the normal scan alert. Fixed by also requiring that no single sender reached the threshold alone.
    2. A scan just under the threshold plus one harmless unrelated SYN on a new port can still trigger this alert. Kept on purpoe since Kite can only report, so rare false positives are harmless and cost less than a missed scan.
    3. The cooldown starts only when an alert fires. Starting it as soon as the threshold was reached would let a single-sender scan silence a real distributed scan that followed.
    4. Old entries were only removed when a new packet arrived for the same target, so quiet target stayed in memory. tick now cleans up once per window.

syn_flood.py
What: Detects SYN floods by tracking handshakes that never finish. Each SYN is stored in an `OrderedDict` keyed by `(src, sport, dst, dport)` with the time it was seen. A final ACK, an RST in either direction, or the timeout removes it. Two counters track unanswered SYNs per target port and per target. When one reaches `threshold` or `total_threshold`, it returns an `Alert`, If only one sender has unanswered SYNs, the alert names that IP, otherwise src is "multiple" and the detail gives the number of sources.
Why: A SYN flood works by leaving handshakes half-open until the target runs out of room for new connctions. Normal traffic gets answered and cleared, so counting only unanswered SYNs is more precise that counting every SYN. The timeout is the only the only time window, so a longer one lets a slow flood build up to the threshold.
Problems I hit:
    1. The first version counted every SYN in a 1 second widnow, so fast scans could trigger flood alerts. Fixed by counting handshakes that never complete.
    2. An attacker could create endless pending entries  and eat memory. `max_entries` (20,000 by default) caps the table. when it is full the oldest entry is dropped and a "state table full" alert fires.
    3. The per-port count could be dodged by spreading the flood over many ports, so no single port ever hit the threshold. Fixed with a second count per target, `total_threshold`.
    4. Without a cooldown, every new SYN past the threshold would fire another alert. The cooldown is stored per target in `_last_alert`.
Limits: ACKs are matched by connection, only with no sequence number check, so forged ACKs can clear pending entries.

try_alert.py, try_flood.py, try_distributed.py and try_flood_multi.py
What: Small manual test scripts that feed fake packets straight into the detctors, so Kite can be checked without a real attsck. try_alert.py chekcs the scan alert, try_flood.py sends 100 SYNs from one sender, try_flood_multi.py runs four flood cases and try_distributed.py runs six distributed scan cases, including the ones that must stay quiet.
Why: Testing on a real network can  be slowand hard to repeat. Fake packets with set timestamps give the same result every time, so each threshold boundary can be checked exactly.

engine.py
What: `handle(pkt)` runs once per TCP packet. It ticks every detector, skips anything that is not IP and TCP, and it works out whether the packet is a new SYN (SYN set, ACK is not a set). The flood detector gets every packet through `process()`. The scan detectors only get new SYNs, through `inspect()`.
Why: Handshake tracking needs tne replies (ACK and RST) to know when a SYN resolved, eiher completed by an ACK or ended by an RST. The scan detectors would miscount replies as probes, so they never see them.
Probelms I hit:
    1. The engine used to drop every packet with ACK set, so the flood detector could never see a handshake finish. Fixed by sending it all packets.
    2. The flood detector needs the sender's port and the scan detectors do not. The engine checks `isinstance(d, SynFloodDetector)`, and the rules for what counts as a SYN or a reply stays inside the detector.

config.toml and config.py
What: `config.toml` holds 3 sensitivity presets (low, medium and high), each with a `scan` and `flood` block, and a default `preset = 'medium'`. `load_config(path, preset)` in config.py reads the file with `tomllib` into a nested dictionary and returns the preset's name with its settings. A preset passed in (from `--preset`) overrides the default in the file. If an unknown preset name is given, the user will get a message listing the valid ones.
Why: Thresholds are settings rather than logic, so they live in a file instead of the detectors. Changing sensitivity means picking or adding a preset, not editing code. The key names match the detectors' `__init__` parameters, so the engine can pass each block straight to **cfg['scan'].
Problems I hit:
    1. A duplicate header in `config.toml` made `tomllib` refused to load the file, so the program crashed at startup before any detector was built

main.py->
What: The entry point. `parse_args()` defines 2 flags `--preset` (low, medium or high, no default) and `--config` (default `config.toml`). `show_banner()` prints the interface. IP and the gateway. `main()` loads the config, builds the detectors into engine.detectors, starts an AsyncSniffer filters to TCP and keeps the main thread alive with a sleep loop until Ctrl+C
Why: Flags let the user choose a preset or a config file at launch without editing anything. `--preset` has no default on purpose, so the order is flag first, then the preset in the config file. The sniffer runs in its own thread so Ctrl+C can still stop Kite
