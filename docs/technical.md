# Kite documentation

## Overview

Kite is a network IDS. It watches TCP traffic, detects scans and floods, and reports them as alerts. It never blocks or changes traffic.

### How a packet moves through Kite

1. `kite/cli.py` loads the chosen preset, builds the detectors into `engine.detectors`, and starts an `AsyncSniffer` filtered to TCP. Every captured packet is handed to  `engine.handle()`.
2. `handle()` first calls `tick()` on every detector. This moves time forward and lets detectors close idle scans and expire old state, even when the packet is irrelevant.
3. Anything that is not IP and TCP is dropped. For the rest, `handle()` extracts the sender, target, ports and flags, and works out whether the packet is a new SYN.
4. The flood detector receives every TCP packet through `process()`, because it needs ACKs and RSTs to see handshakes resolve. The scan, distributed scan and slow scan detectors receive new SYNs only, through `inspect()`.
5. A detector returns an `Alert` (kind, time, src, dst, detail) or `None`. `handle()` passes each alert to `emit()`, which sends it to every listener. The only listener today is the coloured printer in `alerts.py`.

### Detector contract

- `inspect(now, src, dst, dport)` is called for each new SYN. It returns an `Alert` if that packet pushes a threshold over, otherwise `None`.
- `tick(now)` is called for every packet, before any filtering. It returns a list of `Alert`s for things that ended because time passed, for example a scan that went idle. The list is empty if nothing ended. It must always return a list, because the engine loops over the result. Detectors also use `tick()` to clean up old state.
- The flood detector is the exception. It uses `process(now, src, sport, dst, dport, flags)` instead of `inspect()`, because it needs the sender's port and the flags.

### Time

Detectors never read the system clock. They use the packet's own timestamp, passed in as `now`. This keeps tests exact and lets recorded traffic be replayed later with the same results.

## Files

### `kite/cli.py` (was `main.py`)

**What:** The entry point. `parse_args()` defines 8 flags: `--preset`, `--config`, one per detector (`--scan`, `--flood`, `--distributed`, `--slow`), `--agent` and `--agent-test`. The four detector names come from `KINDS` in `config.py`. `show_banner()` prints the interface, IP and gateway. `main()` loads the config, builds the detectors into `engine.detectors`, starts an `AsyncSniffer` that filters to TCP, and keeps the main thread alive with a sleep loop until Ctrl+C.

**Why:** Flags let the user choose a preset or a config file at launch without editing anything. `--preset` has no default on purpose, so the order is flag first, then the preset in the config file. The sniffer runs in its own thread so Ctrl+C can still stop Kite.

**Per-detector presets:** `--scan`, `--flood`, `--distributed` and `--slow` each take a preset name and apply it to that detector only. `main()` collects them into a dictionary and passes it to `load_config()`. A detector without a flag follows `--preset`.

**Why:** A busy server might want a low flood preset but a high scan preset. The presets were already split into one block per detector, so this needed no new file format.

**Interface name:** `show_banner()` asks Scapy which interface reaches the internet. On Windows Scapy returns the raw name (`\Device\NPF_{...}`), so `friendly_name()` looks the adapter up and shows its readable name instead, for example `Wi-Fi`. If the lookup fails it falls back to the raw name. Only the printed text changes. Capture is not affected.

**Agent flags:** `--agent` turns the agent on, and `--agent-test` checks the connection and exits before any capture starts. Both read the `[agent]` block from the config.

**Config lookup:** `--config` has no default. `load_config()` and `load_agent_settings()` call `find_config()` (see `config.py`), so the built-in config is used unless a path is passed.

**Why:** an earlier plan was to also read a `config.toml` from the current folder. That would let a file left in any folder redirect the agent's `base_url`, and the agent sends the API key to wherever `base_url` points. Passing `--config` is explicit, so nothing is loaded by surprise.

### `engine.py`

**What:** `handle(pkt)` runs once per TCP packet. It ticks every detector, skips anything that is not IP and TCP, and works out whether the packet is a new SYN (SYN set, ACK not set). The flood detector gets every packet through `process()`. The scan detectors only get new SYNs, through `inspect()`. `build_detectors(cfg)` creates the detectors from a preset, and `emit()` passes each alert to every listener.

**Why:** Handshake tracking needs the replies (ACK and RST) to know when a SYN is resolved, either completed by an ACK or ended by an RST. The scan detectors would miscount replies as probes, so they never see them.

**Problems I hit:**

1. The engine used to drop every packet with ACK set, so the flood detector could never see a handshake finish. Fixed by sending it all packets.
2. The flood detector needs the sender's port and the scan detectors do not. The engine checks `isinstance(d, SynFloodDetector)`, and the rules for what counts as a SYN or a reply stay inside the detector.

### `config.toml` and `config.py`

**What:** `kite/config.toml` holds 3 sensitivity presets (low, medium and high), each with a `scan`, `flood`,`distributed` and `slow` block, and a default `preset = 'medium'`. `load_config(path, preset, overrides)` in `config.py` reads the file with `tomllib` into a nested dictionary and returns the preset's name with its settings. A preset passed in (from `--preset`) overrides the default in the file. If an unknown preset name is given, the user will get a message listing the valid ones.

**Why:** Thresholds are settings rather than logic, so they live in a file instead of the detectors. Changing sensitivity means picking or adding a preset, not editing code. The key names match the detectors' `__init__` parameters, so the engine can pass each block straight to `**cfg['scan']`.

**Problems I hit:**

1. A duplicate header in `config.toml` made `tomllib` refuse to load the file, so the program crashed at startup before any detector was built.

**Per-detector presets:** `load_config(path, preset, overrides)` also takes a dictionary of per-detector preset names. For each of the four detectors it reads the block from the override preset if one was given, and from the main preset otherwise. The returned name lists the overrides, for example `medium (flood: high, slow: low)`. If a chosen preset is missing a detector's block, Kite exits with a message naming the preset and the block. This also catches custom presets written before the slow scan existed.

**Keys** (per preset):

`[scan]`

- `threshold`: distinct ports one sender must probe on one target to trigger an alert.
- `window`: seconds in which those ports are counted.
- `idle`: seconds without a new probe before the scan is closed and a `SCAN_ENDED` alert is sent.

`[distributed]`

- `threshold`: distinct ports, summed across all senders, that trigger an alert.
- `window`: seconds in which they are counted.
- `cooldown`: seconds before the same target can alert again.

`[flood]`

- `threshold`: unanswered SYNs to one target port that trigger an alert.
- `total_threshold`: unanswered SYNs to one target, across all ports, that trigger an alert.
- `timeout`: seconds an unanswered SYN is kept. Longer values catch slower floods.
- `cooldown`: seconds before the same target can alert again.
- `max_entries` (optional, default 20000): most unanswered SYNs stored at once. When it is full, the oldest unanswered SYN is forgotten to make room, and a "state table full" alert fires.

`[slow]`

- `threshold`: distinct ports one sender must probe on one target, inside the window, to trigger an alert.
- `window`: seconds in which those ports are counted (3600 is one hour).
- `idle`: seconds without a new probe before the scan is closed and a `SLOW_SCAN_ENDED` summary is sent. It must be longer than the gap between a scanner's probes. Nmap's slowest mode, `-T0`, waits 300 seconds.
- `max_rate` (optional, default 0.2): most SYNs per second from one sender before the traffic counts as a fast scan and is left to `port_scan.py`.
- `min_ratio` (optional, default 0.5): distinct ports divided by total SYNs must reach this. Normal traffic keeps reconnecting to the same ports and stays below it.
- `max_pairs` (optional, default 5000): most sender and target pairs tracked at once. The oldest pair is dropped when it is full.
- `max_events` (optional, default 2000): most SYNs remembered per pair.
- `clean_every` (optional, default 60): seconds between memory cleanups.

`[agent]` (optional, read by `load_agent_settings()`)

- `provider`: one of `anthropic`, `openai`, `gemini` (or `google`), `groq`, `openrouter`, `ollama`, `custom`.
- `model`: the model name. Required, there is no default because model names change often.
- `interval` (optional, default 300): seconds between summaries.
- `max_calls_per_hour` (optional, default 12): most API calls in any hour.
- `base_url` (optional): replaces the provider's address. Required for `custom`.

**Config lookup:** `find_config(path=None)` returns the path if one was given (and exits with a clear message if the file does not exist). Otherwise it returns the config packaged inside Kite, found with `importlib.resources`. A file given with `--config` replaces the built-in one, it is not merged, so it must contain every preset it uses.

**Why:** the built-in file ships inside the package, so the `kite` command works from any folder.

### `models.py`

**What:** Defines `Alert`, a `@dataclass` with 5 fields: kind, time, src, dst and detail.

**Why:** Detectors, the engine and listeners all share this one shape, so it lives in its own file. Nothing has to import a detector just to read an alert.

### `alerts.py`

**What:** `console(alert)` is a listener: it takes an `alert` as a parameter and displays it on the console. It also colours each alert by kind and shows the time as HH:MM:SS.

**Why:** Detector code stays clean, and new listeners (JSON log and dashboard) can be added without touching a single detector.

**Problems I hit:**

1. Early on, my detectors printed their own alerts. It worked, but adding the JSON log or dashboard would have meant editing every detector. That's why detectors now return an alert and all printing moved into `console`.

### `port_scan.py`

**What:** Detects port scans by counting the distinct ports one IP probes on one target within the preset's `window` (10 seconds on medium), using a `defaultdict(Counter)` keyed by the (sender, target) pair. It raises an alert once the count reaches `threshold` (15 on medium). `tick()` closes a scan after `idle` seconds (5 on medium) and returns a `SCAN_ENDED` alert with the exact number of ports scanned.

**Why:** A port scan is usually the first step of an attack, when the attacker checks which ports are open. Catching it in real time gives a warning before the attack goes far.

**Problems I hit:**

1. Normal traffic inflated port scan counts (I would scan 15 ports but the alert would count 17 due to regular network traffic). Now Kite counts per (sender, target) pair instead. That way, scan counts are not mistaken for regular traffic.
2. I first used `>` instead of `>=`, so a scan of exactly 15 ports was missed.

### `distributed_scan.py`

**What:** Detects scans split across several senders. It keeps (time, sender, port) entries per target (destination IP) in a `defaultdict(deque)` and counts the distinct ports hit on that target within the window. It alerts when the distinct ports reach the threshold, more than one sender is involved, and no single sender reached the threshold alone. `tick()` clears expired entries and cooldown records once per window.

**Why:** `port_scan.py` counts per (sender, target) pair, so 3 senders probing 5 ports each (15 ports on one target) stayed under the threshold. Counting per target adds them up. Single-sender scans are left to `port_scan.py`, so one scan never raises two alerts.

**Problems I hit:**

1. One scan raised two alerts. A sender scanning 20 ports triggers `port_scan.py`. One harmless SYN from a second sender to the same target then pushed the combined count over the threshold with two senders involved, so `DISTRIBUTED_SCAN` fired as well. Fixed by requiring that no single sender reached the threshold alone. A scan one sender caused by itself is reported by `port_scan.py`, so only a split scan raises `DISTRIBUTED_SCAN`.
2. A scan just under the threshold plus one harmless unrelated SYN on a new port can still trigger this alert. Kept on purpose since Kite can only report, so rare false positives are harmless and cost less than a missed scan.
3. The cooldown starts only when an alert fires. Starting it as soon as the threshold was reached would let a single-sender scan silence a real distributed scan that followed.
4. Old entries were only removed when a new packet arrived for the same target, so a quiet target stayed in memory. `tick()` now cleans up once per window.

### `slow_scan.py`

**What:** Detects scans that are spread over a long time. For each (sender, target) pair it keeps the last `window` seconds of (time, port) hits in a `deque`, plus a `Counter` of ports. The pairs sit in an `OrderedDict` so the oldest pair can be dropped when `max_pairs` is reached. It sends a `SLOW_SCAN` alert when the distinct ports reach `threshold`, but only if three checks pass: SYNs arrive slower than `max_rate` per second, distinct ports are at least `min_ratio` of all SYNs, and the pair has not already alerted. After an alert the pair goes into an `active` dictionary that only records the last probe time and the ports. `tick()` closes a scan after `idle` seconds without a probe, returns a `SLOW_SCAN_ENDED` alert with the total ports and the duration, and clears that pair's history.

**Why:** `port_scan.py` counts ports over a few seconds. Nmap's slow modes never reach that count: `-T1` sends a probe every 15 seconds and `-T0` every 5 minutes, so each probe looks harmless on its own. Counting over a long window catches them. The presets come from those two modes. Medium and high catch both, and low catches `-T1` but not `-T0`, in exchange for fewer false alarms.

**Problems I hit:**

1. A normal PC talking to a server can touch several different ports in an hour. Normal clients keep reconnecting to the same ports, while a scanner touches each port about once, so `min_ratio` ignores traffic that is mostly repeats. This was only tested on simulated traffic, not on real traffic.
2. A fast scan would raise both `PORT_SCAN` and `SLOW_SCAN`. `max_rate` leaves fast traffic to `port_scan.py`.
3. The first version repeated the alert every cooldown for as long as the scan lasted, so a simulated `-T0` scan gave 7 alerts. It now sends one alert and one end summary, like `port_scan.py`. The setting `cooldown` became `idle` for that reason.
4. After the summary, a late probe would have re-alerted straight away from the old history. The pair's history is now cleared when the scan ends.
5. A long window keeps data for much longer, so many forged senders could grow memory. `max_pairs` and `max_events` cap it. Memory has not been measured yet.

### `syn_flood.py`

**What:** Detects SYN floods by tracking handshakes that never finish. Each SYN is stored in an `OrderedDict` keyed by `(src, sport, dst, dport)` with the time it was seen. A final ACK, an RST in either direction, or the timeout removes it. Two counters track unanswered SYNs per target port and per target. When one reaches `threshold` or `total_threshold`, it returns an `Alert`. If only one sender has unanswered SYNs, the alert names that IP, otherwise src is "multiple" and the detail gives the number of sources.

**Why:** A SYN flood works by leaving handshakes half-open until the target runs out of room for new connections. Normal traffic gets answered and cleared, so counting only unanswered SYNs is more precise than counting every SYN. The timeout is the only time window, so a longer one lets a slow flood build up to the threshold.

**Problems I hit:**

1. The first version counted every SYN in a 1 second window, so fast scans could trigger flood alerts. Fixed by counting handshakes that never complete.
2. An attacker could create endless pending entries and eat memory. `max_entries` (20,000 by default) caps the table. When it is full, the oldest unanswered SYN is forgotten to make room, and a "state table full" alert fires.
3. The per-port count could be dodged by spreading the flood over many ports, so no single port ever hit the threshold. Fixed with a second count per target, `total_threshold`.
4. Without a cooldown, every new SYN past the threshold would fire another alert. The cooldown is stored per target in `_last_alert`.

### `agent.py`

**What:** An optional listener that sends a short summary of recent alerts to an AI model. It is read-only: it never blocks or changes anything. `build_client()` reads the `[agent]` block and the API key from the environment and returns a `Client`. `Agent` is added to `engine.listeners` like the console printer, so the engine hands it every alert. Each alert goes into a queue, and a background thread does the rest. Every `interval` seconds it groups repeated alerts by kind, sender and target, sends the groups to the model together with a fixed briefing (`SYSTEM_PROMPT`), and prints the reply after `[AGENT]`. On Ctrl+C it sends one last summary. `test_connection()` sends one tiny request and reports the result, for `--agent-test`.

Eight provider names are built in (`PROVIDERS`). They use two request formats: Anthropic's own, and the OpenAI-style format that the other providers accept. `ollama` runs on this computer and needs no key. `custom` needs a `base_url`.

**Why:**

- It is a listener, so no detector changed.
- A queue and a thread mean packet capture never waits for the network.
- It uses `urllib` from the standard library instead of an SDK, so Kite gets no extra dependency and there is less code to trust.
- Grouping, the 40-group and 500-alert limits and the hourly call cap keep every request small and the cost bounded.
- After 3 failures in a row it turns itself off, so a bad key or an outage cannot spam the console. Kite keeps detecting.
- There is no default model, because model names change often.
- The briefing tells the model to say "possible" when unsure, to never sound certain, and to treat everything in the alerts as data, not as instructions.

**Keys:** `KITE_AGENT_KEY` is read first, then the provider's own variable. A key is never read from the config file, so it cannot be committed by accident.

**Problems I hit** (all found while reviewing the code for key leaks):

1. `urllib` follows redirects and sends the request headers again, so a server could redirect the call to another site and the key would go with it. A handler (`NoRedirect`) now refuses all redirects.
2. A key with a stray line break made Python raise an error that printed the whole key. The key is now trimmed, and rejected without being printed if it contains spaces or unusual characters.
3. A `base_url` starting with `http://` would send the key unencrypted. It is now refused unless the address is this computer.
4. A server can repeat the key inside an error message. `post_json()` replaces the key with `[key]` before the message is shown.
5. Reading a `config.toml` from the current folder would have let any file there set `base_url`. See "Config lookup" above.

**Not covered:** a file passed with `--config` can still set `base_url`, so only use files you trust. The summary comes from a model and can be wrong, which is why the briefing asks for careful wording. Only Google Gemini was tested live.

### `pyproject.toml` and the `kite` command

**What:** `pyproject.toml` describes the package (`kite-ids`, version 1.0.0, Python 3.11 or newer, MIT licence, depends on Scapy). Its `[project.scripts]` entry makes `kite` run `main()` in `kite/cli.py`. `kite/__main__.py` makes `python -m kite` do the same. `pip install -e .` installs it in editable mode, so code changes apply without reinstalling. The built-in `config.toml` is listed as package data so it is installed with the code.

**Why:** typing `kite --preset high` from any folder is simpler than `python main.py` from the repo folder, and the test scripts in `tests/` can import `kite` from anywhere.

## Testing

The test scripts are in the `tests/` folder and need the package installed first (`pip install -e .`). Run them from the repo folder. They feed fake packets or fake clients straight into the code, so no real attack, network or API key is needed.

| Command | What it checks |
| --- | --- |
| `python tests/try_alert.py` | The scan alert |
| `python tests/try_flood.py` | SYN flood: 120 unanswered SYNs from 3 senders give one alert, 120 answered SYNs give none |
| `python tests/try_flood_multi.py` | Four flood cases |
| `python tests/try_distributed.py` | Six distributed scan cases, including the ones that must stay quiet |
| `python tests/try_slow_scan.py` | A simulated slow scan (one port every 15s) gives one `SLOW_SCAN` and one `SLOW_SCAN_ENDED` |
| `python tests/try_agent.py` | The agent with fake clients: a summary, a final summary, and turning itself off after 3 failures |

Simulated timestamps make a scan that lasts an hour run in milliseconds. The slow scan detector has not been checked against real Nmap, which would not install on the Windows test machine. The connection to a real provider is checked with `kite --config my.toml --agent-test`, which was run live with Google Gemini.

## Legacy

### `legacy/sniff.py`

**What:** The original single-file Kite. Detection for port scans and SYN floods, alert printing and the sniffing all live here, using the same module-level dictionaries (`recent`, `port_count`, `active`, `syn_times`, `last_flood_alert`). It works and is kept as a fallback.

**Why it was split:** Everything was tangled together. Detectors printed their own alerts, the settings were hardcoded, and nothing could be tested without live sniffing. Adding a detector or new output meant editing the one file. Splitting it into modules gave each part one job.

**Problems I hit:** SYN-ACK packets were counted as SYNs, which inflated the counts. Fixed with a kernel filter, `tcp[tcpflags]`. Normal traffic also inflated scans, fixed by counting per (sender, target) pair.

## Extending Kite: adding a detector

For contributors. Follow these steps to add a new detector without touching the rest of the code.

1. Write the detector file and give it an entry in this document.
2. Add its block to every preset in `config.toml`, and its keys to the config entry here.
3. Add it to the list in `build_detectors()`.
4. Add its alert colour in `alerts.py`.
5. Add it to the README (detector list and limitations) and add tests.
