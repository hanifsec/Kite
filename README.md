# Kite

A lightweight network intrusion detection system. Kite watches TCP traffic and alerts on port scans, scans split across several senders, and SYN floods. It detects and alerts only, and never blocks anything.

For how each part works and why it was built that way, see [docs/technical.md](docs/technical.md).

## What it detects

- **Port scans:** one sender probing many different ports on one target.
- **Distributed scans:** a scan split across several senders, where no single sender probes enough ports to be caught alone.
- **SYN floods:** many connection attempts (SYNs) sent to one target that are never completed, from one sender or several.

## Requirements

- **Python 3.11 or newer.** Check with `python --version`. Kite reads its settings with `tomllib`, which was added in Python 3.11.
- **Scapy.** The library used to read network packets. The install steps below add it.
- **Npcap** (Windows). Windows can't capture network packets by itself, so Npcap adds that ability. Download it from [npcap.com](https://npcap.com) and install it with the default options.
- **Administrator rights.** Capturing packets needs elevated access. Open your terminal (or VS Code) with "Run as administrator" before starting Kite. Without it, Kite can't read the network traffic.

Kite has been tested on Windows only.

## Install

```powershell
git clone https://github.com/hanifsec/Kite.git
cd Kite
python -m venv .venv
.venv\Scripts\activate
pip install scapy
```

## Usage

```powershell
python main.py                    # uses the preset in config.toml (medium)
python main.py --preset high      # uses the high preset
python main.py --config my.toml   # uses your own settings file
```

A `--preset` flag overrides the preset in the file. Press Ctrl+C to stop Kite.

## Example alert

[alert screenshot]

## Presets

A preset sets how easily Kite alerts. Low gives the fewest alerts and high gives the most.

| Preset | Port scan alert at | Flood alert at (unanswered SYNs to one port) | Unanswered SYN timeout |
| --- | --- | --- | --- |
| low | 30 ports | 200 | 10 s |
| medium (default) | 15 ports | 100 | 20 s |
| high | 8 ports | 50 | 30 s |

Every value is in `config.toml`, and each key is explained in [docs/technical.md](docs/technical.md).

To make your own preset, copy one in `config.toml`, give it a new name (for example `[presets.mine.scan]`) and set its values. Each preset needs three blocks: `scan`, `flood` and `distributed`. Then run `python main.py --preset mine`.

## Where Kite can see

Kite only sees traffic that reaches the network card. On a laptop, that's its own traffic. To watch a whole network, run it where a copy of that traffic arrives: on a gateway, a Raspberry Pi hotspot, or a switch mirror port.

Kite also has to see both directions of a connection. A flood is detected by SYNs that never get answered, so if Kite only sees incoming packets, normal connections look unanswered and cause false flood alerts.

Scans are counted per sender and target pair, floods per target port and per target.

## Known limitations

- **Slow scans:** probes spread over longer than the detection window are not caught yet.
- **Slow floods:** a flood slower than about `threshold ÷ timeout` unanswered SYNs per second expires before it adds up.
- **Scans can look like floods:** a fast scan against a host that drops packets leaves its SYNs unanswered, so it can raise a flood alert too.
- **Near-threshold scans:** a scan just under the threshold plus one harmless SYN on a new port can raise `DISTRIBUTED_SCAN`.
- **Distributed scans next to a single scan:** if one sender has already crossed the scan threshold, a split scan on the same target is reported only as that sender's scan.
- **Busy servers:** a server that drops many connections, for example when overloaded, leaves SYNs unanswered and can trigger a flood alert. In that case use `--preset low`.
- **Forged replies:** ACKs and RSTs are matched by connection only, with no sequence number check, so forged ones can clear pending SYNs. A flood aimed at closed ports gets RSTs back and is not counted.
- **Only SYN floods:** UDP, ICMP and ACK floods are not detected.
- **IPv4 only:** IPv6 traffic is ignored.
- **Windows only:** other systems have not been tested.

## How it works

- `main.py`: reads the flags, loads the config, starts the sniffer.
- `kite/engine.py`: sends every packet to each detector and passes alerts to the listeners.
- `kite/detectors/port_scan.py`: counts distinct ports per sender and target.
- `kite/detectors/distributed_scan.py`: counts distinct ports on a target across several senders.
- `kite/detectors/syn_flood.py`: counts SYNs that never complete a handshake, per target port and per target.
- `kite/models.py`: the `Alert` object every detector returns.
- `kite/alerts.py`: prints coloured alerts to the console.
- `kite/config.py` and `config.toml`: the presets.
- Run `python try_flood.py` or `python try_distributed.py` to check the detectors without a real attack.

## Yet to build

- Slow scan detector
- Record and replay your own traffic from a pcap file
- JSON log and a dashboard
- A `kite` launch command, and separate scan and flood preset flags
- ARP spoof detector
- An agent that explains alerts. It starts read-only, and blocking would come last, with safety rules.

## License

MIT.