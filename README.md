# Kite
A lightweight network intrusion detection system. Kite watches TCP SYN packets and alerts on port scans and SYN floods. It detects and alerts only, and never blocks anything.

## What it detects
- **Port scans:** one sender probing many different ports on one target.
- **SYN floods:** many SYNs arriving at one target in a short time, from one sender or several.

## Requirements
- **Python 3.11 or newer.** Check with `python --version`. Kite'a settings file needs a feeature that older versions don't have.
- **Scapy.** The library used to read network packets. The install steps below add it.
- **Npcap** (Windows). Windows cant't capture network packets by itself, so Npcap adds that ability. Download it fromnpcap.com and install it with the default options.
- **Administrator rights.** Capturing packets needs elevated access. Open your terminal (or VS code) with "Run as administrator" before starting Kite. Without it, Kite can't read the network traffic.

[Tested on Windows only]

# Install
(code block)
git clone https://github.com/hanifsec/Kite.git
cd Kite
python -m venv .venv
.venv\Scripts\activate
pip install scapy

## Usage
(code block)
python main.py - uses the preset in config.toml (medium)
python main.py --preset high - for preset high
python main.py --config my.toml - your own setting file

A `--preset` flag overrides the preset in the file.

## Example alert
[alert screenshot]

## Presets
[table with custom preset]

## Where Kite can see
KIte only sees traffic that reaches the network card. On a laptop, that's its own traffic. To watch a whole network, run it where a copy of that traffic arrives: on a gateway, a Raspberry Pi hostpot, or a switch mirror port. Scans are counted per sender target pair, floods per target.

## Known limitations
- Slow scans and slow floods spread over longer than the detection window.
- Scans split across across many source IPs.
- Only TCP SYN packets are checked.
- A very busy legitimate server can trigger a flood alert. In such a case use '--preset low'.

## How it works
- `main.py`: reads the flags, loads the config, starts the sniffer.
- `kite/engine.py`: sends every packet to each detector and passes alerts to the listeners.
- `kite/detectors/port_scan.py`: counts distinct ports per sender and target.
- `kite/detectors/syn_flood.py`: counts SYNs per target.
- `kite/detectors/distributed_scan.py`: counts number of distinct ports across more then one sender on the target.
- `kite/models.py`: the Alert object every detector returns.
- `kite/alerts.py`: prints coloured alerts to the console.
- `kite/config.py` and `config.toml`: the presets.
- Run `python try_flood.py` or `python try_distributed.py` to check the detctors without a real attack.

Limits: ACKs are matched by connection, only with no sequence number check, so forged ACKs can clear pending entries. (syn_flood.py)

## Limitations
1. One scan raised two alerts. A sender scanning 20 ports triggers `port_scan.py`. One harmless SYN from a second sender to the same target then pushed the combined count over the threshold with two senders invloved, so `DISTRIBUTED_SCAN` fired as well. Fized by requiring that no single sender reached the threshold alone. A scan one sender caused by itself is reported by `port_scan.py`, so only a split scan raises `DISTRIBUTED_SCAN`.

## LICENSE
MIT