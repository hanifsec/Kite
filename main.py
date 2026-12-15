import argparse
import time
from kite import engine
from scapy.all import conf, AsyncSniffer
from kite.config import load_config, load_agent_settings, KINDS
from kite.agent import create_agent, test_connection

def parse_args():
    p = argparse.ArgumentParser(description='Kite: lightweight network IDS')

    # No default on purpose; if the flag is missing, if --preset isn't given it stays None
    # load_config falls back to the preset set in config.toml
    p.add_argument('--preset', help='low, medium or high (overrides the config file)')
    p.add_argument('--config', default='config.toml', help='path to the config file')

    # One flag per detector; each sets the preset for that detector only
    for kind in KINDS:
        p.add_argument('--' + kind, help='preset for the ' + kind + ' detector only')

    # The agent is off unless asked for; its provider and model come from the [agent] block in config.toml
    p.add_argument('--agent', action='store_true', help='turn on the AI agent')
    p.add_argument('--agent-test', action='store_true', help='check the agent connection and exit')
    return p.parse_args()
    
def friendly_name(iface):
    # Looks up the readable adapter name and falls back to the raw name if Scapy can't find it
    try:
        dev = conf.ifaces.dev_from_networkname(str(iface))
        if dev.description and dev.description != dev.name:
            return dev.name + ' (' + dev.description + ')'
        return dev.name
    except Exception:
        return str(iface)

def show_banner():
    # Asks Scapy which interface, local Ip and gateway reach the internet
    # An IP starting with 169.254 means there's no real network address yet
    iface, my_ip, gateway = conf.route.route('0.0.0.0')
    print(F'Interface : {friendly_name(iface)}')
    print(F'IP : {my_ip}')
    print(F'Gateway : {gateway}')

def main():
    show_banner()
    args = parse_args()

    # Tests the agent connection and exits before any capture starts
    if args.agent_test:
        raise SystemExit(0 if test_connection(load_agent_settings(args.config)) else 1)

    overrides = {kind: getattr(args, kind) for kind in KINDS}
    name, cfg = load_config(args.config, args.preset, overrides)

    # Engine starts with an empty detector list, so Kite runs but detects nothing until this line
    engine.detectors = engine.build_detectors(cfg) 

    print(f'Preset : {name}')

    # The agent is a listener, so the engine hands it every alert like the console
    agent = create_agent(name, load_agent_settings(args.config)) if args.agent else None
    if agent:
        engine.listeners.append(agent)

    print('Kite running. Ctrl+C to stop.')

    # filter='tcp' discards other traffic early; store=False stops packts from piling up in memory
    sniffer = AsyncSniffer(filter='tcp', prn=engine.handle, store=False)

    # Runs the sniffer in its own thread so the main thread can still catch Ctrl+C at any time
    sniffer.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        sniffer.stop()
        if agent:
            agent.stop()
        print('Kite stopped.')

if __name__ == '__main__':
    main()
