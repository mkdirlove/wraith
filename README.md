<p align="center"><img src="assets/wraith-logo.png" width="160" alt="Wraith logo"></p>

# Wraith

A graphical network tool for kicking devices off your own LAN. Wraith scans the subnet, maps the devices, runs fast port and service scans, and can ARP-spoof selected devices so they lose network access. It is a Qt front-end over `scan.py` and `spoof.py`, which come from the [KickThemOut](https://github.com/k4m4/kickthemout) project (MIT).

> **Use only on networks you own or have written permission to test.** Spoofing cuts devices off the network until you stop it. Misuse is illegal in most places.

## Features

- Subnet scan with a dark network map, showing devices, your machine, and the gateway.
- Target list and attack panel with packet rate control and live per-target counters.
- Port and service scan per device, shown in a Host details tab and on the map.
- Dark and light themes (View > Theme), remembered between runs.
- Map: drag devices, mouse-wheel zoom, drag to pan, reset view and layout.

## Safeguards

- The gateway and your own machine can never be targeted.
- Attacks and port scans need the authorization checkbox; attacks also ask for confirmation.
- Port scans only run against devices the subnet scan found.
- Stopping (or closing the window during an attack) sends the real gateway MAC to each target to restore its ARP table.

## Install

Requires Python 3, `nmap` (for scanning), and root privileges to scan or attack.

```
sudo apt install nmap python3-venv     # Debian / Kali
./setup.sh
```

`setup.sh` creates a virtualenv in `~/.venvs/wraith` and installs PySide6, scapy and python-nmap.

## Run

```
./run-wraith.sh
```

This starts Wraith as root with the virtualenv's Python.

## Credits

`scan.py` and `spoof.py` are from KickThemOut by Nikolaos Kamarinakis and David Schütz, under the MIT license (see `LICENSE`).
