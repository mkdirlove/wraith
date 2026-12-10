<p align="center"><img src="assets/wraith-logo.png" width="160" alt="Wraith logo"></p>

<h1 align="center">Wraith</h1>

<p align="center"><b>A graphical tool for scanning your LAN and cutting selected devices off it.</b></p>

> **Use only on networks you own or have written permission to test.** Spoofing cuts devices off the network until you stop it. Using it on networks you don't control is illegal in most places.

---

## What it does

Wraith gives the command-line tool KickThemOut a graphical front end. You point it at your local network, see every device on a map, and can:

1. **Discover** the devices on your subnet, with their IP and MAC addresses and hostnames.
2. **Inspect** one device with a fast port and service scan.
3. **Spoof** the devices you select (ARP spoofing), so they lose network access, and **restore** them when you stop.

It runs as a Qt desktop app with a dark or light theme, and needs root for scanning and spoofing.

## Demo

![Wraith demo](assets/wraith-demo.gif)

*Recorded on a simulated network with example devices. No packets were sent.*

## Features

- **Network map:** devices are drawn around the gateway, with your machine shown as a laptop and the gateway as a router. Selected devices get a red ring, and attacked devices a pulsing one.
- **Map controls:** drag devices to arrange them (the layout is kept), zoom with the mouse wheel, drag empty space to pan, and reset the view or layout from the View menu.
- **Target list:** every discovered device with its status, such as *Idle*, *Spoofing (n)* or *Restored (n)*.
- **Attack panel:** packets-per-minute slider (1 to 60), an authorization checkbox, Start and Stop buttons, and live counters for status, selected devices, packets sent and elapsed time.
- **Port and service scan:** top 100 ports with light version detection, shown in the *Host details* tab and as open ports under each device on the map.
- **Console:** timestamped, colour-coded log of everything Wraith does.
- **Themes:** dark and light, from View > Theme. Your choice is remembered.

## Safeguards

- The **gateway** and **your own machine** can never be targeted, from the map, the list or the menus.
- Attacks and port scans need the **authorization checkbox**. Attacks also ask for confirmation and list the devices they will affect.
- Port scans only run against devices that the subnet scan found.
- Stopping an attack, or closing the window during one, sends the **real gateway MAC** to every target to restore its ARP table. This usually brings connectivity back within a few seconds.
- Scanning, spoofing and port scanning need root, and Wraith says so if it isn't running as root.

## How it works

Wraith is a PySide6 (Qt) interface over two small modules:

| File | Role |
| --- | --- |
| `scan.py` | Finds live hosts on a subnet with nmap (`-sn`). |
| `spoof.py` | Builds and sends the ARP replies used for spoofing and restoring. |
| `wraith.py` | The GUI: map, target list, attack panel, console, port scans. |

The scan, attack and port-scan work runs in background threads, so the window stays responsive. Each tick of an attack sends one forged ARP reply per target; the packet rate sets how often.

## Requirements

- Linux with Python 3 (PySide6 needs 3.9 or newer). Developed on Kali Linux.
- Root privileges (`sudo`).
- `nmap` installed on the system, for scanning and port scans.
- A desktop session, for the window.
- The Python packages in `requirements.txt`: PySide6, scapy and python-nmap.

## Installation

```bash
sudo apt install nmap python3-venv   # Debian / Kali
git clone https://github.com/mkdirlove/wraith.git
cd wraith
./setup.sh
```

`setup.sh` creates a virtualenv in `~/.venvs/wraith` and installs the Python packages. The virtualenv is used instead of the system Python, so the Qt libraries load reliably.

## Usage

```bash
./run-wraith.sh
```

This starts Wraith as root with the virtualenv's Python. Then:

1. Check the toolbar badge says **ROOT** and the status bar shows your interface and the gateway.
2. Press **Scan**. Devices appear on the map and in the target list.
3. Select devices on the map or in the list. Right-click a device for *Scan ports* or *Copy IP*.
4. Tick **I own or am authorized to test this network**, set the packets-per-minute rate, and press **START SPOOFING**. Confirm the dialog.
5. Press **Stop and restore** when you're done. Wait for *Restored* in the console.

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `Wraith needs PySide6, but this Python can't load it` | Run `./setup.sh` and start with `./run-wraith.sh`. |
| Badge says **NOT ROOT** | Start with `./run-wraith.sh` (it uses sudo). |
| `Scan module unavailable` | Install nmap (`sudo apt install nmap`) and rerun `./setup.sh`. |
| Gateway MAC shows *unresolved* | The gateway didn't answer ARP. Check the connection, then scan again. Attacks stay disabled until the MAC is known. |
| Window doesn't open under sudo | Run from a desktop session, or set `XAUTHORITY` so root can reach your display. |

## Project layout

```
wraith/
├── wraith.py        # GUI application
├── scan.py          # subnet discovery (nmap)
├── spoof.py         # ARP packet sending
├── setup.sh         # creates the virtualenv and installs requirements
├── run-wraith.sh    # starts the app as root
├── requirements.txt
└── assets/          # logo and icons
```

## Limitations

- Only ARP spoofing is implemented. Wraith doesn't do DNS, TLS or Wi-Fi attacks.
- Spoofing works only on the subnet Wraith is attached to.
- Port scans cover the top 100 ports and light version detection, not a full audit.
- Tested on Linux only.

## Credits

`scan.py` and `spoof.py` come from [KickThemOut](https://github.com/k4m4/kickthemout) by Nikolaos Kamarinakis and David Schütz, released under the MIT license. See `LICENSE`.
