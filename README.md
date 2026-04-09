# mDNS Scanner

A CLI tool for discovering network assets via mDNS (Multicast DNS) protocol, written in Go.

## Features

- **mDNS/DNS-SD Service Discovery**: Automatically enumerates all service types on the local network
- **Deep Banner Recognition**: Extracts detailed service information from TXT records (firmware version, model, device info, etc.)
- **CIDR Filtering**: Scan specific IP subnets
- **Port Range Filtering**: Filter results by port range
- **Multiple Output Formats**: Text and JSON output
- **40+ Common Service Types**: Pre-configured fallback list including HTTP, SSH, SMB, AFP, AirPlay, HomeKit, etc.

## Installation

```bash
go install github.com/tal/mdns-scanner@latest
```

Or build from source:

```bash
git clone https://github.com/tal/mdns-scanner.git
cd mdns-scanner
go build -o mdns-scanner .
```

## Usage

```bash
# Scan entire subnet
./mdns-scanner -c 192.168.1.0/24 -p 1-65535

# Scan specific ports
./mdns-scanner -c 192.168.1.0/24 -p 80,443,445,548,5000

# Verbose mode with custom timeout
./mdns-scanner -c 10.0.0.0/24 -t 10 -v

# JSON output
./mdns-scanner -c 192.168.1.0/24 -f json

# Specify network interface
./mdns-scanner -c 192.168.1.0/24 -i en0
```

## Flags

| Flag | Short | Description | Default |
|------|-------|-------------|---------|
| `--cidr` | `-c` | Target IP subnet in CIDR notation | (required) |
| `--ports` | `-p` | Port range (e.g., 1-65535, 80,443) | all |
| `--timeout` | `-t` | Scan timeout in seconds | 5 |
| `--interface` | `-i` | Network interface to use | auto |
| `--format` | `-f` | Output format: text or json | text |
| `--verbose` | `-v` | Enable verbose output | false |

## Example Output

```
========================================
Host: nas-server.local (192.168.1.100)
========================================
services:
  5000/tcp http:
    Name=nas-server
    IPv4=192.168.1.100
    IPv6=fe80::265e:beff:fe69:a313
    Hostname=nas-server.local
    TTL=10
    path=/
  445/tcp smb:
    Name=nas-server
    IPv4=192.168.1.100
    IPv6=fe80::265e:beff:fe69:a313
    Hostname=nas-server.local
    TTL=10
    model=TS-464C,fwVer=5.2.9
  22/tcp ssh:
    Name=nas-server
    IPv4=192.168.1.100
    Hostname=nas-server.local
    TTL=10
    model=Mac15,3,osxvers=23
answers:
  PTR:
    _http._tcp.local.
    _smb._tcp.local.
    _ssh._tcp.local.
```

## Dependencies

- [github.com/miekg/dns](https://github.com/miekg/dns) - DNS library for Go
- [github.com/spf13/cobra](https://github.com/spf13/cobra) - CLI framework

## License

MIT
