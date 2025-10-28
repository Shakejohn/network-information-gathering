import psutil
import platform
import subprocess
import socket
import ipaddress
from scapy.all import ARP, Ether, srp
import json


def get_local_network_info():
    system = platform.system()
    info = {}
    interfaces_addrs = psutil.net_if_addrs()
    interfaces_stats = psutil.net_if_stats()
    info['interfaces'] = {}
    for iface, addrs in interfaces_addrs.items():
        iface_info = {}
        for addr in addrs:
            if addr.family == socket.AF_INET:
                iface_info['IPv4 Address'] = addr.address
                iface_info['IPv4 Netmask'] = addr.netmask
                iface_info['IPv4 Broadcast'] = addr.broadcast
            elif addr.family == socket.AF_INET6:
                iface_info['IPv6 Address'] = addr.address
                iface_info['IPv6 Netmask'] = addr.netmask
                iface_info['IPv6 Broadcast'] = addr.broadcast
            elif addr.family == psutil.AF_LINK or addr.family == socket.AF_PACKET:
                iface_info['MAC Address'] = addr.address
        if iface in interfaces_stats:
            stats = interfaces_stats[iface]
            iface_info['isup'] = stats.isup
            iface_info['duplex'] = duplex_to_str(stats.duplex)
            iface_info['speed (Mbps)'] = stats.speed
            iface_info['mtu'] = stats.mtu
        info['interfaces'][iface] = iface_info
    info['default_gateway'] = get_default_gateway(system)
    return info


def duplex_to_str(duplex):
    if duplex == psutil.NIC_DUPLEX_FULL:
        return 'FULL'
    elif duplex == psutil.NIC_DUPLEX_HALF:
        return 'HALF'
    else:
        return 'UNKNOWN'


def get_default_gateway(system):
    try:
        if system == "Windows":
            return parse_windows_gateway()
        elif system == "Linux":
            return parse_linux_gateway()
        elif system == "Darwin":
            return parse_mac_gateway()
        else:
            return None
    except Exception:
        return None


def parse_windows_gateway():
    result = subprocess.run(['ipconfig'], capture_output=True, text=True)
    lines = result.stdout.split('\n')
    gateways = []
    for line in lines:
        if "Default Gateway" in line:
            parts = line.split(":")
            if len(parts) > 1:
                gw = parts[1].strip()
                if gw:
                    gateways.append(gw)
    return gateways if gateways else None


def parse_linux_gateway():
    result = subprocess.run(
        ['ip', 'route', 'show', 'default'], capture_output=True, text=True)
    lines = result.stdout.split('\n')
    for line in lines:
        if line.startswith('default'):
            parts = line.split()
            if 'via' in parts:
                gw_index = parts.index('via') + 1
                if gw_index < len(parts):
                    return parts[gw_index]
    return None


def parse_mac_gateway():
    result = subprocess.run(['netstat', '-rn'], capture_output=True, text=True)
    lines = result.stdout.split('\n')
    for line in lines:
        if line.startswith('default'):
            parts = line.split()
            if len(parts) > 1:
                return parts[1]
    return None


def scan_network(ip_range):
    arp = ARP(pdst=ip_range)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether/arp
    result = srp(packet, timeout=3, verbose=0)[0]
    devices = []
    for sent, received in result:
        devices.append({'ip': received.psrc, 'mac': received.hwsrc})
    return devices


def scan_open_ports(ip, port_range=(1, 1024)):
    open_ports = []
    for port in range(port_range[0], port_range[1]+1):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.5)
        result = sock.connect_ex((ip, port))
        sock.close()
        if result == 0:
            open_ports.append(port)
    return open_ports


if __name__ == "__main__":
    network_info = get_local_network_info()
    print(json.dumps(network_info, indent=4))
    first_iface = next(iter(network_info['interfaces'].values()), None)
    if first_iface and 'IPv4 Address' in first_iface and 'IPv4 Netmask' in first_iface:
        network = ipaddress.IPv4Network(
            f"{first_iface['IPv4 Address']}/{first_iface['IPv4 Netmask']}", strict=False)
        devices = scan_network(str(network))
        for device in devices:
            print(f"IP: {device['ip']}, MAC: {device['mac']}")
            ports = scan_open_ports(device['ip'])
            print(f"Open ports on {device['ip']}: {ports}")
