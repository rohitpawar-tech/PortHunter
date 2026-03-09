#!/usr/bin/env python3
"""
Advanced Network Scanner
A powerful yet beginner-friendly network scanner written in Python.

Features:
- IP/Domain resolution and validation
- Multithreaded port scanning
- Service banner grabbing
- Basic OS estimation
- Report generation
"""

import socket
import threading
import argparse
import sys
import re
import datetime
import time

# Global variables for managing scan state
open_ports = []
print_lock = threading.Lock()
TARGET_IP = ""
start_port = 0
end_port = 0
NUM_THREADS = 0
TIMEOUT = 1.0  # Seconds to wait for a response

# Common ports to services mapping (fallback if socket getservbyport fails)
COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 8080: "HTTP-Proxy"
}

def validate_ip(ip):
    """
    Validates if the given string is a valid IPv4 address.
    """
    pattern = r'^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$'
    match = re.match(pattern, ip)
    if match:
        segments = list(map(int, match.groups()))
        if all(0 <= seg <= 255 for seg in segments):
            return True
    return False

def resolve_target(target):
    """
    Resolves a domain name to an IP address.
    Returns the IP if valid, or exits if resolution fails.
    """
    if validate_ip(target):
        return target
    
    try:
        ip = socket.gethostbyname(target)
        print(f"[+] Resolved domain '{target}' to IP: {ip}")
        return ip
    except socket.gaierror:
        print(f"[-] Error: Could not resolve hostname '{target}'.")
        sys.exit(1)

def get_service_name(port):
    """
    Attempts to find the service name associated with a port.
    """
    try:
        return socket.getservbyport(port)
    except OSError:
        return COMMON_SERVICES.get(port, "Unknown")

def grab_banner(s, port):
    """
    Attempts to grab the banner from an open socket.
    """
    try:
        # Send a simple HTTP request for web ports, otherwise just read
        if port in [80, 8080, 443, 8000]:
            s.send(b'GET / HTTP/1.1\r\nHost: ' + TARGET_IP.encode() + b'\r\n\r\n')
        
        # Receive data (decode with ignore for errors)
        banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
        return banner if banner else "No banner received"
    except:
        return "Banner unavailable"

def scan_port(port):
    """
    The core worker function that scans a specific port.
    """
    try:
        # Create a socket object
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(TIMEOUT)
        
        # Attempt connection
        result = s.connect_ex((TARGET_IP, port))
        
        if result == 0:
            service = get_service_name(port)
            banner = grab_banner(s, port)
            
            # Thread-safe print
            with print_lock:
                print(f"[+] Open Port: {port} ({service})")
                if banner and banner != "No banner received":
                    print(f"    |__ Banner: {banner[:50]}...") # Truncate long banners

            # Store result
            open_ports.append({
                "port": port,
                "service": service,
                "banner": banner
            })
            
        s.close()
        
    except Exception:
        # Ignore connection errors (ports are likely closed or filtered)
        pass

def estimate_os():
    """
    Basic OS estimation based on common open ports.
    Note: True TTL-based OS fingerprinting requires Raw Sockets (root/admin),
    which is complex for a beginner script. We use port heuristics instead.
    """
    port_list = [p['port'] for p in open_ports]
    
    # Heuristics
    is_windows = any(p in [135, 139, 445, 3389] for p in port_list)
    is_linux = any(p in [22, 111, 2049] for p in port_list)
    
    if is_windows and not is_linux:
        return "Windows (High Probability)"
    elif is_linux and not is_windows:
        return "Linux/Unix (High Probability)"
    elif is_windows and is_linux:
        return "Mixed Environment (Windows/Linux)"
    elif 80 in port_list or 443 in port_list:
        return "Network Device/Gateway or Server (OS Unknown)"
    else:
        return "Unknown"

def save_results():
    """
    Saves the scan results to a timestamped text file.
    """
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    filename = f"scan_results_{timestamp}.txt"
    
    os_guess = estimate_os()
    
    try:
        with open(filename, "w") as f:
            f.write(f"Advanced Network Scanner Results\n")
            f.write(f"="*40 + "\n")
            f.write(f"Target IP: {TARGET_IP}\n")
            f.write(f"Scan Date: {timestamp}\n")
            f.write(f"Ports Scanned: {start_port}-{end_port}\n")
            f.write(f"Open Ports Found: {len(open_ports)}\n")
            f.write(f"Possible OS: {os_guess}\n")
            f.write("-" * 40 + "\n\n")
            
            if not open_ports:
                f.write("No open ports found.\n")
            else:
                for entry in open_ports:
                    f.write(f"Port: {entry['port']}/{entry['service']}\n")
                    f.write(f"Banner: {entry['banner']}\n")
                    f.write("-" * 20 + "\n")
                    
        print(f"\n[+] Results saved to: {filename}")
        
    except IOError as e:
        print(f"[-] Error saving file: {e}")

def start_scan():
    """
    Main function to coordinate the scanning process using threading.
    """
    global TARGET_IP, start_port, end_port, NUM_THREADS
    
    # 1. Validate ports
    if start_port > end_port:
        print("[-] Error: Start port cannot be greater than end port.")
        sys.exit(1)

    print(f"\n[*] Starting scan on target: {TARGET_IP}")
    print(f"[*] Scanning ports: {start_port} to {end_port}")
    print(f"[*] Using {NUM_THREADS} threads...")
    print("[*] Please wait...\n")

    start_time = time.time()
    
    # 2. Create threads
    threads = []
    # We scan in chunks or create a thread for every port (with limit)
    # For this implementation, we create a thread per port but limit active threads logic
    # is handled simply by the range loop and join.
    
    # To better manage threads, we can queue them, but for simple loop:
    active_threads = 0
    for port in range(start_port, end_port + 1):
        # Ensure we don't spawn too many threads at once if range is huge
        # (A simple batch processor to prevent memory crash on huge ranges like 1-65535)
        if active_threads >= NUM_THREADS:
            for t in threads:
                t.join()
            threads = []
            active_threads = 0
            
        t = threading.Thread(target=scan_port, args=(port,))
        t.start()
        threads.append(t)
        active_threads += 1

    # Wait for remaining threads to finish
    for t in threads:
        t.join()

    end_time = time.time()
    total_time = end_time - start_time

    # 3. Final Output
    print("\n" + "="*40)
    print(f"Scan completed in {total_time:.2f} seconds.")
    print(f"Total open ports found: {len(open_ports)}")
    
    # 4. OS Estimation
    os_guess = estimate_os()
    print(f"Possible OS: {os_guess}")
    
    # 5. Save Results
    if len(open_ports) > 0:
        save_results()
    else:
        print("[!] No open ports detected. File not saved.")

def main():
    """
    Entry point for the script. Handles CLI arguments.
    """
    global TARGET_IP, start_port, end_port, NUM_THREADS

    parser = argparse.ArgumentParser(
        description="Advanced Network Scanner - A multithreaded port scanner and banner grabber."
    )
    
    parser.add_argument(
        '--target', 
        required=True, 
        help="Target IP address or Domain name (e.g., 192.168.1.1 or google.com)"
    )
    parser.add_argument(
        '--start', 
        type=int, 
        default=1, 
        help="Starting port number (default: 1)"
    )
    parser.add_argument(
        '--end', 
        type=int, 
        default=1024, 
        help="Ending port number (default: 1024)"
    )
    parser.add_argument(
        '--threads', 
        type=int, 
        default=100, 
        help="Number of threads to use (default: 100)"
    )

    args = parser.parse_args()

    # Assign globals
    raw_target = args.target
    start_port = args.start
    end_port = args.end
    NUM_THREADS = args.threads

    # Validate inputs
    if start_port < 1 or end_port > 65535:
        print("[-] Error: Ports must be between 1 and 65535.")
        sys.exit(1)
    
    if NUM_THREADS < 1:
        print("[-] Error: Thread count must be at least 1.")
        sys.exit(1)

    # Resolve Target
    TARGET_IP = resolve_target(raw_target)

    # Start Scan
    try:
        start_scan()
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user.")
        sys.exit(0)

if __name__ == "__main__":
    main()