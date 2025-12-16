import socket
import requests
from datetime import datetime

# ---------------- SERVICES ----------------
COMMON_SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    8080: "HTTP-ALT"
}

RISK_LEVELS = {
    "FTP": "HIGH",
    "Telnet": "HIGH",
    "HTTP": "MEDIUM",
    "SMTP": "MEDIUM",
    "HTTPS": "LOW",
    "SSH": "LOW"
}

# ---------------- PORT SCAN ----------------
def scan_ports(target, start, end):
    open_ports = []
    for port in range(start, end + 1):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.4)
            if s.connect_ex((target, port)) == 0:
                open_ports.append(port)
            s.close()
        except:
            pass
    return open_ports

# ---------------- SERVICE + RISK ----------------
def analyze_ports(open_ports):
    results = []
    for port in open_ports:
        service = COMMON_SERVICES.get(port, "Unknown")
        risk = RISK_LEVELS.get(service, "MEDIUM")
        results.append((port, service, risk))
    return results

# ---------------- HTTP BANNER ----------------
def get_http_banner(target):
    try:
        s = socket.socket()
        s.settimeout(2)
        s.connect((target, 80))
        s.send(f"HEAD / HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        data = s.recv(4096).decode(errors="ignore")
        s.close()
        for line in data.split("\n"):
            if "Server:" in line:
                return line.strip()
    except:
        return "Hidden / Not Available"

# ---------------- LOCATION ----------------
def get_location(ip):
    try:
        res = requests.get(f"http://ip-api.com/json/{ip}", timeout=5).json()
        return {
            "Country": res.get("country"),
            "Region": res.get("regionName"),
            "City": res.get("city"),
            "ISP": res.get("isp")
        }
    except:
        return None

# ---------------- REPORT ----------------
def save_report(target, ip, results, location, banner):
    filename = f"scan_report_{target}.txt"
    with open(filename, "w", encoding="utf-8") as f:

        f.write("CYBERSECURITY SCAN REPORT\n")
        f.write("="*40 + "\n")
        f.write(f"Target: {target}\n")
        f.write(f"IP Address: {ip}\n")
        f.write(f"Scan Time: {datetime.now()}\n\n")

        f.write("OPEN PORTS:\n")
        for port, service, risk in results:
            f.write(f"Port {port} → {service} → Risk: {risk}\n")

        if banner:
            f.write(f"\nHTTP Server Banner: {banner}\n")

        if location:
            f.write("\nSERVER LOCATION:\n")
            for k, v in location.items():
                f.write(f"{k}: {v}\n")

    print(f"\n📄 Report saved as: {filename}")

# ---------------- MAIN ----------------
target = input("Enter target domain/IP: ")
print("\nChoose Scan Type:")
print("1. Quick Scan (1–1024)")
print("2. Full Scan (1–49151)")
print("3. Custom Port Scan")

choice = input("Enter choice (1/2/3): ")

if choice == "1":
    start_port, end_port = 1, 1024

elif choice == "2":
    start_port, end_port = 1, 49151

elif choice == "3":
    start_port = int(input("Enter start port: "))
    end_port = int(input("Enter end port: "))

    if start_port < 1 or end_port > 65535 or start_port > end_port:
        print("❌ Invalid port range. Ports must be between 1 and 65535.")
        exit()

else:
    print("❌ Invalid choice")
    exit()


print("\n🔍 Scanning...\n")
open_ports = scan_ports(target, start_port, end_port)
results = analyze_ports(open_ports)

for port, service, risk in results:
    print(f"Port {port} OPEN → {service} → Risk: {risk}")

ip = socket.gethostbyname(target)
banner = get_http_banner(target) if 80 in open_ports else None
location = get_location(ip)

save_report(target, ip, results, location, banner)

print("\n✅ Scan Completed Successfully")
