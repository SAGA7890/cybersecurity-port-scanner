from flask import Flask, render_template, request
import socket, requests

app = Flask(__name__)

COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 3306: "MySQL", 8080: "HTTP-ALT"
}

RISK = {
    "FTP": "HIGH", "Telnet": "HIGH",
    "HTTP": "MEDIUM", "SMTP": "MEDIUM",
    "HTTPS": "LOW", "SSH": "LOW"
}

def scan_ports(target, start, end):
    open_ports = []
    for port in range(start, end + 1):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.3)
            if s.connect_ex((target, port)) == 0:
                open_ports.append(port)
            s.close()
        except:
            pass
    return open_ports

def get_location(ip):
    try:
        data = requests.get(f"http://ip-api.com/json/{ip}", timeout=5).json()
        return f"{data.get('country')} | {data.get('regionName')} | {data.get('isp')}"
    except:
        return "Not Available"

@app.route("/", methods=["GET", "POST"])
def index():
    results = []
    location = ""
    if request.method == "POST":
        target = request.form["target"]
        scan_type = request.form["scan"]

        if scan_type == "quick":
            start, end = 1, 1024
        elif scan_type == "full":
            start, end = 1, 49151
        else:
            start = int(request.form["start"])
            end = int(request.form["end"])

        ip = socket.gethostbyname(target)
        ports = scan_ports(target, start, end)
        location = get_location(ip)

        for p in ports:
            service = COMMON_SERVICES.get(p, "Unknown")
            risk = RISK.get(service, "MEDIUM")
            results.append((p, service, risk))

    return render_template("index.html", results=results, location=location)

if __name__ == "__main__":
    app.run(debug=True)
