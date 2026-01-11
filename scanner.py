import socket
import logging
from concurrent.futures import ThreadPoolExecutor

# -------------------------------
# Logging Configuration
# -------------------------------
logging.basicConfig(
    filename="scan_results.log",
    level=logging.INFO,
    format="%(asctime)s - %(message)s"
)

# -------------------------------
# Resolve Hostname Safely
# -------------------------------
def resolve_host(host):
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        print("❌ Invalid hostname or unreachable host")
        exit()

# -------------------------------
# Scan a Single TCP Port
# -------------------------------
def scan_port(host, port, timeout=1):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)

        result = sock.connect_ex((host, port))
        sock.close()

        if result == 0:
            return "OPEN"
        else:
            return "CLOSED"

    except socket.timeout:
        return "TIMEOUT"
    except Exception:
        return "ERROR"

# -------------------------------
# Print + Log Result
# -------------------------------
def print_result(host, port):
    status = scan_port(host, port)
    message = f"{host}:{port} -> {status}"
    print(message)
    logging.info(message)

# -------------------------------
# Main Scanner Logic
# -------------------------------
def main():
    print("\n=== TCP Port Scanner ===\n")

    host = input("Enter target host (IP or domain): ").strip()
    start_port = int(input("Enter start port: "))
    end_port = int(input("Enter end port: "))
    threads = int(input("Number of threads (recommended 50-200): "))

    ip = resolve_host(host)
    print(f"\n🔍 Scanning {ip} from port {start_port} to {end_port}\n")

    with ThreadPoolExecutor(max_workers=threads) as executor:
        for port in range(start_port, end_port + 1):
            executor.submit(print_result, ip, port)

    print("\n✅ Scan completed")
    print("📄 Results saved in scan_results.log\n")

# -------------------------------
# Program Entry Point
# -------------------------------
if __name__ == "__main__":
    main()