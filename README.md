# PortHunter
A fast multithreaded Python-based port scanning tool designed to identify open ports and analyze network services for cybersecurity testing and learning purposes.
Here is a comprehensive, professional, and visually appealing `README.md` file for your **PortHunter** project.

You can save this content as `README.md` in the same directory as your Python script.

```markdown
# 🏹 PortHunter

![Python Version](https://img.shields.io/badge/python-3.6+-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)
![Status](https://img.shields.io/badge/status-active-success.svg)

**PortHunter** is a fast, multithreaded Python-based port scanning tool designed for cybersecurity enthusiasts and network administrators. It identifies open ports, analyzes running services via banner grabbing, and provides basic OS estimation for educational and testing purposes.

---

## 🚀 Features

*   **⚡ High-Speed Scanning:** Utilizes Python threading to scan hundreds of ports simultaneously.
*   **🌍 Flexible Targeting:** Accepts both IP addresses and Domain names (automatic DNS resolution).
*   **🔍 Service Detection:** Identifies common services (SSH, HTTP, FTP, etc.) and attempts to grab server banners.
*   **🤖 OS Estimation:** Uses heuristic analysis of open ports to estimate the target Operating System (Linux/Windows).
*   **💾 Automated Reporting:** Saves scan results to a timestamped text file for later analysis.
*   **🛡️ Beginner Friendly:** Clean code structure and CLI interface, perfect for learning network programming.

---

## 📋 Prerequisites

*   **Python 3.6 or higher**
*   No external dependencies required (uses only standard libraries: `socket`, `threading`, `argparse`, `datetime`).

---

## 🛠️ Installation

1.  Clone the repository or download the script:
    ```bash
    git clone https://github.com/yourusername/PortHunter.git
    cd PortHunter
    ```

2.  Ensure you have Python installed:
    ```bash
    python --version
    ```

3.  *(Optional)* Make the script executable (Linux/MacOS):
    ```bash
    chmod +x porthunter.py
    ```

---

## 📖 Usage

Run the script from your terminal using the following syntax:

```bash
python porthunter.py --target <TARGET_IP_OR_DOMAIN> [OPTIONS]
```

### Command-Line Arguments

| Argument | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `--target` | Yes | - | The target IP address (e.g., `192.168.1.1`) or Domain (e.g., `scanme.nmap.org`). |
| `--start` | No | `1` | The starting port number. |
| `--end` | No | `1024` | The ending port number. |
| `--threads` | No | `100` | Number of simultaneous threads to use for scanning. |

### Examples

**1. Quick Scan (Common Ports)**
Scans ports 1 to 1024 on a local IP with default settings.
```bash
python porthunter.py --target 192.168.1.5
```

**2. Full Port Range Scan**
Scans all 65,535 ports on a specific domain using 500 threads.
```bash
python porthunter.py --target example.com --start 1 --end 65535 --threads 500
```

**3. Specific Service Scan**
Scans only HTTP and HTTPS ports.
```bash
python porthunter.py --target 192.168.1.10 --start 80 --end 443
```

---

## 📊 Example Output

```text
[*] Starting scan on target: 192.168.1.5
[*] Scanning ports: 1 to 1024
[*] Using 100 threads...
[*] Please wait...

[+] Open Port: 22 (SSH)
[+] Open Port: 80 (HTTP)
    |__ Banner: nginx/1.18.0 (Ubuntu)
[+] Open Port: 3306 (MySQL)

========================================
Scan completed in 2.45 seconds.
Total open ports found: 3
Possible OS: Linux/Unix (High Probability)

[+] Results saved to: scan_results_2023-10-27_14-30-01.txt
```

---

## 🔒 Legal Disclaimer

**This tool is intended for educational and authorized testing purposes only.** 

*   Only scan networks and devices that you own or have explicit written permission to test.
*   Unauthorized port scanning is illegal in many jurisdictions and can be detected by intrusion detection systems (IDS).
*   The authors of this software are not responsible for any misuse or damage caused by this tool.

---

## 🤝 Contributing

Contributions, issues, and feature requests are welcome!

1.  Fork the Project
2.  Create your Feature Branch (`git checkout -b feature/AmazingFeature`)
3.  Commit your Changes (`git commit -m 'Add some AmazingFeature'`)
4.  Push to the Branch (`git push origin feature/AmazingFeature`)
5.  Open a Pull Request

---

## 📝 License

Distributed under the MIT License. See `LICENSE` for more information.

---

## 👨‍💻 Author

**Your Name** - *Initial Work* -https://github.com/rohitpawar-tech

---

*Built with ❤️ using Python*
```
