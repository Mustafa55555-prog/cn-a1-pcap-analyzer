# Computer Networks — Assignment 1 (Group Submission)

**Students:**  
- Mustafa Shahid (Qalam ID: 500889), CS-14B  
- Muhammad Bilal Atif (Qalam ID: 501863), CS-14B

This script analyzes a `.pcap` capture and reports:
1. Unique destination ports
2. Frequency table of destination ports
3. Top-N destination IP:port pairs

## How to Run
1) Install Python 3.9+ and Scapy:
```bash
pip install scapy
```
2) Execute on your capture:
```bash
python parse_pcap.py -i tests/Myowntest.pcap -n 20 --protocol all
```
3) Save artifacts for your report:
```bash
python parse_pcap.py -i tests/Myowntest.pcap --save outputs/run1
```

Options:
- `-i/--input`   path to `.pcap`
- `-n/--top`     number of rows to show (default 20)
- `--protocol`   `tcp` | `udp` | `all`
- `--cidr`       destination CIDR filter (repeatable)
- `--save`       write TXT/CSV/JSON with the given prefix
