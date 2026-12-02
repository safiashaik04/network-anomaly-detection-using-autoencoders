# EDA summary (CICIoT2023 sample)

- Rows loaded: **1,382,371** (up to 600,000 benign, up to 30,000 per attack label) from the CICIoT2023 CSV folder
- Features: **39**

## Rows per category

| Category | Rows |
|---|---|
| Benign | 600,000 |
| DDoS | 352,216 |
| Recon | 122,262 |
| DoS | 120,000 |
| Mirai | 90,000 |
| Spoofing | 60,000 |
| Web | 24,829 |
| BruteForce | 13,064 |

## Rows per fine-grained label

| Label | Category | Rows |
|---|---|---|
| BenignTraffic | Benign | 600,000 |
| DDoS-ACK_Fragmentation | DDoS | 30,000 |
| Recon-HostDiscovery | Recon | 30,000 |
| DDoS-PSHACK_FLOOD | DDoS | 30,000 |
| DDoS-ICMP_Fragmentation | DDoS | 30,000 |
| DDoS-ICMP_Flood | DDoS | 30,000 |
| DDoS-RSTFINFLOOD | DDoS | 30,000 |
| DDoS-TCP_Flood | DDoS | 30,000 |
| DDoS-SynonymousIP_Flood | DDoS | 30,000 |
| DDoS-SYN_Flood | DDoS | 30,000 |
| DNS_Spoofing | Spoofing | 30,000 |
| DDoS-UDP_Fragmentation | DDoS | 30,000 |
| DDoS-UDP_Flood | DDoS | 30,000 |
| MITM-ArpSpoofing | Spoofing | 30,000 |
| DoS-UDP_Flood | DoS | 30,000 |
| DoS-TCP_Flood | DoS | 30,000 |
| DoS-SYN_Flood | DoS | 30,000 |
| DoS-HTTP_Flood | DoS | 30,000 |
| Mirai-greip_flood | Mirai | 30,000 |
| Recon-OSScan | Recon | 30,000 |
| Recon-PortScan | Recon | 30,000 |
| VulnerabilityScan | Recon | 30,000 |
| Mirai-udpplain | Mirai | 30,000 |
| Mirai-greeth_flood | Mirai | 30,000 |
| DDoS-HTTP_Flood | DDoS | 28,790 |
| DDoS-SlowLoris | DDoS | 23,426 |
| DictionaryBruteForce | BruteForce | 13,064 |
| BrowserHijacking | Web | 5,859 |
| CommandInjection | Web | 5,409 |
| SqlInjection | Web | 5,245 |
| XSS | Web | 3,846 |
| Backdoor_Malware | Web | 3,218 |
| Recon-PingSweep | Recon | 2,262 |
| Uploading_Attack | Web | 1,252 |

## Data quality

- Missing values: 108
- Infinite values: 60
- Duplicate rows: 63,621
- Constant columns (whole sample): none
- Constant columns (benign only): ['Telnet', 'SMTP']

## Single-feature separability (shortcut check)

A feature that alone separates benign from attack almost perfectly may be a dataset artifact (shortcut) rather than real attack behaviour. Review these before deciding `DROP_COLUMNS` in `src/config.py`.

| Feature | AUC alone |
|---|---|
| HTTPS | 0.895 |
| Number | 0.859 |
| ack_flag_number | 0.833 |
| IAT | 0.811 |
| Rate | 0.804 |
| Header_Length | 0.791 |
| Time_To_Live | 0.766 |
| Variance | 0.752 |
| Std | 0.752 |
| ack_count | 0.713 |
| Max | 0.712 |
| AVG | 0.693 |
| Tot size | 0.693 |
| psh_flag_number | 0.676 |
| Tot sum | 0.664 |

Flagged (AUC >= 0.99): none

### Per category: best single feature

| Category | Top features (AUC alone) |
|---|---|
| BruteForce | HTTPS 0.745, Max 0.654, SSH 0.652 |
| DDoS | Number 1.000, HTTPS 0.952, IAT 0.924 |
| DoS | Number 1.000, HTTPS 0.962, IAT 0.953 |
| Mirai | Number 1.000, Tot sum 0.999, Header_Length 0.997 |
| Recon | HTTPS 0.790, syn_flag_number 0.727, syn_count 0.727 |
| Spoofing | IAT 0.653, Rate 0.650, Time_To_Live 0.627 |
| Web | HTTPS 0.744, Header_Length 0.685, IAT 0.680 |

### Window size (`Number`) by category (median)

| Category | Median `Number` |
|---|---|
| Benign | 10 |
| BruteForce | 10 |
| DDoS | 100 |
| DoS | 100 |
| Mirai | 100 |
| Recon | 10 |
| Spoofing | 10 |
| Web | 10 |
