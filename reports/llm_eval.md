# AI alert analyst: evaluation

Model: openai/gpt-oss-120b · 20 of 20 answered by the LLM · median latency 0.77 s

| Check | Pass rate |
|---|---|
| valid_reply | 100% |
| consistent_type | 95% |
| grounded_in_features | 100% |
| no_invented_details | 100% |

Optional manual rating: fill in Accuracy and Usefulness (1–5) for each alert below.

| # | Window | Type | Truth | Accuracy (1-5) | Usefulness (1-5) |
|---|---|---|---|---|---|
| 1 | 520 | BruteForce | DictionaryBruteForce |  |  |
| 2 | 806 | DDoS | DDoS-SYN_Flood |  |  |
| 3 | 911 | DoS | DDoS-SYN_Flood |  |  |
| 4 | 1151 | Mirai | Mirai-greeth_flood |  |  |
| 5 | 376 | Recon | Recon-PortScan |  |  |
| 6 | 1069 | Spoofing | MITM-ArpSpoofing |  |  |
| 7 | 937 | Unknown | DDoS-SYN_Flood |  |  |
| 8 | 1487 | Web | SqlInjection |  |  |
| 9 | 574 | BruteForce | DictionaryBruteForce |  |  |
| 10 | 851 | DDoS | DDoS-SYN_Flood |  |  |
| 11 | 880 | DoS | DDoS-SYN_Flood |  |  |
| 12 | 1187 | Mirai | Mirai-greeth_flood |  |  |
| 13 | 465 | Recon | Recon-PortScan |  |  |
| 14 | 1136 | Spoofing | MITM-ArpSpoofing |  |  |
| 15 | 971 | Unknown | DDoS-SYN_Flood |  |  |
| 16 | 526 | BruteForce | DictionaryBruteForce |  |  |
| 17 | 919 | DDoS | DDoS-SYN_Flood |  |  |
| 18 | 879 | DoS | DDoS-SYN_Flood |  |  |
| 19 | 1160 | Mirai | Mirai-greeth_flood |  |  |
| 20 | 739 | Unknown | BenignTraffic |  |  |

### 1. Window 520: High BruteForce (T1110 Brute Force), truth: DictionaryBruteForce
*Detected by Autoencoder + classifier, confidence 100%, top features: ece_flag_number 1096.5x, Rate 689.0x, rst_flag_number 204.4x*

**Summary:** A high‑severity brute‑force attack is likely underway, targeting IoT devices with an unusually high packet rate and many TCP ECE and RST flags.

**Why flagged:** The autoencoder flagged extreme spikes in ece_flag_number (≈1100×), Rate (≈689×), and rst_flag_number (≈204×), which are typical of aggressive login‑guessing traffic.

**Remediation:**
- Immediately block or rate‑limit the offending source IP(s) at the edge firewall
- Enforce account lockout or credential throttling on the targeted IoT devices
- Reset passwords or rotate credentials for affected devices
- Enable logging and continuous monitoring for further brute‑force attempts

_Source: cache (openai/gpt-oss-120b, 1.33 s). Checks failed: none_

### 2. Window 806: High DDoS (T1498 Network Denial of Service), truth: DDoS-SYN_Flood
*Detected by Autoencoder, confidence 68%, top features: IRC 525.0x, ack_flag_number 203.4x, HTTP 164.8x*

**Summary:** The autoencoder flagged a high‑severity DDoS event, likely overwhelming the IoT network with abnormal IRC, HTTP and ACK‑heavy traffic.

**Why flagged:** The share of IRC, TCP ACK packets, and HTTP traffic are each hundreds of times higher than normal, indicating a flood.

**Remediation:**
- Activate network‑level rate limiting or DDoS protection on the affected segments
- Identify and block source IPs or subnets generating the IRC/HTTP flood
- Isolate or quarantine suspicious IoT devices until traffic normalizes
- Increase logging and monitor traffic patterns for further spikes

**Caveat:** Classifier confidence is moderate (0.678), so the exact attack vector may be uncertain.

_Source: groq (openai/gpt-oss-120b, 1.04 s). Checks failed: none_

### 3. Window 911: High DoS (T1499 Endpoint Denial of Service), truth: DDoS-SYN_Flood
*Detected by Autoencoder, confidence 66%, top features: IRC 511.6x, ack_flag_number 202.7x, HTTP 162.3x*

**Summary:** The autoencoder flagged a high‑severity Denial‑of‑Service event, likely a flood of IRC, HTTP and ACK traffic overwhelming the endpoint.

**Why flagged:** The share of IRC, TCP ACK, and HTTP traffic is hundreds of times higher than normal, indicating a traffic‑volume attack.

**Remediation:**
- Immediately rate‑limit or block outbound IRC and HTTP traffic from the affected device
- Isolate the compromised IoT node from the network to stop the flood
- Apply ACLs or firewall rules to drop excessive ACK packets
- Inspect the device for malware and reinstall firmware if needed

**Caveat:** Classifier confidence is moderate (0.66), so the exact attack vector is uncertain.

_Source: groq (openai/gpt-oss-120b, 0.7 s). Checks failed: consistent_type_

### 4. Window 1151: Critical Mirai (T1584.005 Compromise Infrastructure: Botnet), truth: Mirai-greeth_flood
*Detected by Autoencoder + classifier, confidence 100%, top features: Header_Length 1574.1x, UDP 544.1x, ece_flag_number 60.6x*

**Summary:** A device is likely participating in a Mirai botnet, generating a critical threat,

**Why flagged:** Header length, UDP packet share, and TCP ECE flag rates are orders of magnitude above normal, indicating botnet traffic patterns.

**Remediation:**
- Immediately isolate the affected IoT device from the network
- Block outbound traffic to known Mirai C2 servers and drop suspicious UDP/TCP packets
- Apply latest firmware patches and change default credentials on the device
- Enable continuous monitoring and rate‑limit anomalous traffic

_Source: groq (openai/gpt-oss-120b, 0.63 s). Checks failed: none_

### 5. Window 376: Medium Recon (T1046 Network Service Discovery), truth: Recon-PortScan
*Detected by Autoencoder + classifier, confidence 100%, top features: IRC 330.6x, Rate 324.4x, ack_flag_number 236.6x*

**Summary:** The device is likely performing network reconnaissance, generating unusually high IRC traffic, packet rate, and ACK flags, rated medium severity.

**Why flagged:** The autoencoder flagged extreme spikes in IRC share, packet rate, and ACK‑flag packets, indicating atypical scanning behavior.

**Remediation:**
- Immediately isolate or quarantine the affected IoT device
- Block outbound IRC traffic at the firewall
- Limit the device's packet rate or apply rate‑limiting rules
- Review and update IDS/IPS signatures for reconnaissance patterns

_Source: groq (openai/gpt-oss-120b, 0.68 s). Checks failed: none_

### 6. Window 1069: High Spoofing (T1557 Adversary-in-the-Middle), truth: MITM-ArpSpoofing
*Detected by Classifier, confidence 100%, top features: Max 3.8x, Tot size 3.8x, AVG 3.7x*

**Summary:** A high‑severity spoofing event is likely occurring, indicating an adversary‑in‑the‑middle attack on IoT devices.

**Why flagged:** Abnormally large packet size metrics (Max, Tot size, AVG) were 3.7‑3.8× higher than normal, suggesting forged traffic.

**Remediation:**
- Isolate the affected segment or device immediately
- Validate and enforce MAC/IP binding or certificate‑based authentication
- Update the device firmware and apply any security patches
- Enable strict network segmentation and continuous traffic monitoring

_Source: groq (openai/gpt-oss-120b, 0.74 s). Checks failed: none_

### 7. Window 937: Medium Unknown (n/a), truth: DDoS-SYN_Flood
*Detected by Autoencoder, confidence 52%, top features: IRC 702.2x, ack_flag_number 192.3x, syn_flag_number 178.5x*

**Summary:** Unusual surge in IRC traffic combined with a spike in TCP ACK and SYN packets suggests a possible botnet command channel or scanning activity; severity is medium but alert tier is high.

**Why flagged:** The autoencoder saw IRC share 702×, ACK flag share 192×, and SYN flag share 178× higher than normal, indicating abnormal protocol use and connection attempts.

**Remediation:**
- Isolate the affected IoT segment from the network immediately
- Block outbound IRC (port 6667) and related traffic at the firewall
- Inspect the devices generating the traffic for malware and reset/reimage them
- Update IDS signatures and enable stricter outbound traffic controls

**Caveat:** The attack type is uncertain due to low classifier confidence.

_Source: groq (openai/gpt-oss-120b, 0.75 s). Checks failed: none_

### 8. Window 1487: High Web (T1190 Exploit Public-Facing Application), truth: SqlInjection
*Detected by Autoencoder + classifier, confidence 100%, top features: HTTP 87.1x, HTTPS 34.5x, syn_flag_number 21.1x*

**Summary:** A high‑severity web‑based exploit is likely targeting a public‑facing IoT device, and the models are very confident it’s malicious.

**Why flagged:** The share of HTTP, HTTPS and TCP SYN packets is dozens of times higher than normal, indicating abnormal web traffic and scanning activity.

**Remediation:**
- Immediately isolate the affected IoT device from the network
- Block inbound HTTP/HTTPS traffic to the device at the firewall
- Apply any available firmware patches or security updates to the device
- Enable strict logging and monitor for further anomalous traffic

**Caveat:** Model confidence is high, but the exact exploit details are uncertain.

_Source: groq (openai/gpt-oss-120b, 0.81 s). Checks failed: none_

### 9. Window 574: High BruteForce (T1110 Brute Force), truth: DictionaryBruteForce
*Detected by Autoencoder + classifier, confidence 100%, top features: ece_flag_number 471.8x, psh_flag_number 203.6x, SSH 152.4x*

**Summary:** A high‑severity brute‑force attack is likely underway, targeting IoT devices via abnormal TCP flag usage and a surge in SSH traffic.

**Why flagged:** The autoencoder flagged extreme spikes in ECE and PSH flag shares and SSH traffic, far beyond normal patterns, indicating credential‑guessing attempts.

**Remediation:**
- Immediately block or rate‑limit the source IP(s) generating the anomalous traffic
- Enforce strong, unique passwords or key‑based authentication on all IoT devices
- Enable account lockout after a few failed login attempts
- Increase logging and monitor for further failed SSH connections

_Source: groq (openai/gpt-oss-120b, 0.77 s). Checks failed: none_

### 10. Window 851: High DDoS (T1498 Network Denial of Service), truth: DDoS-SYN_Flood
*Detected by Autoencoder, confidence 93%, top features: IRC 545.3x, ack_flag_number 208.2x, HTTP 163.9x*

**Summary:** A high‑severity DDoS attack is likely underway, overwhelming the network with abnormal IRC, ACK‑flagged TCP, and HTTP traffic.

**Why flagged:** The autoencoder saw IRC, ACK flag packets, and HTTP volumes many times above normal (545×, 208×, 164×).

**Remediation:**
- Block or rate‑limit inbound IRC and HTTP traffic from suspicious sources
- Apply TCP SYN/ACK flood mitigation rules on the firewall
- Enable upstream DDoS scrubbing or activate ISP mitigation services
- Monitor traffic baselines and adjust IDS thresholds

_Source: groq (openai/gpt-oss-120b, 0.62 s). Checks failed: none_

### 11. Window 880: High DoS (T1499 Endpoint Denial of Service), truth: DDoS-SYN_Flood
*Detected by Autoencoder, confidence 62%, top features: IRC 18383.0x, rst_flag_number 830.4x, syn_flag_number 526.2x*

**Summary:** A high‑severity DoS attack is likely underway, characterized by an extreme surge in IRC traffic and a flood of TCP SYN and RST packets.

**Why flagged:** The autoencoder flagged the traffic because IRC share is ~18,383× normal and SYN/RST flag shares are >500× normal, indicating a massive packet‑flood pattern.

**Remediation:**
- Identify and block the offending source IP(s) at the network edge
- Rate‑limit or temporarily disable IRC services on affected devices
- Apply TCP SYN/RST flood mitigation (e.g., SYN cookies, firewall rules)
- Increase monitoring and alerting on IoT gateway traffic

**Caveat:** Classifier confidence is moderate (0.621), so the exact attack vector may need verification.

_Source: groq (openai/gpt-oss-120b, 0.97 s). Checks failed: none_

### 12. Window 1187: Critical Mirai (T1584.005 Compromise Infrastructure: Botnet), truth: Mirai-greeth_flood
*Detected by Autoencoder + classifier, confidence 100%, top features: Header_Length 1354.0x, UDP 661.1x, Min 256.4x*

**Summary:** A device is likely part of a Mirai botnet generating abnormal traffic, and the alert is critical.

**Why flagged:** Header length, UDP share, and minimum packet size are far beyond normal values, indicating botnet-like packet patterns.

**Remediation:**
- Immediately isolate the affected IoT device from the network
- Block outbound traffic to known Mirai C2 servers or unusual UDP destinations
- Apply latest firmware patches and change default credentials on the device
- Enable continuous monitoring for similar anomalies on other devices

_Source: groq (openai/gpt-oss-120b, 0.78 s). Checks failed: none_

### 13. Window 465: Medium Recon (T1046 Network Service Discovery), truth: Recon-PortScan
*Detected by Autoencoder + classifier, confidence 100%, top features: ICMP 1017.3x, ack_flag_number 228.8x, HTTPS 93.2x*

**Summary:** The model detected a medium‑severity reconnaissance sweep, likely probing network services via unusually high ICMP, TCP ACK, and HTTPS traffic.

**Why flagged:** ICMP, ACK flag, and HTTPS share are each thousands of times higher than normal, indicating systematic scanning behavior.

**Remediation:**
- Isolate or block the source device/IP at the network edge
- Disable or rate‑limit unnecessary ICMP traffic on the segment
- Review firewall rules to restrict unexpected HTTPS connections from the device
- Enable continuous monitoring for further anomalous traffic from the same source

_Source: groq (openai/gpt-oss-120b, 0.63 s). Checks failed: none_

### 14. Window 1136: High Spoofing (T1557 Adversary-in-the-Middle), truth: MITM-ArpSpoofing
*Detected by Classifier, confidence 100%, top features: Min 16.1x, Max 4.5x, Rate 4.4x*

**Summary:** A high‑severity spoofing event (MITRE T1557) was detected, indicating a likely man‑in‑the‑middle attempt on the IoT segment.

**Why flagged:** Abnormally low minimum packet size, unusually high maximum packet size, and elevated packet rate suggest crafted traffic typical of spoofed communications.

**Remediation:**
- Immediately isolate the affected IoT device or segment from the network
- Check and correct ARP/DHCP tables for duplicate or unexpected MAC‑IP bindings
- Apply or update mutual authentication (e.g., TLS, device certificates) and enforce strong network‑level encryption
- Review and patch firmware on the device and enable continuous traffic monitoring for similar patterns

_Source: groq (openai/gpt-oss-120b, 0.75 s). Checks failed: none_

### 15. Window 971: Medium Unknown (n/a), truth: DDoS-SYN_Flood
*Detected by Autoencoder, confidence 55%, top features: IRC 531.2x, ack_flag_number 189.2x, HTTP 164.6x*

**Summary:** The device is generating an unusually high proportion of IRC, TCP ACK, and HTTP traffic, indicating potentially malicious activity of medium severity, though the exact attack type is uncertain.

**Why flagged:** The autoencoder flagged extreme reconstruction errors on IRC (531×), ACK flag count (189×), and HTTP (165×) shares, showing traffic patterns far from normal.

**Remediation:**
- Isolate or quarantine the affected IoT device immediately
- Block outbound IRC and unexpected HTTP traffic from the device at the firewall
- Inspect the device for compromised processes or unauthorized services
- Update the device firmware and apply security patches

**Caveat:** The model could not confidently identify the attack type.

_Source: groq (openai/gpt-oss-120b, 0.88 s). Checks failed: none_

### 16. Window 526: High BruteForce (T1110 Brute Force), truth: DictionaryBruteForce
*Detected by Autoencoder + classifier, confidence 100%, top features: DNS 122.6x, psh_flag_number 86.0x, syn_flag_number 49.4x*

**Summary:** A high‑severity brute‑force attack is underway, targeting IoT devices with an unusually high volume of DNS queries and TCP flag activity.

**Why flagged:** The DNS share, PSH flag count, and SYN flag count are each dozens of times higher than normal, indicating automated credential‑guessing traffic.

**Remediation:**
- Immediately block or rate‑limit the offending source IP(s) at the firewall
- Enforce account lockout or throttling on authentication services for IoT devices
- Verify and strengthen device credentials (unique, complex passwords or certificates)
- Enable continuous monitoring and alerting for repeated authentication failures

_Source: groq (openai/gpt-oss-120b, 0.73 s). Checks failed: none_

### 17. Window 919: High DDoS (T1498 Network Denial of Service), truth: DDoS-SYN_Flood
*Detected by Autoencoder, confidence 65%, top features: IRC 535.3x, ack_flag_number 205.9x, HTTP 164.2x*

**Summary:** The autoencoder flagged a high‑severity DDoS event, likely flooding the network with IRC, HTTP and ACK‑heavy traffic.

**Why flagged:** Abnormally high shares of IRC, TCP ACK packets, and HTTP traffic (hundreds of times normal) indicate a flood.

**Remediation:**
- Identify and block source IPs generating the IRC/HTTP flood
- Apply rate‑limiting or QoS rules for IRC, HTTP, and ACK traffic
- Enable upstream DDoS mitigation or scrubbing service
- Increase monitoring of traffic patterns and alert thresholds

**Caveat:** Classifier confidence is moderate (0.647), so the exact attack vector may be uncertain.

_Source: groq (openai/gpt-oss-120b, 0.82 s). Checks failed: none_

### 18. Window 879: High DoS (T1499 Endpoint Denial of Service), truth: DDoS-SYN_Flood
*Detected by Autoencoder, confidence 66%, top features: IRC 16813.6x, syn_flag_number 2846.6x, rst_flag_number 1358.4x*

**Summary:** The autoencoder flagged a high‑severity DoS event, likely a flood of IRC‑based traffic with excessive SYN and RST packets, indicating a denial‑of‑service attack on the network.

**Why flagged:** The IRC share, SYN flag count, and RST flag count are each thousands of times higher than normal, suggesting massive connection‑reset and flood activity.

**Remediation:**
- Identify and isolate the source IP(s) generating the IRC flood and block them at the firewall
- Apply rate‑limiting or QoS rules for IRC and TCP SYN/RST traffic on affected segments
- Disable or restrict IRC services on IoT devices until the attack subsides
- Increase monitoring of TCP flag anomalies and alert on further spikes

**Caveat:** Classifier confidence is moderate (0.658), so the exact attack vector may need verification.

_Source: groq (openai/gpt-oss-120b, 1.02 s). Checks failed: none_

### 19. Window 1160: Critical Mirai (T1584.005 Compromise Infrastructure: Botnet), truth: Mirai-greeth_flood
*Detected by Autoencoder + classifier, confidence 100%, top features: Header_Length 1299.9x, UDP 660.8x, Min 182.5x*

**Summary:** A critical Mirai botnet infection is likely active on the IoT device, posing a severe threat.

**Why flagged:** Header length, UDP share, and minimum packet size are dramatically higher than normal, indicating Mirai‑style traffic patterns.

**Remediation:**
- Immediately isolate the affected device from the network
- Block outbound traffic to known C2/IPs and stop scanning ports
- Apply latest firmware and reset device credentials
- Run a full malware scan and reinstall clean firmware if needed

_Source: groq (openai/gpt-oss-120b, 1.95 s). Checks failed: none_

### 20. Window 739: Medium Unknown (n/a), truth: BenignTraffic
*Detected by Autoencoder, confidence 50%, top features: ICMP 1197.3x, rst_flag_number 92.5x, syn_flag_number 46.8x*

**Summary:** The network is seeing an unusually high volume of ICMP traffic together with spikes in TCP RST and SYN flags, indicating possible scanning or flood activity; severity is medium but flagged as high priority.

**Why flagged:** ICMP share is ~1200× normal and RST/SYN flag shares are 93× and 47× normal, suggesting abnormal packet‑type distribution.

**Remediation:**
- Block or rate‑limit ICMP traffic from the offending source(s)
- Inspect and possibly block hosts generating excessive RST/SYN packets
- Enable logging and capture packets for deeper analysis
- Review firewall rules and tighten inbound TCP connection policies

**Caveat:** The classifier confidence is low and the attack type is unknown, so the exact nature of the threat is uncertain.

_Source: groq (openai/gpt-oss-120b, 3.0 s). Checks failed: none_
