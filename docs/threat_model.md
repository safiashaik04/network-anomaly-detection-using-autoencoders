# Threat Model

## 1. What we are protecting
An IoT network, such as a smart home or small office: cameras, sensors, smart plugs and hubs, and the services they talk to. IoT devices are attractive targets because they are numerous, often poorly patched and rarely monitored.

## 2. Where the detector sits
A monitoring point at the network gateway or a mirrored switch port. It sees **traffic metadata** (packet sizes, rates, TCP flags, protocol mix, timing), **not payloads**. It is passive: it raises alerts but does not block traffic itself.

## 3. Attacker goals and techniques in scope

| Category | What the attacker wants | MITRE ATT&CK | What it looks like in traffic |
|---|---|---|---|
| Recon | Map devices and open ports | T1046 Network Service Discovery | many short connections, many ports/hosts, SYN/RST-heavy |
| DoS | Knock one device or service offline | T1499 Endpoint DoS | very high packet rate from one source, flag floods |
| DDoS | Same, from many sources | T1498 Network DoS | very high aggregate rate, many sources |
| Brute Force | Guess credentials | T1110 Brute Force | repeated short sessions to a login service |
| Web | Exploit a device's web interface (SQLi, XSS, command injection, malicious upload) | T1190 Exploit Public-Facing Application | unusual HTTP request patterns and sizes |
| Spoofing | Intercept or redirect traffic (ARP/DNS spoofing) | T1557 Adversary-in-the-Middle | abnormal ARP/DNS volume and patterns |
| Mirai | Recruit devices into a botnet and launch floods | T1584.005 Botnet | flood traffic originating from IoT devices themselves |

## 4. Out of scope (limitations)
- **Payload-level attacks** that look normal in metadata, e.g. a single malicious request in an otherwise normal session.
- **Encrypted malicious content:** we only see timing and size, not content.
- **Insider misuse** through normal-looking channels.
- **Attacks absent from the dataset**, beyond what the autoencoder can generalise to. We test this with the zero-day experiment.

## 5. Assumptions and risks to the detector itself
- **Clean baseline:** the autoencoder assumes its "normal" training traffic is attack-free. If an attacker was already active during collection, their traffic is learned as normal (**poisoning**). The poisoning experiment measures this.
- **Evasion:** an attacker can slow down or shape traffic to look normal (low-and-slow). We compare detection of slow versus loud attacks where the data allows.
- **Alert fatigue:** even a small false-positive rate produces many alerts at network scale. We report the expected false alerts per day.
- **Dataset realism:** CICIoT2023 is a lab testbed. Some features may separate classes because of how the data was recorded, not because of attack behaviour. The shortcut check in the data exploration looks for this.

## 6. Response model
Each alert carries the attack category, ATT&CK technique, severity, the most abnormal features, and LLM-generated remediation steps (e.g. block the source, rate-limit, isolate the device, check credentials). A human analyst makes the final decision.
