# Evaluation results

## 1. Attack-type classifier

Backend: sklearn-hgb. Trained on 492,295 rows. Below 60% confidence it answers **Unknown**.

**Classifier alone (every test row):** accuracy 0.844, macro F1 0.758

| Class | Precision | Recall | F1 | Test rows |
|---|---|---|---|---|
| Benign | 0.857 | 0.822 | 0.839 | 89,731 |
| DDoS | 0.889 | 0.957 | 0.922 | 122,447 |
| DoS | 0.843 | 0.660 | 0.741 | 43,254 |
| Mirai | 1.000 | 0.998 | 0.999 | 35,891 |
| Recon | 0.643 | 0.790 | 0.709 | 48,518 |
| Spoofing | 0.901 | 0.845 | 0.872 | 22,970 |
| Web | 0.617 | 0.378 | 0.469 | 9,893 |
| BruteForce | 0.700 | 0.406 | 0.514 | 5,225 |

## 2. Full pipeline (autoencoder flags → classifier names)

| Outcome for attack rows | Share |
|---|---|
| Caught + correctly named | 52.7% |
| Missed | 37.7% |
| Caught as Unknown | 6.0% |
| Caught, wrong type | 3.6% |
| Caught, then dismissed | 0.0% |

Normal rows: {'Correctly ignored': 88913, 'False alarm raised': 652, 'False alarm dismissed': 166}

Per attack type:

| Type | Caught + named | Wrong type | Unknown | Dismissed | Missed |
|---|---|---|---|---|---|
| DDoS | 72.4% | 1.6% | 6.6% | 0.0% | 19.4% |
| DoS | 48.7% | 18.4% | 18.2% | 0.0% | 14.7% |
| Mirai | 70.8% | 0.0% | 0.0% | 0.0% | 29.1% |
| Recon | 30.7% | 0.2% | 1.4% | 0.0% | 67.7% |
| Spoofing | 2.6% | 0.3% | 0.5% | 0.0% | 96.6% |
| Web | 3.6% | 1.5% | 2.6% | 0.0% | 92.4% |
| BruteForce | 19.5% | 2.2% | 2.6% | 0.1% | 75.6% |

### Hybrid alerting: autoencoder flag OR confident classifier

| Rule | Attacks detected | False alarms | Spoofing | Web | BruteForce |
|---|---|---|---|---|---|
| Autoencoder alone | 62.3% | 0.91% | - | - | - |
| + classifier ≥ 0.6 | 89.6% | 7.37% | 82.9% | 45.2% | 47.4% |
| + classifier ≥ 0.9 | 80.1% | 1.07% | 76.3% | 18.4% | 32.8% |
| + classifier ≥ 0.99 | 76.9% | 0.91% | 69.0% | 12.1% | 28.0% |

## 3. Zero-day test (classifier never saw this attack type)

| Held-out type | Autoencoder caught | → Unknown | → Wrong type (most common) | → Dismissed as Benign | Median confidence: unseen vs known |
|---|---|---|---|---|---|
| DDoS | 80.6% | 13.0% | 67.5% (DoS) | 0.0% | 1.00 vs 1.00 |
| DoS | 85.3% | 0.2% | 85.0% (DDoS) | 0.0% | 1.00 vs 1.00 |
| Mirai | 70.9% | 0.5% | 70.3% (DDoS) | 0.0% | 0.91 vs 0.96 |
| Recon | 32.3% | 9.6% | 21.7% (DoS) | 0.9% | 0.69 vs 1.00 |
| Spoofing | 3.4% | 1.8% | 1.6% (Recon) | 0.0% | 0.56 vs 0.99 |
| Web | 7.6% | 2.9% | 4.6% (Recon) | 0.1% | 0.62 vs 1.00 |
| BruteForce | 24.4% | 2.7% | 21.1% (Recon) | 0.6% | 0.64 vs 0.99 |

## 4. Poisoning test

| Scenario | Attacks detected | False alarms | DDoS | DoS | Mirai | Recon | Spoofing | Web | BruteForce |
|---|---|---|---|---|---|---|---|---|---|
| Clean (no poisoning) | 62.3% | 0.91% | 80.6% | 85.3% | 70.9% | 32.3% | 3.4% | 7.6% | 24.4% |
| Random attacks 1% | 17.9% | 0.95% | 18.8% | 41.0% | 3.4% | 15.8% | 2.7% | 5.0% | 18.2% |
| Random attacks 5% | 5.2% | 0.94% | 4.5% | 6.5% | 1.2% | 8.5% | 2.9% | 4.4% | 18.5% |
| Random attacks 10% | 9.2% | 0.99% | 8.3% | 24.2% | 1.0% | 6.7% | 4.9% | 6.4% | 12.7% |
| Targeted Mirai 1% | 49.6% | 0.97% | 77.3% | 72.5% | 2.0% | 28.3% | 2.8% | 4.8% | 26.1% |
| Targeted Mirai 5% | 47.2% | 1.04% | 73.9% | 62.9% | 0.6% | 31.2% | 4.5% | 5.4% | 27.2% |

## 5. Alert volume (autoencoder)

Rows are short packet windows, so traffic sizes are rough assumptions: Smart home ≈ 100,000 windows/day, Small office ≈ 1,000,000 windows/day, Large network ≈ 10,000,000 windows/day.

| Threshold | False alarm rate | Attacks detected | False alerts/day (Smart home) | False alerts/day (Small office) | False alerts/day (Large network) |
|---|---|---|---|---|---|
| 90th | 9.68% | 83.6% | 9,682 | 96,823 | 968,227 |
| 95th | 4.82% | 75.8% | 4,823 | 48,233 | 482,331 |
| 97th | 2.84% | 72.6% | 2,840 | 28,396 | 283,960 |
| 98th | 1.88% | 68.6% | 1,885 | 18,845 | 188,452 |
| 99th | 0.91% | 62.3% | 912 | 9,116 | 91,161 |
| 99.5th | 0.47% | 55.4% | 471 | 4,714 | 47,141 |
| 99.9th | 0.09% | 40.3% | 89 | 892 | 8,916 |

## 6. Detection per attack type (all 33)

| Attack | Category | Test rows | Autoencoder | PCA reconstruction | Isolation Forest | One-Class SVM |
|---|---|---|---|---|---|---|
| MITM-ArpSpoofing | Spoofing | 11,210 | 2.4% | 1.3% | 7.7% | 4.1% |
| DDoS-UDP_Flood | DDoS | 9,386 | 4.1% | 0.0% | 91.0% | 91.4% |
| DNS_Spoofing | Spoofing | 11,760 | 4.3% | 2.2% | 10.4% | 7.9% |
| CommandInjection | Web | 2,155 | 6.5% | 3.1% | 10.3% | 7.4% |
| XSS | Web | 1,538 | 6.9% | 3.7% | 10.7% | 7.6% |
| BrowserHijacking | Web | 2,315 | 7.2% | 1.8% | 5.7% | 4.0% |
| VulnerabilityScan | Recon | 11,987 | 8.5% | 5.9% | 8.0% | 9.2% |
| Backdoor_Malware | Web | 1,286 | 8.6% | 4.4% | 10.0% | 10.3% |
| SqlInjection | Web | 2,098 | 8.7% | 2.1% | 8.1% | 8.2% |
| Uploading_Attack | Web | 501 | 10.2% | 3.6% | 14.2% | 13.2% |
| Mirai-udpplain | Mirai | 11,959 | 13.7% | 0.0% | 54.8% | 0.3% |
| Recon-PingSweep | Recon | 905 | 13.9% | 4.8% | 17.8% | 15.8% |
| DDoS-PSHACK_FLOOD | DDoS | 10,171 | 19.6% | 21.0% | 20.6% | 99.9% |
| DictionaryBruteForce | BruteForce | 5,225 | 24.4% | 23.8% | 7.6% | 32.4% |
| Recon-OSScan | Recon | 11,866 | 27.5% | 24.5% | 6.6% | 29.2% |
| Recon-PortScan | Recon | 11,813 | 38.4% | 35.2% | 11.8% | 40.6% |
| DDoS-SlowLoris | DDoS | 9,370 | 41.2% | 10.4% | 1.3% | 27.6% |
| DoS-UDP_Flood | DoS | 10,322 | 48.6% | 0.0% | 68.8% | 24.4% |
| Recon-HostDiscovery | Recon | 11,947 | 56.2% | 52.1% | 36.1% | 56.9% |
| DoS-HTTP_Flood | DoS | 11,969 | 91.8% | 50.7% | 11.1% | 76.6% |
| DDoS-HTTP_Flood | DDoS | 11,516 | 95.5% | 32.4% | 20.6% | 82.0% |
| DDoS-UDP_Fragmentation | DDoS | 11,988 | 97.9% | 0.1% | 25.0% | 92.8% |
| DDoS-ACK_Fragmentation | DDoS | 11,995 | 98.6% | 0.0% | 0.1% | 0.6% |
| DDoS-ICMP_Fragmentation | DDoS | 11,997 | 99.0% | 98.8% | 90.8% | 99.0% |
| Mirai-greeth_flood | Mirai | 11,957 | 99.4% | 66.4% | 49.9% | 99.6% |
| Mirai-greip_flood | Mirai | 11,975 | 99.4% | 56.7% | 46.5% | 99.4% |
| DoS-SYN_Flood | DoS | 10,251 | 99.5% | 99.4% | 14.6% | 99.5% |
| DoS-TCP_Flood | DoS | 10,712 | 99.7% | 0.0% | 0.0% | 96.0% |
| DDoS-RSTFINFLOOD | DDoS | 9,207 | 99.8% | 99.8% | 97.8% | 99.8% |
| DDoS-TCP_Flood | DDoS | 8,627 | 99.9% | 0.0% | 0.0% | 99.6% |
| DDoS-ICMP_Flood | DDoS | 8,942 | 99.9% | 99.9% | 99.7% | 99.9% |
| DDoS-SynonymousIP_Flood | DDoS | 9,183 | 100.0% | 99.9% | 0.1% | 99.9% |
| DDoS-SYN_Flood | DDoS | 10,065 | 100.0% | 100.0% | 7.6% | 100.0% |

Charts: `reports/figures/`
