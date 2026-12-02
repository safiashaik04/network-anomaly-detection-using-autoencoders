# Anomaly detector comparison

Every model is trained on **normal traffic only**. Its alarm threshold is the 99th percentile of scores on normal validation traffic. All numbers are on the held-out test set.

| Model | Detection rate | False alarm rate | Precision | F1 | ROC-AUC | PR-AUC |
|---|---|---|---|---|---|---|
| Autoencoder | 62.3% | 0.91% | 0.995 | 0.766 | 0.937 | 0.980 |
| PCA reconstruction | 35.8% | 0.95% | 0.992 | 0.526 | 0.902 | 0.964 |
| Isolation Forest | 29.4% | 1.06% | 0.989 | 0.453 | 0.904 | 0.966 |
| One-Class SVM | 61.1% | 1.00% | 0.995 | 0.757 | 0.882 | 0.966 |

## Detection rate per attack category

| Category | Autoencoder | PCA reconstruction | Isolation Forest | One-Class SVM |
|---|---|---|---|---|
| DDoS | 80.6% | 45.8% | 37.3% | 81.5% |
| DoS | 85.3% | 37.6% | 23.0% | 74.4% |
| Mirai | 70.9% | 41.1% | 50.4% | 66.4% |
| Recon | 32.3% | 28.9% | 15.7% | 33.6% |
| Spoofing | 3.4% | 1.7% | 9.1% | 6.1% |
| Web | 7.6% | 2.9% | 9.0% | 7.5% |
| BruteForce | 24.4% | 23.8% | 7.6% | 32.4% |

## Threshold trade-off (lower threshold = more attacks caught, more false alarms)

**Autoencoder**

| Percentile | False alarm rate | Detection rate |
|---|---|---|
| 90 | 9.68% | 83.6% |
| 95 | 4.82% | 75.8% |
| 97 | 2.84% | 72.6% |
| 98 | 1.88% | 68.6% |
| 99 | 0.91% | 62.3% |
| 99.5 | 0.47% | 55.4% |
| 99.9 | 0.09% | 40.3% |

**PCA reconstruction**

| Percentile | False alarm rate | Detection rate |
|---|---|---|
| 90 | 9.92% | 74.6% |
| 95 | 4.89% | 48.2% |
| 97 | 2.90% | 43.3% |
| 98 | 1.92% | 42.0% |
| 99 | 0.95% | 35.8% |
| 99.5 | 0.48% | 16.2% |
| 99.9 | 0.09% | 4.7% |

**Isolation Forest**

| Percentile | False alarm rate | Detection rate |
|---|---|---|
| 90 | 10.04% | 77.5% |
| 95 | 5.18% | 69.7% |
| 97 | 3.15% | 58.5% |
| 98 | 2.09% | 48.7% |
| 99 | 1.06% | 29.4% |
| 99.5 | 0.55% | 20.3% |
| 99.9 | 0.13% | 3.4% |

**One-Class SVM**

| Percentile | False alarm rate | Detection rate |
|---|---|---|
| 90 | 9.80% | 77.4% |
| 95 | 4.87% | 71.9% |
| 97 | 2.88% | 68.2% |
| 98 | 1.96% | 65.3% |
| 99 | 1.00% | 61.1% |
| 99.5 | 0.50% | 55.6% |
| 99.9 | 0.12% | 37.5% |

## Autoencoder training

- Epochs run: 143 (device: cpu)
- Best validation loss: 0.03027
- Training time: 32 s

