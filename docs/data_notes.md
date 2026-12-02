# Data Notes: CICIoT2023

## What we have
- The per-attack CSV release of CICIoT2023: one folder per label (34 folders: 1 benign + 33 attacks), **8.4 GB** in total.
- The files have **no label column**. The folder name is the label.
- **39 features per row.** Each row summarises a short *window* of packets: rates, flag ratios, protocol mix, packet-size statistics, TTL, inter-arrival time.
- **Benign:** 4 files, **1,098,191 rows**. Benign is scarce compared with the floods, which have 500k+ rows per two files.

## Sample used for modelling
| Setting | Value |
|---|---|
| Benign rows kept | 600,000 (random sample of 1.1M) |
| Rows per attack label | up to 30,000 (from the first 2 files of each folder) |
| Total loaded | 1,382,371 rows |
| After cleaning (NaN/inf, duplicates) | 1,318,690 rows |

Category sizes in the sample: Benign 600k · DDoS 352k · Recon 122k · DoS 120k · Mirai 90k · Spoofing 60k · Web 25k · Brute Force 13k.
Web attacks and Brute Force are small in the original dataset too, so per-class results for them will be noisier.

## Key finding: a window-size shortcut
CICIoT2023 computes features over packet windows of different sizes:

| Category | Median window size (`Number`) |
|---|---|
| Benign, Recon, Spoofing, Web, Brute Force | **10** packets |
| DoS, DDoS, Mirai | **100** packets |

So `Number` alone separates the floods from benign traffic perfectly (AUC = 1.000). That reflects **how the dataset was recorded**, not how the attacks behave; a real deployment would use one fixed window. Columns that are sums or counts over the window inherit the same artifact. For example, the median `Tot sum` is 1,787 for 10-packet windows and 6,884 for 100-packet windows.

**Decision:** drop `Number`, `Tot sum`, `ack_count`, `syn_count`, `fin_count` and `rst_count`. Keep the per-packet averages (`AVG`, `Tot size`) and the flag *ratios* (`ack_flag_number`, `syn_flag_number`, ...), which carry the same behavioural information without depending on window size. `Telnet` and `SMTP` are also dropped automatically, because they are constant (always 0) in benign training data.

→ **31 features** go into the model.

*Report angle:* this is a concrete example of the "dataset realism" risk in the threat model. Without the check, the model would look near-perfect by learning the recording setup. Worth a slide.

## Other observations
- After the drops, no single feature separates benign from attack overall with AUC ≥ 0.99. The best remaining are `HTTPS` (0.895) and `ack_flag_number` (0.833): benign IoT traffic here is dominated by HTTPS/ACK traffic to cloud services, while floods have none.
- Mirai is still very separable on `Header_Length` (0.997). That is plausible real behaviour: Mirai GRE floods have distinctive encapsulated headers.
- Spoofing and Brute Force are the hardest to tell from benign with any single feature (best AUC about 0.65–0.75). Expect these to be the autoencoder's weakest categories, which is a good discussion point.
- Data quality: 108 missing and 60 infinite values (removed), and 63,621 duplicate rows (removed; mostly identical flood windows).

## Splits (`python -m src.preprocess`)
| Split | Rows | Contents |
|---|---|---|
| benign_train | 418,737 | benign only: autoencoder training |
| benign_val | 89,729 | benign only: threshold selection |
| attack_train | 432,295 | attacks only: classifier training |
| test | 377,929 | 89,731 benign + 288,198 attack: final evaluation |
