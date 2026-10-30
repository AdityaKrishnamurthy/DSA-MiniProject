# CIC-IDS2017 results

Run on 2026-12-06 with Python 3.11.9 and scikit-learn 1.7.2. The test set is the entire cleaned Friday DDoS and PortScan captures. The benchmark used the original timestamped flow CSVs. [Dataset source and cleaning](real_data.md)

## Split and cleaning

| Split | Capture window | Records | Benign | DoS/DDoS | PortScan |
| --- | --- | ---: | ---: | ---: | ---: |
| train | 2017-07-05T08:42:00 to 2017-07-05T11:07:00 | 329805 | 142829 | 186976 | 0 |
| validation | 2017-07-05T11:08:00 to 2017-07-05T17:10:00 | 301069 | 290772 | 10297 | 0 |
| test | 2017-07-07T13:00:00 to 2017-07-07T17:02:00 | 470338 | 222395 | 128021 | 119922 |

| File | Raw rows | Invalid rows removed | Duplicate rows removed | Clean rows |
| --- | ---: | ---: | ---: | ---: |
| wednesday | 692703 | 1318 | 60511 | 630874 |
| friday_ddos | 225745 | 36 | 1060 | 224649 |
| friday_portscan | 286467 | 407 | 40371 | 245689 |

Both Isolation Forests fit only Wednesday training benign flows. The Random Forest fits Wednesday training flows with class-balanced bootstrap weights and predicts a binary attack label. Constant model columns are checked on Wednesday training only. Every threshold is selected by Wednesday validation F1 with a conservative threshold tie-break. The validation and test capture times are asserted after training and validation are separated. The richer input adds 14 packet-size, timing, flag-count, and flow-rate features. The four-input mapping uses bidirectional packet and byte counts, flow duration in seconds, and SYN count divided by packet count.

## Overall held-out metrics

| Model | Precision | Recall | F1 | PR-AUC (AP) | False-positive rate | TN, FP, FN, TP | Batch scoring us/flow |
| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: |
| Isolation Forest, 4 features | 0.604023359725117 | 0.3658421492036476 | 0.45568628239005715 | 0.5549194160582573 | 0.267384608466917 | 162930, 59465, 157235, 90708 | 3.609538459580982 |
| Isolation Forest, 18 features | 0.6091992215313049 | 0.2070475875503644 | 0.3090565935504845 | 0.6542099584229015 | 0.1480788686796016 | 189463, 32932, 196607, 51336 | 3.7998618015151857 |
| Random Forest, 18 features | 0.9592509356252233 | 0.8228705791250408 | 0.8858423697721624 | 0.9487347243433676 | 0.038971199892083905 | 213728, 8667, 43918, 204025 | 0.8445018263427885 |

## By attack type

Each attack cohort uses that attack and all Friday benign flows. PR-AUC is average precision from the unthresholded detector scores. The subtype labels define evaluation cohorts. The Random Forest predicts attack versus benign.

| Model | Attack | Precision | Recall | F1 | PR-AUC (AP) | TN, FP, FN, TP |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| Isolation Forest, 4 features | DDoS | 0.6029101447726909 | 0.705251482178705 | 0.650077581334399 | 0.5008700959491961 | 162930, 59465, 37734, 90287 |
| Isolation Forest, 4 features | PortScan | 0.007030023711718933 | 0.003510615233234936 | 0.004682772735362164 | 0.3412211223344096 | 162930, 59465, 119501, 421 |
| Isolation Forest, 18 features | DDoS | 0.6078496749148586 | 0.39873145812015215 | 0.48156830928447775 | 0.6484408629573107 | 189463, 32932, 76975, 51046 |
| Isolation Forest, 18 features | PortScan | 0.008729155378965745 | 0.0024182385217057754 | 0.0037872851695136605 | 0.3533984080215118 | 189463, 32932, 119632, 290 |
| Random Forest, 18 features | DDoS | 0.9139068242773418 | 0.7186555330766046 | 0.8046053408310777 | 0.9170876574362268 | 213728, 8667, 36018, 92003 |
| Random Forest, 18 features | PortScan | 0.9281873244454756 | 0.9341238471673254 | 0.9311461238264253 | 0.8781134175588309 | 213728, 8667, 7900, 112022 |

## Error analysis

The four-feature Isolation Forest recognized more Friday DDoS flows than its richer counterpart at the validation-selected thresholds. Both flagged less than one percent of Friday PortScan flows. Their scores describe distance from the benign training distribution. They receive no PortScan examples and can miss short scans whose flow summaries overlap benign traffic. The richer model ranks Friday attacks better by average precision, yet its selected operating point trades recall for fewer false alerts.

The supervised baseline flagged 204025 attacks and generated 8667 false alerts. Its higher PortScan recall is evidence of transfer within this benchmark despite Wednesday training containing no PortScan labels. It still missed 43918 Friday attacks. This is a controlled capture, a single train/validation date, and a single held-out date. Scan detection at another network or lower attack prevalence can differ. Replay latency includes only vectorized scoring on this machine. It excludes flow collection, feature extraction, database writes, dashboard time, and network transit.

## Reproduce

```sh
python -m src.real.download
python -m src.real.evaluate
```

The exact model thresholds, cleaning counts by original label, and measured inference times are written to ignored `data/real/evaluation.json`. [Analysis notebook](../notebooks/real_data_evaluation.ipynb)
