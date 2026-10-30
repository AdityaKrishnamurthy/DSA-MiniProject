# Evaluating the detector on capture data

A time split preserves the order in which the detector would learn and see new flows. Wednesday training fits models and selects usable input columns. Later Wednesday flows choose decision thresholds. Friday DDoS and PortScan are reserved for the final evaluation.

The synthetic baseline uses four log-scaled features. The richer set adds measurements of packet lengths, timing, flags, and flow rates. A Random Forest uses the Wednesday attack labels, with class weights to limit the effect of the class imbalance. The two Isolation Forests train on Wednesday benign flows only.

The binary confusion matrix shows missed attacks and false alarms independently. Average precision measures score ranking across thresholds, while thresholded precision, recall, and F1 describe the actual decision used in the replay. A replay streams recorded feature rows through the application and preserves the benchmark's separation from model training. [Exact evaluation results](../real_results.md)

## Interview questions

1. How could random train/test splits overstate performance on network flows from the same capture?
2. Why might a detector with better average precision have worse F1 at its chosen threshold?
3. Why can a normal-only model miss a port scan even when it identifies high-volume flows?
4. What does class weighting change in supervised training?
5. How would a different proportion of benign traffic change the number and cost of false alerts?
