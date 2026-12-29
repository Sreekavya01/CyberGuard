# Experimental Phishing-vs-Spam Classifier Evaluation

This artifact is isolated from the four-category CyberGuard production model and is not connected to Flask or the frontend.

## Dataset and split

- Final records: **1918** (1276 Phishing, 642 Spam).
- Exact duplicates removed: **0**.
- Near-duplicate pairs detected: **3**; records removed: **3**.
- Stratified split: **1534** train / **384** test, random state `42`.

## Metrics

- Accuracy: **0.9922**
- Macro precision: **0.9922**
- Macro recall: **0.9903**
- Macro F1: **0.9912**

Confusion matrix label order: `Phishing`, `Spam`.

```text
[[254, 1], [2, 127]]
```

## Limitations

- Phishing and Spam originate from different datasets, so source/channel/style artifacts may be predictive of the label.
- The random split is not source-, campaign-, sender-, or time-held-out.
- This is not production-ready and does not classify Malware or Ransomware.
- The artifact is not loaded by the live model registry.
