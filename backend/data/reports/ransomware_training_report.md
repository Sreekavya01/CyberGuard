# CyberGuard Ransomware training and evaluation

{
  "status": "trained",
  "dataset": "MLRan",
  "dataset_version": "public GitHub HEAD inspected 2026-12-11",
  "source": "https://github.com/jeevan-samagar/MLRan",
  "license": "MIT repository license; cite Onwuegbuche et al. (2025), MLRan",
  "feature_count": 483,
  "train_rows_after_cleaning": 3002,
  "test_rows_after_cleaning": 602,
  "class_counts_train": {
    "0": 1539,
    "1": 1463
  },
  "class_counts_test": {
    "0": 279,
    "1": 323
  },
  "duplicate_sha_rows_removed": 4,
  "ransomware_family_overlap_between_published_partitions": 31,
  "split": "published MLRan train/test split; stratified 80/20 validation from cleaned training partition",
  "validation": {
    "logistic_regression": {
      "accuracy": 0.9900166389351082,
      "precision": 0.9897610921501706,
      "recall": 0.9897610921501706,
      "f1": 0.9897610921501706,
      "confusion_matrix": [
        [
          305,
          3
        ],
        [
          3,
          290
        ]
      ],
      "classification_report": {
        "Benign": {
          "precision": 0.9902597402597403,
          "recall": 0.9902597402597403,
          "f1-score": 0.9902597402597403,
          "support": 308.0
        },
        "Ransomware": {
          "precision": 0.9897610921501706,
          "recall": 0.9897610921501706,
          "f1-score": 0.9897610921501706,
          "support": 293.0
        },
        "accuracy": 0.9900166389351082,
        "macro avg": {
          "precision": 0.9900104162049554,
          "recall": 0.9900104162049554,
          "f1-score": 0.9900104162049554,
          "support": 601.0
        },
        "weighted avg": {
          "precision": 0.9900166389351082,
          "recall": 0.9900166389351082,
          "f1-score": 0.9900166389351082,
          "support": 601.0
        }
      }
    },
    "random_forest": {
      "accuracy": 0.9883527454242929,
      "precision": 1.0,
      "recall": 0.9761092150170648,
      "f1": 0.9879101899827288,
      "confusion_matrix": [
        [
          308,
          0
        ],
        [
          7,
          286
        ]
      ],
      "classification_report": {
        "Benign": {
          "precision": 0.9777777777777777,
          "recall": 1.0,
          "f1-score": 0.9887640449438202,
          "support": 308.0
        },
        "Ransomware": {
          "precision": 1.0,
          "recall": 0.9761092150170648,
          "f1-score": 0.9879101899827288,
          "support": 293.0
        },
        "accuracy": 0.9883527454242929,
        "macro avg": {
          "precision": 0.9888888888888889,
          "recall": 0.9880546075085324,
          "f1-score": 0.9883371174632745,
          "support": 601.0
        },
        "weighted avg": {
          "precision": 0.988611573303753,
          "recall": 0.9883527454242929,
          "f1-score": 0.9883477728912416,
          "support": 601.0
        }
      }
    }
  },
  "selected_model": "logistic_regression",
  "test": {
    "accuracy": 0.9700996677740864,
    "precision": 0.9663608562691132,
    "recall": 0.978328173374613,
    "f1": 0.9723076923076923,
    "confusion_matrix": [
      [
        268,
        11
      ],
      [
        7,
        316
      ]
    ],
    "classification_report": {
      "Benign": {
        "precision": 0.9745454545454545,
        "recall": 0.9605734767025089,
        "f1-score": 0.9675090252707581,
        "support": 279.0
      },
      "Ransomware": {
        "precision": 0.9663608562691132,
        "recall": 0.978328173374613,
        "f1-score": 0.9723076923076923,
        "support": 323.0
      },
      "accuracy": 0.9700996677740864,
      "macro avg": {
        "precision": 0.9704531554072838,
        "recall": 0.969450825038561,
        "f1-score": 0.9699083587892252,
        "support": 602.0
      },
      "weighted avg": {
        "precision": 0.970154050486886,
        "recall": 0.9700996677740864,
        "f1-score": 0.9700837253586813,
        "support": 602.0
      }
    }
  },
  "trained_at": "2026-12-11T04:56:48.688843+00:00"
}
