# Dataset acquisition and preparation

## Current dataset status

The active manifest currently uses only the UCI SMS Spam Collection and maps its native `spam` label to `Spam`; `ham` rows are excluded. The preparation output contains 642 deduplicated Spam messages from 747 source Spam rows. It is not a six-category training set.

The Figshare Seven Phishing Email Datasets are present in `raw/` as `TREC-05.csv`, `TREC-06.csv`, `TREC-07.csv`, `CEAS-08.csv`, `Assassin.csv`, `Enron.csv`, and `Ling.csv`, but they are not in the active manifest. Their native binary `label` values are mixed spam/phishing versus legitimate email, so they must not be mapped to the project `Phishing` category without an explicit source-policy decision. `TREC-05.csv` and `TREC-06.csv` also need a parser-compatible preparation change before use. See [`figshare_inspection_report.md`](figshare_inspection_report.md).

`Cybersecurity_Dataset.csv` is intentionally not used: its repeated generic descriptions, inconsistent prediction field, and placeholder-looking IOCs make it unsuitable as a genuine source-labelled training corpus. Original raw files are never rewritten by the preparation workflow.

The current SVM pipeline expects labelled text with the exact output schema:

```csv
text,category
<real labelled cybersecurity text>,Malware
```

The project does not download data automatically and does not generate samples. Download each source yourself, review its licence and citation requirements, and place the files under:

```text
backend/
`-- data/
    |-- raw/                 # downloaded files; not tracked by Git
    |-- prepared/            # generated CSV/provenance/report; not tracked by Git
    `-- dataset_manifest.json
```

Start with the tracked example manifest:

```powershell
Copy-Item backend\data\dataset_manifest.example.json backend\data\dataset_manifest.json
New-Item -ItemType Directory -Force backend\data\raw | Out-Null
```

Then download/place the following files at the exact paths used by the example manifest:

1. UCI SMS Spam Collection: download it from the [UCI dataset page](https://archive.ics.uci.edu/dataset/228/sms), extract the tab-separated `SMSSpamCollection` file, and save it as `backend\data\raw\uci_sms_spam_collection.tsv`. This is genuine labelled text and contributes only the `Spam` class; `ham` rows are excluded, not relabelled.
2. Seven Phishing Email Datasets: download the archive from [Figshare](https://doi.org/10.6084/m9.figshare.25432108), review/extract the phishing-email CSV, and save the selected file as `backend\data\raw\phishing_email.csv`. Confirm its columns match `Email Text` and `Email Type`, or edit only the manifest column names. Use only rows whose publisher label is explicitly `Phishing`; safe/legitimate rows are excluded from this six-class dataset.
3. Brandefense malware profiles: download [`malware.csv`](https://raw.githubusercontent.com/BRANDEFENSE/threat-actor-dataset/main/data/malware.csv) and save it as `backend\data\raw\brandefense-malware.csv`.
4. Brandefense ransomware profiles: download [`ransomware-groups.csv`](https://raw.githubusercontent.com/BRANDEFENSE/threat-actor-dataset/main/data/ransomware-groups.csv) and save it as `backend\data\raw\brandefense-ransomware-groups.csv`.

Optional additional Spam source: the [SpamAssassin public mail corpus](https://spamassassin.apache.org/old/publiccorpus/) contains genuine raw email text divided into spam and ham archives. It contributes only `Spam` rows after an explicit manifest mapping. The public corpus page does not provide a simple standard licence declaration, so review its readme and redistribution terms before adding it to the manifest.

The Brandefense files are source-level fixed labels, not keyword guesses: their publisher defines one file as malware-family profiles and the other as ransomware-group profiles. The manifest records this label basis and the CC BY 4.0 licence. Keep the source links and citation in the manifest.

## Prepare and validate

From the repository root, with the backend virtual environment active:

```powershell
python backend\scripts\prepare_dataset.py backend\data\dataset_manifest.json
```

The script writes:

- `backend\data\prepared\threat_text_dataset.csv` — exactly `text,category`, suitable as input to the existing trainer only after validation succeeds.
- `backend\data\prepared\threat_text_dataset.provenance.csv` — source URL, licence, citation, source record IDs, and deduplication metadata for every retained row.
- `backend\data\prepared\threat_text_dataset.report.json` — counts, missing categories, duplicate removals, conflicts, and incompatible sources.
- `backend\data\prepared\threat_text_dataset.conflicts.json` — conflicting labels excluded instead of resolved by guessing.

The command prints all six category counts. It exits with code `3` and reports `Ready for six-category training: False` if any category is missing or a conflicting duplicate group was found. It never trains the model. Do not run the model trainer until the report says `ready_for_training: true` and you have reviewed the provenance and licence information.

Every label must come from a source-native label, an exact canonical label, or an explicit mapping in the manifest. The script never searches the text for words such as “malware” or “phishing” to assign a category. Empty text is dropped. Exact normalized duplicates are collapsed. The same text with conflicting categories is excluded and reported.

## Important compatibility limits

The following genuine datasets are useful for a different classifier but are not text inputs for this TF-IDF pipeline:

- UNB CIC-IDS2017, CSE-CIC-IDS2018, CIC-DDoS2019 and ISCX botnet datasets contain network captures, flow features, logs, or traffic labels. They are suitable for a network-flow model, not direct `text` classification.
- PhishStorm, LegitPhish, PhishTank/OpenPhish exports, and the Zenodo domain dataset contain URLs or domain/network features. They should not be converted to phishing text by guessing.
- CIC malware, Android malware, MalMem, PE-header, and binary datasets contain executable, memory, or tabular features rather than labelled prose.
- AnnoCTR contains annotated threat-report concepts and ATT&CK links, not the six project labels. It can support a separate information-extraction task, but it must not be mapped to these six classes without an explicit annotation protocol.

The example manifest intentionally does not invent DDoS or Botnets text records. The preparation report will identify those categories as missing until you provide genuine text records with explicit publisher labels or a documented human-annotation process.
