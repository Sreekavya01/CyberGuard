# CyberGuard Malware and Ransomware Dataset Expansion Research

Research date: 2026-12-07  
Scope: genuine textual records, explicit labels, independent provenance, and licences suitable for CyberGuard reuse.  
No datasets, application code, approved records, frontend files, or models were changed.

## Executive conclusion

No additional source identified in this review satisfies all of the following simultaneously:

1. at least 250 independent text records;
2. explicit Malware or Ransomware labels;
3. first-party provenance;
4. a clear licence permitting the intended use; and
5. no unresolved privacy, copyright, access, or duplication issue.

The current approved Malware class remains 53 records and the approved Ransomware class remains empty. The 30 ransomware records already retained as research-only remain excluded from training.

## Sources reviewed

### Brandefense Threat Actor Dataset

Official source: [BRANDEFENSE/threat-actor-dataset](https://github.com/BRANDEFENSE/threat-actor-dataset).

The repository states that its data and texts are released under **CC BY 4.0**, allowing sharing, adaptation, and commercial use with attribution. It contains 59 Malware family profiles and 28 ransomware-group profiles. The profiles include names, aliases, summaries, source links and structured metadata.

CyberGuard’s current inventory found:

| File | Records | Treatment |
|---|---:|---|
| `malware.csv` | 59 | 51 approved Malware; 8 explicitly typed `ransomware` excluded from Malware |
| `ransomware-groups.csv` | 28 | Research-only group profiles |

The 28 ransomware entries are not independent attack incidents. They are group-level profiles, so they cannot satisfy the 250-independent-record target. Their `slug` values are retained as group IDs for future leakage-safe splitting.

Overlap risk is material: the repository says entries are written from public primary sources, including MITRE ATT&CK, CISA, FBI, CERTs and vendor research. A profile can therefore summarize the same underlying material as MITRE or CISA. The current report records source URLs and aliases, and detects duplicate group/alias records. No duplicate group/alias groups were found within the retained 30-record ransomware supplement.

Verdict: legally clear at the dataset level, but too small and not incident-independent. It is suitable as a supplementary profile/evaluation source, not as the main ransomware training class.

### CISA ransomware advisories

Reviewed official reports:

- [AR21-126A FiveHands Ransomware](https://www.cisa.gov/sites/default/files/publications/AR21-126A_FiveHands_Ransomware.pdf), published 2021-05-06.
- [AA24-109A #StopRansomware: Akira Ransomware](https://www.cisa.gov/sites/default/files/2024-04/aa24-109a-stopransomware-akira-ransomware_2.pdf), published 2024-04-18.

Both explicitly identify ransomware and contain meaningful technical descriptions. They are preserved as two research-only report records with report IDs, publication dates, original URLs and extracted text.

The reports are marked TLP:WHITE or TLP:CLEAR. Their text also states that TLP sharing is subject to standard copyright rules. Therefore, TLP status was not treated as a commercial or derivative-use licence. Both remain research-only pending legal clearance.

These are report-level records, not independent incident records. They also overlap with Brandefense and other government/vendor advisories through shared ransomware groups and source material.

Verdict: authoritative and explicitly labelled, but far too small to reach 250 and not approved for training without a copyright review.

### MITRE ATT&CK Enterprise v20.1

Official source: [MITRE ATT&CK STIX data](https://github.com/mitre-attack/attack-stix-data/blob/master/index.md). MITRE’s [Terms of Use](https://attack.mitre.org/resources/terms-of-use/) permit research, development and commercial use with attribution.

The existing inventory inspected 750 Malware objects, of which 747 were active. However, the inspected v20.1 Malware objects did not contain populated `malware_types` values. Consequently, no object was approved as Ransomware and unresolved objects were not silently treated as ordinary Malware.

MITRE is therefore a large text/provenance inventory but not a legally or technically valid additional labelled Malware/Ransomware dataset for this four-class task without a documented human annotation protocol. Assigning Ransomware from descriptions or keywords would violate CyberGuard’s labelling rules.

Verdict: licence is clear, but the required category labels are not source-native in the pinned bundle. Additional approved records: 0.

### CISA Malware Analysis Reports

CISA reports provide high-quality technical prose and explicit malware-family identification, but they are published as individual reports rather than a permissively licensed, independently labelled text corpus. Report-specific TLP markings and standard copyright notices require per-report review.

CyberGuard already processed two CISA malware reports as part of the existing 53 approved Malware records. No additional CISA corpus with at least 250 independently labelled, reuse-cleared text records was identified in this review.

Verdict: useful supplementary source, not a verified 250-record open dataset.

## Other candidate sources rejected for this target

| Source | Reason it does not qualify |
|---|---|
| The Ransomware Decade | Technically strong and large, but CC BY-NC-ND 4.0; adaptation, commercial use and source-article rights remain unresolved. Not used. |
| CIRA | Reports 2,291 records, but access is request-controlled and the public page does not provide a clear redistribution licence. Not used. |
| Ransomware.live | Primarily attacker-claim metadata such as group, victim and date; licence and full-text redistribution terms are not sufficiently clear for this use. Not used as a primary text dataset. |
| Ransomwhere | Public payment/address tracker rather than a text corpus; it does not provide suitable incident descriptions or class text. |
| CTU-13 and similar botnet/malware corpora | CC-licensed in some cases, but they contain flows, captures or executable/network telemetry rather than threat-report prose. |
| MOTIF | Malware-family labels are associated with samples and threat reports, but it is not a ready-made text-record corpus for CyberGuard. |
| APTMalware | Open database of malware/sample hashes and indicators, not independent textual descriptions for classification. |
| Ransomware execution/traffic datasets | Contain binaries, I/O traces, network traffic or sandbox telemetry rather than text; they are unsuitable for this model. |
| Hugging Face threat-intelligence mixtures | Some use CC BY-NC-SA or inherited source-specific terms, including non-commercial or third-party restrictions. They are not legally clean for CyberGuard’s intended use. |

The USENIX ransomware-dataset study itself notes that many existing ransomware repositories lack detailed victim-side textual coverage and that Ransomware.live largely contains attacker/victim/date claims rather than full incident descriptions. [USENIX study](https://www.usenix.org/system/files/usenixsecurity25-sarabi.pdf)

## Quality and legal risks

### Malware

- Brandefense profiles are family-level, not independent incident-level records.
- 47 retained Brandefense Malware profiles cite MITRE; 32 cite CISA, creating source overlap.
- Ransomware-typed Brandefense entries were excluded from ordinary Malware.
- MITRE records have strong provenance but no usable source-native Malware/Ransomware split in v20.1.
- A future MITRE expansion requires documented human annotation or a newer source release with explicit type labels.

### Ransomware

- The 30 retained research records represent 28 group profiles and two advisories, not 30 independent attacks.
- No victim-level incident dataset with clear commercial-use licensing and at least 250 text records was verified.
- Group, alias, report and victim identifiers must be used as split groups if more records are later approved.
- CISA TLP:CLEAR/TLP:WHITE does not remove ordinary copyright review.
- Public incident articles and advisories may contain third-party text, named victims, personal information or copied reporting.

## Current project totals

“Additional verified records” means new records that passed the legal, label and independence gates. Research-only records are shown separately and are not counted toward training.

| Category | Existing approved | Additional verified | Research-only | Estimated approved total | Reaches 250? |
|---|---:|---:|---:|---:|---|
| Phishing | 1,279 | 0 | 0 | 1,279 | Yes |
| Spam | 642 | 0 | 0 | 642 | Yes |
| Malware | 53 | 0 | 0 | 53 | No |
| Ransomware | 0 | 0 | 30 | 0 | No |

## Recommendation

Do not approve any new Malware or Ransomware source from this review as a 250-record training class. Keep the 30 ransomware records in the research supplement only. The next legally meaningful route is to obtain written permission for a large incident-text corpus, or commission a human-reviewed corpus from source material whose copyright and redistribution rights are individually cleared. Any such work must preserve source IDs, URLs, licence evidence, group IDs and incident/victim grouping.

No model training should begin until Ransomware has a legally cleared, independently labelled text corpus and the four-category dataset passes group-aware leakage checks.
