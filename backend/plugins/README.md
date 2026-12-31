# Bundled Community Edition compliance packs

These eight compliance packs ship with Sampati CE and are pre-installed on a
fresh install (Docker image seed and native installer seed). The core engine
discovers them from `SAMPATI_PLUGINS_DIR` on startup and reconciles their
controls automatically; no marketplace download is needed.

| Pack | Framework | Controls (raw rows) |
|---|---|---:|
| `dpdp` | DPDP Act 2023 + DPDP Rules 2025 | 78 |
| `cert-in` | CERT-In Directions 2022 | 51 |
| `iso27001` | ISO/IEC 27001:2022 + Amd 1:2024 (93 Annex A + 26 clause + 18 splits) | 137 |
| `nist-csf` | NIST CSF 2.0 subcategories | 106 |
| `cis-v8` | CIS Controls v8.1 safeguards (IG1+IG2+IG3) | 153 |
| `gdpr` | GDPR (Regulation 2016/679) obligations | 118 |
| `essential-eight` | ASD Essential Eight ML1+ML2+ML3 requirement-instances (152 unique titles) | 304 |
| `it-act-spdi` | IT Act s.43A + SPDI Rules 2011 | 39 |

Total: 986 raw control rows. Raw rows are not all unique controls: some
frameworks repeat requirements across levels or split one requirement into
several checks, and each pack labels that in its manifest.

Mapped to official sources. Pack text is paraphrased; where a framework is licensed (for example
ISO/IEC 27001), the official standard remains the authoritative text. These
packs support compliance work; they are not legal advice or certification.

Each pack contains `manifest.yaml`, `controls/controls.yaml`,
`applicability.yaml` (structured applicability/legal-status sidecar) and a
pack `README.md`.
