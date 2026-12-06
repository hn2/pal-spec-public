# NSA references for Draft 0.7.0

Draft 0.7.0 (suite `0x0004` PAL3-CNSA2, hn2/pal-spec#119) was checked against these exact documents. They are US government works (public domain); the copies pin the versions, because the published URLs change when NSA revises them.

| File | Document | Version / date | Used for |
|---|---|---|---|
| `CNSA-2.0-FAQ-v2.2.pdf` | NSA, *The Commercial National Security Algorithm Suite 2.0 and Quantum Computing FAQ* | v2.2, October 2026 | The algorithm rules of the suite: ML-KEM-1024, ML-DSA-87 (pure, not HashML-DSA), AES-256, SHA-384/512; hybrid not required; no SLH-DSA, no SHA-3 as a general hash; transition dates 2027-01-01, 2030-12-31, 2031-12-31 |
| `NSA-PP-26-4956-Immediate-Actions-PQC-2026-12.pdf` | NSA Cybersecurity Advisory PP-26-4956, *Immediate Actions to Push Toward Post-Quantum Cryptography* | December 2026 | The crypto inventory and transition steps behind hn2/pal-core#657 |

Sources: the FAQ is published on nsa.gov (Cybersecurity, CNSA 2.0); the advisory at https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF. Copies taken 2026-12-03.
