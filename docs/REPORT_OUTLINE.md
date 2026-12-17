# Coursework report outline (2,500 words)

Use this as a planning outline, not a completed submission. Write the analysis and reflection in your own words, based on code you understand and experiments you have actually run. Follow the module's rules for references and disclose AI assistance and other tools used.

| Section | Suggested words | Evidence to gather |
|---|---:|---|
| 1. Problem, users, and use case | 200 | Threatened workflow; why verifying container identity and integrity matters; two legitimate signer identities and an attacker |
| 2. Requirements and threat model | 250 | Assets, trust assumptions, attacker capabilities, security goals, out-of-scope items |
| 3. Cryptographic design | 450 | X.509 trust anchor and leaf certificates; RSA-3072; RSA-PSS/SHA-256; digest statement; AES-256-GCM and RSA-OAEP hybrid design; why library primitives are used |
| 4. Architecture and implementation | 450 | CLI modules, certificate issuance and revocation, signed envelope format, GitHub Actions flow, Kubernetes AdmissionReview path, signature-bundle handoff |
| 5. Key lifecycle and risk reduction | 250 | Key separation and encrypted storage; offline root; secrets handling; revocation; rotation and recovery; remaining risks |
| 6. Security evaluation | 400 | Test setup and actual results for content tampering, signature changes, expired/revoked identities, untrusted authority, impersonation, and encryption tampering; explain what each result proves |
| 7. Challenges, limitations, and improvements | 250 | Real implementation problems encountered; why local bundles are a prototype handoff; production work needed such as HSM/workload identity, OCI referrers, transparency, and policy-controller review |
| 8. Conclusion and demonstration links | 100 | Main outcome, repository URL, video URL |
| References | 150 | Sources consulted and software/library documentation (count according to module convention) |
| **Total** | **2,500** | Confirm whether references count toward the module's word limit. |

## Evidence checklist

- Capture the exact test command, date, environment, and output from your own run.
- Explain both accepted and rejected cases; a pass count alone does not show why a control works.
- Include the repository URL and video demonstration URL requested by the brief.
- Do not claim that an unimplemented feature (for example, registry referrer fetching, OCSP, HSM support, or a production-ready CA) exists.
