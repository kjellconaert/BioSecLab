# Real-World Validation

- **Date:** 2026-12-22
- **Version:** BioSecLab `0.1.0rc1`
- **Host:** Windows 11 x64, Python 3.13.16, local execution backend
- **Purpose:** Confirm that BioSecLab works on real public research data and
  real public workflow repositories, not only on synthetic fixtures. All
  datasets and tools below were downloaded or installed into temporary
  directories outside the repository; no third-party data is redistributed with
  BioSecLab.

## 1. Summary

- **9 real data files** from 5 public sources were ingested, analyzed by
  BioFile Sentinel, and compared with an independent external validator where
  one was available (seqkit, bcftools, samtools).
- **2 real public workflow repositories** (4 files: nf-core/rnaseq 3.28.0 and
  snakemake-workflows/rna-seq-star-deseq2 v3.1.2) were imported by Workflow
  Assurance, exported, and queried for provenance.
- **5 Gate flows** on real files were evaluated with the built-in
  `bioseclab-default@1.0.0` policy or the example `lab-standard@1.0.0` policy,
  including approval, signed export with OpenSSL CMS, and offline bundle
  verification.
- **Report exports** (JSON/HTML), evidence bundles with offline verification,
  SARIF projection, and Gate report export were exercised on real analyses.
- **Local server/API smoke check** against the same real data directory:
  `/api/v1/health` returned 200 with security headers, `/` served the workbench
  HTML with strict CSP, `/api/v1/artifacts` listed all 9 real files,
  `/api/v1/analyses` listed 22 analyses, `/api/v1/dashboard` returned counts,
  and the ENA SRR000001 Sentinel report JSON and HTML endpoints returned 200.
- **Browser GUI validation** on a temporary data directory containing real
  datasets and workflow repositories: the built workbench was driven in a
  Chromium-based browser through Dashboard, Artifacts, Workflows, Gate, Chaos
  Lab, and Jobs, including real-data intake, Sentinel analysis, reports,
  workflow import/compare, Gate intake/evaluation/approval/signed export/verify,
  and rejected-outcome handling. The final pass had no console errors or failed
  network requests. Details are in Section 8.
- **9 real-world defects** were found and fixed during this validation (see
  Section 6): 4 backend/intake defects found with real files and 5 GUI or
  workflow-display defects found during browser validation.
- **Results were good:** every real file with an independent validator agreed
  exactly on record counts with zero parser disagreements. The only non-PASS
  outcomes are expected and explained: low-quality ONT reads in the Zenodo
  FASTQ (WARNING), the 3,893,341-record GIAB VCF at the default bounded-scan
  limit (NEEDS_REVIEW; PASS at raised limits), and repository-only workflow
  snapshots that lack execution metadata (WARNING).

Nobody should read this validation as proof that a file is safe, that variants
or sequences are biologically correct, or that BioSecLab is compliant. It
shows that the implemented checks, comparisons, imports, policies, signatures,
and reports operate on real inputs and real tools.

## 2. Environment and external tools

| Component | Version | Source / note |
| --- | --- | --- |
| BioSecLab | 0.1.0rc1 | This repository |
| seqkit | v2.14.0 | Official release binary, <https://github.com/shenwei356/seqkit/releases/tag/v2.14.0> (MIT) |
| bcftools | 1.23.1 | MSYS2 UCRT64 build repackaged by win-ngs, <https://github.com/win-ngs/bcftools-windows-bundle/releases/tag/v1.23.1-windows-ucrt64> (MIT) |
| samtools | 1.23.1 | MSYS2 UCRT64 build repackaged by win-ngs, <https://github.com/win-ngs/samtools-windows-bundle/releases/tag/v1.23.1-windows-ucrt64> (MIT) |
| file (libmagic) | 5.48 | Git for Windows UCRT64 runtime |
| gzip | 1.15 | Git for Windows UCRT64 runtime |
| OpenSSL | 3.5.9 | Git for Windows UCRT64 runtime, used for Gate CMS signing and verification |

The external tools were allow-listed by full path through
`BIOSECLAB_EXECUTION_ALLOWED_EXECUTABLES`. Default limits were used unless
stated otherwise. `BIOSECLAB_INTAKE_MAX_BYTES=209715200` was set for the 126 MB
GIAB VCF. bcftools/samtools are optional external validators and are not
bundled with BioSecLab.

## 3. Real datasets tested

All files were downloaded from their public sources on 2026-12-22. Sizes and
SHA-256 hashes identify the exact bytes that were tested. Zenodo and ENA
checksums were also verified against the providers' MD5 values during download
(`5fa3510024322a4bdb9de71f29201ef9`, `1b4abe3bd547e60b7c83360aed739e77`,
`eb4ad33dfd86a86ba9f20e5b7e1447ac`).

| Dataset | Source, accession, citation, licence | File tested | Size (bytes) | SHA-256 | Sentinel result | Parser comparison |
| --- | --- | --- | ---: | --- | --- | --- |
| ONT amplicon FASTQ (psbA) | Raposa (2020), *Sample Fastq Files*, Zenodo record 3736457, DOI [10.5281/zenodo.3736457](https://doi.org/10.5281/zenodo.3736457), CC-BY-4.0, <https://zenodo.org/records/3736457> | `1_control_psbA3_2019_minq7.fastq` | 2,428,613 | `ff1ac3ae6acbb28fdc7d965747ab4b381eb30c27e3c65ef3d283d1a4632c1de9` | FASTQ, **WARNING**, 4,437 records; `FASTQ_LOW_MEAN_QUALITY` and `PARSER_WARNINGS` only (real minq7 reads) | Built-in 4,437 = seqkit 4,437; **WARNING**; 0 disagreements |
| ENA SRR000001 read 1 | ENA/SRA study PRJNA33627 (SRP000001), run SRR000001, sample SAMN00001583 (HapMap NA18505 / Coriell GM18505), 454 GS FLX paired-end; Korbel et al. (2007) *Science* 318(5849):420-426, DOI [10.1126/science.1149504](https://doi.org/10.1126/science.1149504); public ENA/SRA data, <https://www.ebi.ac.uk/ena/browser/view/SRR000001> | `SRR000001_1.fastq.gz` | 23,331,983 | `8489718ee9e07440addd9e66af4cdc8ddf6534dabb39361e7dd58149146f5c20` | FASTQ, **PASS**, 234,982 records | Built-in 234,982 = seqkit 234,982; **PASS**; 0 disagreements |
| ENA SRR000001 read 2 | Same study and run as above | `SRR000001_2.fastq.gz` | 27,237,256 | `f763862ec29fb18a8dc284f3cf072451bec7127604f6bd205dcbf0973302cba0` | FASTQ, **PASS**, 234,982 records | Built-in 234,982 = seqkit 234,982; **PASS**; 0 disagreements |
| PhiX174 reference genome | NCBI RefSeq NC_001422.1 (*Enterobacteria phage phiX174 sensu lato*, complete genome); Sanger et al. (1977) *Nature* 265:687-695, DOI [10.1038/265687a0](https://doi.org/10.1038/265687a0); NCBI public sequence data via E-utilities, <https://www.ncbi.nlm.nih.gov/nuccore/NC_001422.1> | `NC_001422.1_phix174.fasta` | 5,520 | `caa155c83967cc080f4f188f14f1f28c18d77448e87c3d00d3579ed348f4de2a` | FASTA, **PASS**, 1 sequence | Built-in 1 = seqkit 1; **PASS** |
| SARS-CoV-2 reference genome | NCBI RefSeq NC_045512.2 (*Severe acute respiratory syndrome coronavirus 2* isolate Wuhan-Hu-1, complete genome); Wu et al. (2020) *Nature* 579:265-269, DOI [10.1038/s41586-020-2008-3](https://doi.org/10.1038/s41586-020-2008-3); NCBI public sequence data via E-utilities, <https://www.ncbi.nlm.nih.gov/nuccore/NC_045512.2> | `NC_045512.2_sarscov2.fasta` | 30,429 | `0891c00cc2d503f58e0c600ce5ee64e9c64b939525c70d5486bc46cbc7cb073e` | FASTA, **PASS**, 1 sequence | Built-in 1 = seqkit 1; **PASS** |
| GIAB HG001/NA12878 benchmark VCF | NIST Genome in a Bottle, NISTv4.2.1 GRCh38 small-variant benchmark; Wagner et al. (2022) *Cell Genomics* 2(5):100128, DOI [10.1016/j.xgen.2022.100128](https://doi.org/10.1016/j.xgen.2022.100128); Zook et al. (2016) *Scientific Data* 3:160025, DOI [10.1038/sdata.2016.25](https://doi.org/10.1038/sdata.2016.25); NIST public-domain/US Government work, <https://ftp-trace.ncbi.nlm.nih.gov/ReferenceSamples/giab/release/NA12878_HG001/NISTv4.2.1/GRCh38/> | `HG001_GRCh38_1_22_v4.2.1_benchmark.vcf.gz` | 125,932,193 | `93bc4c2c696eaf13515ab058caecc064bfed704f85bac7482330ca91bc730daa` | VCF, **NEEDS_REVIEW** at default limits: built-in scan checked 251,853 records, then `FORMAT_SCAN_LIMIT` (128 MiB decompressed default). With raised limits: **PASS**, 3,893,341 records, no findings | Default limits: bcftools 3,893,341 **PASS**, comparison `NOT_RUN` (built-in partial). Raised limits: built-in 3,893,341 = bcftools 3,893,341, **PASS**, 0 disagreements |
| NA12878 mitochondrial BAM | Broad Institute GATK test resources, commit `322bbd1303c9f205e184740cd0416619d2c77e2b`, path `src/test/resources/org/broadinstitute/hellbender/tools/mutect/mito/NA12878.bam`; GATK repository (BSD-3-Clause), <https://github.com/broadinstitute/gatk> | `NA12878.mito.bam` | 2,097,008 | `70ea2e429805a75ce6007a32ba176ea7c697a398e0c39a9d58aaaa30e1ed86c3` | BAM, **PASS**, 14,917 alignments | Built-in 14,917 = samtools 14,917; **PASS**; 0 disagreements |
| HapMap 20-plex read-orientation BAM | Broad Institute GATK test resources, same commit, path `src/test/resources/org/broadinstitute/hellbender/tools/read_orientation_filter/hapmap-20-plex-chr-20-21-read-orientation.bam` | `hapmap-20-plex-chr-20-21-read-orientation.bam` | 483,022 | `1754653a9d51d11fc4cf882007969bc6911dd6d7e88609015b035295c33bd005` | BAM, **PASS**, 5,023 alignments | Built-in 5,023 = samtools 5,023; **PASS**; 0 disagreements |
| NA12878 chr17:69k-70k BAM | Broad Institute GATK test resources, same commit, path `src/test/resources/NA12878.chr17_69k_70k.dictFix.bam` | `NA12878.chr17_69k_70k.dictFix.bam` | 57,538 | `afff2396bb69b112f687ccff7158df1a0afeb659c13918f59818caf0a538928b` | BAM, **PASS**, 493 alignments | Built-in 493 = samtools 493; **PASS**; 0 disagreements |

The GIAB full scan used
`BIOSECLAB_SENTINEL_MAX_DECOMPRESSED_BYTES=3200000000`,
`BIOSECLAB_SENTINEL_MAX_RECORDS=5000000`, and
`BIOSECLAB_SENTINEL_TOOL_TIMEOUT_SECONDS=120`. The default bounded scan
protected memory and reported the limit explicitly; the raised-limit run
validated the complete 2.06 GB decompressed/3.89 million-record VCF.

## 4. Real workflow repositories imported

Both repositories were read as read-only snapshots. Import, stored report,
provenance query, and workflow report JSON export succeeded for both. Results
are **WARNING** because a source repository alone does not contain execution
metadata (run timestamps, exit status, tasks, executed tools/containers);
BioSecLab marks those fields as missing instead of inventing them.

| Workflow | Source, version, licence | Files read (SHA-256) | Imported evidence | Missing fields reported |
| --- | --- | --- | --- | --- |
| nf-core/rnaseq | Tag `3.28.0` (commit `f24c6c0e9469d04975d87c3a8bf9020800978782`), MIT, <https://github.com/nf-core/rnaseq> | `main.nf` (`79d67383382f927a59c99a436d642fab78b91300d3ed02afa826621172a59a25`), `nextflow.config` (`7a2e40e7ac03bca98ae6783723208e6dadbd558727b435614376d4a710bba515`) | Platform `nextflow`; configuration fingerprint; parameter fingerprint; 44 parameters; 1 reference; workflow definition recorded; 3 provenance nodes / 2 edges | `source_revision`, `exit_status`, `started_at`, `completed_at`, `input_artifacts`, `output_artifacts`, `tools`, `containers`, `tasks` |
| snakemake-workflows/rna-seq-star-deseq2 | Tag `v3.1.2` (commit `b9617cfe8945b5747a0e93ef3b94833807c844c7`), MIT, <https://github.com/snakemake-workflows/rna-seq-star-deseq2> | `workflow/Snakefile` (`a465de828c5c4c7004911e0e9567d25a340564fa412c194fa526070bf7033c8a`), `config/config.yaml` (`1ad244e55a7379c125ec45f6abab8023437d9d80120278ea3ae9c349154c196b`) | Platform `snakemake`; configuration fingerprint from `config/config.yaml`; workflow definition recorded; 2 provenance nodes / 1 edge | `source_revision`, `parameter_fingerprint`, `exit_status`, `started_at`, `completed_at`, `input_artifacts`, `output_artifacts`, `tools`, `containers`, `references`, `tasks` |

## 5. Gate, signing, and reporting on real data

Clean runs used a fresh data directory. Five Gate flows were tested:

| Gate flow | File | Policy | Policy outcome | Approval | Signed export and offline verification |
| --- | --- | --- | --- | --- | --- |
| `phix_default` | NCBI PhiX174 FASTA | `bioseclab-default@1.0.0` (built-in) | PASS | Approved | Export created with OpenSSL 3.5.9 CMS (`CMS/rsaEncryption/sha256WithRSAEncryption`); offline `gate verify` valid |
| `ena_r1_lab_standard` | ENA SRR000001 read 1 | `lab-standard@1.0.0` (example policy) | PASS | Approved | Exported and offline-verified valid |
| `mito_bam_lab_standard` | NA12878 mitochondrial BAM | `lab-standard@1.0.0` | PASS | Approved | Exported and offline-verified valid |
| `giab_vcf_lab_standard` | GIAB HG001 benchmark VCF at default limits | `lab-standard@1.0.0` | REJECT (mandatory format-structure rule does not accept `NEEDS_REVIEW` from the bounded scan) | Blocked (`POLICY_OUTCOME_BLOCKS_APPROVAL`) | Not exported |
| `giab_vcf_fullscan_lab_standard` | GIAB HG001 benchmark VCF with raised limits | `lab-standard@1.0.0` | PASS | Approved | Exported and offline-verified valid |

The approved Gate exports were verified offline with the local trust root
(`gate verify <bundle> --trust signer-cert.pem`): signer certificate, manifest
signature, in-toto signature, payload digests, and included files all checked
as valid.

Report verification on real Sentinel analyses:

- JSON and HTML Sentinel report exports succeeded for ENA SRR000001 read 1,
  NA12878 mitochondrial BAM, GIAB VCF (default limits), and the GIAB full-scan
  analysis.
- Portable evidence bundles (manifest, report JSON/HTML, evidence index,
  in-toto attestation) were created and passed `report verify-bundle` with
  integrity valid.
- SARIF projection succeeded for the ENA SRR000001 Sentinel report.
- Gate report export succeeded for the approved ENA gate.

## 6. Defects found and fixed during real-data validation

Real files exposed defects that synthetic fixtures did not:

1. **Windows binary intake corruption.** Artifact intake used `os.open` without
   `O_BINARY`, so on Windows reads used text mode: a Ctrl-Z (`0x1A`) byte ended
   the read early and CRLF bytes were rewritten. Real `.fastq.gz`, `.vcf.gz`,
   and BAM files were stored truncated (for example the 125,932,193-byte GIAB
   VCF was stored as 40 bytes) and then failed with `COMPRESSION_TRUNCATED`,
   `TOOL_OUTPUT_LIMIT`, and format misidentification. Fixed in
   `modules/sentinel/store.py`; regression test
   `test_intake_preserves_binary_bytes_including_ctrl_z_and_crlf`.
2. **Allow-listed tools by full path were not used by Sentinel adapters.**
   `LocalSubprocessBackend` accepted `C:/.../seqkit.exe` but stored only the
   token and path, while adapters request the plain tool name; every external
   check returned `TOOL_NOT_ALLOWED`. `bioseclab doctor` also checked only
   `PATH`. Fixed by registering the basename alias (without `.exe`) in
   `LocalSubprocessBackend` and teaching `doctor._check_tools` about
   allow-listed paths; tests
   `test_local_backend_resolves_plain_tool_name_for_path_allow_list` and
   `test_doctor_reports_allow_listed_tools_by_path`.
3. **bcftools VCF adapter exceeded its output limit on real whole-genome
   VCFs.** The adapter ran `bcftools view --no-version -H` and counted stdout
   lines, which produces millions of lines, exceeds the 1 MiB capture limit,
   and returns `TOOL_OUTPUT_LIMIT`. Replaced with `bcftools stats` and parsing
   of the `number of records` summary line; tests updated and
   `test_bcftools_stats_parse_error_is_reported` added.
4. **Snakemake `config/config.yaml` was not read.** The official
   snakemake-workflows layout stores configuration under `config/config.yaml`;
   the importer only looked at root and `workflow/` paths, so the configuration
   fingerprint was missing for the real workflow. Added `config/config.*`
   candidates for configuration, container extraction, and platform detection;
   test `test_snakemake_nested_config_directory_is_imported`.
5. **Nextflow manifest contributors overwrote the workflow name.** The
   `manifest { ... }` parser also matched nested contributor entries such as
   `name: 'Robert Syme'`, so real nf-core/rnaseq 3.28.0 displayed the name of
   a contributor instead of `nf-core/rnaseq` in provenance nodes and run
   comparisons. The parser now reads only top-level manifest assignments and
   ignores nested brackets and triple-quoted descriptions; regression test
   `test_nextflow_manifest_contributors_do_not_override_workflow_name`.
6. **Artifact page Gate intake failed with the backend default policy.**
   Choosing "Backend default policy" on the artifact detail page sent an empty
   string as `policyRef`, so `POST /gate/artifacts/{id}/intake` returned 400
   "A policy reference is required." The page now sends `null`, which matches
   the Gate list form and lets the backend select its default policy.
7. **Tool and plugin version labels repeated the name or `v` prefix.** Real
   tool output produced strings such as `seqkit vseqkit v2.14.0`,
   `file vfile-5.48`, and `openssl vOpenSSL 3.5.9 ...` in Sentinel, Workflow
   Assurance, and Gate views. A shared `formatToolVersion` helper now keeps
   each version string readable (`seqkit v2.14.0`, `file-5.48`,
   `OpenSSL 3.5.9 ...`) and has unit tests in `frontend/src/format.test.ts`.
8. **Gate Approve button was enabled for a REJECT policy outcome.** A GIAB
   bounded-scan gate with `lab-standard@1.0.0` showed outcome `REJECT` but the
   GUI still enabled Approve; only the backend refused it with
   `POLICY_OUTCOME_BLOCKS_APPROVAL`. The Gate detail page now disables Approve
   unless the outcome is `PASS` or `WARNING`, shows an explanation, and keeps
   Reject available for a rejected gate.
9. **New Gate page logged a 400 response from the browser.** Gate detail always
   requested `/gate/intakes/{id}/evaluation` even for a freshly quarantined gate
   that has no evaluation yet. The page now loads the gate first and requests
   the evaluation only when the gate state is past `QUARANTINED`, removing the
   failed request from the browser console.

## 7. Reproduce

Use a temporary data directory and allow-list real executables (paths depend on
your machine):

```bash
export BIOSECLAB_DATA_DIR=/tmp/bioseclab-real/data
export BIOSECLAB_DATABASE_URL=sqlite:////tmp/bioseclab-real/data/bioseclab.sqlite3
export BIOSECLAB_EXECUTION_ALLOWED_EXECUTABLES="/path/to/seqkit,/path/to/file,/path/to/gzip,/path/to/bcftools,/path/to/samtools"
export BIOSECLAB_INTAKE_MAX_BYTES=209715200

uv run bioseclab artifact ingest /path/to/HG001_GRCh38_1_22_v4.2.1_benchmark.vcf.gz --source giab-NISTv4.2.1
uv run bioseclab sentinel analyze <artifact-id> --report-json report.json --report-html report.html
uv run bioseclab parser compare <artifact-id> --report-json compare.json
```

For the full GIAB scan, also set
`BIOSECLAB_SENTINEL_MAX_DECOMPRESSED_BYTES=3200000000`,
`BIOSECLAB_SENTINEL_MAX_RECORDS=5000000`, and
`BIOSECLAB_SENTINEL_TOOL_TIMEOUT_SECONDS=120` before the analysis. Gate signing
and offline verification need `BIOSECLAB_GATE_SIGNING_CERTIFICATE_PATH`,
`BIOSECLAB_GATE_SIGNING_PRIVATE_KEY_PATH`, and (when `openssl` is not on
`PATH`) `BIOSECLAB_GATE_SIGNING_EXECUTABLE`; see `docs/gate.md`. Workflow
import uses `uv run bioseclab workflow import <repository-directory>`.

## 8. Browser GUI validation on real data

On 2026-12-22 the built web workbench (React frontend served by
`bioseclab serve`) was opened in a Chromium-based browser at a 1280x900
viewport against a temporary data directory populated with real datasets from
Sections 3-4, a local signing certificate, and a trust root. The following
was exercised through the GUI in this run:

- **Dashboard:** real artifact, analysis, workflow, Gate, and Chaos counts;
  recent findings; dark theme toggle persisted across reload.
- **Artifacts:** real files imported through the GUI path intake, Sentinel
  analysis run with the job monitor, PASS/WARNING/NEEDS_REVIEW reports shown for
  the real files, findings filter/search, parser comparison table, HTML report
  route, and artifact list search.
- **Workflows:** both real repositories imported through the GUI path intake;
  provenance graph inspected (including the corrected `nf-core/rnaseq`
  workflow name and node key `workflow_definition:nextflow:nf-core_rnaseq:norev`)
  and two stored runs compared.
- **Gate:** default-policy intake from the artifact page (SARS-CoV-2 FASTA),
  policy evaluation, approval, signed export, export verification (9/9 checks
  PASS; OpenSSL 3.5.9 shown once), Gate list, and a rejected GIAB gate showing
  the disabled Approve button and explanation while Reject stays available.
- **Chaos Lab:** stored synthetic experiment list and detail view (PASS,
  originals unchanged) and kill-switch state.
- **Jobs:** job list with pagination and statuses.

The final browser pass showed no console errors and no failed network
requests. Limits of this GUI check: only a desktop 1280x900 Chromium-based
browser was used; narrow/mobile layouts, Firefox and Safari, the native
pywebview window, OS file/folder dialogs in the GUI, and macOS/Linux GUI runs
were not part of this check. ENA SRR000001 R1/R2 were not downloaded again for
this GUI run because the ENA FTP endpoint was unreachable at the time; the
earlier CLI validation covers them, and the other seven real files (PhiX174,
SARS-CoV-2, psbA FASTQ, GIAB VCF, three GATK BAMs) were used in the browser.

## 9. Limitations of this validation

- **Bounded defaults:** with default limits, format parsers inspect at most
  128 MiB of decompressed content and 1,000,000 records. The GIAB VCF therefore
  returns `NEEDS_REVIEW` with `FORMAT_SCAN_LIMIT` by default; operators must
  raise limits explicitly for whole-genome files and accept the extra time and
  memory. The GIAB full-scan run shows both modes work.
- **External validators are optional and environment-dependent:** seqkit,
  bcftools, samtools, file, and gzip must be installed and allow-listed. If they
  are missing, Sentinel returns `TOOL_NOT_ALLOWED` / `PARSER_COVERAGE_MISSING`
  and partial lower coverage rather than pretending validation completed.
- **Parser agreement is not biological truth:** agreement between built-in
  checks and seqkit/bcftools/samtools confirms structural validity and record
  counts for the tested files; it does not validate biological meaning,
  reference bases, genotype accuracy, or safety.
- **One sample per format family:** the three BAM files, one real VCF, two
  FASTQ files, and two reference FASTAs are a validation sample, not an
  exhaustive corpus. Unusual headers, legacy encodings, or malformed files can
  still reveal new edge cases.
- **Platform scope:** this run used the local Windows backend with real tools
  and a desktop Chromium-based browser GUI at 1280x900. Rootless Podman
  execution, macOS, Linux AppImage, mobile/narrow layouts, and browser engines
  other than Chromium were not exercised with these datasets here. Chaos
  Lab/LabRange is synthetic-only by design and was exercised only with its
  bundled synthetic fixtures.
- **Workflow snapshots:** repository imports capture declared configuration,
  parameters, definitions, references, and containers where present. They do
  not claim execution reproducibility; `reproducibility_status` remains
  `NOT_ASSESSED`.
- **No data redistribution:** the datasets remain at their public sources; only
  their names, URLs, hashes, and results are recorded here.

## 10. References

1. Raposa (2020). *Sample Fastq Files* (Version 3736457) [Data set]. Zenodo.
   <https://doi.org/10.5281/zenodo.3736457>. CC-BY-4.0.
2. Korbel J.O., Urban A.E., Affourtit J.P., et al. (2007). Paired-end mapping
   reveals extensive structural variation in the human genome. *Science*
   318(5849):420-426. <https://doi.org/10.1126/science.1149504>. Data: ENA/SRA
   study PRJNA33627 / SRP000001, run SRR000001.
3. Sanger F., Air G.M., Barrell B.G., et al. (1977). Nucleotide sequence of
   bacteriophage phi X174 DNA. *Nature* 265:687-695.
   <https://doi.org/10.1038/265687a0>. Accession: NCBI RefSeq NC_001422.1.
4. Wu F., Zhao S., Yu B., et al. (2020). A new coronavirus associated with
   human respiratory disease in China. *Nature* 579:265-269.
   <https://doi.org/10.1038/s41586-020-2008-3>. Accession: NCBI RefSeq
   NC_045512.2.
5. Wagner J., Olson N.D., Harris L., et al. (2022). Benchmarking challenging
   small variants with linked and long reads. *Cell Genomics* 2(5):100128.
   <https://doi.org/10.1016/j.xgen.2022.100128>. Data: NIST GIAB HG001
   NISTv4.2.1 GRCh38 benchmark.
6. Zook J.M., Catoe D., McDaniel J., et al. (2016). Extensive sequencing of
   seven human genomes to characterize benchmark reference materials.
   *Scientific Data* 3:160025. <https://doi.org/10.1038/sdata.2016.25>.
7. Broad Institute GATK test resources, commit
   `322bbd1303c9f205e184740cd0416619d2c77e2b`.
   <https://github.com/broadinstitute/gatk>.
8. nf-core/rnaseq, tag `3.28.0`.
   <https://github.com/nf-core/rnaseq/releases/tag/3.28.0>. MIT.
9. snakemake-workflows/rna-seq-star-deseq2, tag `v3.1.2`.
   <https://github.com/snakemake-workflows/rna-seq-star-deseq2/releases/tag/v3.1.2>.
   MIT.
10. Shen W., Le S., Li Y., Hu F. (2016). SeqKit: a cross-platform and
    ultrafast toolkit for FASTA/Q file manipulation. *PLoS ONE* 11(10):e0163962.
    <https://doi.org/10.1371/journal.pone.0163962>. Tool: seqkit v2.14.0.
11. Danecek P., Bonfield J.K., Liddle J., et al. (2021). Twelve years of
    SAMtools and BCFtools. *GigaScience* 10(2):giab008.
    <https://doi.org/10.1093/gigascience/giab008>. Tools: samtools/bcftools
    1.23.1.
12. Li H., Handsaker B., Wysoker A., et al. (2009). The Sequence
    Alignment/Map (SAM) format and SAMtools. *Bioinformatics* 25(16):2078-2079.
    <https://doi.org/10.1093/bioinformatics/btp352>.
13. Mölder F., Jablonski K.P., Letcher B., et al. (2021). Sustainable data
    analysis with Snakemake. *F1000Research* 10:33.
    <https://doi.org/10.12688/f1000research.29032.2>.
14. Ewels P.A., Peltzer A., Fillinger S., et al. (2020). The nf-core framework
    for community-curated bioinformatics pipelines. *Nature Biotechnology*
    38:276-278. <https://doi.org/10.1038/s41587-020-0439-x>.
