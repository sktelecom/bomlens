---
description: The output files BomLens produces, when each is generated, the naming rules, and a summary of the SBOM structure.
---

# Artifacts reference

The generated SBOM is CycloneDX 1.6 JSON, or 1.7 with `--spec-version 1.7`; AI model and dataset SBOMs are always 1.7. An SPDX 2.3 or SPDX 3.0.1 JSON copy, converted from the final CycloneDX BOM, is produced by `--spdx` or `--spdx3` during a CLI scan or on demand from the results screen in the UI. AI model and dataset scans write an SPDX 3.0.1 document with the AI and Dataset profiles (`_bom.spdx3.json`, below). Both paths run the same conversion and give the same file. CycloneDX remains the primary format, and CycloneDX-only data (vulnerabilities, `bomlens:*` properties, and the `services[]` a [declared AI service](#the-declared-ai-service) adds) is not carried over.

The two SPDX copies hold the same scan: the project as the document's root, its components with their licenses, checksums and dependencies, and the container images of a firmware with what each holds. Every dependency edge between them is written, and files are listed with their checksums. SPDX 2.3 requires a SHA-1 on a file, so a file without one is a package with `primaryPackagePurpose` `FILE` there. SPDX 2.3 records licenses as declared. In SPDX 3.0.1 only a license that CycloneDX marks "concluded" is written as a concluded license, and no conclusion is written for the others. In SPDX 3.0.1 a declared component's build outputs are files held by its package.

The filename is `{Project}_{Version}_bom.json` (e.g. `MyApp_1.0.0_bom.json`).

## Output files

| File | When generated | Description |
|------|----------------|-------------|
| `{Project}_{Version}_bom.json` | always | SBOM (CycloneDX 1.6, or 1.7 with `--spec-version 1.7`) |
| `{Project}_{Version}_bom.refused.json` | a source scan or Yocto build directory scan whose declaration file (`--components`, or `sbom-declared.cdx.json` at the scan target root) is refused | the SBOM written up to the point the scan stopped, without the declared components. It takes the place of `_bom.json`, which is not written, so a step that picks up `_bom.json` cannot take the incomplete SBOM; the scan prints the reasons and exits 1. Not normalized, signed or uploaded, and no report is made from it. The web UI's failed scan offers it to view or download. The next scan of the same project and version removes it. See [What is refused, and why?](../guides/declared-components.md#what-is-refused-and-why) |
| `{Project}_{Version}_bom.json.incomplete` | a scan that wrote over an input of the same name, such as the `_bom.json` passed with `--analyze`, and then stopped before its SBOM was written (an error, or Ctrl+C) | what the scan had written there. The input is put back at its own name. It is not a result: no report is made from it and the web UI does not list it. The next scan of the same project and version removes it. Any other input in this situation gets `.incomplete` added to its name in the same way. The run's `bomlens-result.json` lists the file under this name when `jq` is installed on the computer that ran the scan, and under the input's name otherwise |
| `{Project}_{Version}_bom.spdx.json` | `--spdx` / `--all`, or Export as SPDX 2.3 in the UI | SBOM (SPDX 2.3, converted from the CycloneDX output) |
| `{Project}_{Version}_bom.spdx-3.0.json` | `--spdx3`, or Export as SPDX 3.0.1 in the UI; not for AI model and dataset scans | SBOM (SPDX 3.0.1 JSON-LD, converted from the CycloneDX output) |
| `{Project}_{Version}_bom.spdx3.json` | AI model and dataset scans (`--model`, `--model-file`, a dataset), unless `--no-spdx3` | the AI SBOM as an SPDX 3.0.1 document with the AI and Dataset profiles (JSON-LD). Fields come from the CycloneDX output, from fixed rules over it, or from the publisher's declaration (`--ai-declare`); nothing is estimated. Required fields SPDX gives no "unknown" value (who supplied and who made the model and data, release and build dates, the download address, the document's author) stay empty until declared, and the document says it is a draft until then. Base models are identified by id and licence only. The weights scope is carried as `bomlens:weights:scope` (`full`, `adapter`, `quantized`, `merged`) in a CycloneDX properties extension. Not an input for `--analyze` |
| `{Project}_{Version}_spdx3-check.json` / `.md` | with the SPDX 3.0.1 document | which field of each element came from the scan, from the declaration, or from nothing, which required fields are open, and what needs a decision by the publisher (personal data, safety risk, autonomy). `service.state` says whether the CycloneDX SBOM carries the declared service and model values: `none` (nothing declared, nothing in the SBOM), `applied` (the SBOM matches the declaration) or `pendingScan` (they differ; a new scan writes them). Guidance, not legal advice |
| `{Project}_{Version}_ai-declaration.template.json` | with the SPDX 3.0.1 document | an empty declaration for this scan: the fields a person fills, for the model, its datasets and the base models the scan found. Fill it and pass it back with `--ai-declare` |
| `{Project}_{Version}_ai-declaration.json` | `--ai-declare <file>` (the accepted file), or the declaration saved in the web UI | what the model's publisher declared. Like `_vex.json`, it is not removed by re-scanning the same project and version, and a re-scan applies it again. A file that names a dataset or base model the new scan does not have is refused, and the document stays a draft. A dataset entry can list `sources[]`: `{"ref": "huggingface:<id>", "relation": "extended"}` for a hub dataset (read from the hub at the next scan and judged with the dataset), or `{"name": "...", "license": "<hub licence tag or SPDX id>", "relation": "other"}` for one named in words (written to the SPDX 3.0.1 document only, marked as not verified; a licence that is not an SPDX id is kept in words). Data the hub does not hold takes sources named in words only. `model.license` (a hub licence tag or SPDX id) is the model's own licence: it fills the SPDX document when the scan read none or only `other` (as an SPDX expression only when it is a hub tag naming one SPDX licence, or a `LicenseRef-`), and a model described from the declaration alone carries it in its SBOM and is judged on it. A declaration can also describe the service the model runs in (`service`) and give the model's input and output kinds and regulatory values; see [The declared AI service](#the-declared-ai-service) |
| `{Project}_{Version}_component-versions.template.csv` | a firmware, root filesystem or binary scan that found components without a version | the names of those components in the `--component-versions` format (CSV with the header `name,version,reason`) with the versions left empty, and comment lines explaining the three reasons. A component that already carries a reason is not listed. Fill in a version, or a reason when there is none, and pass it back with `--component-versions` |
| `{Project}_{Version}_components.template.cdx.json` | a root filesystem, firmware or container image scan that found ELF programs or libraries no package owns, no declaration names and no other pass identified | a declaration file listing those files, one component each with `bomlens:artifact` set to the file and `bomlens:origin` and the supplier left empty. Mark each one `first-party` or `third-party`, fill in the supplier (and a version for third-party ones), and pass it back with `--components` ([declaring your own components](../guides/declared-components.md#a-delivered-root-filesystem)). A file passed back unfilled is refused |
| `{Project}_{Version}_components.remaining.cdx.json` | a root filesystem, firmware or container image scan given its filled-in `_components.template.cdx.json` back with `--components` | the programs and libraries that file still does not account for (past the template's limit, or added since), in the template's form. Fill this file in and pass it with `--components` too. While either file is passed back, the scan removes neither and does not write over a filled-in one: the new list goes to the other file's name only when that file is absent or still unfilled (no component has a `bomlens:origin` value). Otherwise no new list is written, and a warning names both files; pass both with `--components` to apply both |
| `{Project}_{Version}_NOTICE.txt` / `.html` | `--notice` / `--all` / risk report default | open-source notice |
| `{Project}_{Version}_NOTICE.pdf` | same as above, when a PDF renderer is built into the image (`--build-arg SBOM_PDF=true`) | the notice rendered to PDF; skipped with a log line otherwise |
| `{Project}_{Version}_security.json` / `.md` / `.html` | `--security` / `--all` / risk report default | Trivy security report |
| `{Project}_{Version}_risk-report.md` / `.html` | default (all modes); omit with `--no-report` | open-source risk report |
| `{Project}_{Version}_conformance.json` / `.md` / `.html` | every scan that generates an SBOM, also with `--no-report` (which skips only the risk report); `--analyze` produces it too, since that is what it measures | conformance check report, with a regulatory crosswalk roll-up for every SBOM (EU CRA via BSI TR-03183-2, the US SBOM minimum elements of 2026; reference only, no compliance determination). For an AI SBOM it also carries the G7 checks and, for each advisory element still missing, the CycloneDX fragment that would satisfy it. For an AI BOM another tool wrote, a G7 element read from that tool's property says so in its detail ("also read from ...") and in a `via` field. Names any best-effort post-process step that failed during the scan, including those that run after the check (NOTICE, the security scan, the risk report), so a pass is not read as proof every step ran cleanly; does not affect the pass/fail result or any individual check. See a [rendered example](../samples/aether-7b-5attn_conformance.html) |
| `{Project}_{Version}_ai-profile.json` / `.md` | AI SBOM (`--model`, or `--analyze` on an SBOM with a model component) | AI compliance profile: G7 rollup, the closable gaps with their reference links, license-flagged components, regulatory crosswalk, and the model risk assessment (`riskAssessment`: per-model ok/conditional/caution/review verdicts with conditions, reasons and the usage scenario; guidance, not legal advice). The same rollup opens the conformance HTML, so there is no separate HTML profile |
| `{Project}_{Version}_scancode.json` | `--deep-license` | raw scancode result |
| `{Project}_{Version}_files.json` | a source-having scan (a firmware scan always; other modes when `--deep-license` did not already produce `_scancode.json`) | ScanCode-shaped file-tree inventory (structure only, no licenses) backing the source-tree view |
| `{Project}_{Version}_source.json` | a source-having scan | snapshot of the scanned tree's file content, backing the file viewer (the scanned tree itself does not outlive the container). Credentials in file content, such as registry tokens and passwords in URLs and configuration files, are masked; a file with masked values has `"masked": true`, and `totals.maskedFiles` counts them |
| `{Project}_{Version}_input.json` | `--analyze` | the supplier SBOM's own format, spec version, tool and authorship, captured before the CycloneDX conversion rewrites all of it |
| `{Project}_{Version}_yocto_vex.json` | a Yocto build (a build directory named directly, or `--analyze` on one) | how many CVEs the build already patched or judged not applicable, numbers not recoverable from the CycloneDX output or the security report, which list only what is still unresolved |
| `{Project}_{Version}_vex.json` | web UI only, saved when a judgement (affected / not affected / fixed / under investigation, with an optional note) is recorded against a CVE on the Vulnerabilities screen | the judgements recorded for this scan, keyed by component and CVE. Not produced by the CLI, and absent until the first judgement is saved for a given scan. Unlike every other file here, it is not regenerated by a scan and is not removed by re-scanning the same project and version: a judgement recorded against an earlier scan survives scanning it again |
| `{Project}_{Version}_vex.cdx.json` | web UI only, built when you press **Export VEX** on the Vulnerabilities screen (needs at least one recorded judgement) | the judgements from `_vex.json` as a standalone CycloneDX VEX document that another tool can read, at 1.7 when the scan's SBOM is 1.7 and at 1.6 otherwise. The four states map to CycloneDX `analysis.state` values (affected to `exploitable`, not affected to `not_affected`, fixed to `resolved`, under investigation to `in_triage`), and the note goes into `analysis.detail`. No `justification` is written, because the screen collects free text and CycloneDX allows only a fixed list. Each entry points at a copy of its component (name, version, PURL) held in the document itself, so the file stands alone. A judgement whose component is not in the SBOM is left out, and the screen says how many; firmware findings are the usual case, since their name and version come from the binary. It is rebuilt on every export and removed when the same project and version is scanned again, so export again afterwards |
| `{Project}_{Version}_vex_imported.json` | `--vex <file>` on the CLI, or **Import VEX** on the Vulnerabilities screen in the web UI, with a CycloneDX VEX document | the statements from a supplier's VEX document that apply to a component of this scan's SBOM, with the product the document describes. Kept apart from your own judgements in `_vex.json`: a received statement never overwrites one, and the screen labels the two separately. The four states are mapped from CycloneDX `analysis.state` (`exploitable` to affected, `not_affected` and `false_positive` to not affected, `resolved` and `resolved_with_pedigree` to fixed, `in_triage` to under investigation); any other state is ignored. A document whose product or version differs from the scanned SBOM's root is refused and nothing is saved. A successful import replaces this file; a refused or empty one leaves the previous file as it was. A statement that names the product itself is stored once, without a component, and applies to every finding of that CVE that has none of its own. Like `_vex.json`, it is not removed by re-scanning the same project and version |
| `{Project}_{Version}_reachability.cdx.json` | `--reachability` on a Go source or Go executable scan, when govulncheck could read the Go vulnerability database | govulncheck's judgement of each Go advisory against a component of the SBOM (same module and version), as a standalone CycloneDX 1.6 VEX document. `analysis.state` is `not_affected` when the affected code is not reached, with `justification` `code_not_present` when the module is required but no affected package is in the build, or `code_not_reachable` when the package is there but no affected function is called (or linked in an executable). It is `exploitable` when the code is reached. `analysis.detail` says which, with the call path or the symbol. `id` is the advisory's CVE when it has one, with its Go and other ids in `references`. `metadata.properties` record `bomlens:reachability:mode` (`source` or `binary`) and, when known, `bomlens:reachability:database`, `database-modified` and `go-version`, the vulnerability database govulncheck read, its date and the Go version. In a source scan they also record what was covered: `bomlens:reachability:goos`, `goarch`, `build-tags` and `modules`. Each vulnerability carries `bomlens:reachability:level` (`module`, `package` or `symbol`, how far govulncheck traced the affected code) and `bomlens:reachability:mode`. The security report reads it: each finding it covers carries `bomlens:reachability` (`state`, `justification`, `detail`, `level`, `mode`) in `_security.json`, and the document has a `Reachability` summary |
| `{Project}_{Version}_vendored.cdx.json` | `--identify-vendored` on a source scan, with the opt-in SCANOSS image | vendored open-source components identified inside the source tree (SCANOSS) |
| `{Project}_{Version}_vendored_raw.json`, `_vendored_review.html`, `.ko.html` | web UI source scan with partial matches on | the match result and the review pages; they quote the scanned sources and are not in the download bundle |
| `{Project}_{Version}_vendored_review.json`, `_vendored_texts.json` | web UI source scan with partial matches on | the review queue and the file texts it quotes, for the web UI; not listed and not in the download bundle |
| `{Project}_{Version}_match_decisions.json`, `_match_applied.json` | web UI, once a source match is decided there; `_match_applied.json` once a reviewed SBOM is made | the saved decisions, and which version of them the reviewed SBOM was made from; not listed and not in the download bundle |
| `{Project}_{Version}_{MD5}_match_originals.json` | web UI, once a matched original file is downloaded for the review screen | the downloaded open source files, kept so they are fetched once; not listed and not in the download bundle |
| `{Project}_{Version}_match_counts.json` | web UI, with the reviewed SBOM; or, from v1.19.1, the engine run of a source match review | how many sources are left to decide after the decisions; numbers only, nothing quoted. An empty object means they could not be counted |
| `{Project}_{Version}_match_state.json`, `_match_validation.json`, `_match_carry.json` | the engine run of a source match review (v1.19.1 and later) | the state of every item for a decisions file, every entry of it checked, and what the decisions of an earlier scan do for this one. The state and the carry quote the people's reasons and are sensitive (see the [engine contract](engine-contract.md#source-match-review)); not listed and not in the download bundle |
| `{Project}_{Version}_bom.reviewed.json` | web UI, after **Make reviewed SBOM** on the review screen, or after a decisions file is applied to a scan without that screen | a copy of the SBOM with the source match decisions applied; unsigned |
| `{Project}_{Version}_security_trivy.json` | with the security report, when another engine (grype, cve-bin-tool, Yocto) added results to it | Trivy's own result, kept apart before the merge into `_security.json` |
| `{Project}_{Version}_cdxgen.log` | a CLI source scan where a dependency preparation step failed (the SBOM records it in `bomlens:pipeline-step-failed`) | the stage 1 log (the preparation steps and cdxgen), kept for finding the cause. A diagnostic file, not meant for distribution: credentials in URLs (`scheme://user:pass@` becomes `scheme://***@`) and Authorization, token, password, secret and API key values are masked, but internal host names stay. Removed before the next scan of the same project and version |
| `{Project}_{Version}_scan.log` | every CLI scan | every line the scan container printed, including the processing details a terminal run hides unless `--verbose` or `VERBOSE=true` is given. Credentials are masked as in the cdxgen log; a diagnostic file, not meant for distribution. Removed before the next scan of the same project and version |
| `{Project}_{Version}_summary.result`, `_gate.result`, `_conformance.result` | `_summary.result`: every CLI scan except an AI model or dataset scan, or when nothing was measured; `_gate.result`: `--fail-on`; `_conformance.result`: whenever the conformance check runs | tab-separated or one-word results the CLI reads to print its closing summary and decide the exit code (`_gate.result` has one line per `--fail-on` condition: `met`, `ok` or `unjudged`; `_conformance.result` holds `pass` or `fail`). A CI job can read `_gate.result` instead of parsing the report. They are not part of the deliverable, and the next scan of the same project and version removes the old ones |
| `bomlens-events.jsonl` | `BOMLENS_EVENTS=file` | progress events, one JSON object per line. See [Engine contract](engine-contract.md#progress-events) |
| `bomlens-plan.json`, `bomlens-plan/` | `MODE=PLAN`, for a program that runs the two stages of a source scan itself | the execution plan, and the files stage 1 mounts from it. See [Engine contract](engine-contract.md#execution-plan) |
| `bomlens-result.json` | always | the run's result manifest: how it ended, each step's outcome, and the role of each output file. See [Engine contract](engine-contract.md) |
| `{Project}_{Version}_security_epss.json` | whenever the security report is generated | EPSS score and KEV status per vulnerability (null/false when generated offline), used to prioritize the security report |
| `{Project}_{Version}_completeness.json` | every SBOM scan | how complete the result is (`complete`, `partial` or `unreliable`) and the reasons when it is not. The Overview banner and the reports read it. A security scan that was asked for and did not run or failed (a Trivy error, an empty trivy-db mount, Trivy missing) makes the result `partial` with the reason `vulnerability-check-failed` and the SBOM property `bomlens:vulnerability-check-failed`; a Trivy database that is only old does not, and a scan with the security check off never carries it |
| `{Project}_{Version}_bom.json.sig` | `--sign` | cosign signature (with `--spdx`, a `_bom.spdx.json.sig` is produced too, with `--spdx3` a `_bom.spdx-3.0.json.sig`, and an AI scan adds `_bom.spdx3.json.sig`; a draft is signed too, since the signature says where the file came from, not that it is complete) |
| `{new}_model-diff.json` | `--diff <old.json> <new.json>` | AI-model drift report comparing two already-generated SBOMs: matched model verdict/license/hash changes, plus any model present in only one of the two files. Named after the newer input (`<new>_bom.json` gives `<new>_model-diff.json`), not `{Project}_{Version}`, because `--diff` takes no project or version of its own |

`{P}` = project name, `{V}` = version (special characters are normalized to `_`).

The conditions above are the CLI flags. In the web UI and the desktop app the same choices are the generation options on the New scan screen (Notice and Security report), and every file produced is listed in the Artifacts section of the results, downloadable per format or as one ZIP. SPDX is not a scan option there: the SBOM row in that section has **Export as SPDX 2.3** and **Export as SPDX 3.0.1** buttons that convert the finished BOM whenever you need it, and the converted file joins the artifact list and the ZIP. The UI has no signing, so an SPDX exported that way is unsigned; use `--spdx --sign` or `--spdx3 --sign` in the CLI when you need a signature. See [Web UI and desktop app](ui.md).

## The declared AI service

An AI declaration (`--ai-declare`, or the declaration saved in the web UI) can describe the service the model runs in with a top-level `service` object, and give the model a few values a scan cannot read. A `service` is accepted only when the document describes a model, not a dataset, and one that holds no value at all counts as not declared. The [AI model guide](../guides/ai-model.md#the-service-a-model-runs-in) explains what these are for.

A `service` object looks like this:

```json
"service": {
  "name": "Acme Support Assistant",
  "packageVersion": "2.3.0",
  "downloadLocation": "https://support.acme.example/assistant",
  "suppliedBy": {"type": "Organization", "name": "Acme Corp"},
  "releaseTime": "2025-06-01T00:00:00Z",
  "informationAboutApplication": "Answers customer support questions in the web chat.",
  "domain": ["customer support"],
  "autonomyType": "no",
  "inputModality": ["text"],
  "outputModality": ["text"],
  "dataFlows": [
    {"flow": "inbound", "classification": "personal data",
     "description": "Customer questions typed in the chat window.",
     "source": ["https://support.acme.example/chat"]}
  ],
  "standardCompliance": ["ISO/IEC 42001:2023"],
  "disclosureUrl": "https://support.acme.example/ai-disclosure"
}
```

| Key | Value |
|-----|-------|
| `name` | the service's name. Required |
| `packageVersion` | its version. Required |
| `downloadLocation` | the address where the service is offered (a URI). Required |
| `suppliedBy` | the organization that provides it, `{"type": "Organization", "name": "..."}`. Required |
| `releaseTime` | when it was released, `YYYY-MM-DDThh:mm:ssZ`. Required |
| `informationAboutApplication` | what the service is for, in words |
| `domain[]` | the fields it serves, in words |
| `autonomyType` | whether a person is involved in its decisions: `yes` (fully automatic, no person involved), `no` (a person is involved) or `noAssertion` (not known) |
| `inputModality[]`, `outputModality[]` | the kinds of input and output: `text`, `image`, `audio`, `video`, `timeseries`, `structured`, `code`, `other` |
| `dataFlows[]` | the data going in and out, each `{flow, classification, name, description, source[], destination[]}`. `flow` is `inbound`, `outbound`, `bi-directional` or `unknown`. `classification` is required (up to 200 characters) and says what the data is, such as personal data. `name` and `description` are optional words; the description says what the service does with the data. `source[]` and `destination[]` are addresses (URIs) |
| `standardCompliance[]` | the standards the service follows, by name |
| `disclosureUrl` | a public page about the service's use of AI (a URI) |
| `externalModels[]` | AI models the service calls through an API, each `{key, name, suppliedBy, packageVersion, endpoint}`. `key` (lowercase letters, digits, `.`, `_` and `-`, up to 64, unique in the list) and `name` are required, and `endpoint` is a URI |

The required keys are the ones SPDX requires of the service; the document stays a draft until they are given. The declaration's `model` takes five more keys:

| Key | Value |
|-----|-------|
| `inputModality[]`, `outputModality[]` | the model's input and output kinds, with the same values as the service's |
| `trainingComputeFlops` | the compute used to train the model in floating-point operations, a positive decimal number written as a string, such as `"3.2e24"` or `"1500000"` |
| `trainingComputeBasis` | how that figure was counted, in words |
| `adversarialTesting` | whether adversarial testing was done: `yes`, `no` or `noAssertion` |

In the SPDX 3.0.1 document the service is an `ai_AIPackage` with `software_primaryPurpose` `application`, linked to the model by a `dependsOn` relationship with the scope `runtime`, and each external model is a `software_Package` with the purpose `model`. The data flows, the input and output kinds and the model's regulatory values are CycloneDX property extensions: `bomlens:service:dataFlow` (one per flow, holding it as compact serviceData JSON), `bomlens:service:input` and `:output`, `bomlens:model:input` and `:output`, and `bomlens:regulatory:*`.

A scan also writes them into the CycloneDX SBOM, in a step that runs after the declared dataset sources are read and before the risk assessment and the G7 checks:

| Location | Content |
|----------|---------|
| `services[]`, bom-ref `service:declared/<name>` | the service: `name`, `version`, `provider.name`, `endpoints[0]` (its address), `description` (what it is for), `data[]` (the data flows as serviceData), an `externalReferences` entry of type `documentation` (the disclosure page), and the properties `bomlens:service:domain`, `:autonomyType`, `:input`, `:output` and `:releaseTime` |
| `services[]`, bom-ref `service:declared-external/<key>` | each external model: `name`, `version`, `provider.name`, `endpoints` and `bomlens:service:declarationKey` |
| `dependencies[]` | the service depends on the model's bom-ref and on each external model |
| `declarations.claims[]` | one claim per standard, with the service as target, the standard's name as predicate, and the reasoning "publisher's declaration, not verified by BomLens" |
| the model component | the properties `bomlens:regulatory:trainingComputeFlops`, `:trainingComputeBasis` and `:adversarialTesting`, and the input and output kinds as `modelCard.modelParameters.inputs[]` and `outputs[]` (`{"format": "text"}`) |

Every service written this way carries `bomlens:origin=declared-input` and `bomlens:service:kind` (`application` or `external-model`), and the application service carries `bomlens:service:declarationDigest`. On the model component, a `bomlens:declared` property names each location filled from the declaration (a property name, or a `modelCard` path; `modelCard` and `modelCard.modelParameters` themselves when the step created them). Where the scan had already recorded inputs or outputs, those are kept and a `bomlens:declared:observedKept` property names them. `bomlens:model:declarationDigest` records which declaration the model values came from. A `modelCard.modelParameters` created only to hold declared formats does not count as a model card in the G7 checks. The step can run again on the same SBOM: what an earlier run wrote is removed first, so a declaration without a service removes the old one, and a declaration the SPDX converter refuses is not applied at all.

The G7 system-level elements read the declared service, and an element met by it reports "present (publisher's declaration, not verified by BomLens)". The SPDX 2.3 export and `--diff` do not carry services. BomLens v1.13 and earlier refuse a declaration that has a `service` or one of the new model keys, with "unknown key(s)".

## AI usage in a source scan

A source scan also records the AI the scanned code uses. This is separate from `--model`: it reads no model card, and lists what the code calls and how the project is set up to work with AI tools. It runs by default.

| What | Where it goes | Example |
| --- | --- | --- |
| A model the code references | `components[]`, type `machine-learning-model` | `gpt-4o` as `pkg:generic/openai/gpt-4o`, `meta-llama/Llama-3.1-8B-Instruct` as `pkg:huggingface/...` |
| An AI service the code calls | `services[]`, with the models it is called with in `dependencies[]` | OpenAI API |
| An MCP server in a configuration file | `services[]` | a server from `.vscode/mcp.json` or `.cursor/mcp.json` |
| The MCP configuration file | `components[]`, type `file` | `.vscode/mcp.json` |
| An agent instruction file | `components[]`, type `file`, with its SHA-256 | `AGENTS.md`, GitHub Copilot `copilot-instructions.md`, `.cursor/rules/*.mdc` |

Each item carries `bomlens:ai:usage` (`model`, `ai-service`, `mcp-server`, `mcp-config` or `instruction-file`) and `bomlens:ai:scope`: `runtime` for what the code calls, `development` for editor and agent configuration.

An MCP server that needs a look gets one or more `bomlens:ai:reviewReason` values:

- `broad-filesystem-access`: it is given the filesystem root or the home folder.
- `unpinned-package`: it runs with `npx` or `uvx` and no version, so a new release runs without review.
- `unencrypted-transport`: it is reached over plain `http` on another host.

Some things are never copied: the environment values and headers an MCP server is given (tokens, for example) and prompt texts. An endpoint keeps no user info, query or fragment.

These items are listed, not measured. The conformance check and the NOTICE leave them out, and so does the model risk assessment unless the model was looked up on the hub (below), and a model the code only calls gets no G7 checks, because it has no card here to check. To check a model itself, scan it with `--model`.

The findings come from cdxgen's `ai` and `mcp` analyses, which match text. BomLens keeps a model only when its id looks like one and it appears in code that is neither a test nor documentation, and keeps an AI service only when such a model is left under it. A model a project lists in a data structure can still be missed, and a string shaped like a model id can still be reported. Set `BOMLENS_NO_AI_USAGE=1` to turn the step off.

### Looking the models up on Hugging Face

A model the code references is listed by name and purl only. With `--resolve-models` (or the option on the new-scan form), the scan asks the Hugging Face hub about each `pkg:huggingface/...` model and adds a summary to its entry:

- the licence the model card declares, as written (`llama3.1`, not a guess at an SPDX id), and the model risk assessment's verdict on it, which also reads the base models' licences,
- the weight file formats, how many are pickle files (they can run code when loaded), and each weight file's SHA-256 where the hub holds one. These are recorded, not judged: the verdict does not read them,
- whether the repository is gated (the hub describes a gated repository without a token), and the hub's current revision and its time (not necessarily what the code loads),
- the chain of base models the card names, with each one's licence.

A model the hub answers an error for is marked `unreadable` with the HTTP status. That is a private repository or one that does not exist, which the hub answers the same way (401); set `HF_TOKEN` for a private one you can read. A model the hub did not answer for, answered 429 or a 5xx status for, or ran out of time for is marked `unreachable` or `not-attempted`, and the step is recorded as failed (the SBOM is still written). Nothing is filled in by guessing. `MODEL_RESOLVE_MAX` (20) bounds the models looked up and `MODEL_RESOLVE_BUDGET` (240) the seconds all lookups, base models included, may take; the rest are marked `not-attempted`. A hosted model with no hub page, such as `gpt-4o`, is left as it was.

The summary is not the model's own SBOM, which needs the model card and the checks `--model` runs. To get it and tie it to the source SBOM, scan the model and pass the file:

```bash
./scripts/bomlens.sh --project my-llm --version 1.0 --model "meta-llama/Llama-3.1-8B-Instruct"
./scripts/bomlens.sh --project my-app --version 1.0 --target ./my-app \
  --model-sbom my-llm_1.0/my-llm_1.0_bom.json
```

The model is then linked to the file with a CycloneDX BOM-Link (`externalReferences` of type `bom`, `urn:cdx:<serial number>/<version>#<bom-ref>`), so a reader of the source SBOM can find the full one. The link points at the document by its serial number, so keep the model SBOM with the source SBOM when you pass them on. A file with no serial number, or one that matches no model the code references, is reported and left out. The summary's licence and weight files are read from the hub at scan time; the linked SBOM is the one to rely on for a complete picture.

## SPDX 3.0.1 AI document fields

Details of the SPDX 3.0.1 document an AI scan writes ([AI model SBOM](../guides/ai-model.md#the-spdx-301-ai-document)).

A declaration that names a dataset or base model the scan did not find, a value outside a field's list, or a date not written as `YYYY-MM-DDThh:mm:ssZ` is refused with the reasons. Some fields are a judgement the tool never makes for you: whether the model uses sensitive personal information, its safety risk level, and its autonomy. The check lists them as needing a decision, and leaving them empty is allowed. `model.license` (a HuggingFace licence tag or an SPDX licence id) gives the model's own licence when the scan read none, or only `other`; one that differs from the licence the scan read is listed for review, and the scan's is kept. It is written as an SPDX expression only when it is a hub tag that names exactly one SPDX licence, or a `LicenseRef-`; anything else is kept in words, with `NoAssertionLicense` as the expression.

With `--ai-declare` alone (a model with no repository or file yet, the declaration-only case), the whole SBOM is the publisher's statement, so two declared values enter it. The names in `document.createdBy` become the SBOM author when `--sbom-author` is not given, marked `bomlens:sbom-author-source=declaration`. The model's own licence, `model.license`, is the other: the risk assessment judges the model on it, and an ancestor under the same terms is not flagged as a mismatch. Without it the model has no licence and its verdict reads `review`. It enters the SBOM when the scan runs, so a licence changed later with **Fill in empty fields** is listed for review until the model is scanned again.

A dataset's card often lists no sources, so the scan cannot trace them. The declaration can name them for each dataset (`sources[]`, and a "Where this data came from" row in the web UI's questions). A source given by its HuggingFace id is read from the hub on the next scan, before the risk assessment, so its recorded licence counts in the dataset's verdict just as a traced source's does. A source known only by name is written to the SPDX 3.0.1 document with the licence you give, marked as declared and not verified, and does not change the verdict. A declaration the converter refuses is not applied here either. A dataset the model card names (or the dataset a scan describes) with no source on record anywhere is listed in the check for review.

Two rules apply. A value that is not in the scan and not declared is left out rather than estimated, and a base model is written by its id and licence only, so nothing the publisher declares about the model is copied onto it.

## How a model's risk is judged

The axes behind the verdict of the [model risk assessment](../guides/ai-model.md#model-risk-assessment).

The file-security axis reads the scan results Hugging Face itself runs over every repository: ClamAV for malware and picklescan for executable pickle imports, per file. BomLens reads them through the metadata API without downloading a single file, records the worst status with the flagged file names, and notes whether the weights use a pickle-family format (which can execute code on load) or a safe one such as safetensors. A model whose scan is still pending reads review, not safe. Set `ENRICH_HF_SECURITY=false` to skip the lookup.

The license verdict comes from a curated registry (`docker/lib/ai-risk-knowledge.json`) covering the complete Hugging Face license tag list. Each entry records whether commercial use, redistribution and derivatives are allowed, the conditions that apply, and a link to the license text; the profile prints the summary and the conditions next to the verdict, so the grounds travel with the judgement. A license the registry does not know falls to review; it is never guessed. A model's overall verdict is the worst across its assessed axes, and an axis nothing evaluated shows as not assessed rather than being read as safe.

Two further checks deepen the license verdict. For a model tagged `other`, BomLens reads the repository's LICENSE file (one small text file, still no weight download) and searches it for restrictive wording such as non-commercial, research-only or no-derivatives clauses; a match is quoted verbatim next to the verdict, so the report says "review needed because of this sentence" rather than only "unclassified". No match still reads review, since a pattern miss proves nothing. And for a fine-tuned model, BomLens walks the declared base-model chain (up to five ancestors) and compares licenses: when an ancestor carries a license whose conditions extend to derivatives (Llama, Gemma, the RAIL family, non-commercial CC) but the model itself declares something else, the mismatch is flagged as a caution. This is a common mislabeling on the hub that a tag-only check cannot see.

The datasets axis rolls the referenced datasets up into the model's verdict. Each dataset entry is judged on its own license and on its declared risk markers: a publisher tag such as `pii` (personally identifiable information) or `not-for-all-audiences`, and an access restriction (gated or private repository). The model takes the worst dataset verdict, with the offending datasets named. These markers are the publisher's own declarations: their absence proves nothing, so they only ever raise a verdict, never clear one.

A dataset's traced sources are judged the same way and carried into the dataset's own verdict: the strictest verdict anywhere below a dataset decides it, and the reason names the source and its license (for example `source org/nc: cc-by-nc-4.0 (caution)`). A source that could not be read, declares no license, or is named only in words reads review, and so does a dataset whose sources lie past the depth limit, since those were not read. The rule reads recorded licenses and nothing else; whether a source's owner relicensed the derived data on other terms is not something it can see.

### Model files scanned here

An `.npz` is opened and only the members that actually hold a pickle are examined: a numpy array of dtype `object` stores its contents as a pickle, which is how a payload hides in what looks like a numeric archive. A file with no such member is reported as not applicable rather than as clean, because nothing was examined.

If the scan cannot run at all, no verdict is written and the assessment simply has no file-security axis. A missing scan reads as "not scanned", never as safe.

## SBOM structure

```
bomFormat          "CycloneDX"
specVersion        "1.6" ("1.7" with --spec-version 1.7)
metadata
  ├── timestamp    generation time (ISO 8601)
  ├── tools        the tools that made the SBOM, BomLens among them
  ├── authors      who made the SBOM (--sbom-author); without it BomLens names itself (bomlens:sbom-author-source=tool)
  ├── component    project info (name, version, type)
  └── properties   bomlens:* properties of the whole document (below)
components[]
  ├── type         "library" | "framework" | "application" | "file" | "operating-system" | "firmware" | "machine-learning-model" | ...
  ├── name         component name
  ├── version      version
  ├── purl         Package URL (unique identifier)
  ├── supplier     who supplied the component (when the package metadata names one)
  └── licenses[]   license info (SPDX ID)
dependencies[]     dependency edges (ref, dependsOn)
compositions[]     dependency-graph completeness (see below)
```

For the per-language PURL format, see [Supported ecosystems](ecosystems.md).

`metadata.component` carries the `--project` and `--version` of the scan in every scan mode except `--analyze` (a received SBOM keeps its own root) and `--merge` (which writes its own root). In an image, binary or firmware scan the root the scanner wrote is the scanned artifact itself: the image, the binary file named by its hash, or the firmware file. That component is kept under `components[]` with the property `bomlens:scan-target` set to `true`, the root (of the same type) depends on it, and it depends on the components the scanner listed. The root keeps the `bomlens:*` properties the scanner recorded on it, such as the firmware analysis scope. The image gets a purl in the form purl-spec gives the oci type, `pkg:oci/<name>@sha256%3A<digest>?arch=<arch>&repository_url=<repository>&tag=<tag>`, for example `pkg:oci/alpine@sha256%3A...?arch=amd64&repository_url=docker.io/library/alpine&tag=3.18`. The digest is the one the scan read the image by (the registry manifest, or the repository digest Docker lists), or the one the reference names after `@`. An image with no known digest, such as an archive from `docker save` or an image built locally and never pushed, gets the purl without a version, and the log says so. The firmware file is kept as type `file`, since it is the delivered file, and the root keeps type `firmware`. In that scan, and in a `--merge` that keeps it under an input root, the conformance check, the NOTICE and the completeness count do not count the scan target as a component, because it is what the SBOM describes rather than a part of it. In every run that did not write the mark, such as `--analyze`, it is listed and checked as any component, and left out of the component count only in the case described under "Scan target" in [Conformance check report](#conformance-check-report).

The Go standard library is written as `pkg:github/golang/go@go<release>` (for example `pkg:github/golang/go@go1.25.5`), the Go project's repository at its release tag, instead of the `pkg:golang/stdlib@<version>` the scanners write. The component keeps the name `stdlib`, and its version takes the same tag form. The standard library purl as the scanner wrote it, and as releases before 1.15.13 wrote it, is kept on the component as the property `bomlens:purl-alias` (for example `pkg:golang/stdlib@1.25.5`), so a consumer can still join by it. Its version form follows the scanner (for example no `v`, or a `go` prefix), so it may differ from the form a given vulnerability tool prints. The property is in CycloneDX output only; SPDX exports do not carry it. The vulnerability check still matches it as the standard library. The module a Go binary was built from is the binary itself rather than a component inside it, so it is not listed as a component, and its module path is recorded on the root as `bomlens:go-main-module`. In a binary scan this applies to the main module whatever its version. In an image, root filesystem or firmware scan it applies when the build recorded no version (`(devel)`) or a pseudo-version of a module that was never tagged (`v0.0.0-...`), and a main module with a tagged version stays in `components[]`, because an image also carries open source Go programs. A received SBOM under `--analyze` is left as written.

A component's `supplier.name` comes from what its package metadata already says, and from nothing else: the `publisher` the generator read (a Maven POM's `<organization>`, an npm publisher), the `authors` it read (PyPI, RubyGems, Composer), or the older `author` field, in that order. Anything in angle brackets is dropped, and so is a pair of parentheses or square brackets that holds only an email address or a URL, which removes the email address and URL of an npm-style `Name <email> (url)`. Other parentheses stay, so `Example (Holdings), Inc.` is kept as it is. An email address or a URL (`http://`, `https://`, `ftp://`, `www.`) elsewhere in the value is dropped too, along with an unclosed parenthesis in front of it, so `Alice <a@x.org>, Bob <b@y.org>` gives `Alice, Bob`, `Jane Doe jane@example.org` gives `Jane Doe` and `Bob <b@x.org>; Carol <c@y.org>` gives `Bob; Carol`. A value that is only an email address or only a URL is not used, and several authors are joined with commas. The property `bomlens:supplierSource` names the field used (`publisher`, `authors` or `author`). A component with none of these has no supplier, and one that already has a supplier keeps it. Nested components follow the same rule. Distribution and firmware packages (`pkg:deb`, `pkg:rpm`, `pkg:apk`, `pkg:alpm`, `pkg:opkg`, `pkg:generic`) and `operating-system` components are not given a supplier: the publisher a generator reads for them is the package's maintainer, usually one person, and the distribution's name is not filled in by guess. A supplier's own SBOM under `--analyze` is left as it was written, and so is the output of `--merge`.

A source scan also records on `metadata.component.properties` whether the project pinned its versions: `bomlens:source:versionPinning` is `pinned` when a lock file exists, or every line of `requirements.txt` has an exact version, and `unpinned` when a `requirements.txt`, `package.json`, `pyproject.toml`, `setup.py` or `setup.cfg` has no lock file next to it and does not fix every version. For `unpinned`, the versions in the SBOM are what a fresh install resolved on the day of the scan, not necessarily the ones you ran. The web UI shows a notice, and the risk report states it under the vulnerability counts. Neither says so when the versions were read from what is installed: an installed Python environment (`bomlens:python-environment`) or the lock file npm or pnpm wrote at install at the scan root (`bomlens:node-lock-source`). When an offline npm install resolved every dependency from npm's cache (`npm-offline-cache` in `bomlens:prep-step-applied`), the web UI notice says the versions came from that cache instead. The property is absent when the scan could not tell.

A Maven source scan that read your own Maven local repository records two properties on `metadata.properties`: `bomlens:maven-user-repository` is `read-only`, and `bomlens:maven-offline` is `probe` when the repository Maven would download from did not answer and BomLens added `-o`, `settings` when your own settings already ran Maven offline (`<offline>true</offline>` or `-o`), and `false` otherwise. Both are absent when the repository was not mounted or was empty, when the tree has no `pom.xml`, or when `BOMLENS_MAVEN_USER_REPOSITORY=false` was set ([Java (Maven)](ecosystems.md#java-maven)).

A Gradle source scan that read your own Gradle cache records `bomlens:gradle-user-cache` on `metadata.properties`: `online` when a repository the build names answered and Gradle ran as usual, `offline` when none did and Gradle ran `--offline` from the caches. The property is absent when the cache was not mounted, not a Gradle build, or `BOMLENS_GRADLE_USER_CACHE=false` was set ([Java (Gradle)](ecosystems.md#java-gradle)).

A Python source scan that read the project's installed virtual environment, because the package index did not answer or `pip install` failed, records on `metadata.properties` `bomlens:python-environment`, the environment folder relative to the scan root (for example `.venv`), and `bomlens:python-environment-reason`, `index-unreachable` or `pip-install-failed`. `bomlens:python-environment-unsure` is added only when something could not be settled, and says what (an environment marker that could not be decided, a declared package that is not installed, an installed version that differs from a declared pin); the result is then partial with the reason `installed-environment-unsure`, and `compositions[0].aggregate` is `incomplete`. All three are absent when the environment was not read, or `BOMLENS_PYTHON_VENV=false` was set ([Python](ecosystems.md#python)). The environment folder itself is left out of the scan's search whether or not it was read, and its pattern (`.venv/**`) is in `bomlens:excluded-paths`, also with `BOMLENS_INCLUDE_NON_SHIPPED=1`.

A Node.js source scan that read the lock file npm or pnpm wrote at install, in place of a committed one, records `bomlens:node-lock-source` on `metadata.properties`, one per file read, with the path relative to the scan root (for example `node_modules/.package-lock.json` or `web/node_modules/.pnpm/lock.yaml`). `bomlens:prep-step-applied` then lists `npm-installed-lock` or `pnpm-installed-lock`. The property is absent when every folder had its own lock file, when the lock was not read, or when `BOMLENS_NODE_INSTALLED_LOCK=false` was set ([Node.js](ecosystems.md#nodejs)).

A source scan whose dependency analysis wrote an SBOM although the package registry refused the login for some downloads (HTTP 401 or 403) records `bomlens:registry-refused` with the value `registry-auth` on `metadata.properties`. Some dependencies may be missing, so `compositions[0].aggregate` is `incomplete`. The result completeness grade does not change for it, because the scan cannot tell whether a refusal found in the log left a dependency out. The web UI shows a notice on the Overview ([Company network](../guides/company-network.md)). When the dependency analysis failed outright, `bomlens:sbom-tool-degraded` records `registry-auth` instead.

An SBOM over 100 MB records `bomlens:sbom-oversized` on `metadata.properties`, with its size in bytes, and the scan prints a warning: the web UI is not built for a result of that size, though the file itself is complete.

A root filesystem scan labels the packages it finds inside a snap (`/snap/<name>/<revision>`, or `/var/lib/snapd/snap/<name>/<revision>`) with the snap's own base system, not the host's: the `distro` qualifier of their purl names that Ubuntu release, so a `core22` package on an Ubuntu 24.04 host reads `ubuntu-22.04`. A base snap's release comes from its own `os-release` (Ubuntu Core 22 is Ubuntu 22.04), and an app snap's from the base named in its `meta/snap.yaml`. A snap on base `bare`, or with no base (`snapd`), gets no `distro` qualifier. Those components also carry `bomlens:snap` (the snap name), `bomlens:snap-revision` and, when the release is known, `bomlens:snap-base-distro`. The security scan matches them against their own release, and reports the snap packages with no known release as not checked. Each revision left on disk is its own set of components, so a package can appear once per revision.

## Libraries found from class fingerprints

With `BOMLENS_JAVA_FINGERPRINT_DB` set ([Java (Maven)](../guides/java-maven.md#can-it-find-libraries-in-jars-that-carry-no-metadata)), a library found in a jar, war or ear by its classes is added as a component with `bomlens:identifiedBy` set to `java-class-fingerprint`. Its versions are candidates and are not used for vulnerability matching: the security report lists such a component among those that could not be checked.

`version` and the version in the `purl` are written only when exactly one (coordinate, version) candidate is left and there is no warning. Otherwise both are left out and the candidates are in the properties below. `evidence.identity` names the technique (`binary-analysis`) with a confidence, and `evidence.occurrences` lists the files.

| Property | Meaning |
|---|---|
| `bomlens:versionCandidates` | candidate versions |
| `bomlens:coordinateVersionCandidates` | the same candidates as `groupId:artifactId:version` |
| `bomlens:coordinateCandidates` | every coordinate that matches, when there is more than one |
| `bomlens:versionsHiddenFor` | coordinates whose versions are not listed because not all of their releases are in the database |
| `bomlens:declaredVersion` | a version named by `pom.properties` or the file name that the candidates do not include |
| `bomlens:declaredCoordinate` | the coordinates the file declares in `pom.properties` or its manifest, when the candidate is none of them |
| `bomlens:javaFingerprintScore` | share of the classes only this library has that were found, for the best candidate (0 to 1) |
| `bomlens:javaFingerprintDeclaredScore` | for a declared library whose classes are counted for another one: share of the file's classes of that library that the best release has (0 to 1) |
| `bomlens:javaFingerprintMatchedClasses` | number of those classes |
| `bomlens:javaFingerprintConflict` | share of the library's classes in the file that the best candidate does not have |
| `bomlens:javaFingerprintSpec` | version of the fingerprint format |
| `bomlens:javaFingerprintWarnings` | any of `low-name-confidence`, `mixture-possible`, `version-may-be-missing`, `version-hidden`, `declared-version-differs`, `declared-coordinate-differs`, `differs-between-files` |

A file declares its coordinates in `pom.properties`, or in its manifest with `Implementation-Vendor-Id` and `Implementation-Title`. The rules below apply only when a file declares coordinates; in a file that declares none, a single candidate with no warning keeps its version.

- A candidate that is none of the declared coordinates gets no `version` and is marked with low name confidence.
- A declared library that is in the database, and whose classes are counted for another library, is reported as well.
- The other library is left out only when one best-matching release of the declared one has every class it was found by.

The absence of a warning does not show that the shipped version is in the database.

## Other properties BomLens writes

The sections above describe the `bomlens:*` properties of the features they cover. The tables below list the rest, by the scan or option that writes them. Every value is a string, and a property is written only when its condition holds, so an absent one means the step did not run or had nothing to record. Properties of the binary knowledge base are listed with it in [Binary knowledge base](../concepts/pipeline-by-input.md#binary-knowledge-base).

### Document properties

These go on `metadata.properties`, except the two side-file rows, which go on the `metadata.properties` of that file.

| Property | Written by | Value |
|---|---|---|
| `bomlens:undeclared-fields` | every SBOM a scan generates | `unknown-to-author`: a field the SBOM leaves empty is empty because its author does not know the value, the statement the 2026 minimum elements ask for |
| `bomlens:sbom-supplied` | `--analyze` on a received SBOM | `true` on the CycloneDX copy, so a report made later from it reads it as received |
| `bomlens:detection-source` | a source scan that read the lock file without building (`bomlens:detection` `static`) | why: `requested` (`--detection static`), or the lock file it read |
| `bomlens:lockfile-missing` | a source scan | each manifest that declares dependencies and has no lock file beside it, such as `Podfile: no Podfile.lock`, separated by `; `. The completeness result names it as a reason |
| `bomlens:lockfile-corrupt` | a source scan | each lock file that cannot be read, such as `Package.resolved cannot be parsed` |
| `bomlens:manifest-not-read` | a source scan | a C/C++ manifest the scan does not read, with the dependencies it declares that no component names, such as `vcpkg.json: fmt, curl` |
| `bomlens:sbom-empty-all-excluded` | a source scan whose SBOM has no component because every declared dependency was left out as development-only or not deployed | the manifests, or `<package.json> devDependencies: <names>` for a manifest that declares only development dependencies. `BOMLENS_INCLUDE_DEV_DEPENDENCIES=1` lists them |
| `bomlens:unnamed-packages-dropped` | a Python source scan | how many `pkg:pypi/unknown@latest` entries were removed. cdxgen writes one for a package it could not name in a `pyproject.toml` project, and it is not a package of the project |
| `bomlens:suggest-identify-vendored` | a source scan with C/C++ source, no package manifest and almost no components | `true`: `--identify-vendored` would help. The web UI shows the same hint |
| `bomlens:scanoss:status` | `--identify-vendored`, in `_vendored.cdx.json` | `matched`, `no-match` (the search ran and found nothing) or `unavailable` (the search did not run or failed) |
| `bomlens:cocoapods:status` | a source scan with a `Podfile.lock` and no CocoaPods component, in `_cocoapods.cdx.json` | `matched`, `no-match` or `unavailable` |

### Component properties

| Property | Written by | Value |
|---|---|---|
| `bomlens:scanoss:files` | `--identify-vendored`, or a source accepted on the source match review screen | how many files matched the component |
| `bomlens:scanoss:match` | same | the match share, such as `100%` |
| `bomlens:scanoss:purl` | same | the purl of the matched project, when there is one |
| `bomlens:scanoss:cpe` | same | the CPE the engine gave, kept when several releases fit and the component has no version |
| `bomlens:versionBasis` | the binary knowledge base, or a source match review | `kb-release-strings` when the strings in the base fit one release, `review` when a person's decision set the version |
| `bomlens:dependencySource` | a Conan project (`conanfile.txt` at the root) | `conan graph`: a package a recipe requires, added from `conan graph info` |
| `bomlens:bundleIdentifier` | an iOS app package | the bundle identifier in the framework's `Info.plist` |
| `bomlens:appOwnedFramework` | an iOS app package | `true` when that identifier starts with the app's own, so the framework is likely the app's own code. It is marked, not removed |
| `bomlens:versionContaminated` | any scan | a version that belonged to another package and was removed, such as an RPM's `1:20.19.5-1...` on a `pkg:npm` component; the component then carries `bomlens:evidenceGrade` `presence-only`. When `--component-versions` gives a version in its place, the property keeps the removed one |
| `bomlens:licenseConflict:why` | an outbound license (`--license`, `PROJECT_LICENSE`, or the license of an analyzed SBOM's root) | the reason for the `bomlens:licenseConflict` verdict, in words |
| `bomlens:eol` | the end-of-life check (on by default, `ENRICH_EOL=false` turns it off), on a component the bundled endoflife.date data maps | `true`, `false` or `unknown` |
| `bomlens:eol:product`, `bomlens:eol:cycle`, `bomlens:eol:date` | same | the endoflife.date product, the release cycle of the version, and the cycle's end-of-life date when the data gives one |
| `bomlens:malicious` | the malicious-package check (`ENRICH_MALICIOUS=false` turns it off) | `true` on a component an advisory names, with `bomlens:malicious:id` and `bomlens:malicious:source` |
| `bomlens:staleness:source` | `STALENESS_ENRICH=true` | `deps.dev@<date>`, the lookup the other `bomlens:staleness:*` values came from |
| `bomlens:cpeSource` | the CPE step | how the CPE was set: `name-map` (from a verified name), `distro-version-strip` (the distribution revision removed from the version) or `withheld-kernel-module` (a kernel module's CPE removed) |
| `bomlens:cpeUnmapped` | the CPE step for a kernel module (with `bomlens:cpeSource` `withheld-kernel-module`), the version-string pass for a component with no safe CPE, the kernel pass for a kernel built for another kernel than the one running (with `bomlens:kernelMatch` `other-build`), and a low-confidence firmware component | `true`: no CPE is attached on purpose, and later steps do not add one |

The checks behind `bomlens:eol`, `bomlens:malicious` and `bomlens:staleness:*` are described in [What the reports mean](../concepts/reports-explained.md#component-end-of-life-eol).

### Firmware, root filesystem and binary scans

| Property | Written by | Value |
|---|---|---|
| `bomlens:versionEvidence` | the version-string, kernel and release passes | the file and text the version was read from |
| `bomlens:toolVersion` | a product identified by the version of one of its own tools | that tool's version, kept when the component took the release version the other files of the installation state |
| `bomlens:confidence` | a component one signature checker reported from a single `name/version` string, with no file of the product in the root filesystem | `low`. Its CPE moves to `bomlens:suppressedCpe`, so it is not matched against CVEs, unless `FW_LOW_CONFIDENCE_CVE=true` |
| `bomlens:elfSoname` | the ELF presence pass (`bomlens:identifiedBy` `elf-presence`) | the SONAMEs of the library files |
| `bomlens:elfNeededBy` | same | how many other ELF files list the library as NEEDED |
| `bomlens:elfSlotMarker` | same, for a SONAME that names a role such as `libc` | `<file>: <marker>`, the text the library writes about itself that named it |
| `bomlens:elfSymbols` | same | `<file>: <symbols>`, the exported symbols that identified a component linked into another program |
| `bomlens:container:layer` | a firmware that carries a container image store | the layer (its cache-id) a component was read from, one property per layer |
| `bomlens:container:imageId`, `bomlens:container:layers`, `bomlens:container:evidence` | same, on each image's `container` component | the image id, how many layers it has, and the path of the store's `repositories.json` it was read from |

### AI model scans

These go on the model component, except `bomlens:ai:path` and `bomlens:ai:detectedBy`, which go on the MCP configuration and agent instruction file components of a source scan. `--model` is a Hugging Face model scan, `--model-file` a model file scan, and `--resolve-models` the lookup of the models a source scan found ([above](#looking-the-models-up-on-hugging-face)).

| Property | Written by | Value |
|---|---|---|
| `bomlens:ai:path` | the AI usage step of a source scan, on an MCP configuration or agent instruction file component | the file's path relative to the scan root |
| `bomlens:ai:detectedBy` | same, on an instruction file component | `bomlens` when BomLens found the file itself rather than cdxgen |
| `bomlens:ai:resolved` | `--resolve-models` | `huggingface`, `unreadable`, `unreachable` or `not-attempted` |
| `bomlens:ai:resolvedStatus` | same | the HTTP status the hub answered with, for `unreadable` and `unreachable` |
| `bomlens:ai:modelSbom` | `--model-sbom` | the name of the model SBOM file the model is linked to |
| `bomlens:hf:gated` | `--model`, `--resolve-models` | `auto` or `manual`, when the repository is gated |
| `bomlens:hf:revision` | `--resolve-models` | the hub's current revision (commit hash), not necessarily what the code loads |
| `bomlens:hf:revisionTime` | `--model`, `--resolve-models` | when the repository last changed, not a release date |
| `bomlens:hf:scan:status` | `--model` (`ENRICH_HF_SECURITY=false` turns it off) | the worst file status of the hub's own scans: `safe`, `queued`, `suspicious`, `unsafe`, or `unavailable` |
| `bomlens:hf:scan:files`, `bomlens:hf:scan:filesFlagged` | same | how many files were read (up to 1000) and how many were flagged |
| `bomlens:hf:scan:issue` | same | up to five flagged files with the reason, such as `model.bin: dangerous pickle import` |
| `bomlens:hf:scan:truncated` | same | `true` when the repository has more than 1000 files |
| `bomlens:hf:scan:source` | same | `huggingface-api` |
| `bomlens:hf:scan:repoStatus` | `--model` | the hub's repository-level scan summary as JSON, recorded and not judged |
| `bomlens:weights:formats`, `bomlens:weights:pickleFiles` | `--model`, `--resolve-models`; `pickleFiles` also `--model-file` | the weight file extensions, and how many are pickle files (`.bin`, `.pt`, `.pth`, `.ckpt`), which can run code when loaded |
| `bomlens:weights:file` | `--model`, `--resolve-models` | `<SHA-256>  <file>` for each weight file the hub holds a digest for, one property each |
| `bomlens:weights:filesRecorded` | same, when there are more than the limit | `<recorded> of <total>`. The limit is 256 for `--model` and 64 for `--resolve-models` |
| `bomlens:weights:scopeSignals` | `--model`, when the signals for `bomlens:weights:scope` disagree | the signals, such as `files:adapter, tag:full`, left for a person to decide |
| `bomlens:weights:marshalledCode` | `--model-file` on a Keras file | `1` when a Lambda layer is found, which can carry Python code that runs on load |
| `bomlens:license:customName` | `--model`, when the card's licence is `other` | the licence name the card gives |
| `bomlens:license:customScan` | same, when the repository has a LICENSE file | `matched` (restrictive wording found) or `no-known-restriction` |
| `bomlens:license:customScan:verdict`, `bomlens:license:customScan:quote` | same, when wording is found | the strictest verdict of the matched wording, and the quoted sentences |
| `bomlens:license:customScan:file` | same | the LICENSE file that was read |
| `bomlens:license:replacedGuess` | same | the licence id the generator guessed from the LICENSE text, replaced by what the card declares |
| `bomlens:lineage:chain` | `--model`, `--resolve-models`, `--ai-declare` alone | the base models, nearest first, `<id>:<licence>` joined with ` > `; an ancestor that could not be read is `<id>:unreadable` |
| `bomlens:lineage:rootLicense` | same | the licence of the last ancestor in the chain |
| `bomlens:lineage:conflict`, `bomlens:lineage:conflictWith` | same | `true`, and `<ancestor> (<licence>)`: an ancestor's licence passes its terms on to derivatives and the model declares other terms |
| `bomlens:lineage:otherParents` | `--model`, `--ai-declare` alone | the other parents of a merged model, by id. They are not followed |
| `bomlens:lineage:relation` | `--model` | how the model relates to its first parent, as the hub tags it: `finetune`, `quantized`, `adapter` or `merge`. Also on the first ancestor |
| `bomlens:lineage:source`, `bomlens:lineage:unreadable` | `--model`, `--ai-declare` alone, on each `pedigree.ancestors[]` entry | `chain` (built from the chain above), and `true` when the ancestor could not be read |
| `bomlens:card:datasetNameDropped` | `--model` | dataset names lifted out of the card's prose that the card's frontmatter does not declare and the hub cannot open, removed from `modelCard.modelParameters.datasets` |
| `bomlens:modelfile:format` | `--model-file` | what the file is by its content: `safetensors`, `gguf`, `onnx`, `pickle`, `pytorch-zip`, `keras-zip`, `keras-h5`, `npz`, `npy` or `unknown` |
| `bomlens:modelfile:fileName`, `bomlens:modelfile:size` | same | the file name and its size in bytes |
| `bomlens:modelfile:extensionMismatch`, `bomlens:modelfile:claimedFormat` | same, when the extension names another format | `true`, and the format the extension names |
| `bomlens:modelfile:<fact>` | same, when the file states it | what the file's header says: `ggufVersion`, `architecture`, `quantization`, `tensors`, `parameters`, `dtypes`, `weightFormat`, `organization`, `basename`, `sizeLabel`, `modelVersion`, `archiveMembers`, `arrays`, `headerTruncated`, `onnxExternalDataEscape`, `ggufTemplateRisk` |
| `bomlens:localscan:status` | `--model-file`, or `--model --verify-weights` | `unsafe`, `suspicious`, `clean`, `not-applicable` (the format runs no code on load) or `error` (not a pass). With several files, the worst |
| `bomlens:localscan:tool` | same | the tool that judged it, such as `picklescan@<version>`, or `bomlens-modelfile-scan` for a Keras file |
| `bomlens:localscan:findings` | same | what was found, up to eight, prefixed with the file for `--verify-weights` |
| `bomlens:localscan:filesChecked`, `bomlens:localscan:filesSkipped` | `--model --verify-weights` | how many weight files were checked, and how many were left out by the file or size limit |

The [model risk assessment](#how-a-models-risk-is-judged) writes its verdicts on each model and dataset component. Each verdict is `ok`, `conditional`, `caution` or `review`.

| Property | Value |
|---|---|
| `bomlens:assessment:axes` | the axes judged, comma-separated: `license`, `security`, `datasets` and `trainingData` for a model, `license`, `signals` and `sources` for a dataset |
| `bomlens:assessment:overall` | the worst verdict across those axes |
| `bomlens:assessment:license`, `bomlens:assessment:license:keys` | the licence verdict, and the registry keys it was read from |
| `bomlens:assessment:security` | the file-security verdict (model) |
| `bomlens:assessment:datasets` | the worst verdict of the model's datasets (model) |
| `bomlens:assessment:trainingData` | `review` when the training data is undisclosed and no dataset axis exists, unless `--usage` is `internal` or `outputs-only` (model) |
| `bomlens:assessment:signals` | the verdict from the dataset's risk tags and access restriction (dataset) |
| `bomlens:assessment:sources` | the strictest verdict of the dataset's traced sources (dataset) |
| `bomlens:assessment:usageContext` | the `--usage` scenario the verdict was made for |

### Datasets

These go on the `data` components of a dataset scan and of the datasets a model card names ([Datasets a model card names](../concepts/pipeline-by-input.md#datasets-a-model-card-names)).

| Property | Value |
|---|---|
| `bomlens:dataset:collectedBy` | `huggingface` or `figshare`, on every dataset component the scan wrote |
| `bomlens:dataset:fileCount` | how many files the dataset holds |
| `bomlens:dataset:hashedFiles` | `<recorded> of <total>` file digests in `hashes[]`, up to 64 (Hugging Face) |
| `bomlens:dataset:signal` | a risk tag the publisher set: `content-warning`, `pii`, `sensitive-domain` or `copyright-sensitive` |
| `bomlens:dataset:visibility` | `private` or `gated` on Hugging Face, `embargoed` on Figshare |
| `bomlens:dataset:unresolved` | why the dataset could not be read: `not-readable`, `rate-limited`, or `lookup-budget` (the `AIBOM_DATASET_MAX_LOOKUPS` limit was reached); only its name and address are known |
| `bomlens:dataset:sourceDataset` | each `source_datasets` value of the card, as written |
| `bomlens:dataset:sourceDataset:unverified` | a source the card names in words, not by an id, so it was not read |
| `bomlens:dataset:derivedFrom` | `<relation> <bom-ref>` for each source that was traced, with the source in `dependencies[]` |
| `bomlens:dataset:derivedFrom:declared` | the same value, when the source was named in `--ai-declare` |
| `bomlens:dataset:depth` | how many levels below a dataset the model card names this one is (`0` for that one) |
| `bomlens:dataset:canonicalId` | the id the hub answered with, when it differs from the one asked for |
| `bomlens:dataset:sourceTrace` | `depth-limit` when sources lie past `AIBOM_DATASET_DEPTH` and were not read, `cycle` when the sources lead back to the dataset |
| `bomlens:dataset:itemId`, `bomlens:dataset:doi`, `bomlens:dataset:itemType` | the Figshare item number, its DOI, and the item type the depositor chose |
| `bomlens:dataset:reference` | the Figshare reference given to `--model` (address, DOI or item number) |

### Fields in the security report

In `_security.json`, a finding can carry two more `bomlens:*` fields. `bomlens:cpeVersionUnverified` is `true` on a deep-cve CPE match whose NVD version range was not checked (`SECURITY_NVD_VERIFY` off, or NVD not reachable), so it may be a false positive. `bomlens:goVulnDB` is on a finding from the Go vulnerability database: `id`, `module`, `match` (`module` when the record names the module, `package` when it names a package of it) and `packages`.

## Dependency-graph completeness

A generated SBOM carries a `compositions[0].aggregate` entry stating how complete its dependency graph is:

| Value | Meaning |
|-------|---------|
| `complete` | The scan found positive evidence the graph was fully resolved: an ecosystem's lock/resolve step succeeded, or a lockfile was already committed, plus at least one dependency edge. |
| `incomplete` | A known failure affected the scan: the syft fallback ran instead of cdxgen, a firmware package-cataloging step failed, a Poetry project with no `poetry.lock` was converted only in part or its dependencies could not be resolved, an installed Python environment was read with something it could not settle (`bomlens:python-environment-unsure`), or the package registry refused some downloads (`bomlens:registry-refused`). |
| `unknown` | Nothing in the SBOM confirms the graph is complete. This is the default whenever there is no positive evidence either way, for example an image/rootfs/firmware/binary scan (syft alone cannot see inter-package dependencies), an AI-model, dataset or merged SBOM, or a Maven source scan (no reliable signal tells a resolved graph apart from a degraded one). `unknown` is not a defect; it means the tool found no basis to judge, not that something went wrong. |

An analyzed supplier SBOM's own `compositions` declaration, if it has one, is never overwritten.

The conformance check report's transitive-dependency check notes the declared value in its detail text (e.g. "12 edge(s), declared complete"), without changing the check's pass/fail status.

A preprocessing label that ran, or was satisfied by an already-committed lockfile, is recorded in the `bomlens:prep-step-applied` property regardless of success or failure; `bomlens:pipeline-step-failed` records only the failures. `aggregate` above is decided from both together. `license-fetch` in `bomlens:pipeline-step-failed` means the registry license lookup was turned off for this scan because the registry did not answer, so only the licenses in lock files and package manifests are in the SBOM. It leaves no dependency out and does not change the completeness grade: the CLI reports it as one `[INFO]` line, and the web UI shows it as an information note, not as incomplete data. `cocoapods-licenses` means the CocoaPods trunk did not answer (or the lookup ran out of time), so some pods have no license. It does not change the completeness grade either, and the closing summary lists it among the steps that failed.

A failed step can carry what the build tool reported, in `bomlens:pipeline-step-cause` (`<step>: <sentence>`, for example the first line of Gradle's `What went wrong` text), and a known cause with a fix of its own, in `bomlens:resolution-hint`: `maven-parent-outside-scan` (a Maven module scanned without the folder of its parent POM), `android-useandroidx-missing` (an Android build without `android.useAndroidX=true`) and `android-release-classpath-unresolved` (the Android build failed before its release runtime classpath was read, so the build tooling of its other configurations was left out). The completeness result quotes the cause and gives the hint's fix in place of the general one; `android-release-classpath-unresolved` makes the grade unreliable. Its own fix (fix the Gradle error and scan again) is given only when no other hint names a specific fix, so with `android-useandroidx-missing` the fix names the property alone; both messages stay.

## Conformance check report

The rows and their verdicts per profile are summarized in [Reading the conformance check report](../guides/supplier-sbom.md#reading-the-conformance-check-report). This section has the rules behind them.

- Namespace. Every type whose namespace purl-spec marks required is checked, not only OS packages: a `pkg:maven` identifier without its groupId, or a `pkg:rpm` identifier that carries the distribution only as a `?distro=` qualifier, is well formed and resolves to nothing. `pkg:golang` and `pkg:huggingface` are reported on a separate advisory row, because a Go module path can be a bare host and a model published outside an organization has no owner segment.
- Top-level component name. Some generators write a fixed value in place of the product name (`.`, `..`, `/` or `/scan`), and SBOMs for different products then collide. Whether the name collides with another submission is for the intake system to decide; this check cannot see it.
- Top-level component and file name (`skt-submission` only). The name and version of `metadata.component` must be the ones in the file name `{name}_{version}_bom.json`. They are compared the way BomLens writes the file name, where characters other than letters, digits, `.` and `-` become `_`, so `My App` 1.0 matches `My_App_1.0_bom.json`. The detail gives the expected values (from the file name) and the actual ones. Under `--analyze` the file name is the one of the submitted file. A file name with no version-like segment between underscores is not applicable.
- Transitive dependencies. Edges relate packages, so the row counts package components, the same set as PURL coverage. An SBOM with at most one package component has nothing to relate and does not fail for having no edges (an image holding one jar, for example, lists the jar path as a file and one library). Two or more packages with no edge still fail.
- Dependency graph (`bsi-tr-03183-2`). `bsi-dependency-graph` follows `dependsOn` from `metadata.component.bom-ref`. If the app uses A and A uses B, both libraries are reached. If the link from A to B is missing and no other path leads to B, the row fails. Even with both libraries reached, the row warns if `compositions[0].aggregate` is missing.
- Dependency entries (`bsi-tr-03183-2`, advisory). `bsi-dependency-entries` looks for a `dependencies` entry with a `dependsOn` array for each component. Listing B in A’s `dependsOn` tells you that A uses B. It says nothing about what B uses. If B has no entry of its own, this row warns even when the graph row passes. Use `{"ref":"B","dependsOn":[]}` only if you have confirmed that B has no dependencies.
- Scan target (in the image, binary or firmware scan, or the `--merge`, that wrote it). The scanned image, binary or firmware an image, binary or firmware scan keeps under `components[]` (`bomlens:scan-target`) is not measured as a component in that run, and neither are the edges that only connect it. In every run that did not write the mark, such as `--analyze`, an SBOM in that shape (exactly one such component, at the top of `components[]`, named in the root's own `dependsOn`, with a `bom-ref` no other component carries) has it left out of the component count and its dependencies read as the direct ones, as in the image scan, and the transitive-dependency row does not count the edges that only connect it; the other rows read the edges as received; it is still checked by every row, listed in the NOTICE and the risk report, and counted in the licence coverage. Any other component with the mark is measured as any other, with what is nested in it.
- Document shape (`document-shape`). A received CycloneDX SBOM can hold values without the shape CycloneDX gives them: a `metadata` or `metadata.component` that is not an object, a `components[]` entry that is not an object or a `components` value that is not a list, and `properties`, `licenses`, `hashes` or `externalReferences` that are not lists of objects, on a component, on `metadata` or on `metadata.component`. The same holds for `services` (also inside a service), for `metadata.tools` (a list of objects, or an object whose `components` and `services` are lists of objects, the form of specification version 1.5 and later), for `dependencies` (a list of objects with a string `ref`) and for each `dependsOn` and `provides` (a list of strings). The row counts these values and names their positions (`components[0]`, `components[2].components[0]`, `metadata.component`, `components[0].properties`, `dependencies[1].dependsOn`), which also go into `missing[]`. Every other row reads them as missing, so `top-component` fails when the root is not an object and its detail adds "(metadata.component is not an object; see document-shape)" (or "(metadata is not an object; see document-shape)"). Under `--analyze` the row reads the document as received. Under `skt-submission` the row is required and fails ("Document shape (CycloneDX objects and lists)"); under the other profiles it is advisory and warns ("Document shape (CycloneDX objects and lists, advisory)"). A well-formed SBOM passes. To fix it, write `metadata` and `metadata.component` as objects, every `components[]` entry as a component object, `properties`, `licenses`, `hashes`, `externalReferences` and `services` as lists of objects, `metadata.tools` as a list of objects or as an object whose `components` and `services` are lists of objects, and `dependencies` as a list of objects with a string `ref` whose `dependsOn` and `provides` are lists of strings, or regenerate the SBOM with a CycloneDX generator. Normalization leaves these values out of the converted `_bom.json`, and normalization, the conformance check, the security scan and the metadata stamps each log one WARN line with the count, the kinds and the positions.
- PURL type. The types come from `docker/lib/purl-types.json`. A generator that rebuilds identifiers from a display name can invent one (`pkg:applications/java@11.0.25`). `skt-submission` also accepts `pkg:sourceforge` and `pkg:gnu`, which name a project at its release on SourceForge or the GNU site.
- OS package namespace value. The namespace of an `rpm`, `deb` or `apk` identifier carries the distribution id the package repository uses (`rhel`, `debian`, `ubuntu`, `alpine`); a company name such as `pkg:rpm/examplevendor/glibc@…` is not one. Values not in `docker/lib/os-distros.json` are reported with how many identifiers carry them. A namespace is also accepted when it equals the name of the SBOM's operating-system component or the distribution id in the same identifier's `distro=` qualifier, which covers a custom distribution that declares itself. A missing namespace is counted by the namespace row, not here.
- Version value. A version with whitespace, a `key: value` shape (a manifest line such as `Specification-Vendor: The Apache Software Foundation` read as a version), a control character, or more than 128 characters is reported, up to 50 as `name@version`.
- Suggested fixes. A "Suggested fixes" section (`suggestions` in the JSON) gives a candidate for a component that fails the namespace rows or the version row when one rule gives exactly one answer: the distribution named by a `distro=` qualifier or by the single operating-system component, a Maven `group` field, or a version with only leading or trailing whitespace. The distribution must fit the package type (`alpine` for `apk`, `debian` for `deb`); an unrecognized `distro=` qualifier gives no candidate and no fallback; the `group` field is a medium-confidence hint, dropped when the purl name has a colon or starts with the group. Each candidate states its basis and confidence, and an ambiguous case gets no candidate but a note of what is needed, such as the base distribution. Suggestions come from the file alone, without a network lookup, and the submitted file is not changed: the supplier corrects the SBOM and submits it again. The `.md` and `.html` reports show the first 50.
- Version needed and No upstream purl (`skt-submission` only). "Version needed" fails only on components that have neither a version nor a reason. A component the supplier explained with a reason (`own-code`, `not-open-source` or `version-unknown`) is listed under "Explained by the supplier" (`explained` in the JSON), and the row can pass while that list is not empty; under `--analyze` the reasons come from the `bomlens:versionReason` properties in the SBOM. "No upstream purl" lists components that have a version but no purl naming their source repository. It is a warning, not for the supplier to fix, and SK Telecom checks those components separately. Under `--analyze` the first row says to ask the supplier for a corrected SBOM and the second to ask for a rescan with a current BomLens. A supplier who scans firmware, a root filesystem or a binary fills the versions or reasons in `{Project}_{Version}_component-versions.template.csv` and scans again with `--component-versions` ([firmware guide](../guides/firmware.md#supplying-the-versions-the-scan-could-not-read)). For a scan BomLens ran itself, the summary says that `{Project}_{Version}_bom.json` is the one file to submit.
- Firmware, root filesystem, binary and Yocto build scans under `skt-submission`. The namespace value row and the version row warn instead of failing, because those scans take the values from the files they found. The general rows also do not fail on what the two rows above already cover, and each says why in its detail: name and version coverage warns when every component missing a version has a reason; PURL coverage warns when every component missing a purl is explained or versioned, except a declared component short of the facts it needs (below); "Traceable PURL (no pkg:generic)" warns when every `pkg:generic` component has a version or a reason and none was declared by the supplier; transitive dependencies warns, because such a scan records the packages found, not a dependency graph. None of this applies while any component has neither a version nor a reason, or when the SBOM lists no package. Such a scan records `bomlens:scanMode` (`FIRMWARE`, `ROOTFS`, `BINARY` or `YOCTO`) in `metadata.properties`, and `--analyze` judges an SBOM that carries it the same way and says so in the summary. A source scan, and any other SBOM under `--analyze`, keeps these rows as measured. The default profile is unchanged.
- First-party components. Your own build outputs have no package repository and so no purl. Listed in a declaration file (`--components`, or `sbom-declared.cdx.json` at the scan root) with `bomlens:origin` `first-party`, a supplier and a build output in `bomlens:artifact` (which gives them a SHA-512), they are left out of PURL coverage, "Traceable PURL (no pkg:generic)" and "No upstream purl", and listed on the advisory row "First-party components identified by supplier and SHA-512 instead of a purl". Outside `skt-submission` this holds only in the scan that read the declaration file; an `--analyze` check of that SBOM says which declared first-party components it counted as missing a purl and that the report to submit is the one from the run that made the SBOM. Under `skt-submission` it also holds for an SBOM checked with `--analyze` or combined with `--merge`, when the component has no purl at all. In a firmware, root filesystem or Yocto build scan under `skt-submission`, and under `--analyze` of its SBOM, one with no purl fails PURL coverage when it lacks its name, version or supplier, or is an application or firmware without a SHA-512, and one with `pkg:generic` fails. A SHA-256 is enough to avoid this in the SBOM of a Yocto build, and a package declared by its recipe is not asked for a hash; both stay a warning under "No upstream purl". A reason given for a missing version does not replace the version here.
- Vendor components (`skt-submission` only). A `third-party` component with no purl is left out of the same rows when it has a name, a version, a supplier and a SHA-512, and is listed on the advisory row "Vendor components identified by name, version, supplier and SHA-512 instead of a purl". In a scan it has to come from the declaration file. No vulnerability lookup is possible for it, and the check cannot tell whether a component is what its SBOM says it is, so a reviewer should look through both lists. A component with `pkg:generic` still fails. A Yocto 5.x build records only SHA-256, so in the SBOM of a Yocto build a SHA-256 is accepted instead and shown after the name. One missing any of these facts fails PURL coverage in every kind of scan, except a library or framework with no file of its own (next item). The relaxation above for firmware, root filesystem, binary and Yocto scans covers only the components the scan found itself, and a reason given for a missing version does not replace the version here. The exception is a Yocto recipe whose files the build did not record (manifests only, or a package with no file): it has no hash to give, so it stays a warning under "No upstream purl".
- Declared libraries and frameworks with no file of their own (`skt-submission` only). A `library` or `framework` compiled into another component, `first-party` or `third-party`, has no SHA-512. With no purl, it is left out of the same rows when it has a name, a version and a supplier and nothing in the SBOM names a file of it (no hash, nested `file` component, `bomlens:artifact`, `bomlens:yocto-recipe`, `bsi:component:filename` or hashed distribution reference). It is listed on the advisory row "Declared libraries and frameworks with no purl and no file of their own", and the supplier states the reason in the submission email. The result is the same in a scan, under `--analyze` and after `--merge`. The check cannot tell a component compiled in from one delivered as a file that the SBOM does not name, nor open source that needs its upstream purl from a closed component, so a reviewer should look through this list too.
- Layers of a merged SBOM (`skt-submission` only, in the `--merge` run). `--merge` keeps one entry for each SBOM it combined (`bomlens:layerRoot`). It is written with a purl and a version, so it is measured like any component, and the row "Layer entries with a generated purl or the merge version" names each one the merge filled in. Only an entry with no purl at all (from an older release or another tool) names a layer, not a package, so in that run it is left out of PURL coverage and "No upstream purl", and listed on the advisory row "Entries for the layers of a merged SBOM, not packages". The row and the log say that a receiver does not excuse these entries. A layer whose SBOM listed no package fails the row "Every merged SBOM lists a package". Under `--analyze` the entries are packages like any other: one without a purl counts as missing one, and the suggested fixes say for each that it is the root of a merged input and needs a purl and a version. When a merged file is merged again, its input roots become components marked `bomlens:formerLayerRoot`, and each one without a purl gets the same kind of suggestion. An SPDX 2.x document cannot state these properties, so none of the three rules above applies to it.
- Package and file components. Name, version and PURL coverage count package components only. A binary or firmware SBOM also lists delivered files, which have no package version or PURL type; the file identifier row measures how many of them have a hash. An SBOM that lists files and no packages at all fails, because vulnerability matching keys on package identifiers.
- SBOM with no component. An SBOM a scan generated with no component in it warns, because a project may have no dependencies, and fails under `skt-submission`, because there is nothing to submit. Check the scanned folder first; if the product uses no open source, declare your own program with `--components` in a source, root filesystem or image scan (a single-binary scan does not take it). A received CycloneDX or SPDX 2.x SBOM (`--analyze`) with no component fails under every profile, unless it records that every declared dependency was left out as development-only; that one fails only under `skt-submission`.
- Recommended rows. Besides license and hash coverage: SHA-512 checksum coverage, component creator, component filename, source or distribution URI, the delivered-file properties (review when no scan can see the artifact), and file component identifier coverage. One of the 2026 minimum elements asks the SBOM to say why a field is empty; an SBOM BomLens generated says so for the whole document, and a received SBOM that says nothing is reported as a gap.
- `--resolve-purl` adds one advisory row, the only part of the check that uses the network. It asks each package repository whether the identifiers name packages that exist, which catches identifiers that are well formed and resolve to nothing, such as `pkg:maven/org.drools/org.drools.drools-core-dynamic@…` (the groupId repeated in the artifactId) or `pkg:maven/The%2BApache%2BSoftware%2BFoundation/poi@…` (a vendor display name in place of the groupId). It never fails the SBOM, because a package published only to an internal repository answers the same way; set `PURL_RESOLVE_IGNORE` to your internal namespaces. The coordinate is checked, not the version, since a vendor rebuild version is legitimate and absent from the public repository.
- Not checked: that a server delivery includes its OS packages, that an OS package's purl names the distribution actually installed (a `pkg:deb/debian/...` purl on a RHEL server passes), and the file basics (extension, size, JSON syntax). Check those with the [validation checklist](https://sktelecom.github.io/guide/supply-chain/for-suppliers/checklist/).
- Regulatory references. A row that corresponds to a regulatory baseline carries the reference under it, and a crosswalk section rolls the coverage up per framework: BSI TR-03183-2 (the German technical guideline for the EU Cyber Resilience Act) and the US SBOM minimum elements (2026). The crosswalk is reference material and makes no compliance determination; [Regulatory crosswalk](#regulatory-crosswalk) below describes how it works. The cards at the top of the HTML report show the verdict and the missing items.

### Fields of the JSON report

`_conformance.json` holds the result the `.md` and `.html` reports are made from.

| Field | Value |
|---|---|
| `project`, `generatedAt` | the project name and when the check ran |
| `format` | the format of the checked file: `CycloneDX`, `SPDX-JSON`, `SPDX-3.0`, `SPDX-TagValue` or `unknown` |
| `profile` | the conformance profile: `default`, `skt-submission` or `bsi-tr-03183-2` |
| `result` | `pass` or `fail`, the same value as `_conformance.result` |
| `checks[]` | one row per check (below) |
| `suggestions[]` | the suggested fixes: `ref`, `name` and `version` of the component, the `check` and `field` it fails, the `original` value, `candidates[]`, `basis`, `confidence` (`high`, `medium` or `none`) and a `note` when there is no candidate |
| `softwareComponentCount`, `emptyResult` | the software components: what the scan identified as software, leaving out file and operating-system entries, the scanned image, binary or firmware, the root a merge keeps for each input, and AI usage items. The model or dataset an AI SBOM describes, with what it holds, and the uncollected data a merge's input root holds are components. The closing summary, the heads of the reports and the web UI's component count give the same number. The NOTICE total is the entries the notice lists, so it can differ: it also lists a merge's input roots and the scanned artifact of a received SBOM and leaves first-party components out. Its `Counted:` line is always present when the total differs and names each difference. `emptyResult` says whether that number is none. `--fail-on empty-result` reads it |
| `licenseCoverage` | `declared`, `total` and `pct` of the entries of `components[]` (the document's own component is not one) with a license, the set the license row counts. `--fail-on license-coverage` reads it |
| `untraceableComponents` | how many components have a `pkg:generic` purl |
| `pipelineStepsFailed[]`, `pipelineStepsFailedMore` | the steps the SBOM records in `bomlens:pipeline-step-failed`, up to 20, and how many more there are |
| `submitFile` | under `skt-submission`, for a scan BomLens ran: the one file to submit |
| `submissionJudgedAs` | under `skt-submission`, the scan mode (`FIRMWARE`, `ROOTFS`, `BINARY` or `YOCTO`) a row was relaxed for |
| `declaredFirstPartyNotExempt` | how many declared first-party components were counted as missing a purl |
| `regulatoryCrosswalk` | the crosswalk roll-up: a `disclaimer`, and per framework its `id`, `title`, `source`, the counts `total`, `present`, `gap`, `review` and `failed`, and its `elements[]` |

A row of `checks[]` has `id`, `label`, `required` (a row that fails when unmet, rather than warns), `status` (`pass`, `warn` or `fail`), `detail`, and `source`, where the value comes from: `auto` (read from the SBOM), `inferred`, `declared` or `na` (no automated source, so a person reviews it). `label_ko` and `detail_ko` are the Korean text. When the crosswalk loads, every row has `regulations[]`, the crosswalk references, which is empty for a row that maps to none. Other keys appear where they apply: `missing[]` (the components or values that fail the row, up to 50), `explained[]` (the name and reason of each component a supplier gave a version reason for), `naKind`, and `reviewGuide` (`how` a person checks or follows up the row, with `docUrl`). A row from the G7 or the US minimum-element list also has `cluster`, `role`, `evidence[]` and `via[]`, and can have `guidance` (`snippet`, the CycloneDX fragment that satisfies it, and `docUrl`).

### Regulatory crosswalk

Two frameworks cover every analyzed SBOM, AI or not:

- EU Cyber Resilience Act, via BSI TR-03183-2, the German technical guideline written for CRA compliance and the most detailed public SBOM field specification (the CRA itself names no data fields). TR-03183-2 is a national guideline, and the European harmonized standard that will carry the binding wording is still a draft.
- US SBOM minimum elements: the 17 data fields and 6 practices of the 2026 minimum elements, published by CISA, the NSA and the FBI with fifteen international partners and replacing the NTIA elements of 2021. Federal SBOM collection has since been narrowed to agency-level, risk-based decisions, but the fields remain the practical baseline that individual agencies ask for.

The crosswalk above covers SBOM data fields only. For the broader CRA readiness process those fields sit inside (governance, vulnerability handling, the technical file, security updates), see the community-maintained [OpenChain CRA Compliance Requirements & Checklist](https://github.com/OpenChain-Project/CRA-Compliance).

For an AI SBOM, the EU AI Act and the Korean AI Framework Act also map onto the G7 elements; the [AI model SBOM guide](../guides/ai-model.md#regulatory-crosswalk) lists their sections.

The mapping lives in `docker/lib/regulation-crosswalk.json`, keyed by check id: the G7 element ids for the AI checks and the plain CycloneDX check ids for the base format checks. It is deliberately conservative: only checks with a defensible correspondence are mapped. Today that is 74 check ids with 84 links across the four frameworks, since one check can point at more than one framework. A test validates every mapped id against the registry so the crosswalk cannot drift silently when a check is renamed.

### AI BOMs from other tools

`--analyze` reads an AI BOM that another tool wrote and runs the same G7 check and risk assessment on it. Samples of four tools were checked: the k8s-aibom CycloneDX output, AIsbom, Cisco AI BOM and AIBoMGen CLI. None of them fills most of the G7 elements, so the report shows many of them as missing. That is the content of the file, not a fault of the reading.

A few values sit where the G7 check did not look before, and are read now. The detail line of such an element says `also read from` and names the source, and the result carries it in `via`.

| Element | Read from | Tool |
|---|---|---|
| Model identifier | `aisbom:hf:repo_id` | AIsbom |
| Model licence | `aisbom:hf:license` | AIsbom |
| Model version | `aisbom:hf:revision`, `k8s-aibom:model:revision` | AIsbom, k8s-aibom |
| SBOM generation context | `metadata.lifecycles` (a CycloneDX field) | k8s-aibom, AIBoMGen CLI |

AIsbom leaves the hub's licence out of `licenses[]` on purpose, so that a licence verdict does not change on its own. BomLens counts it as present and passes it to the risk assessment only while `licenses[]` is empty; `licenses[]` wins when both exist. The value is what the hub page declares, and BomLens does not check it.

The rest of what these tools write has no G7 element to land on: Cisco AI BOM lists agents and MCP servers as `application` components, and k8s-aibom records the workload that runs the model. They stay in the file and in the component list.
