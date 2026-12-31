#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
#
# assess-ai-risk.sh — stamp every machine-learning-model and data component
# with a usability verdict (bomlens:assessment:*) derived from the curated
# license-terms registry (ai-risk-knowledge.json). Offline, pure
# post-processing: it reads nothing but the SBOM and the registry, so it runs
# after normalize-sbom.sh (SPDX ids in place) and before validate-sbom.sh.
#
# Verdicts: ok | conditional | caution | review, worst-of ranked
# caution > review > conditional > ok — a known blocker outranks an unknown,
# an unknown outranks known-conditional (the same "never read unknown as safe"
# rule as bomlens:licenseClass). A license the registry does not know falls to
# review, never to a guess. Later axes (file security, dataset signals) append
# to bomlens:assessment:axes; overall is the worst verdict across the axes
# that were actually evaluated.
#
# The verdict is guidance, not legal advice — every report that prints it must
# carry the registry's disclaimer. Idempotent: previous bomlens:assessment:*
# properties are dropped and re-appended at a fixed position, so re-runs and
# --byte-stable output stay byte-identical.
#
# Usage: assess-ai-risk.sh <sbom.json>
#   env AI_RISK_KNOWLEDGE   override the registry path (tests)
#   env AI_USAGE_CONTEXT    usage scenario (internal | product | redistribute |
#                           outputs-only): only the license conditions that
#                           bind that scenario decide the verdict; unset (the
#                           default) judges against every condition
set -e

SBOM="$1"
KB="${AI_RISK_KNOWLEDGE:-$(dirname "$0")/ai-risk-knowledge.json}"

if [ -z "$SBOM" ] || [ ! -f "$SBOM" ]; then
    echo "[assess] SBOM not found: ${SBOM:-<missing>} (usage: assess-ai-risk.sh <sbom.json>)" >&2
    exit 1
fi
if [ ! -f "$KB" ]; then
    echo "[assess] license-terms registry not found ($KB); skipping." >&2
    exit 0
fi

# Components nested inside other components, at any depth, are judged like the
# top-level ones (a received SBOM, a merge, a container or firmware layer):
# `kids` are the object entries of a components array, `deep` their descendants.
# Only an array .components is descended into, and a non-object entry is skipped,
# so a malformed received SBOM cannot stop the run.
WALK='def kids: (.components | arrays | .[] | objects);
      def deep: kids | ., deep;
      # Every object that can be a model or a dataset, each counted on its own
      # (two copies of one model are two candidates, as two top-level ones are):
      # metadata.component and components[] first, in document order, then what
      # is nested below them at any depth.
      # What the readers see of a candidate: properties and licenses as arrays
      # of objects (an entry or value of another shape is left out), property
      # values as text, and name, version and bom-ref as text or null, so a
      # malformed received SBOM cannot stop the run. Only reading goes through
      # this; the SBOM itself is changed by the stamps and nothing else.
      def objs: if type == "array" then map(select(type == "object")) else [] end;
      def sstr: if type == "string" then . else null end;
      def props_view: objs | map(select((.name | type) == "string")
                                 | .value |= (if type == "null" or type == "string" then . else tojson end));
      def view:
        (.properties |= props_view)
        | (.licenses |= (objs | map({license: (if (.license | type) == "object"
                                               then {id: (.license.id | sstr), name: (.license.name | sstr)}
                                               else null end),
                                     expression: (.expression | sstr)})))
        | (.modelCard |= (if type == "object" then (.properties |= props_view) else null end))
        | (.name |= sstr) | (.version |= sstr) | (.["bom-ref"] |= sstr);
      # A dataset only counts when a dataset collector stamped it; nested ones
      # are held to that here. A top-level `data` component is judged as it
      # always was, collected or not.
      def collected: any((.properties // [])[]; .name == "bomlens:dataset:collectedBy");
      def candidates:
        ([.metadata | objects | .component | objects] + [.components[]? | objects]) as $r
        | ($r[] | view),
          ($r[] | deep | view | select(.type != "data" or collected));
      # The same objects as they stand in the document, only those that would
      # be assessed (a model, a top-level dataset, a nested dataset a collector
      # marked), for counting what a malformed value kept from being judged. A
      # nested dataset whose properties is not a list cannot show the marker, so
      # it is not counted.
      def raw_candidates:
        ([.metadata | objects | .component | objects] + [.components[]? | objects]) as $r
        | $r[], ($r[] | deep | select(.type != "data"
                                      or (((.properties | type) == "array") and (view | collected))));
      '

# Self-gate: only an SBOM that carries a model or a collected dataset gets
# assessed, so ANALYZE over a plain dependency SBOM is a clean no-op. A dataset
# qualifies on the marker the collectors stamp, not on its type alone: `data` is
# a general CycloneDX type, and judging one this pipeline never fetched would be
# a verdict on a component nobody here resolved.
GATE_RC=0
jq -e "$WALK"'[candidates]
            | map(select((.type == "machine-learning-model"
                          and ((any(.properties[]?; .name == "bomlens:ai:usage") | not)
                               or any(.properties[]?; .name == "bomlens:ai:resolved" and .value == "huggingface")))
                         or (.type == "data"
                             and ((.properties // [])
                                  | any(.name == "bomlens:dataset:collectedBy")))))
            | length > 0' "$SBOM" >/dev/null 2>&1 || GATE_RC=$?
if [ "$GATE_RC" -eq 1 ]; then
    echo "[assess] no AI model or collected dataset component; skipping."
    exit 0
elif [ "$GATE_RC" -ne 0 ]; then
    echo "[assess] WARN: could not read the SBOM's components (jq exit $GATE_RC); skipping." >&2
    exit 0
fi

# Usage scenario: validated here as well as in the CLI, because this script is
# also driven directly (entrypoint, tests). An unknown value is dropped, not
# guessed at.
CTX="${AI_USAGE_CONTEXT:-}"
case "$CTX" in
    internal|product|redistribute|outputs-only) : ;;
    "") : ;;
    *) echo "[assess] unknown AI_USAGE_CONTEXT '$CTX'; assessing without a scenario." >&2; CTX="" ;;
esac

# Same en/ko normalization generate-risk-report.sh applies, so a garbage or
# unset value reads as English rather than aborting the assessment.
case "${REPORT_LANG:-en}" in ko) LANG_TAG="ko" ;; *) LANG_TAG="en" ;; esac

TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT
jq --arg ctx "$CTX" --arg lang "$LANG_TAG" --slurpfile kb "$KB" "$WALK"'
  $kb[0].licenseTerms as $terms
  | $kb[0].datasetTagSignals as $dsig

  # Same normalization as the registry match contract (and license-flags.jq):
  # lowercase, runs of space/dot/underscore/slash/dash collapse to one space.
  | def norm($s): (($s // "") | ascii_downcase | gsub("[ ._/-]+"; " ")
                   | sub("^ +"; "") | sub(" +$"; ""));
  def vrank: {"caution": 4, "review": 3, "conditional": 2, "ok": 1};

  # The reason SENTENCES below carry the license-terms registry own license
  # family names, scan-tool output and free-text quotes verbatim in every
  # language — those are facts from elsewhere, not ours to translate, and
  # mistranslating a license family name is worse than leaving it be. What
  # this localizes is the fixed connective wording BomLens itself writes
  # around them: axis names, verdict words and the usage-scenario phrase. The
  # verdict words match the grade badge in the web UI
  # (models.gradeOk/Caution/Review/Conditional) word for word, so the same
  # finding never reads as two different things depending on whether it is
  # seen as a badge or as reason text.
  def T($en; $ko): if $lang == "ko" then $ko else $en end;
  def VW($v): if $lang == "ko" then
      {"caution": "주의", "review": "검토 필요", "conditional": "조건부 사용", "ok": "제약 신호 없음"}[$v]
    else $v end;
  def UW($c): if $lang == "ko" then
      {"internal": "내부 검토·연구", "product": "제품 탑재",
       "redistribute": "파인튜닝·재배포", "outputs-only": "산출물만 이용"}[$c]
    else $c end;

  # First entry whose ids match exactly, else the first whose regex matches —
  # in registry file order (specific families come before generic ones there).
  def match_entry($lic):
    norm($lic) as $n
    | ( first($terms[] | select(any(.ids[]?; norm(.) == $n)))
        // first($terms[] | select((.match // "") as $m
                                   | ($m != "") and (($n | test($m)) // false)))
        // null );

  # An AIsbom scan keeps the licence its hub page declares in
  # modelCard.properties (aisbom:hf:license) and leaves licenses[] empty. That
  # value stands in only while licenses[] holds nothing.
  def lic_strings:
    ([ (.licenses // [])[] | (.license.id // .license.name // .expression // "")
       | select(. != "") ]) as $own
    | if ($own | length) > 0 then $own
      else [ (.modelCard.properties // [])[]?
             | select(.name == "aisbom:hf:license") | (.value // "") | select(. != "") ] end;

  # License axis for one component: worst verdict across its licenses, the
  # matched registry keys, and one human-readable reason per license.
  def assess_license:
    lic_strings as $ls
    | if ($ls | length) == 0 then
        { verdict: "review", keys: [],
          reasons: [T("no license declared (review)";
                      "라이선스 미선언 (" + VW("review") + ")")] }
      else
        [ $ls[] | . as $l | (match_entry($l)) as $e
          | if $e == null then
              { v: "review", k: null,
                r: T("license \($l): not in the license-terms registry (review)";
                     "라이선스 \($l): 등록된 라이선스 조건 목록에 없음 (" + VW("review") + ")") }
            else
              # Scenario tailoring: an explicit per-scenario verdict wins;
              # otherwise a conditional entry none of whose conditions bind
              # this scenario reads ok for it. Unset judges the full terms.
              (if $ctx != "" then
                 ($e.scenarioVerdicts[$ctx]? //
                  (if ($e.verdict == "conditional")
                      and (([ $e.conditions[]? | select((.appliesTo // []) | index($ctx)) ] | length) == 0)
                   then "ok" else $e.verdict end))
               else $e.verdict end) as $v
              | { v: $v, k: $e.key,
                  r: T("license \($l): \($e.name) (\($v)"
                       + (if $ctx != "" then " for \($ctx) use" else "" end) + ")";
                      "라이선스 \($l): \($e.name) ("
                       + (if $ctx != "" then UW($ctx) + " 시 " else "" end) + VW($v) + ")") }
            end ] as $per
        | { verdict: ($per | map(.v) | max_by(vrank[.])),
            keys:    ($per | map(.k) | map(select(. != null)) | unique),
            reasons: ($per | map(.r)) }
      end;

  # Extra license evidence for a model: the custom-license text scan and the
  # base-model lineage check enrich-aibom.sh stamped. A matched restrictive
  # wording carries its own verdict and the quoted text; a clean scan still
  # reads review (a pattern miss proves nothing); an inheritable ancestor
  # license the model does not declare is a known conflict (caution).
  def assess_license_extras($p):
    ($p | map(select(.name == "bomlens:license:customScan"))         | (.[0].value // "")) as $cs
    | ($p | map(select(.name == "bomlens:license:customScan:verdict")) | (.[0].value // "review")) as $cv
    | ($p | map(select(.name == "bomlens:license:customScan:quote"))   | (.[0].value // "")) as $cq
    | ($p | map(select(.name == "bomlens:lineage:conflict"))           | (.[0].value // "")) as $lc
    | ($p | map(select(.name == "bomlens:lineage:conflictWith"))       | (.[0].value // "")) as $lw
    | (if $cs == "matched" then
         [{ v: $cv, r: T("custom license text: restrictive wording found — \($cq) (\($cv))";
                         "라이선스 원문 검토: 제약 문구 발견 — \($cq) (" + VW($cv) + ")") }]
       elif $cs == "no-known-restriction" then
         [{ v: "review", r: T("custom license text: no known restrictive wording matched; human review still required (review)";
                              "라이선스 원문 검토: 알려진 제약 문구는 없었으나 사람이 직접 확인해야 함 (" + VW("review") + ")") }]
       else [] end)
    + (if $lc == "true" then
         [{ v: "caution", r: T("lineage: conditions of base model \($lw) may be inherited but are not declared here (caution)";
                               "계보: 기반 모델 \($lw)의 조건을 물려받을 수 있으나 여기에는 선언되지 않음 (" + VW("caution") + ")") }]
       else [] end);

  # File-security axis for a model, from either of two sources — and both when
  # both ran. bomlens:hf:scan:* is what HuggingFace itself found (ClamAV +
  # picklescan), stamped by enrich-aibom.sh. bomlens:localscan:* is what we
  # found here — a picklescan run for pickle-format weights, or (for a Keras
  # .h5/.keras file) the Lambda-layer/marshalled-code scan translated into the
  # same vocabulary — stamped by scan-model-file-security.py; it is the only
  # source for a model file that was never published, where no Hub API has an
  # answer. Where both exist the worse verdict wins, and each reason names
  # which scan it came from. null when neither recorded anything — the axis is
  # then simply not evaluated, never assumed safe.
  def assess_security($p):
    ($p | map(select(.name == "bomlens:hf:scan:status")) | (.[0].value // "")) as $st
    | ($p | map(select(.name == "bomlens:localscan:status")) | (.[0].value // "")) as $ls
    | ($p | map(select(.name == "bomlens:localscan:findings")) | (.[0].value // "")) as $lf
    | ($p | map(select(.name == "bomlens:weights:pickleFiles")) | (.[0].value // "0")
        | (tonumber? // 0)) as $pk
    | (if $st == "" then []
       elif ($st == "unsafe" or $st == "suspicious") then
         [{ v: "caution",
            r: T("file security: HuggingFace scan flags \($st) content (caution)";
                 "파일 보안: HuggingFace 스캔에서 \($st) 콘텐츠로 판정됨 (" + VW("caution") + ")") }]
       elif $st == "safe" then
         [{ v: "ok", r: T("file security: HuggingFace scan reports all files safe (ok)";
                          "파일 보안: HuggingFace 스캔에서 모든 파일이 안전하다고 보고함 (" + VW("ok") + ")") }]
       else
         [{ v: "review",
            r: T(("file security: scan \($st)"
                  + (if $pk > 0 then ", pickle-format weights present" else "" end)
                  + " (review)");
                 ("파일 보안: 스캔 상태 \($st)"
                  + (if $pk > 0 then ", pickle 형식 가중치 포함" else "" end)
                  + " (" + VW("review") + ")")) }]
       end) as $hf
    # A clean local scan answers one question — does loading this file run code
    # — and the reason says so rather than implying the file was cleared of
    # everything. "suspicious" is common in legitimate checkpoints (a custom
    # class is enough), so it asks for a human instead of raising an alarm.
    | (if $ls == "" then []
       elif $ls == "unsafe" then
         [{ v: "caution",
            r: T(("file security: local file scan found a code-execution risk"
                  + (if $lf != "" then " — \($lf)" else "" end) + " (caution)");
                 ("파일 보안: 로컬 파일 스캔에서 코드 실행 위험 발견"
                  + (if $lf != "" then " — \($lf)" else "" end) + " (" + VW("caution") + ")")) }]
       elif $ls == "suspicious" then
         [{ v: "review",
            r: T(("file security: local file scan found something that needs review"
                  + (if $lf != "" then " — \($lf)" else "" end) + " (review)");
                 ("파일 보안: 로컬 파일 스캔에서 검토가 필요한 항목 발견"
                  + (if $lf != "" then " — \($lf)" else "" end) + " (" + VW("review") + ")")) }]
       elif $ls == "clean" then
         [{ v: "ok",
            r: T("file security: local file scan found no code-execution risk "
                 + "(static analysis only, not a malware scan) (ok)";
                 "파일 보안: 로컬 파일 스캔에서 코드 실행 위험 없음 "
                 + "(정적 분석일 뿐 악성코드 검사는 아님) (" + VW("ok") + ")") }]
       elif $ls == "not-applicable" then
         [{ v: "ok",
            r: T("file security: this weight format does not execute code on load (ok)";
                 "파일 보안: 이 가중치 형식은 로드 시 코드를 실행하지 않음 (" + VW("ok") + ")") }]
       else
         [{ v: "review",
            r: T("file security: local file scan could not read the file (review)";
                 "파일 보안: 로컬 파일 스캔이 파일을 읽지 못함 (" + VW("review") + ")") }]
       end) as $loc
    | ($hf + $loc) as $per
    | if ($per | length) == 0 then null
      else { verdict: ($per | map(.v) | max_by(vrank[.])), reasons: ($per | map(.r)) }
      end;

  # Dataset-signal axis for a data component: the publisher-declared tag
  # signals enrich-aibom.sh stamped (mapped back to verdicts through the same
  # registry) plus the repository visibility. Only presence is judged — a
  # dataset without markers simply has no signals axis.
  def assess_signals($p):
    ([ $p[] | select(.name == "bomlens:dataset:signal") | .value ] | unique) as $sigs
    | ($p | map(select(.name == "bomlens:dataset:visibility")) | (.[0].value // "")) as $vis
    | ([ $sigs[] as $sg | ($dsig[] | select(.signal == $sg))
         | { v: .verdict, r: T("dataset signal \($sg) (\(.verdict))";
                               "데이터셋 신호 \($sg) (" + VW(.verdict) + ")") } ]
       + (if $vis != "" then
            [{ v: "review", r: T("dataset visibility \($vis): access-restricted (review)";
                                 "데이터셋 공개 범위 \($vis): 접근 제한됨 (" + VW("review") + ")") }]
          else [] end)) as $per
    | if ($per | length) == 0 then null
      else { verdict: ($per | map(.v) | max_by(vrank[.])), reasons: ($per | map(.r)) }
      end;

  # A data component is judged on its license and its signals; both pieces are
  # needed twice (stamping the dataset, aggregating into the model), so they
  # are computed by one function.
  def data_parts:
    (.properties // []) as $p
    | { a: assess_license, s: assess_signals($p) }
    | . + { overall: (([.a.verdict] + (if .s != null then [.s.verdict] else [] end))
                      | max_by(vrank[.])) };

  def strip_assessment:
    (.properties // []) | map(select(.name | startswith("bomlens:assessment:") | not));

  # Datasets axis for a model: aggregate ONLY the datasets that model depends
  # on (dependencies[].dependsOn), so in a multi-model SBOM one model dataset
  # never contaminates a different model verdict. Keyed by bom-ref, the id
  # dependencies[] uses. A model with no dataset edges gets no datasets axis —
  # the links are not guessed. datasets_axis($ref) is called per model below.
  # A dataset scanned on its own is the document root (metadata.component);
  # it is judged with its sources the same way as one a model card names.
  # An earlier entry (document order, top level first) wins over a later one
  # with the same key, so a nested copy never changes a top-level link.
  def own_value: ({ name: (.name // "(unnamed)"),
            unread: ([ (.properties // [])[] | select(.name == "bomlens:dataset:unresolved") ] | length > 0),
            lic: ([ .licenses[]? | (.license.id // .license.name // .expression // empty) ] | join(", ")),
            limited: ([ (.properties // [])[] | select(.name == "bomlens:dataset:sourceTrace" and .value == "depth-limit") ] | length > 0),
            unverified: [ (.properties // [])[]
                          | select(.name == "bomlens:dataset:sourceDataset:unverified") | .value ] }
          + data_parts);

  ( [ candidates
      | select(.type == "data")
      | { key: ((.["bom-ref"] // .name // "") | if type == "string" then . else "" end),
          value: own_value }
      | select(.key != "") ] | reverse | from_entries ) as $own
  # The dataset object that owns each key (the earlier one wins), compared
  # against a candidate to tell the owner from a later copy without judging
  # either twice.
  | ( [ candidates | select(.type == "data")
        | { key: ((.["bom-ref"] // .name // "") | if type == "string" then . else "" end), value: . }
        | select(.key != "") ] | reverse | from_entries ) as $ownobj
  | ( reduce (.dependencies[]? | select(type == "object"))
        as $d ({}; .[$d.ref] += ($d.dependsOn // [])) ) as $deps
  # A dataset built from other datasets carries their terms too. A data
  # component has dependsOn edges that point at the sources enrich-aibom.sh
  # traced; the worst verdict anywhere below a dataset is what the dataset is
  # judged by. Only recorded licences and signals are read: a source that could
  # not be read, has no licence, names its own sources only in words, or whose
  # sources were past the depth limit reads review, never clean.
  #
  # Reachability is computed once per dataset (a breadth-first walk with one
  # visited set), not per path, so a densely linked graph stays linear in its
  # edges instead of growing with the number of paths through it.
  | def kids($r): [ ($deps[$r] // [])[] | select($own[.] != null) ] | unique;
  def reach($start):
      { seen: [], frontier: kids($start) }
      | until((.frontier | length) == 0;
          .seen as $s
          | ([ .frontier[] | select(. as $x | $s | any(.[]; . == $x) | not) ] | unique) as $new
          | .seen += $new
          | .frontier = ([ $new[] | kids(.)[] ] | unique))
      | .seen;
  ( $own | with_entries(.value = reach(.key)) ) as $reach
  # The contribution of one node: its licence and signals, raised to review when it
  # names sources in words or stopped at the depth limit.
  | def self_of($k):
      $own[$k] as $o
      | ([ $o.overall ]
         + (if ($o.unverified | length) > 0 then ["review"] else [] end)
         + (if $o.limited then ["review"] else [] end)) | max_by(vrank[.]) as $v
      | { v: $v,
          why: (if $o.unread then T(": could not be read"; ": 읽을 수 없음")
                elif vrank[$v] > vrank[$o.overall] and ($o.unverified | length) > 0
                  then T(": names its own sources only in words"; ": 자신의 원천을 문장으로만 적음")
                elif vrank[$v] > vrank[$o.overall]
                  then T(": its sources past the depth limit were not read"; ": 깊이 상한 아래 원천은 읽지 않음")
                elif $o.lic == "" then T(": no license declared"; ": 라이선스 미선언")
                else ": " + $o.lic end) };
  def sources_axis($ref):
      ([ kids($ref)[] | select(. != $ref) as $k
         | ([$k] + ($reach[$k] // []) | map(select(. != $ref)) | unique)
         | map(. as $n | self_of($n) + { n: $n })
         | max_by(vrank[.v]) + { through: $k } ]) as $per_kid
      | ($own[$ref].unverified // []) as $txt
      | ([ (if ($per_kid | length) > 0 then
              ($per_kid | max_by(vrank[.v])) as $w
              | { v: $w.v,
                  r: (T("source \($own[$w.n].name)"; "원천 \($own[$w.n].name)")
                      + (if $w.n != $w.through
                         then T(" (through \($own[$w.through].name))"; " (\($own[$w.through].name)를 거쳐)")
                         else "" end)
                      + $w.why + " (" + VW($w.v) + ")") }
            else empty end) ]
         + [ $txt[] | { v: "review",
                        r: T("source \"\(.)\": not a hub reference, needs checking (review)";
                             "원천 \"\(.)\": 허브 참조가 아니라 확인 필요 (" + VW("review") + ")") } ]
         + (if $own[$ref].limited then
              [{ v: "review", r: T("sources past the depth limit were not read (review)";
                                   "깊이 상한 아래 원천은 읽지 않음 (" + VW("review") + ")") }]
            else [] end)) as $per
      | if ($per | length) == 0 then null
        else { verdict: ($per | map(.v) | max_by(vrank[.])), reasons: ($per | map(.r)) }
        end;
  ( $own | with_entries(
      (sources_axis(.key)) as $sx
      | .value += { src: $sx,
                    overall: (([.value.overall] + (if $sx != null then [$sx.verdict] else [] end))
                              | max_by(vrank[.])) } ) ) as $dmap
  | def datasets_axis($ref):
      [ ($deps[$ref] // [])[] | $dmap[.] // empty ] as $mds
      | if ($mds | length) == 0 then null
        else ($mds | map(.overall) | max_by(vrank[.])) as $w
           | (if $w == "ok" then ""
              else " (" + (([ $mds[] | select(.overall == $w)
                               | .name + (if .src != null and vrank[.src.verdict] > vrank[.a.verdict]
                                             and (.s == null or vrank[.src.verdict] > vrank[.s.verdict])
                                          then T(", via its sources"; ", 원천 때문") else "" end) ][0:3])
                             | join(", ")) + ")"
              end) as $named
           | { verdict: $w,
               reasons: [ T("datasets: \($mds | length) referenced, worst \($w)" + $named;
                            "데이터셋: \($mds | length)개 참조, 최악 등급 " + VW($w) + $named) ] }
        end;

  # A model that declares no training data at all is a different fact from one
  # whose declared datasets all check out: nothing was checked. The openness
  # enrichment already records it as openness:training-data=undisclosed, and this
  # axis is what carries that into the verdict, so a reader of `overall` alone is
  # not told a model is fine when the terms of what it learned from were never
  # stated. `review` (not caution) because the terms are unknown, not known-bad —
  # the same rule the license axis applies to a license the registry cannot place.
  # Internal use and outputs-only are the scenarios those terms do not reach, so
  # they are judged without this axis, the same way the license conditions are
  # filtered by scenario.
  def training_data_axis($p):
      if ($ctx == "internal" or $ctx == "outputs-only") then null
      elif ([ $p[] | select(.name == "openness:training-data") | .value ][0]) == "undisclosed"
        then { verdict: "review",
               reasons: [T("training data undisclosed: the terms of the data this model learned from were not declared";
                           "학습 데이터 미공개: 이 모델이 학습한 데이터의 이용 조건이 선언되지 않음")] }
      else null
      end;

  # One definition, applied wherever the model actually sits: the AIBOM generator
  # writes its scan job into metadata.component and leaves the model in
  # components[], while a spec-shaped AI SBOM (hand-written, or from a supplier)
  # puts the model in metadata.component. The verdict must not depend on which
  # tool wrote the document.
  # A model a source scan only saw the code use (bomlens:ai:usage) is listed,
  # not judged: a hosted model has no licence or card here to judge it on. One
  # the hub answered for (bomlens:ai:resolved=huggingface) has a licence and
  # weight files to read, and is judged on those.
  def assess_view:
      if .type == "machine-learning-model"
         and ((any(.properties[]?; .name == "bomlens:ai:usage") | not)
              or any(.properties[]?; .name == "bomlens:ai:resolved" and .value == "huggingface")) then
        (.properties // []) as $p0
        | (assess_license) as $a0
        | (assess_license_extras($p0)) as $ex
        | { verdict: (([$a0.verdict] + ($ex | map(.v))) | max_by(vrank[.])),
            keys: $a0.keys,
            reasons: ($a0.reasons + ($ex | map(.r))) } as $a
        | (assess_security($p0)) as $s
        | (datasets_axis((.["bom-ref"] // "") | if type == "string" then . else "" end)) as $dax
        # Declared datasets are the better evidence: when they exist they were
        # resolved and judged one by one, so the undisclosed axis would only
        # restate what the datasets axis already answered.
        | (if $dax == null then training_data_axis($p0) else null end) as $tdx
        | (["license"]
           + (if $s != null then ["security"] else [] end)
           + (if $dax != null then ["datasets"] else [] end)
           + (if $tdx != null then ["trainingData"] else [] end)) as $axes
        | (([$a.verdict]
            + (if $s != null then [$s.verdict] else [] end)
            + (if $dax != null then [$dax.verdict] else [] end)
            + (if $tdx != null then [$tdx.verdict] else [] end))
           | max_by(vrank[.])) as $overall
        | .properties = (strip_assessment + [
            { name: "bomlens:assessment:axes",         value: ($axes | join(",")) }
          ]
          + (if $ctx != "" then [{ name: "bomlens:assessment:usageContext", value: $ctx }] else [] end)
          + [
            { name: "bomlens:assessment:license",      value: $a.verdict },
            { name: "bomlens:assessment:license:keys", value: ($a.keys | join(",")) }
          ]
          + (if $s != null then [{ name: "bomlens:assessment:security", value: $s.verdict }] else [] end)
          + (if $dax != null then [{ name: "bomlens:assessment:datasets", value: $dax.verdict }] else [] end)
          + (if $tdx != null then [{ name: "bomlens:assessment:trainingData", value: $tdx.verdict }] else [] end)
          + [
            { name: "bomlens:assessment:overall",      value: $overall },
            { name: "bomlens:assessment:reasons",
              value: (($a.reasons
                       + (if $s != null then $s.reasons else [] end)
                       + (if $dax != null then $dax.reasons else [] end)
                       + (if $tdx != null then $tdx.reasons else [] end))[0:8] | join("; ")) }
          ])
      elif .type == "data" then
        # A dataset is stamped from its own fields. The entry that owns its key
        # (the earlier one) also carries the verdict of its traced sources; a
        # later copy under the same key is judged by itself.
        ((.["bom-ref"] // .name // "") | if type == "string" then . else "" end) as $dk
        | (if $dmap[$dk] != null and $ownobj[$dk] == . then $dmap[$dk] else ({ src: null } + data_parts) end) as $d
        | (["license"] + (if $d.s != null then ["signals"] else [] end)
                       + (if $d.src != null then ["sources"] else [] end)) as $axes
        | .properties = (strip_assessment + [
            { name: "bomlens:assessment:axes",         value: ($axes | join(",")) },
            { name: "bomlens:assessment:license",      value: $d.a.verdict },
            { name: "bomlens:assessment:license:keys", value: ($d.a.keys | join(",")) }
          ]
          + (if $d.s != null then [{ name: "bomlens:assessment:signals", value: $d.s.verdict }] else [] end)
          + (if $d.src != null then [{ name: "bomlens:assessment:sources", value: $d.src.verdict }] else [] end)
          + [
            { name: "bomlens:assessment:overall",      value: $d.overall },
            { name: "bomlens:assessment:reasons",
              value: (($d.a.reasons + (if $d.s != null then $d.s.reasons else [] end)
                       + (if $d.src != null then $d.src.reasons else [] end))[0:8] | join("; ")) }
          ])
      else . end;

  # Stamp one component. It is read through `view` (so a malformed property or
  # license cannot stop the run) but written from the original: only the
  # bomlens:assessment:* properties change, every other value is kept as it is.
  # A component whose properties is neither an array nor missing is left alone.
  def assess_component:
    . as $raw
    | if (($raw.properties | type) | IN("array", "null") | not) then $raw
      else
        (view) as $v
        | ($v | assess_view) as $r
        | if $r.properties == $v.properties then $raw
          else $raw | .properties =
            ((($raw.properties // [])
              | map(select((type == "object" and ((.name | type) == "string")
                           and (.name | startswith("bomlens:assessment:"))) | not)))
             + ($r.properties | map(select(.name | startswith("bomlens:assessment:")))))
          end
      end;

  # Every component at any depth. A dataset nested in another component is
  # only stamped when a dataset collector marked it (see `candidates`).
  def walk_assess($nested):
    if type == "array"
    then map(if type != "object" then .
             else ((if $nested and .type == "data" and (view | collected | not) then . else assess_component end)
                   | if (.components | type) == "array" then .components |= walk_assess(true) else . end)
             end)
    else . end;

  (.components) |= walk_assess(false)
  | (if ((.metadata? // {}) | type) == "object" and ((.metadata.component? // null) | type) == "object"
     then .metadata.component |= ([.] | walk_assess(false) | .[0]) else . end)
' "$SBOM" > "$TMP"
mv "$TMP" "$SBOM"

COUNTS=$(jq -r "$WALK"'
  [ candidates
    | select(.type=="machine-learning-model" or .type=="data")
    | ((.properties // [])[] | select(.name=="bomlens:assessment:overall") | .value)
    | select(. == "ok" or . == "conditional" or . == "caution" or . == "review") ]
  | group_by(.) | map("\(.[0])=\(length)") | join(" ")' "$SBOM")
echo "[assess] stamped bomlens:assessment:* (${COUNTS:-none})"

# A model or dataset whose properties value is not a list cannot be stamped and
# is left exactly as received; say how many, once.
SKIPPED=$(jq -r "$WALK"'[ raw_candidates
    | select(.type == "machine-learning-model" or .type == "data")
    | select((.properties | type) | IN("array", "null") | not) ] | length' "$SBOM" 2>/dev/null || echo 0)
if [ "${SKIPPED:-0}" -gt 0 ] 2>/dev/null; then
    echo "[assess] WARN: ${SKIPPED} model or dataset component(s) have a properties value that is not a list; they were left as received and not assessed." >&2
fi
