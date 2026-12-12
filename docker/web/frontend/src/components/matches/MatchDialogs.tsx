// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import { Dialog, FormControl, Textarea, TextInput } from "@primer/react";
import { type FormEvent, type KeyboardEvent, useId, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { DialogHeader } from "@/components/ShortcutsDialog";
import type { MatchDecisionKind, MatchItem } from "@/lib/api";
import { applyCommand, SHELLS } from "@/lib/matchCommand";
import { useFormatNumber } from "@/lib/format";
import { type BulkKind, type BulkPlan, type DecisionFields, missingFields, requiredFields, weakerChoice } from "@/lib/matches";

function header(title: string, onClose: () => void) {
  return function Header({ dialogLabelId }: { dialogLabelId: string }) {
    return <DialogHeader id={dialogLabelId} title={title} onClose={onClose} />;
  };
}

/** The form of a decision that needs something said. Ctrl+Enter saves. */
export function DecisionDialog({
  kind,
  item,
  candidate,
  reviewer,
  error,
  busy,
  onSave,
  onClose,
}: {
  kind: MatchDecisionKind;
  item: MatchItem;
  candidate: number;
  reviewer: string;
  error: string | null;
  busy: boolean;
  onSave: (fields: DecisionFields) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const fmt = useFormatNumber();
  const listId = useId();
  const first = useRef<HTMLInputElement>(null);
  const firstArea = useRef<HTMLTextAreaElement>(null);
  const [fields, setFields] = useState<DecisionFields>({});
  const [tried, setTried] = useState(false);
  const required = requiredFields(kind, item);
  const missing = tried ? missingFields(kind, item, fields) : [];
  const file = item.files[candidate];
  const name = kind === "origin" ? `${file?.component} ${file?.version}` : item.name.split("/").pop();
  const title =
    kind === "origin"
      ? t("matches.dialog.originTitle", { name })
      : t("matches.dialog.title", { what: t(`matches.decide.${kind}`), name });
  const versions = Object.keys(item.versions).filter(Boolean);

  const save = () => {
    setTried(true);
    if (!missingFields(kind, item, fields).length) onSave(fields);
  };
  const keys = (e: KeyboardEvent) => {
    if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
      e.preventDefault();
      save();
    }
  };
  const set = (patch: DecisionFields) => setFields((f) => ({ ...f, ...patch }));
  const reasonKey = kind === "ours" ? "ours" : kind === "origin" ? "origin" : "reason";

  return (
    <Dialog
      title={title}
      onClose={onClose}
      width="large"
      initialFocusRef={kind === "declared" || kind === "version" ? first : firstArea}
      renderHeader={header(title, onClose)}
      footerButtons={[
        { content: t("matches.dialog.cancel"), onClick: onClose },
        { content: t("matches.dialog.save"), buttonType: "primary", disabled: busy, onClick: save },
      ]}
    >
      <form className="bl-stack-8" onKeyDown={keys} onSubmit={(e: FormEvent) => { e.preventDefault(); save(); }}>
        {kind === "origin" && weakerChoice(item, candidate) && (
          <p className="bl-mr-banner bl-small bl-flat">{t("matches.dialog.weaker")}</p>
        )}
        {kind === "declared" && (
          <FormControl required>
            <FormControl.Label>{t("matches.dialog.declaredAs")}</FormControl.Label>
            <TextInput ref={first} block value={fields.declaredAs ?? ""} onChange={(e) => set({ declaredAs: e.target.value })} />
            <FormControl.Caption>{t("matches.dialog.declaredAsHint")}</FormControl.Caption>
            {missing.includes("declaredAs") && (
              <FormControl.Validation variant="error">{t("matches.dialog.needName")}</FormControl.Validation>
            )}
          </FormControl>
        )}
        {kind === "version" && (
          <FormControl required>
            <FormControl.Label>{t("matches.dialog.version")}</FormControl.Label>
            <TextInput ref={first} block list={listId} value={fields.version ?? ""} onChange={(e) => set({ version: e.target.value })} />
            {versions.length > 0 && (
              <FormControl.Caption>{t("matches.dialog.versionHint", { v: versions.join(", ") })}</FormControl.Caption>
            )}
            {missing.includes("version") && (
              <FormControl.Validation variant="error">{t("matches.dialog.needVersion")}</FormControl.Validation>
            )}
          </FormControl>
        )}
        <datalist id={listId}>
          {versions.map((v) => (
            <option key={v} value={v} />
          ))}
        </datalist>
        <FormControl required={required.includes("reason")}>
          <FormControl.Label>
            {t(`matches.dialog.${reasonKey}`)}
            {!required.includes("reason") && ` (${t("matches.dialog.optional")})`}
          </FormControl.Label>
          <Textarea ref={firstArea} block rows={3} maxLength={2000} value={fields.reason ?? ""} onChange={(e) => set({ reason: e.target.value })} />
          {(kind === "ours" || kind === "origin" || kind === "coincidence") && (
            <FormControl.Caption>{t(`matches.dialog.hint.${kind}`)}</FormControl.Caption>
          )}
          {missing.includes("reason") && (
            <FormControl.Validation variant="error">{t("matches.dialog.needReason")}</FormControl.Validation>
          )}
        </FormControl>
        <p className="bl-muted bl-small bl-flat">
          {t("matches.dialog.reviewer", { name: reviewer })}{" "}
          {item.kind === "contest"
            ? t("matches.dialog.coversContest")
            : t("matches.dialog.covers", { count: item.files.length, n: fmt(item.files.length) })}
        </p>
        <div role="alert">{error && <p className="bl-danger bl-small bl-flat">{error}</p>}</div>
      </form>
    </Dialog>
  );
}

/** The question before one decision is taken on several items: how many, what is left out, one reason for all. */
export function BulkDialog({
  kind,
  plan,
  reviewer,
  error,
  busy,
  onSave,
  onClose,
}: {
  kind: BulkKind;
  plan: BulkPlan;
  reviewer: string;
  error: string | null;
  busy: boolean;
  onSave: (fields: DecisionFields) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const fmt = useFormatNumber();
  const area = useRef<HTMLTextAreaElement>(null);
  const [reason, setReason] = useState("");
  const [tried, setTried] = useState(false);
  const n = plan.batch.length;
  const rest = plan.eligible.length - n;
  const title = t("matches.bulk.title", { what: t(`matches.decide.${kind}`), count: n, n: fmt(n) });
  const needReason = plan.reason === "required" && !reason.trim();
  const leftOut = plan.differs + plan.unsupported;
  const save = () => {
    setTried(true);
    if (!needReason && n > 0) onSave({ reason });
  };
  const reasonKey = kind === "ours" ? "ours" : "reason";
  return (
    <Dialog
      title={title}
      onClose={onClose}
      width="large"
      initialFocusRef={plan.reason === "none" ? undefined : area}
      renderHeader={header(title, onClose)}
      footerButtons={[
        { content: t("matches.dialog.cancel"), onClick: onClose },
        { content: t("matches.dialog.save"), buttonType: "primary", disabled: busy || n === 0, onClick: save },
      ]}
    >
      <form
        className="bl-stack-8"
        data-testid="match-bulk-dialog"
        onKeyDown={(e: KeyboardEvent) => {
          if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
            e.preventDefault();
            save();
          }
        }}
        onSubmit={(e: FormEvent) => {
          e.preventDefault();
          save();
        }}
      >
        <p className="bl-small bl-flat">{t("matches.bulk.body", { count: n, n: fmt(n) })}</p>
        {rest > 0 && (
          <p className="bl-small bl-flat" data-testid="match-bulk-capped">
            {t("matches.bulk.capped", { n: fmt(n), rest: fmt(rest) })}
          </p>
        )}
        {leftOut > 0 && (
          <p className="bl-small bl-flat" data-testid="match-bulk-dialog-left-out">
            {plan.differs > 0 && t("matches.bulk.leftOut", { n: fmt(plan.differs) })}
            {plan.differs > 0 && plan.unsupported > 0 && " "}
            {plan.unsupported > 0 && t("matches.bulk.unsupported", { n: fmt(plan.unsupported) })}
          </p>
        )}
        {plan.copyleft > 0 && (kind === "coincidence" || kind === "ours") && (
          <p className="bl-mr-banner bl-small bl-flat" data-testid="match-bulk-copyleft">
            {t("matches.bulk.copyleft", { count: plan.copyleft, n: fmt(plan.copyleft) })}
          </p>
        )}
        {plan.reason !== "none" && (
          <FormControl required={plan.reason === "required"}>
            <FormControl.Label>
              {t(`matches.dialog.${reasonKey}`)}
              {plan.reason !== "required" && ` (${t("matches.dialog.optional")})`}
            </FormControl.Label>
            <Textarea ref={area} block rows={3} maxLength={2000} value={reason} onChange={(e) => setReason(e.target.value)} />
            <FormControl.Caption>{t("matches.bulk.reasonHint")}</FormControl.Caption>
            {tried && needReason && (
              <FormControl.Validation variant="error">{t("matches.dialog.needReason")}</FormControl.Validation>
            )}
          </FormControl>
        )}
        <p className="bl-muted bl-small bl-flat">{t("matches.dialog.reviewer", { name: reviewer })}</p>
        <div role="alert">{error && <p className="bl-danger bl-small bl-flat">{error}</p>}</div>
      </form>
    </Dialog>
  );
}

/** Asked once, before the first decision, and on "Change". */
export function ReviewerDialog({
  reviewer,
  onSave,
  onClose,
}: {
  reviewer: string;
  onSave: (name: string) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const input = useRef<HTMLInputElement>(null);
  const [name, setName] = useState(reviewer);
  const [tried, setTried] = useState(false);
  const save = () => {
    setTried(true);
    if (name.trim()) onSave(name.trim());
  };
  const title = t("matches.reviewer.title");
  return (
    <Dialog
      title={title}
      onClose={onClose}
      width="large"
      initialFocusRef={input}
      renderHeader={header(title, onClose)}
      footerButtons={[
        { content: t("matches.dialog.cancel"), onClick: onClose },
        { content: t("matches.dialog.save"), buttonType: "primary", onClick: save },
      ]}
    >
      <form onSubmit={(e: FormEvent) => { e.preventDefault(); save(); }}>
        <FormControl required>
          <FormControl.Label>{t("matches.reviewer.label")}</FormControl.Label>
          <TextInput ref={input} block autoComplete="name" maxLength={200} value={name} onChange={(e) => setName(e.target.value)} />
          <FormControl.Caption>{t("matches.reviewer.hint")}</FormControl.Caption>
          {tried && !name.trim() && (
            <FormControl.Validation variant="error">{t("matches.reviewer.need")}</FormControl.Validation>
          )}
        </FormControl>
      </form>
    </Dialog>
  );
}

export function ApplyDialog({
  offline = false,
  scanName = "",
  image,
  decided,
  waiting,
  file,
  error,
  busy,
  onMake,
  onClose,
}: {
  /** The offline page cannot write the SBOM: it says how to do it on the command line. */
  offline?: boolean;
  /** The scan's name, `<name>_bom.json` being its SBOM; the offline page names the files by it. */
  scanName?: string;
  /** The scanner image the page names in the command. */
  image?: string;
  decided: number;
  waiting: number;
  file: string;
  error: string | null;
  busy: boolean;
  onMake: () => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const fmt = useFormatNumber();
  const title = t("matches.apply.title");
  return (
    <Dialog
      title={title}
      onClose={onClose}
      width="large"
      renderHeader={header(title, onClose)}
      footerButtons={
        offline
          ? [{ content: t("matches.dialog.close"), buttonType: "primary", onClick: onClose, autoFocus: true }]
          : [
              { content: t("matches.dialog.cancel"), onClick: onClose },
              { content: t("matches.apply.make"), buttonType: "primary", disabled: busy || decided === 0, onClick: onMake, autoFocus: true },
            ]
      }
    >
      <div className="bl-stack-8">
        {offline ? (
          <div className="bl-stack-8" data-testid="match-apply-offline">
            <p className="bl-small bl-flat">{t("matches.apply.offlineBody")}</p>
            {SHELLS.map(({ id, label }) => (
              <div key={id}>
                <p className="bl-small bl-flat">{label}</p>
                <pre className="bl-mono bl-small bl-mr-cmd">
                  {applyCommand(id, scanName || t("matches.apply.offlineName"), image)}
                </pre>
              </div>
            ))}
          </div>
        ) : (
          <p className="bl-small bl-flat">{t("matches.apply.body")}</p>
        )}
        <dl className="bl-mr-dl">
          <dt>{t("matches.apply.decided")}</dt>
          <dd>{fmt(decided)}</dd>
          <dt>{t("matches.apply.waiting")}</dt>
          <dd>{fmt(waiting)}</dd>
          {!offline && (
            <>
              <dt>{t("matches.apply.file")}</dt>
              <dd className="bl-mono">{file}</dd>
            </>
          )}
        </dl>
        {decided === 0 && !offline && <p className="bl-muted bl-small bl-flat">{t("matches.apply.nothing")}</p>}
        <div role="alert">{error && <p className="bl-danger bl-small bl-flat">{error}</p>}</div>
      </div>
    </Dialog>
  );
}

const KEYS: Array<[string[], string]> = [
  [["j", "k"], "move"],
  [["n", "p"], "region"],
  [["[", "]"], "file"],
  [["a"], "add"],
  [["o"], "ours"],
  [["x"], "coincidence"],
  [["l"], "later"],
  [["d"], "declared"],
  [["v"], "version"],
  [["1-9"], "pick"],
  [["Enter"], "confirm"],
  [["u"], "undo"],
  [["/"], "search"],
  [["Ctrl+Enter"], "save"],
  [["Esc"], "close"],
  [["?"], "help"],
];

export function HelpDialog({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation();
  const title = t("matches.keys.title");
  return (
    <Dialog title={title} onClose={onClose} width="large" renderHeader={header(title, onClose)}>
      <p className="bl-small bl-muted">{t("matches.keys.bulkNote")}</p>
      <dl className="bl-mr-keys" data-testid="match-shortcuts">
        {KEYS.map(([keys, id]) => (
          <div key={id}>
            <dt>
              {keys.map((k) => (
                <kbd key={k} className="bl-kbd">
                  {k}
                </kbd>
              ))}
            </dt>
            <dd>{t(`matches.keys.${id}`)}</dd>
          </div>
        ))}
      </dl>
    </Dialog>
  );
}
