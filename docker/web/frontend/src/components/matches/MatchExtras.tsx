// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import {
  ChevronDownIcon,
  ChevronRightIcon,
  FileDirectoryIcon,
  FileIcon,
  HistoryIcon,
} from "@primer/octicons-react";
import { Button, Label } from "@primer/react";
import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";

import type { MatchDecision, MatchItem } from "@/lib/api";
import { formatDateTime, useFormatNumber } from "@/lib/format";
import { choiceOf, namesItem, pathTree, type TreeNode } from "@/lib/matches";

import { ClassLabel, useDecisionText } from "./labels";

/** The candidates of a file several sources claim. Choosing one only previews
 *  its original; it decides nothing. */
export function CandidateTable({
  item,
  selected,
  onSelect,
}: {
  item: MatchItem;
  selected: number;
  onSelect: (index: number) => void;
}) {
  const { t } = useTranslation();
  const fmt = useFormatNumber();
  return (
    <div className="bl-mr-scroll">
      <table className="bl-mr-table" aria-label={t("matches.candidates.title")}>
        <thead>
          <tr>
            <th scope="col">
              <span className="bl-visually-hidden">{t("matches.candidates.pick")}</span>
            </th>
            <th scope="col">{t("matches.detail.source")}</th>
            <th scope="col">{t("matches.files.version")}</th>
            <th scope="col">{t("matches.candidates.license")}</th>
            <th scope="col">{t("matches.candidates.class")}</th>
            <th scope="col">{t("matches.files.match")}</th>
            <th scope="col">{t("matches.candidates.lines")}</th>
            <th scope="col">{t("matches.candidates.key")}</th>
          </tr>
        </thead>
        <tbody>
          {item.files.map((c, i) => (
            <tr key={choiceOf(c) || i} className={i === selected ? "bl-mr-sel" : undefined} onClick={() => onSelect(i)}>
              <td>
                <input
                  type="radio"
                  name="match-candidate"
                  checked={i === selected}
                  onChange={() => onSelect(i)}
                  aria-label={`${c.component} ${c.version}`}
                />
              </td>
              <td>
                <strong>{c.component}</strong>
                <div className="bl-muted bl-small bl-mono">{c.purl}</div>
                <div className="bl-muted bl-small bl-mono">{c.origin_file}</div>
              </td>
              <td>{c.candidates.join(", ") || c.version}</td>
              <td>{c.licenses.join(", ") || t("matches.unknown")}</td>
              <td>
                <ClassLabel value={c.class} />
              </td>
              <td>{fmt(Math.round(c.matched))}%</td>
              <td className="bl-mono bl-small">
                {c.lines}
                {c.oss_lines ? ` / ${c.oss_lines}` : ""}
              </td>
              <td>{i < 9 && <kbd className="bl-kbd">{i + 1}</kbd>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const STEP = 500;

export function FilesTab({
  item,
  selected,
  onOpen,
}: {
  item: MatchItem;
  selected: number;
  onOpen: (index: number) => void;
}) {
  const { t } = useTranslation();
  const fmt = useFormatNumber();
  const [limit, setLimit] = useState(STEP);
  const added = new Set(item.previous?.newFiles ?? []);
  return (
    <div className="bl-stack-8">
      {item.previous && item.previous.missingFiles > 0 && (
        <p className="bl-muted bl-small bl-flat">
          {t("matches.previous.missing", { count: item.previous.missingFiles, n: fmt(item.previous.missingFiles) })}
        </p>
      )}
      <div className="bl-mr-scroll">
        <table className="bl-mr-table" aria-label={t("matches.detail.files")}>
          <thead>
            <tr>
              <th scope="col">{t("matches.files.path")}</th>
              <th scope="col">{t("matches.files.match")}</th>
              <th scope="col">{t("matches.files.ourLines")}</th>
              <th scope="col">{t("matches.files.originFile")}</th>
              <th scope="col">{t("matches.files.originLines")}</th>
              <th scope="col">{t("matches.files.version")}</th>
              {item.previous && <th scope="col">{t("matches.files.state")}</th>}
            </tr>
          </thead>
          <tbody>
            {item.files.slice(0, limit).map((f, i) => (
              <tr key={`${f.path}:${f.rkey}:${i}`} className={i === selected ? "bl-mr-sel" : undefined}>
                <td className="bl-mono bl-small">
                  <button type="button" className="bl-mr-link" onClick={() => onOpen(i)}>
                    {f.path}
                  </button>
                </td>
                <td>{fmt(Math.round(f.matched))}%</td>
                <td className="bl-mono bl-small">{f.lines}</td>
                <td className="bl-mono bl-small">{f.origin_file}</td>
                <td className="bl-mono bl-small">{f.oss_lines}</td>
                <td>{f.version}</td>
                {item.previous && (
                  <td>{added.has(f.path) && <Label variant="attention">{t("matches.files.newly")}</Label>}</td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {item.files.length > limit && (
        <p className="bl-flat">
          <Button size="small" onClick={() => setLimit((n) => n + STEP)}>
            {t("matches.files.more", { n: fmt(item.files.length - limit) })}
          </Button>
        </p>
      )}
    </div>
  );
}

function Tree({
  nodes,
  hits,
  open,
  current,
  onPick,
}: {
  nodes: TreeNode[];
  /** path to the percent matched, for the files that matched. */
  hits: Map<string, number>;
  /** Folders open from the start: the ones holding a match. */
  open: Set<string>;
  current: string;
  onPick: (path: string) => void;
}) {
  return (
    <ul className="bl-mr-tree">
      {nodes.map((node) =>
        node.dir ? (
          <Folder key={`d:${node.path}`} node={node} hits={hits} open={open} current={current} onPick={onPick} />
        ) : (
          <li key={`f:${node.path}`}>
            {hits.has(node.path) ? (
              <button
                type="button"
                className="bl-mr-leaf bl-mr-hit"
                aria-current={node.path === current ? "true" : undefined}
                onClick={() => onPick(node.path)}
              >
                <FileIcon size={16} />
                <span>{node.name}</span>
                <span className="bl-mr-pct">{Math.round(hits.get(node.path)!)}%</span>
              </button>
            ) : (
              <span className="bl-mr-leaf bl-muted">
                <FileIcon size={16} />
                <span>{node.name}</span>
              </span>
            )}
          </li>
        ),
      )}
    </ul>
  );
}

function Folder({ node, ...rest }: { node: TreeNode } & Omit<Parameters<typeof Tree>[0], "nodes">) {
  const [expanded, setExpanded] = useState(rest.open.has(node.path));
  const Chevron = expanded ? ChevronDownIcon : ChevronRightIcon;
  return (
    <li>
      <button type="button" className="bl-mr-leaf" aria-expanded={expanded} onClick={() => setExpanded((v) => !v)}>
        <Chevron size={16} />
        <FileDirectoryIcon size={16} />
        <span>{node.name}/</span>
      </button>
      {/* Folders draw their content only when opened: a tree can be thousands of files. */}
      {expanded && <Tree nodes={node.children} {...rest} />}
    </li>
  );
}

function folders(paths: Iterable<string>): Set<string> {
  const out = new Set<string>();
  for (const path of paths) {
    const parts = path.split("/");
    for (let i = 1; i < parts.length; i++) out.add(parts.slice(0, i).join("/"));
  }
  return out;
}

export function TreeTab({
  item,
  tree,
  originTrees,
  selected,
  onOpen,
}: {
  item: MatchItem;
  tree: string[];
  originTrees: Record<string, string[]>;
  selected: number;
  onOpen: (index: number) => void;
}) {
  const { t } = useTranslation();
  const file = item.files[selected] ?? item.files[0];
  const originPaths = file ? originTrees[file.origin_tree] : undefined;

  const ours = useMemo(() => {
    const matched = item.files.map((f) => f.path);
    const hits = new Map(item.files.map((f) => [f.path, f.matched] as const));
    return { hits, nodes: pathTree([...new Set([...tree, ...matched])]), open: folders(matched) };
  }, [item, tree]);
  const theirs = useMemo(() => {
    const inTree = item.files.filter((f) => f.origin_tree === file?.origin_tree && f.origin_file);
    return {
      hits: new Map(inTree.map((f) => [f.origin_file, f.matched] as const)),
      nodes: pathTree(originPaths ?? []),
      open: folders(inTree.map((f) => f.origin_file)),
    };
  }, [item, file?.origin_tree, originPaths]);

  return (
    <div className="bl-mr-trees">
      <section className="bl-mr-treebox">
        <h3 className="bl-mr-h3">{t("matches.tree.ours")}</h3>
        <Tree
          {...ours}
          current={file?.path ?? ""}
          onPick={(path) => onOpen(Math.max(0, item.files.findIndex((f) => f.path === path)))}
        />
      </section>
      <section className="bl-mr-treebox">
        <h3 className="bl-mr-h3">
          {file?.origin_tree ? t("matches.tree.originNamed", { name: file.origin_tree }) : t("matches.tree.origin")}
        </h3>
        {originPaths ? (
          <Tree
            {...theirs}
            current={file?.origin_file ?? ""}
            onPick={(path) => {
              const at = item.files.findIndex((f) => f.origin_tree === file?.origin_tree && f.origin_file === path);
              if (at >= 0) onOpen(at);
            }}
          />
        ) : (
          <p className="bl-muted bl-small">
            {t("matches.tree.none")} {file?.origin_file && <span className="bl-mono">{file.origin_file}</span>}
          </p>
        )}
      </section>
    </div>
  );
}

export function HistoryTab({ item, decisions }: { item: MatchItem; decisions: MatchDecision[] }) {
  const { t, i18n } = useTranslation();
  const decisionText = useDecisionText();
  const entries = decisions.filter((d) => namesItem(d, item)).reverse();
  if (!entries.length) return <p className="bl-muted bl-small">{t("matches.history.empty")}</p>;
  return (
    <ol className="bl-mr-history">
      {entries.map((d, i) => (
        <li key={i}>
          <HistoryIcon size={16} />
          <div>
            <strong>{decisionText(d)}</strong>{" "}
            <span className="bl-muted bl-small">
              {[d.reviewer, d.at ? formatDateTime(Date.parse(d.at) / 1000, i18n.language) : ""].filter(Boolean).join(", ")}
            </span>
            {d.reason && <div className="bl-small">{d.reason}</div>}
          </div>
        </li>
      ))}
    </ol>
  );
}
