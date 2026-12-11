// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0

import {
  ChevronDownIcon,
  ChevronRightIcon,
  FileDirectoryIcon,
  FileIcon,
  SidebarCollapseIcon,
  SidebarExpandIcon,
} from "@primer/octicons-react";
import { Button, IconButton } from "@primer/react";
import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import type { MatchItem } from "@/lib/api";
import { pathTree, readTreeOpen, saveTreeOpen, type TreeNode } from "@/lib/matches";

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
  // The compared file is never left inside a closed folder.
  const holds = rest.current.startsWith(`${node.path}/`);
  useEffect(() => {
    if (holds) setExpanded(true);
  }, [holds, rest.current]);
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

/** Keeps the compared file in view without scrolling anything but its box. */
function useShowCurrent(path: string, open: boolean) {
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const el = box.current;
    const row = el?.querySelector<HTMLElement>('[aria-current="true"]');
    if (!el || !row) return;
    const top = row.getBoundingClientRect().top - el.getBoundingClientRect().top + el.scrollTop;
    if (top < el.scrollTop || top + row.offsetHeight > el.scrollTop + el.clientHeight) {
      el.scrollTop = Math.max(0, top - el.clientHeight / 3);
    }
  }, [path, open]);
  return box;
}

/**
 * The source trees beside the code: ours with the item's matched files, and the
 * original release's when the scan has it. Whether it is open is the reader's
 * choice, kept in the browser.
 */
export function TreePanel({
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
  const [open, setOpen] = useState(readTreeOpen);
  const toggle = () => {
    saveTreeOpen(!open);
    setOpen(!open);
  };
  const file = item.files[selected] ?? item.files[0];
  const originPaths = file ? originTrees[file.origin_tree] : undefined;

  const ours = useMemo(() => {
    const matched = item.files.map((f) => f.path);
    return { nodes: pathTree([...new Set([...tree, ...matched])]), open: folders(matched) };
  }, [item, tree]);
  // The candidates of a contest share one path; the compared one gives its share.
  const hits = new Map(item.files.map((f) => [f.path, f.matched] as const));
  if (file) hits.set(file.path, file.matched);
  const theirs = useMemo(() => {
    const inTree = item.files.filter((f) => f.origin_tree === file?.origin_tree && f.origin_file);
    return {
      hits: new Map(inTree.map((f) => [f.origin_file, f.matched] as const)),
      nodes: pathTree(originPaths ?? []),
      open: folders(inTree.map((f) => f.origin_file)),
    };
  }, [item, file?.origin_tree, originPaths]);

  const oursBox = useShowCurrent(file?.path ?? "", open);
  const theirsBox = useShowCurrent(file?.origin_file ?? "", open);

  if (!open) {
    return (
      <div className="bl-mr-side-closed">
        <Button size="small" leadingVisual={SidebarExpandIcon} aria-expanded={false} onClick={toggle}>
          {t("matches.tree.show")}
        </Button>
      </div>
    );
  }
  return (
    <aside className="bl-mr-side" aria-label={t("matches.tree.title")} data-testid="match-tree">
      <div className="bl-mr-row">
        <h3 className="bl-mr-h3">{t("matches.tree.ours")}</h3>
        <IconButton
          className="bl-mr-end"
          size="small"
          variant="invisible"
          icon={SidebarCollapseIcon}
          aria-label={t("matches.tree.hide")}
          aria-expanded
          onClick={toggle}
        />
      </div>
      <div className="bl-mr-treebox" ref={oursBox} tabIndex={0} role="group" aria-label={t("matches.tree.ours")}>
        <Tree
          nodes={ours.nodes}
          open={ours.open}
          hits={hits}
          current={file?.path ?? ""}
          onPick={(path) =>
            onOpen(file?.path === path ? selected : Math.max(0, item.files.findIndex((f) => f.path === path)))
          }
        />
      </div>
      <h3 className="bl-mr-h3">
        {file?.origin_tree ? t("matches.tree.originNamed", { name: file.origin_tree }) : t("matches.tree.origin")}
      </h3>
      {originPaths ? (
        <div className="bl-mr-treebox" ref={theirsBox} tabIndex={0} role="group" aria-label={t("matches.tree.origin")}>
          <Tree
            key={file?.origin_tree}
            {...theirs}
            current={file?.origin_file ?? ""}
            onPick={(path) => {
              const at = item.files.findIndex((f) => f.origin_tree === file?.origin_tree && f.origin_file === path);
              if (at >= 0) onOpen(file?.origin_file === path ? selected : at);
            }}
          />
        </div>
      ) : (
        <p className="bl-muted bl-small bl-flat">
          {t("matches.tree.none")} {file?.origin_file && <span className="bl-mono">{file.origin_file}</span>}
        </p>
      )}
    </aside>
  );
}
