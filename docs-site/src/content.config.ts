// Copyright 2026 SK Telecom Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
// foo.ko.md beside foo.md becomes the Korean page ko/foo, the layout the sources use.
// src/content/i18n holds UI strings Starlight does not translate itself (the search
// dialog's result lines in Korean).
import { defineCollection } from 'astro:content';
import { docsLoader, i18nLoader } from '@astrojs/starlight/loaders';
import { docsSchema, i18nSchema } from '@astrojs/starlight/schema';

const generateId = ({ entry }: { entry: string }) => {
  const id = entry.replace(/\.mdx?$/, '');
  if (!id.endsWith('.ko')) return id;
  const page = id.slice(0, -3);
  // The Korean home is the locale root: ko, not ko/index.
  return page === 'index' ? 'ko' : `ko/${page}`;
};

export const collections = {
  docs: defineCollection({ loader: docsLoader({ generateId }), schema: docsSchema() }),
  i18n: defineCollection({ loader: i18nLoader(), schema: i18nSchema() }),
};
