// @ts-check
import { defineConfig } from 'astro/config';
import sitemap from '@astrojs/sitemap';
import { unified } from '@astrojs/markdown-remark';
import remarkMath from 'remark-math';
import rehypeKatex from 'rehype-katex';

import pagefind from 'astro-pagefind';

// Lazy-load markdown images so long writeups don't block first paint.
function rehypeLazyImages() {
  /** @param {any} node */
  const walk = (node) => {
    if (node.type === 'element' && node.tagName === 'img' && !node.properties?.loading) {
      node.properties = { ...node.properties, loading: 'lazy', decoding: 'async' };
    }
    node.children?.forEach(walk);
  };
  /** @param {any} tree */
  return (tree) => walk(tree);
}

// https://astro.build/config
export default defineConfig({
  site: 'https://melotic.xyz',
  integrations: [sitemap(), pagefind()],
  markdown: {
    // Astro 7 defaults to Sätteri; unified keeps the remark/rehype plugins (KaTeX).
    processor: unified({
      remarkPlugins: [remarkMath],
      rehypePlugins: [rehypeKatex, rehypeLazyImages],
    }),
    shikiConfig: { theme: 'github-dark-high-contrast', wrap: true },
  },
});
