import { defineCollection } from 'astro:content';
import { glob } from 'astro/loaders';
import { z } from 'astro/zod';

const posts = defineCollection({
  loader: glob({ pattern: '**/*.md', base: './src/content/posts' }),
  schema: z.object({
    title: z.string(),
    date: z.coerce.date(),
    author: z.string().default('Justin'),
    draft: z.boolean().default(false),
    tags: z.array(z.string()).default([]),
    description: z.string().optional(),
    url: z.string().optional(),
    math: z.boolean().default(false),
    showtoc: z.boolean().optional(),
    tocopen: z.boolean().optional(),
    ShowToc: z.boolean().optional(),
    TocOpen: z.boolean().optional(),
  }),
});

export const collections = { posts };
