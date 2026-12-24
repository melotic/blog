import rss from '@astrojs/rss';
import { getPublishedPosts, postPath } from '../lib/posts';

export async function GET(context) {
  const posts = await getPublishedPosts();
  return rss({
    title: "melotic's blog",
    description: 'i like breaking software',
    site: context.site,
    items: posts.map((post) => ({
      title: post.data.title,
      pubDate: post.data.date,
      link: `/${postPath(post)}/`,
    })),
  });
}
