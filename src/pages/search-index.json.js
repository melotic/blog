import { getPublishedPosts, postPath, plainText, excerpt, isoDate } from '../lib/posts';

export async function GET() {
  const posts = await getPublishedPosts();
  const index = posts.map((post) => ({
    title: post.data.title,
    url: `/${postPath(post)}/`,
    date: isoDate(post.data.date),
    tags: post.data.tags,
    excerpt: excerpt(post, 180),
    content: plainText(post.body ?? ''),
  }));
  return new Response(JSON.stringify(index), {
    headers: { 'content-type': 'application/json; charset=utf-8' },
  });
}
