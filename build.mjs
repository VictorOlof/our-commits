// Fetches recent commits, encrypts them and writes the site to dist/.
// Logs are public, so nothing here may print repo names, commit data or secrets.
import { copyFile, mkdir, writeFile } from "node:fs/promises";

const { COMMITS_TOKEN, SITE_KEY, REPOS, REFRESH_TOKEN, GITHUB_REPOSITORY } = process.env;

await mkdir("dist", { recursive: true });
await copyFile("index.html", "dist/index.html");

if (!COMMITS_TOKEN || !SITE_KEY || !REPOS) {
  console.log("::warning::A secret is missing, so the site is published without commits. Needed: COMMITS_TOKEN, SITE_KEY, REPOS.");
  process.exit(0);
}

const repos = REPOS.split(/[\s,]+/).filter(Boolean);
const keyBytes = Buffer.from(SITE_KEY.trim(), "base64url");
if (keyBytes.length !== 32) fail("SITE_KEY is not a valid key.");

function fail(message) {
  console.log(`::error::${message}`);
  process.exit(1);
}

async function fetchCommits(repo) {
  const res = await fetch(`https://api.github.com/repos/${repo}/commits?per_page=100`, {
    headers: { Accept: "application/vnd.github+json", Authorization: `Bearer ${COMMITS_TOKEN.trim()}` },
    signal: AbortSignal.timeout(30_000),
  });
  if (res.status === 409) return []; // repo has no commits yet
  if (!res.ok) throw new Error(String(res.status));
  return (await res.json()).map(c => ({
    repo,
    url: c.html_url,
    message: c.commit.message.split("\n")[0] || "(no message)",
    person: c.author?.login || c.commit.author.name,
    avatar: c.author?.avatar_url,
    date: c.commit.committer.date,
  }));
}

const results = await Promise.allSettled(repos.map(fetchCommits));
const failed = repos.filter((_, i) => results[i].status === "rejected");
if (failed.length === repos.length) {
  const status = results.find(r => r.status === "rejected")?.reason.message;
  fail(status === "401"
    ? "GitHub rejected COMMITS_TOKEN. It may be expired. The site keeps its last commits until the token is replaced."
    : "No repo could be read. The site keeps its last commits.");
}
if (failed.length) console.log(`::warning::${failed.length} of ${repos.length} repos could not be read.`);

const data = {
  updated: new Date().toISOString(),
  repos,
  failed,
  // Lets the unlocked page start this workflow. The token must only have access to this repo's Actions.
  refresh: REFRESH_TOKEN ? { repo: GITHUB_REPOSITORY, token: REFRESH_TOKEN.trim() } : null,
  commits: results.flatMap(r => r.value ?? []).sort((a, b) => b.date.localeCompare(a.date)),
};

// File layout: 12-byte random IV, then the AES-256-GCM ciphertext.
const key = await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["encrypt"]);
const iv = crypto.getRandomValues(new Uint8Array(12));
const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, Buffer.from(JSON.stringify(data)));
await writeFile("dist/commits.bin", Buffer.concat([iv, Buffer.from(encrypted)]));
console.log(`Published ${repos.length - failed.length} repos.`);
