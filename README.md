# Triage

**DevSecOps news, prioritised.** Live at [dsotriage.com](https://dsotriage.com).

Security news for people who ship and run software. It's a static site, rebuilt every hour from public feeds and hosted for free on GitHub Pages.

- **Latest**: stories from 40+ security news sites, research blogs, vendors, cloud providers and the UK NCSC, tagged by topic (supply chain, containers, CI/CD, secrets, AppSec, AI security…).
- **Top stories and ranking**: coverage of the same story from different outlets is grouped together (by shared CVE or similar headlines). Stories are ranked by whether they involve an actively exploited CVE, how many sources cover them, and how fresh they are. You can switch between *Newest* and *Top ranked*.
- **Weekly digest** (`/digest/`): one static page per ISO week with top stories, newly exploited CVEs, critical and high package advisories and tool releases. Each week also has a Markdown version for pasting into Slack or Teams, and there's a weekly RSS feed. Past weeks are archived in `data/digests.json` and carried forward on every build.
- **Exploited now**: the newest entries in CISA's Known Exploited Vulnerabilities (KEV) catalog. Stories that mention a KEV CVE get an `EXPLOITED` badge.
- **Advisories**: reviewed open-source package advisories from the GitHub Advisory Database.
- **Tool releases**: stable releases of Kubernetes, Terraform, Trivy, OpenSSL, Semgrep, Falco, Gitleaks, Vault, Cosign, Grype, OPA, Kyverno, Argo CD and Istio.
- **My stack**: readers pick the tech they run, and matching stories are highlighted and can be filtered. The choice is saved only in their browser.
- **RSS out**: one feed for everything, plus one per topic.

No server, no database, no accounts, no cookies, no analytics, no third-party requests. A strict Content-Security-Policy is set, and all feed text is rendered as plain text.

## How it works

```
GitHub Actions (hourly cron)
  └─ scripts/build.mjs
       ├─ fetch RSS/Atom feeds in config/sources.json
       ├─ fetch CISA KEV JSON + GitHub Advisory API
       ├─ parse, tag (config/taxonomy.json), de-duplicate
       ├─ merge with the previously published data/news.json (30-day history)
       ├─ cluster same-story coverage, score and pick top stories (scripts/lib/rank.mjs)
       ├─ update weekly digests, carrying forward data/digests.json (scripts/lib/digest.mjs)
       └─ write dist/  (site + data/*.json + digest pages + RSS feeds)
  └─ deploy dist/ to GitHub Pages
```

The build has **zero npm dependencies**. It uses only Node's standard library, so there's nothing to install and no dependency supply chain to worry about.

## Setup (free)

1. Create a **public** GitHub repo and push this code to `main`.
   GitHub Pages and Actions minutes are free for public repos.
2. In the repo, go to **Settings → Pages → Build and deployment → Source** and choose **GitHub Actions**.
3. Go to **Actions → Build and deploy → Run workflow** to do the first build.
   After that it runs every hour, and on every push to `main`.
4. Edit `config/site.json` to set your site title and tagline.
   (`siteUrl` is filled in automatically during the GitHub build.)

Your site will be at `https://<user>.github.io/<repo>/`.

> **Heads-up:** GitHub pauses scheduled workflows in public repos after 60 days with no commits. If the "updated" time on the site goes stale, push any commit or re-enable the workflow in the Actions tab.

## Custom domain (dsotriage.com)

1. Buy the domain from any registrar.
2. Verify it in GitHub first: **Profile settings → Pages → Add a domain**. This stops anyone else from claiming it for their own Pages site.
3. In this repo, go to **Settings → Pages → Custom domain**, enter `dsotriage.com` and save.
4. At your DNS provider, create these records:
   - `A` records for `@` → `185.199.108.153`, `185.199.109.153`, `185.199.110.153`, `185.199.111.153`
   - `AAAA` records for `@` → `2606:50c0:8000::153`, `2606:50c0:8001::153`, `2606:50c0:8002::153`, `2606:50c0:8003::153`
   - a `CNAME` record for `www` → `fmounty.github.io`
5. Once the certificate is issued, tick **Enforce HTTPS** in Settings → Pages.

The build picks up the new address automatically, because the workflow reads it from `actions/configure-pages`. RSS links, canonical URLs and digest links all switch over on the next run. No CNAME file is needed, because the site is deployed with GitHub Actions.

## Local development

Needs Node 20 or newer.

```bash
npm test               # parser/tagger/config tests (built-in node:test)
npm run dev            # build from sample fixtures (no network) and serve at http://localhost:8080
npm run build          # real build that fetches the live feeds
npm run serve          # serve whatever is in dist/
```

The `fixtures/` folder holds obviously fake `[SAMPLE]` data for offline work and CI.

## Adding or removing sources

Edit `config/sources.json`:

```json
{ "id": "my-blog", "name": "My Blog", "url": "https://example.com/feed.xml", "category": "research", "site": "https://example.com" }
```

The categories are `news`, `research`, `vendor`, `cloud`, `advisories` and `releases`. A GitHub repo's releases are available at `https://github.com/<owner>/<repo>/releases.atom`.

One failing feed never breaks the build. It's logged and shown as failing on the site's **Sources** page, so check that page after adding a source.

## Tuning tags

`config/taxonomy.json` maps topic and stack tags to keywords. Matching is case-insensitive on whole words against the headline and excerpt. If tags are too noisy, remove keywords; if stories are missed, add them.

## Content policy

The site shows only the headline, source, date and a short excerpt (max 260 characters), and always links to the original article. Respect each publisher's terms. If a publisher asks to be removed, delete them from `config/sources.json`.

## License

The code is MIT licensed. Headlines and excerpts belong to their publishers.
