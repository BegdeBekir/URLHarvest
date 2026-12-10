"""URLHarvest — every URL the internet remembers for a domain (Wayback Machine, Common Crawl, AlienVault OTX, urlscan),
sorted into what matters for testing: secrets and tokens in URLs, sensitive files (backups, dumps, configs, logs),
API endpoints and old API versions, admin and debug paths, and parameters by vulnerability class (redirect / SSRF,
file inclusion, IDOR, injection). With --probe, which of them still answer today. Writes URL and parameter lists for
ContentHunter and APIAuthz."""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlsplit, unquote

from . import __version__
from . import _core as core
from . import _recon as recon
from . import _web as web

SENSITIVE_EXT = {".sql": "database dump", ".sql.gz": "database dump", ".dump": "database dump", ".bak": "backup", ".old": "backup",
                 ".backup": "backup", ".zip": "archive", ".tar": "archive", ".tar.gz": "archive", ".tgz": "archive", ".rar": "archive",
                 ".7z": "archive", ".gz": "archive", ".env": "environment file", ".config": "config", ".conf": "config", ".ini": "config",
                 ".cfg": "config", ".yml": "config", ".yaml": "config", ".log": "log", ".pem": "key / certificate", ".key": "private key",
                 ".pfx": "certificate with key", ".p12": "certificate with key", ".kdbx": "password database", ".xls": "spreadsheet",
                 ".xlsx": "spreadsheet", ".csv": "data export", ".mdb": "database", ".sqlite": "database", ".db": "database",
                 ".swp": "editor swap file", ".git": "git", ".svn": "svn", ".DS_Store": "macOS folder index", ".tfstate": "Terraform state"}
NOISE_EXT = re.compile(r"\.(?:png|jpe?g|gif|svg|ico|webp|bmp|woff2?|ttf|eot|otf|css|mp4|mp3|avi|mov|webm|pdf)(?:$|\?)", re.I)
PARAM_CLASSES = [  # (class, regex on the parameter name, why)
    ("redirect / SSRF", r"^(?:url|uri|redirect|redirect_?ur[il]|return|return_?ur[il]|returnto|next|goto|dest|destination|continue|"
                        r"callback|cb|forward|out|link|target|to|redir|location|image_?url|feed|host|domain|site|proxy|fetch|load)$",
     "open redirect and server-side request forgery"),
    ("file inclusion / path", r"^(?:file|filename|path|filepath|dir|folder|page|template|include|inc|doc|document|download|view|"
                              r"layout|style|lang|locale|conf|config|log)$", "path traversal and file inclusion"),
    ("object id (IDOR)", r"^(?:id|uid|user_?id|account_?id|order_?id|invoice_?id|doc_?id|customer_?id|profile_?id|item_?id|no|number|pid|cid)$",
     "insecure direct object references"),
    ("injection", r"^(?:q|query|search|s|keyword|term|filter|sort|order|orderby|where|cmd|exec|command|ping|ip|sql|select|column|"
                  r"field|name|email|username|category|type)$", "SQL / command / template injection and XSS"),
    ("debug / feature", r"^(?:debug|test|admin|is_?admin|role|dev|mode|env|show_?errors|verbose|trace|preview|internal)$",
     "hidden debug switches and privilege flags"),
]
SECRET_PARAMS = re.compile(r"^(?:access_?token|token|auth|auth_?token|api_?key|apikey|key|secret|client_?secret|password|passwd|pwd|pass|"
                           r"session|sessionid|sid|jsessionid|phpsessid|sig|signature|code|x-amz-signature|x-amz-credential|hash|otp)$", re.I)
API_RX = re.compile(r"/(?:api|rest|graphql|gql|v\d+|soap|wsdl|swagger|openapi|odata|services?)(?:/|$|\.)", re.I)
ADMIN_RX = re.compile(r"/(?:admin|administrator|wp-admin|manage|management|console|dashboard|cpanel|phpmyadmin|adminer|actuator|"
                      r"debug|_profiler|server-status|jenkins|grafana|kibana|elmah\.axd|trace\.axd|phpinfo)(?:/|$|\.|\?)", re.I)
COLUMNS = [("category", "CATEGORY"), ("url", "URL"), ("detail", "DETAIL"), ("seen", "SEEN"), ("live", "LIVE")]


def ext_of(path: str) -> str:
    p = path.lower()
    for e in sorted(SENSITIVE_EXT, key=len, reverse=True):
        if p.endswith(e.lower()):
            return e
    return ""


def param_secrets(query: str) -> list:
    return [v for k, v in parse_qsl(query, keep_blank_values=True) if SECRET_PARAMS.match(k) and len(v) >= 8 and not web.PLACEHOLDER.match(v)]


def shown_url(url: str) -> str:
    """The URL with secret parameter values and detectable tokens masked."""
    try:
        return web.mask_text(url, param_secrets(urlsplit(url).query))
    except ValueError:
        return web.mask_text(url)


def classify(entries: list, domain: str) -> tuple:
    """(rows, params {name: {class, count, examples}}, api_versions {prefix: set}) from raw source entries."""
    rows, params, versions, seen = [], {}, {}, set()
    for e in entries:
        url = str(e.get("url", "")).strip()
        if not url.lower().startswith(("http://", "https://")):
            continue
        try:
            u = urlsplit(url)
        except ValueError:
            continue
        host = (u.hostname or "").lower()
        if host != domain and not host.endswith("." + domain):
            continue
        key = (host, u.path, tuple(sorted(k for k, _ in parse_qsl(u.query, keep_blank_values=True))))
        if key in seen:
            continue
        seen.add(key)
        path = unquote(u.path)
        qs = parse_qsl(u.query, keep_blank_values=True)
        pvals = param_secrets(u.query)
        shown = web.mask_text(url, pvals)
        base = {"url": shown, "host": host, "seen": e.get("seen", ""), "status": e.get("status", ""), "source": e.get("source", ""),
                "live": "", "_raw": url}
        flagged = False
        for k, v in qs:
            if v in pvals:
                rows.append(dict(base, category="secret in URL", detail="%s=%s" % (k, web.mask(v)), sev="high"))
                flagged = True
            for name, rx, why in PARAM_CLASSES:
                if re.match(rx, k, re.I):
                    p = params.setdefault(k.lower(), {"class": name, "count": 0, "examples": []})
                    p["count"] += 1
                    if len(p["examples"]) < 3:
                        p["examples"].append(shown[:200])
        if not flagged:
            for sid, sev, what, masked, ctx in web.find_secrets(url):
                if sid not in web._WEAK:
                    rows.append(dict(base, category="secret in URL", detail="%s: %s" % (what, masked), sev=sev))
                    flagged = True
                    break
        if flagged:
            continue
        if NOISE_EXT.search(path):
            continue
        e2 = ext_of(path)
        if e2:
            rows.append(dict(base, category="sensitive file", detail=SENSITIVE_EXT[e2], sev="medium"))
        elif ADMIN_RX.search(path):
            rows.append(dict(base, category="admin / debug", detail=ADMIN_RX.search(path).group(0).strip("/?."), sev="low"))
        elif API_RX.search(path):
            m = re.search(r"/(v\d+)(?:/|$)", path, re.I)
            if m:
                prefix = path[:m.end(1)]
                versions.setdefault(re.sub(r"v\d+$", "", prefix, flags=re.I), set()).add(m.group(1).lower())
            rows.append(dict(base, category="api", detail=path[:80], sev="info"))
        elif qs:
            rows.append(dict(base, category="parameters", detail=", ".join(sorted({k for k, _ in qs}))[:80], sev="info"))
    return rows, params, versions


def harvest(domain: str, args) -> tuple:
    entries, errors = [], {}
    srcs = [s for s in (args.sources or ",".join(recon.URL_SOURCES)).split(",") if s in recon.URL_SOURCES]
    for s in srcs:
        try:
            fn = recon.URL_SOURCES[s]
            got = fn(domain, args.source_timeout, args.limit, not args.no_subs) if s in ("wayback", "commoncrawl") else fn(domain, args.source_timeout)
            for g in got:
                g["source"] = s
            entries += got
            core.info("%s: %d URL(s) from %s" % (domain, len(got), s), args.quiet)
        except (OSError, ValueError, KeyError, IndexError, TypeError) as e:
            errors[s] = str(e)[:100] or type(e).__name__
            core.debug("%s: %s" % (s, errors[s]))
    return entries, errors


def probe(rows: list, args) -> None:
    import concurrent.futures as cf
    todo = [r for r in rows if r["category"] in ("sensitive file", "admin / debug", "secret in URL", "api")][:args.max_probe]

    def one(r):
        res = web.try_fetch(r.get("_raw", r["url"]), method="GET", timeout=args.timeout, limit=4096)
        r["live"] = str(res.status) if res is not None else "-"
    with cf.ThreadPoolExecutor(max_workers=args.concurrency) as ex:
        list(ex.map(one, todo))


def findings(domain: str, rows: list, params: dict, versions: dict, errors: dict, total: int, probed: bool) -> list:
    out = []
    sec = [r for r in rows if r["category"] == "secret in URL"]
    if sec:
        live = [r for r in sec if r["live"].startswith("2")]
        out.append(core.Finding(
            domain, None, "urls-secret", "%d URL(s) of %s carry tokens, keys or passwords" % (len(sec), domain), "high",
            "Archives kept URLs with credentials in the query string (%s). Tokens in URLs end up in logs, proxies and Referer "
            "headers; check whether they are still valid.%s" % (", ".join(sorted({r["detail"].split("=")[0].split(":")[0] for r in sec}))[:200],
                                                                  " %d still answer 2xx." % len(live) if probed else ""),
            {"urls": [r["url"] for r in sec[:30]]},
            "Revoke the exposed tokens; send credentials in headers or POST bodies, never in URLs; ask the archives to remove them."))
    files = [r for r in rows if r["category"] == "sensitive file"]
    live_files = [r for r in files if r["live"] in ("200", "206")]
    if live_files:
        out.append(core.Finding(
            domain, None, "urls-sensitive-file-live", "%d archived sensitive file(s) are still downloadable" % len(live_files), "high",
            "Files the archives saw years ago still answer 200: %s." % ", ".join(r["url"] for r in live_files[:8]),
            {"urls": [r["url"] for r in live_files]}, "Remove the files from the web root and rotate any secret they contain."))
    if files:
        out.append(core.Finding(
            domain, None, "urls-sensitive-file", "%d backup / dump / config / log URL(s) in the archives" % len(files), "medium" if not probed else "low",
            "The archives list %d URL(s) of files that should never be public (%s). Even if gone now, archived copies may be retrievable." %
            (len(files), ", ".join(sorted({r["detail"] for r in files}))), {"urls": [r["url"] for r in files[:100]]},
            "Check every listed file, remove it from the web root and request removal from the Wayback Machine."))
    olds = {p: sorted(v) for p, v in versions.items() if len(v) > 1}
    if olds:
        out.append(core.Finding(
            domain, None, "urls-api-versions", "Several API versions in the archives (%s)" % "; ".join("%s{%s}" % (p, ",".join(v)) for p, v in olds.items())[:150],
            "low", "Older API versions are often left running without the fixes of the current one; test them with APIAuthz.",
            {"versions": olds}, "Retire old API versions or keep them at the same security level."))
    if params:
        by = {}
        for k, p in params.items():
            by.setdefault(p["class"], []).append(k)
        out.append(core.Finding(
            domain, None, "urls-parameters", "%d interesting parameter name(s) across %d URL(s)" % (len(params), total), "info",
            "; ".join("%s: %s" % (c, ", ".join(sorted(v)[:12])) for c, v in by.items()), {"parameters": params},
            "Test each class with the matching technique (open redirect / SSRF, traversal, IDOR, injection)."))
    if errors:
        out.append(core.Finding(domain, None, "urls-source-errors", "%d URL source(s) failed" % len(errors), "info",
                                "; ".join("%s: %s" % kv for kv in errors.items()), {"errors": errors}, ""))
    return out


async def run(args) -> int:
    web.setup(args)
    domains = web.load_domains(args)
    if not domains and not args.urls:
        raise core.TargetError("no domains given")
    report = core.Report("urlharvest", __version__, targets=len(domains))
    all_urls, all_params = [], {}
    import asyncio
    for d in domains:
        entries, errors = await asyncio.to_thread(harvest, d, args)
        if args.urls:
            entries += [{"url": l.strip(), "source": "file"} for l in core.read_lines(args.urls) if l.strip()]
        rows, params, versions = classify(entries, d)
        if args.probe:
            await asyncio.to_thread(probe, rows, args)
        for r in rows:
            r.pop("sev", None)
            r.pop("_raw", None)
        report.results += rows
        report.findings += findings(d, rows, params, versions, errors, len(entries), args.probe)
        all_urls += sorted({shown_url(str(e["url"])) for e in entries if not NOISE_EXT.search(str(e.get("url", "")))})
        all_params.update(params)
    if args.urls_out:
        with open(args.urls_out, "w", encoding="utf-8") as fh:
            fh.write("\n".join(dict.fromkeys(all_urls)) + "\n")
        core.info("wrote %s (%d URLs)" % (args.urls_out, len(all_urls)), args.quiet)
    if args.params_out:
        with open(args.params_out, "w", encoding="utf-8") as fh:
            fh.write("\n".join(sorted(all_params)) + "\n")
        core.info("wrote " + args.params_out, args.quiet)
    core.write_report(report, args, COLUMNS)
    return 0


def parser():
    p = core.base_parser("urlharvest", "Historical URLs from the Wayback Machine, Common Crawl, OTX and urlscan, classified: secrets in URLs, "
                         "sensitive files, API endpoints and versions, admin / debug paths, parameters by vulnerability class.", __version__,
                         epilog="examples:\n  urlharvest example.com -o urls.json --urls-out urls.txt\n"
                                "  urlharvest example.com --probe --params-out params.txt\n"
                                "  contenthunter https://www.example.com --urls urls.txt")
    web.add_web_args(p)
    g = p.add_argument_group("harvest")
    g.add_argument("--sources", help="comma-separated (default all: %s)" % ",".join(recon.URL_SOURCES))
    g.add_argument("--no-subs", action="store_true", help="only the domain itself, not its subdomains")
    g.add_argument("--limit", type=int, default=100000, help="URLs per archive source (default 100000)")
    g.add_argument("--source-timeout", type=float, default=90.0, help="per source (default 90 s)")
    g.add_argument("--urls", metavar="FILE", help="add URLs from a file (e.g. a crawler's output)")
    g.add_argument("--probe", action="store_true", help="request the interesting URLs to see which still answer")
    g.add_argument("--max-probe", type=int, default=500, help="URLs requested with --probe (default 500)")
    g.add_argument("--urls-out", metavar="FILE", help="write every (non-static) URL, one per line")
    g.add_argument("--params-out", metavar="FILE", help="write the interesting parameter names, one per line")
    p.set_defaults(timeout=8.0, concurrency=16)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
