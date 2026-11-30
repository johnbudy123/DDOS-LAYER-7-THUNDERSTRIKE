cat > README.txt << 'EOF'
=============================================================
 THUNDERSTRIKE v3.1 - Async Layer-7 Stress Testing Tool
=============================================================

Async HTTP flooder with validated rotating proxies.
Single file. Single command. Authorized targets only.

-------------------------------------------------------------
 FEATURES
-------------------------------------------------------------
- Auto-scrapes free HTTP proxies from 8 sources
- PRE-VALIDATES every proxy against the target before use
  (only proxies that actually reach the site enter the pool)
- 2-strike quarantine, round-robin rotation, self-refilling pool
- Split worker classes: direct (keep-alive) + proxied (fast-fail)
- Fresh IP / User-Agent / Referer / browser fingerprint per request
- sec-ch-ua + Sec-Fetch-* headers for WAF blending
- GET / HEAD / POST / PUT with randomized paths and payloads
- Cache-busting query strings, XFF spoofing, cookie/header injection
- Live stats: rps, success rate, proxy health
- Auto-installs aiohttp on first run

-------------------------------------------------------------
 REQUIREMENTS
-------------------------------------------------------------
- Python 3.9+
- Linux/macOS (Windows works, tuning differs)
- Nothing to pip install manually

-------------------------------------------------------------
 USAGE
-------------------------------------------------------------
python3 thunderstrike.py <URL> [options]

Examples:

  # default mix: 70% direct, 30% proxied, 5 min
  python3 thunderstrike.py https://your-site.com -t 800 -d 300

  # direct only (fastest, single source IP)
  python3 thunderstrike.py https://your-site.com --no-proxy -t 800 -d 300

  # POST flood against a login endpoint
  python3 thunderstrike.py https://your-site.com/wp-login.php -m post -t 1200 -d 600

  # behind Cloudflare: replay your cf_clearance + matching UA
  python3 thunderstrike.py https://your-site.com \
      --cookie "cf_clearance=XXX" \
      -H "User-Agent: Mozilla/5.0 ..." -t 800 -d 900

  # infinite run, Ctrl-C to stop
  python3 thunderstrike.py https://your-site.com -t 800 -d 0

-------------------------------------------------------------
 OPTIONS
-------------------------------------------------------------
  -t, --workers INT        total concurrent workers (default 500)
  -d, --duration INT       seconds to run, 0 = infinite (default 60)
  -m, --method             GET | HEAD | POST | PUT (default GET)
  --path PATH              base path (default /)
  --data STRING            static request body for POST/PUT
  --cookie STRING          extra Cookie header
  -H "K: V"                extra static header (repeatable)
  --no-proxy               direct-only mode
  --direct-ratio FLOAT     fraction of workers going direct (default 0.7)
  --direct-timeout FLOAT   direct request timeout (default 10s)
  --proxy-timeout FLOAT    proxied request timeout (default 5s)
  --validate-timeout FLOAT proxy validation timeout (default 4s)
  --validate-max INT       candidates tested per harvest (default 6000)
  --max-proxies INT        max live proxies in pool (default 400)
  --refresh INT            seconds between pool refreshes (default 60)
  --delay FLOAT            sleep between a worker's requests (default 0)
  --debug                  sampled verbose logging

-------------------------------------------------------------
 HOW IT WORKS
-------------------------------------------------------------
1. Harvests ~thousands of free proxies from public lists.
2. Tests each one against your target; any HTTP response = alive.
   Dead candidates never reach a worker.
3. Splits workers: direct ones hold keep-alive connections,
   proxied ones fail fast (5s) and get dropped after 2 strikes.
4. Every request gets a new UA, header set, referer and path.
5. Pool re-validates and refills every 60s while the run continues.

-------------------------------------------------------------
 TUNING
-------------------------------------------------------------
- Low rps? Raise --workers, drop --direct-ratio, check uplink.
- Many 403s? Target blocks datacenter IPs. Lower --direct-ratio
  or supply a valid --cookie / clearance header.
- Local box hitting a ceiling? Check:
    sysctl net.ipv4.ip_local_port_range   (widen to 1024 65535)
    sysctl net.netfilter.nf_conntrack_max
- Want human-looking traffic? --delay 0.05 and raise --proxy-timeout.

-------------------------------------------------------------
 EXPECTED NUMBERS
-------------------------------------------------------------
- Proxy validation yield on free lists: roughly 5-15% alive.
- Direct mode from a decent VPS: thousands of rps.
- Proxied mode is the slow lane: it spreads source IPs, it does
  not add raw throughput. Default 70/30 split reflects that.

-------------------------------------------------------------
 DISCLAIMER
-------------------------------------------------------------
Authorized use only. Hammering someone else's site without
permission is, technically, an attack.
EOF
