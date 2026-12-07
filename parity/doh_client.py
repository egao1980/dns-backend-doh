"""dnspython's DNS over HTTPS client (httpx) against our test server.

argv: port ca-file name type version(1/2) methods(post,get).
Prints "rcode answer-rdata..." per method.
"""
import sys

import dns.message
import dns.query

sys.stdout.reconfigure(newline="\n")
port, ca, name, rtype, version, methods = sys.argv[1:7]
q = dns.message.make_query(name, rtype, use_edns=0, pad=128)
http_version = dns.query.HTTPVersion.H2 if version == "2" else dns.query.HTTPVersion.H1
for method in methods.split(","):
    r = dns.query.https(q, f"https://dns.test:{port}/dns-query", bootstrap_address="127.0.0.1",
                        verify=ca, post=(method == "post"), http_version=http_version, timeout=5)
    print(dns.rcode.to_text(r.rcode()), *[rd.to_text() for rrset in r.answer for rd in rrset])
