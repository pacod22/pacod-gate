# 0014: Redirections and own records

27 December 2026. Accepted.

## Decision

1. A redirection applies to A, AAAA, CNAME, SVCB, HTTPS and ANY queries. Other types, such as MX, belong to the original name: a CNAME for `duckduckgo.com` would otherwise stop its mail.
2. A redirection to an address answers all other types of point 1 with "no data". So no HTTPS record leads a browser back to the original server.
3. The target of a redirection or of an own CNAME record is checked by own rules and lists, but not by the default of a strict group, and it is not redirected again. Otherwise SafeSearch would not work in a strict group, and a target below the redirected name would be a circle.
4. SafeSearch covers only names that the providers document, read on 27 December 2026: Google (all 187 country domains), YouTube, Bing, DuckDuckGo. An own redirection for the same name wins.
5. An own record outside every local zone answers its name for all types; names below it stay public.
6. An answer may need at most four questions to other servers and 16 names in its chain.
7. Conditional forwarding is a local zone with `forward`; there is no second mechanism.

## Comparison with dnsmasq 2.91

12 names with 10 types each: 102 answers are the same, with every supported record type among them. The other 18 have one cause. For a reverse name that dnsmasq creates from an address record, it answers types other than PTR with "name does not exist". The name exists, so pacod-gate answers "no data" (RFC 2308, RFC 8020).

## Not yet done

Special names (step 1 of the order) belong to release 0.2, phase 5. Records with `*` are refused; a redirection with subdomains does the same.
