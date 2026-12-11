# Authentication bypass: trust placed in the wrong layer

Authentication bypasses rarely come from broken crypto anymore. They come from a system validating the right thing in the wrong place, or validating it once where it needed validating everywhere. The modern bypass catalog is a catalog of trust errors: a token verified for identity but not for the endpoint's authorization requirement, a SAML assertion accepted from the wrong issuer, a middleware exclusion rule that matches too broadly, a legacy route nobody mapped to the new enforcement layer. My thesis: every bypass I have found was an exception someone added for a legitimate reason, and the security model was never re-reviewed afterward -- exceptions are where trust goes to die quietly.

I organize the hunt with what I call the enforcement census. Enumerate every point where the application says "who are you" -- middleware groups, gateway filters, per-handler guards, nginx location blocks, library decorators -- and every point where it says "you may not" -- authorization checks, role gates, object ownership tests. The census is small (a mature SPA estate usually has fewer than a dozen enforcement constructs) and it is the highest-value artifact of the first day, because every bypass lives at a seam between a census entry and a route that missed it.

## Mapping enforcement points before testing anything

The method that finds bypasses is enumerating enforcement, not enumerating exploits. Get the complete route inventory -- the SPA's JS bundle ships the full route map, and a discoverable OpenAPI spec ships the rest -- then determine for each route where authentication is enforced: framework middleware, gateway filter, per-handler check, or an nginx location block. The bypass is almost always at the boundary of the enforcement. The route added after the middleware group was defined. The static-asset exclusion (`/public/*`) that matches `/public/../api/admin` on a server that does not normalize paths. The gateway that authenticates but forwards to a backend that trusts an `X-Authenticated-User`-style header any unauthenticated request can set through a different route. Header-trust gaps are my highest-yield check on microservice estates: send `X-Original-URL: /admin` and `X-Rewrite-URL: /admin` on an allowed path, because reverse proxies pass these through and backends honor them. Every one of these is the same bug -- the identity check and the resource are not in the same place -- and you find them by reading architecture rather than by fuzzing.

## The operator decision path

The first fork is the moment the route inventory is complete. The tempting option is to start fuzzing the interesting-looking routes -- `/admin`, `/api/internal`, anything with a suggestive name. Wrong turn, and the reason is coverage arithmetic: a 400-route estate has maybe 30 unguarded ones and they are almost never the ones with suggestive names (those get reviewed); they are the reporting exports, the mobile-team's convenience routes. The right move is diffing routes against the census first -- every route with no census entry is a candidate, and the fuzzing happens on the candidate list, not the whole map.

The second fork comes when an unauthenticated request returns 200 on a protected route. Wrong turn, and it is the classic self-inflicted false positive: the 200 may be your own session riding along (proxy cache, cookie left in the jar), a CORS-preflight response, or an SPA shell that renders and lets the client-side guard redirect later. The right move is the clean-profile replay: fresh browser profile, no cookies, request replayed with caching disabled, and the response body read -- not just the status. Thirty seconds of discipline, and it is the difference between the finding that survives and the one the triager kills.

The third fork is the SSO assertion test that seems to fail. Your SAML Raider wrapping variant is rejected -- signature validation works. The tempting option is to close the SSO surface. Wrong turn, because the assertion family is six variants and the SP that rejects wrapping may accept stripping, or validate the signature but never the audience.

## SAML and SSO trust failures

SAML bypass families in field frequency: signature wrapping, where the assertion is relocated and a second attacker-controlled assertion is added while the signature stays valid. Signature stripping, where the SP accepts an unsigned assertion and should not. Comment injection in NameID, where an identity like `admin@corp.com<!--evil@attacker.com-->` reads differently to the signature verifier and the consumer -- the GHSA-class samlify/Uber bugs live here. Key confusion, where the SP trusts a key it should not (an attacker-signed assertion from a federated IdP accepted wholesale). And audience-restriction failures, where a legitimately signed assertion for the wrong service provider is accepted anyway -- the `Audience` element of the `Conditions` block exists precisely because of this bug, and skipping it is a one-line omission with domain-compromise consequences. The common thread: XML signatures protect elements, not documents, and the SP's job is to bind the signed identity to the request -- every bypass is a failure of that binding. OAuth and OIDC have their own trust errors: `redirect_uri` validation that matches by prefix, `state` accepted but not bound to the session, ID tokens whose `iss` or `aud` claims are never checked, and `response_mode` handling that leaks codes to referrers.

```
# SAML Raider workflow, reduced to its decision points
# 1. capture the SP-consumed assertion in Burp; open SAML Raider tab
# 2. clone the assertion; relocate the signed element; add a second
#    attacker-controlled Assertion; resend and compare SP behavior
# 3. stripping test: delete <ds:Signature> entirely; if the SP accepts,
#    signature validation is absent, not bypassed
# header-trust differential on the parser layer, one request
curl -s https://target/public/../api/admin -H "X-Original-URL: /admin"
```

## Logic gaps and the parser layer

Below the SSO layer sit the plain logic gaps, and they still pay: response manipulation that flips a boolean the client trusts (`"authenticated": false` to `true` on an on-device check), parameter values that change the verification path (`otp` checked only when `remember=true` is absent), step-up checks enforced on the UI flow but not on the API the UI calls, registration flows that let you specify the `role` field, and password-reset flows where the verification code is returned in the response body of the request that issues it. Then the parser layer: a front end and back end that disagree on path normalization, percent-decoding, or header parsing produce authorization differentials -- `/admin` blocked, `/./admin`, `//admin`, `/%2f/admin`, or a trailing-semicolon variant (`/public;/admin` on Tomcat-fronted estates, the CVE-2018-1304-class Tomcat path-pattern differential) passing through. These are not exotic; they are the standard consequence of layered proxies built by different teams at different times. Test every protected path through its encoding variants once; the cost is minutes, and the hit rate justifies it on every estate with more than one proxy layer.

## The OAuth and OIDC companion failures

SSO bypasses do not stop at SAML, and the OIDC variants are where modern estates bleed. The recurring set: `redirect_uri` validated by prefix (`https://target.com` matching `https://target.com.attacker.tld`) or by exact-path-with-query-tolerance, which lets an open redirect or a referrer leak drain the authorization code; `state` accepted but never bound to the browser session, which restores the CSRF that state exists to kill; ID tokens whose `aud` claim is checked against the wrong client or not at all; and `prompt=none` flows on injected subdomains that silently re-issue sessions. The test method mirrors the SAML one -- mutate one trust input at a time (issuer, audience, redirect, state binding) and observe which mutations the server forgives. Every one of these is a binding failure between a token and the request that presented it -- the same failure as SAML wrapping, one layer down. The model, not the protocol, is broken.

```
# CSRF-state binding check on the OAuth authorize endpoint
# 1. start flow with your attacker session; note state=s1
# 2. deliver the callback with state=s1 to a DIFFERENT session (victim B)
#    or with state stripped entirely
curl -s "https://target/oauth/callback?code=<code>&state=" -D - -o /dev/null \
     -H "Cookie: session=<victim-B>" | grep -iE "^HTTP|location"
# 200/302 into B's authenticated app = state not bound = CSRF restored
```

## Opsec and cost accounting

Authentication testing has a specific detection signature that operators underestimate: it is not the requests, it is the authentication events themselves. The quiet probes are the route-census work and the path-variant pass -- unauthenticated requests, uniform, low volume, indistinguishable from a scanner's crawl. The costs escalate in a fixed order. Failed logins against real accounts are the first loud step: lockout policies make credential-adjacent testing an availability risk, so my rule is test accounts only, with lockout thresholds confirmed in writing before the first login attempt. Assertion replay is the second: a reused SAML assertion or a replayed OAuth code writes an authentication event the IdP logs permanently, and two replays of the same assertion inside a minute is a pattern the identity team's own tooling flags. The loudest step in the whole class is a successful bypass against an admin function -- not because of the request, but because of what the session then does: an admin session with no corresponding login event is exactly the anomaly any mature SIEM correlates. My accounting: demonstrate the bypass with a read-only admin page render, capture the evidence, log out immediately, and disclose the session window to the client with timestamps so their SOC can reconcile the anomaly instead of investigating it. On one engagement that disclosure note turned a would-be incident into a thank-you from the identity team.

## Failure modes and how they lie to you

The first failure is the bypass that is a cache. Worth repeating because it ends careers in bug-bounty triage: your "unauthenticated 200" is a cached response from your earlier authenticated session, or the SPA's client shell that renders and then bounces. How you notice: the response body contains your account's data, or the network tab shows a follow-up redirect. Wrong recovery is resubmitting the same evidence louder. Right recovery is the clean-profile replay with cache disabled, every time, before anything is written down.

The second failure is the SAML test that passes for the wrong reason. Your stripped assertion is accepted -- you report signature validation absent -- and the client's identity team replies that the SP validates signatures at a different layer (the gateway), which only signs off when the assertion arrives through the standard route your proxy manipulation accidentally preserved. How you notice: the acceptance only reproduces through one specific network path. Wrong recovery is arguing layers. Right recovery is mapping the trust path end to end -- which component validated what, proven by sending the same assertion through each alternative path separately -- because the finding may be narrower than you wrote (one ingress accepts unsigned assertions) or wider (all of them do), and the report must say which.

The third failure is the parser differential that only works in your Burp. The `//admin` variant returns 200 through Burp's proxy and 403 from a plain curl. How you notice: replaying without the proxy changes the verdict. Wrong recovery is reporting the Burp result. Right recovery is identifying what your proxy added -- usually a header or an HTTP/1.1 vs HTTP/2 difference -- and testing the differential both with and without it, because the real-world attacker's request is the plain one, and the finding must survive the plain one to exist.

## Verification discipline

Bypass findings attract triage skepticism because "it looks like I got in" is not evidence. Verify with the two-account method: account A (attacker) and account B (victim), and demonstrate A reaching B's data or an admin function with A's credentials and no token from B. Capture the full request and the full response, and replay it in Repeater so the triager can rerun it. Distinguish clearly between authentication bypass (no valid identity at all) and authorization failure (valid identity, wrong object), because the reports get rejected when the labels are wrong. And before reporting, confirm the bypass is not your own session leakage: the classic false positive is a cached response from your earlier authenticated request. Proxy history with caching disabled answers that in a minute.

## What defenders get wrong, and what remains observable

Defenders harden the crypto and forget the topology. The real fixes are structural: centralize authentication enforcement where every route passes through it by default (deny-by-default routing, not allow-list exceptions); never let the backend trust identity headers unless the network guarantees their provenance (mTLS between gateway and backend, or strip-and-set at the last hop); treat path normalization as a security function and normalize before authorizing; and test the SSO integration with adversarial assertions, not just happy-path federation. What remains observable when the bypass succeeds is the anomaly of access itself:

| Signal | Telemetry | Meaning | Noise |
|---|---|---|---|
| 200 on protected path, no session in proxy | access log, absence of auth header | enforcement boundary gap | low |
| Identity headers present from external IP | gateway log, `X-Authenticated-User` set | header-trust abuse | none |
| SAML assertion fetched but signature path odd | IdP/SP logs, `SignatureValidation` events | wrapping/stripping tests | low |
| Path-variant 200s (//admin, /public;/admin) | WAF log, 200-vs-403 differential | parser differential probing | medium |
| Admin route hit from unauthenticated ASN | SIEM correlation on route class | live bypass | low |

On a banking-sector engagement the client's answer to my bypass report was "we'll fix the route" -- but there were eleven sibling routes behind the same enforcement gap, a middleware exclusion list written in 2019 when the mobile team needed a shortcut. The route was never the finding; the exception list was.

**An authentication bypass is never a broken lock -- it is a door the builders forgot was a door, and your job is to walk the building reading the floor plan, not shaking handles.**

## The dialectic: the strongest defense, stated honestly

The strongest authentication defense I have encountered in production: SSO with full SAML response validation -- signature over the whole assertion with reference URI checking, strict audience and recipient validation, NotOnOrAfter windows measured in minutes, and assertion replay caching keyed on assertion ID. On top of that: step-up authentication for sensitive actions bound to the same session, server-side session invalidation on logout and password change, and OIDC flows with exact redirect_uri string matching and state/PKCE enforced. Stated that way, token forgery dies at the signature, replay dies at the cache, and hijack dies at invalidation.

The bypass evolution, honestly. Full SAML validation dies to the parser, not the crypto: XML signature wrapping exploits the gap between what the signature covers and what the application extracts -- the reference URI points at one assertion while the application reads another node entirely. Step-up dies to scope creep: the sensitive-action list is curated, and the action nobody classified -- email change, OAuth app grant, recovery-code regeneration -- carries the same account-control value without the challenge. Exact redirect_uri matching dies to the subdomain: the wildcard vanity host, the takeover-able CNAME, the open redirect one hop before the OAuth entry.

## End-to-end trace: one login, from assertion to hijack

Follow one artifact: a SAML assertion issued by an IdP and consumed by a service provider.

1. Assertion mint. The user authenticates at the IdP; the IdP signs an XML assertion carrying NameID, audience restriction to the SP's entity ID, a NotOnOrAfter five minutes out, and an InResponseTo bound to the SP's AuthnRequest ID.
2. Transport. The assertion is POSTed to the SP's AssertionConsumerService URL through the user's browser. Transition: claim enters the SP's validation path.
3. Signature check. The SP verifies the envelope signature against the IdP's certificate and checks the reference URI resolves to the assertion it reads.
4. Condition check. Audience, recipient, and timestamps are validated; the assertion ID is checked against the replay cache.
5. Session mint. The SP issues a session cookie bound to the NameID. Transition: identity becomes a bearer credential.
6. Abuse. An attacker holding the cookie -- from a log, a proxy, a Referer leak -- replays it without any assertion at all.

## Actor tiers: the same SSO, three opponents

Script kiddie: runs the public SAML tooling against the SP's ACS endpoint with hand-edited assertions, and fails loudly -- malformed XML, expired timestamps, signature failures in the SP's logs.

Organized intrusion set: obtains one legitimate assertion (phished, proxied, or replayed from a capture) and reuses it inside the validity window, from a browser fingerprint that matches the victim's.

Advanced actor: targets the trust configuration rather than the assertion -- a stolen IdP signing key, a secondary IdP registered by a compromised tenant admin, or a metadata endpoint that can be poisoned.

## Detection engineering artifact: Sigma for the replay window

The assertion replay cache is the defense; the telemetry is its shadow. A rule for the double-consumption tell:

```yaml
title: SAML Assertion ID Consumed Twice
status: experimental
logsource:
  product: sso
  service: assertion_audit   # IdP/SP assertion consumption log
detection:
  selection:
    event: assertion_consumed
  condition: selection | count() by assertion_id > 1
    window: 24h
falsepositives:
  - IdP retry after a network timeout on the POST back to the ACS
  - load-balancer retries that replay the same form post
level: critical
```



False-positive budget: legitimate retries are rare -- an IdP resubmits on timeout a handful of times per week per tenant, each explainable by a paired timeout record in the web tier. Everything else with a duplicate assertion ID is a replay or a caching bug, and both are incidents. The precondition is that assertion IDs are logged at consumption time; most IdPs log outcomes but not the ID itself, which turns this rule from a query into a configuration ask.

## What I would hunt next

Three surfaces this topic implies. Secondary IdPs: every tenant-admin-registered identity provider is a potential trust root, and I would hunt estates where the list of registered IdPs has never been reconciled against the business. Recovery flows: the password-reset and MFA-recovery paths that sit beside the SSO and validate nothing it validates -- I would map every authentication path into the session store and diff their rigor.

## Proof of concept

`v5-poc/authentication-bypass-methods-poc.py` is the enforcement-boundary probe as a runnable artifact: it embeds a gateway whose /admin guard matches the raw request path while the router normalizes first, then replays the classic differential set -- dot segments, parent traversal, percent-encoded slashes -- plus the `X-Original-URL` header-trust check, over a raw-socket client so nothing normalizes the probes in flight.

```
original = self.headers.get("X-Original-URL")
if original:
    backend_path = original          # header trust became an auth input
if backend_path.startswith("/admin"):
    if self.path.startswith("/admin"):   # guard on the RAW path only
        return self._send(403, {"error": "forbidden: guard"})
    return self._send(200, {"admin": True, "via": self.path})
```

Expected output on the lab fixture: the baseline 403, BYPASS lines for `/./admin`, `/public/../admin`, `/%2fadmin` and the header probe, an honest 403 for `//admin` (the embedded transport collapses it), ending "VERDICT: 4 of 6 probes bypass the enforcement boundary".

## The lab

`v5-lab/authentication-bypass-methods-lab.yml` runs the same gateway as a compose service on 127.0.0.1:5001 with curl one-liners for each differential -- or run the POC standalone, since the target is embedded. Reproduction is under five minutes.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
