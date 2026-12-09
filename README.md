# Authentication bypass: trust placed in the wrong layer

Authentication bypasses rarely come from broken crypto anymore. They come from a system validating the right thing in the wrong place, or validating it once where it needed validating everywhere. The modern bypass catalog is a catalog of trust errors: a token verified for identity but not for the endpoint's authorization requirement, a SAML assertion accepted from the wrong issuer, a middleware exclusion rule that matches too broadly, a legacy route nobody mapped to the new enforcement layer. Finding them is not payload work -- it is architectural work, and the method matters more than any technique list. My thesis after years of running these assessments: every bypass I have found was an exception someone added for a legitimate reason, and the security model was never re-reviewed afterward -- exceptions are where trust goes to die quietly.

## Mapping enforcement points before testing anything

The method that finds bypasses is enumerating enforcement, not enumerating exploits. Get the complete route inventory -- the SPA's JS bundle ships the full route map, and a discoverable OpenAPI spec ships the rest -- then determine for each route where authentication is enforced: framework middleware, gateway filter, per-handler check, or an nginx location block. The bypass is almost always at the boundary of the enforcement. The route added after the middleware group was defined. The static-asset exclusion (`/public/*`) that matches `/public/../api/admin` on a server that does not normalize paths. The gateway that authenticates but forwards to a backend that trusts a header (`X-Authenticated-User`, `X-Forwarded-User`) an unauthenticated request can set if it reaches the backend through a different route. Header-trust gaps are my highest-yield check on microservice estates: send `X-Original-URL: /admin` and `X-Rewrite-URL: /admin` on an allowed path, because reverse proxies pass these through and backends honor them. Every one of these is the same bug -- the identity check and the resource are not in the same place -- and once you see it that way, you find them by reading architecture rather than by fuzzing.

## SAML and SSO trust failures

SAML bypass families in field frequency: signature wrapping, where the assertion is relocated and a second attacker-controlled assertion is added while the signature stays valid -- parser differentials over which assertion the signature covers decide this, and SAML Raider makes the six or seven relocation variants cheap to test in Burp. Signature stripping, where the SP accepts an unsigned assertion and should not. Comment injection in NameID, where an identity like `admin@corp.com<!--evil@attacker.com-->` reads differently to the signature verifier and the consumer -- the GHSA-class samlify/Uber bugs live here. Key confusion, where the SP trusts a key it should not (an attacker-signed assertion from a federated IdP accepted wholesale). And audience-restriction failures, where a legitimately signed assertion for the wrong service provider is accepted anyway -- the `Audience` element of the `Conditions` block exists precisely because of this bug, and skipping its validation is a one-line omission with domain-compromise consequences. The common thread: XML signatures protect elements, not documents, and the SP's job is to bind the signed identity to the request -- every bypass is a failure of that binding. OAuth and OIDC have their own trust errors: `redirect_uri` validation that matches by prefix, `state` accepted but not bound to the session, ID tokens whose `iss` or `aud` claims are never checked, and `response_mode` handling that leaks codes to referrers.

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

Below the SSO layer sit the plain logic gaps, and they still pay: response manipulation that flips a boolean the client trusts (`"authenticated": false` to `true` on an on-device check), parameter values that change the verification path (`otp` checked only when `remember=true` is absent), step-up checks enforced on the UI flow but not on the API the UI calls, registration flows that let you specify the `role` field, and password-reset flows where the verification code is returned in the response body of the request that issues it. Then the parser layer: a front end and back end that disagree on path normalization, percent-decoding, or header parsing produce authorization differentials -- `/admin` blocked, `/./admin`, `//admin`, `/%2f/admin`, or a trailing-semicolon variant (`/public;/admin` on Tomcat-fronted estates, the CVE-2018-1304-class Tomcat path-pattern differential) passing through. These are not exotic; they are the standard consequence of layered proxies built by different teams at different times. Test every protected path through its encoding variants once. The cost is minutes; the hit rate justifies it on every estate with more than one proxy layer.

## The OAuth and OIDC companion failures

SSO bypasses do not stop at SAML, and the OIDC variants are where modern estates bleed. The recurring set: `redirect_uri` validated by prefix (`https://target.com` matching `https://target.com.attacker.tld`) or by exact-path-with-query-tolerance, which lets an open redirect or a referrer leak drain the authorization code; `state` accepted but never bound to the browser session, which restores the CSRF that state exists to kill; ID tokens whose `aud` claim is checked against the wrong client or not at all; and `prompt=none` flows on injected subdomains that silently re-issue sessions. The test method mirrors the SAML one -- mutate one trust input at a time (issuer, audience, redirect, state binding) and observe which mutations the server forgives -- and the two-account verification standard applies identically. Second-order meaning: every one of these is a binding failure between a token and the request that presented it, which is the same binding failure as SAML signature wrapping one layer down. The model, not the protocol, is broken.

```
# CSRF-state binding check on the OAuth authorize endpoint
# 1. start flow with your attacker session; note state=s1
# 2. deliver the callback with state=s1 to a DIFFERENT session (victim B)
#    or with state stripped entirely
curl -s "https://target/oauth/callback?code=<code>&state=" -D - -o /dev/null \
     -H "Cookie: session=<victim-B>" | grep -iE "^HTTP|location"
# 200/302 into B's authenticated app = state not bound = CSRF restored
```

## Verification discipline

Bypass findings attract triage skepticism because "it looks like I got in" is not evidence. Verify with the two-account method: account A (attacker) and account B (victim), and demonstrate A reaching B's data or an admin function with A's credentials and no token from B. Capture the full request -- every header -- and the full response, and replay it in Repeater so the triager can rerun it. Distinguish clearly between authentication bypass (no valid identity at all) and authorization failure (valid identity, wrong object), because the reports get rejected when the labels are wrong, and the remediation teams differ. And before reporting, confirm the bypass is not your own session leakage: the classic false positive is a cached response from your earlier authenticated request. Proxy history with caching disabled answers that in a minute, and skipping it costs you a finding.

## What defenders get wrong, and what remains observable

Defenders harden the crypto and forget the topology. The real fixes are structural: centralize authentication enforcement where every route passes through it by default (deny-by-default routing, not allow-list exceptions); never let the backend trust identity headers unless the network guarantees their provenance (mTLS between gateway and backend, or strip-and-set at the last hop); treat path normalization as a security function and normalize before authorizing; and test the SSO integration with adversarial assertions, not just happy-path federation. What remains observable when the bypass succeeds is the anomaly of access itself:

| Signal | Telemetry | Meaning | Noise |
|---|---|---|---|
| 200 on protected path, no session in proxy | access log, absence of auth header | enforcement boundary gap | low |
| Identity headers present from external IP | gateway log, `X-Authenticated-User` set | header-trust abuse | none |
| SAML assertion fetched but signature path odd | IdP/SP logs, `SignatureValidation` events | wrapping/stripping tests | low |
| Path-variant 200s (//admin, /public;/admin) | WAF log, 200-vs-403 differential | parser differential probing | medium |
| Admin route hit from unauthenticated ASN | SIEM correlation on route class | live bypass | low |

A field note that reframes the whole class for clients: on a banking-sector engagement the client's answer to my bypass report was "we'll fix the route" -- and the honest answer is that there were eleven sibling routes behind the same enforcement gap, because the gap was a middleware exclusion list written in 2019 when the mobile team needed a shortcut. The route was never the finding; the exception list was.

**An authentication bypass is never a broken lock -- it is a door the builders forgot was a door, and your job is to walk the building reading the floor plan, not shaking handles.**

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
