# Reprobe knowledge provenance

This file separates anonymized practice-derived rules, derived synthetic boundaries, local experiments, and public engineering references. It contains no customer name, address, credential, packet capture, private fingerprint, or proprietary proof-of-concept material.

## P1. Unauthorized is not a weak credential

**Label:** derived practice, anonymized.

An earlier scanner path treated a successful request made while iterating a password dictionary as proof that the current dictionary entry was valid. On devices that accepted the request without authentication, this attached an unrelated username and password to an unauthorized-access finding. Reprobe therefore tests anonymous access first and, when it succeeds with a valid RTSP/SDP response, stops without attributing the result to a credential.

**Boundary:** this provenance supports the causal distinction, not a claim about a named customer, product, frequency, or loss amount.

## P2. Credential causality needs a negative control

**Label:** derived practice, anonymized.

A successful historical credential attempt is insufficient when the service can accept arbitrary authenticated requests or carry state across attempts. Reprobe changes only the password for the negative control, keeps the historical username, and requires comparable Digest realms. Historical success plus negative-control rejection is the executable proof used by RTSP-AUTH-002.

**Unusable observations:** latency, TTL, port popularity, banner wording and model guesses do not establish that a password caused authentication success.

## P3. Timeout is not remediation

**Label:** derived practice, anonymized.

Field devices that accepted a TCP connection but never completed a protocol exchange previously caused workers to hang and made network failure look like an application result. Reprobe treats timeout, connection failure, malformed RTSP, unsupported authentication and non-comparable challenges as inconclusive. A fixed result requires a healthy, consistent Digest challenge and rejection of both the historical password and its negative control.

**Boundary:** the three-second attempt deadline and twenty-second total budget are engineering safety parameters validated elsewhere; they are not vulnerability thresholds.

## P4. Negative-control-only acceptance is a synthetic boundary

**Label:** derived synthetic.

RTSP-AUTH-006 covers the deliberately constructed combination where anonymous and historical attempts are rejected but the random negative control is accepted. It follows from the causal rule that credential-independent acceptance cannot confirm the historical weak password. The exact combination is not represented as an observed legacy incident. It exists to keep future rule changes fail closed around state pollution, authentication bypass, or unusual service behavior.

## Public engineering references

- [Nmap](https://github.com/nmap/nmap) preserves indeterminate network states instead of reducing every failure to open or closed.
- [Naabu](https://github.com/projectdiscovery/naabu) exposes explicit verification and runtime budgets for network probing.
- [Nuclei](https://github.com/projectdiscovery/nuclei) demonstrates data-driven matchers and reproducible security checks.

These projects are engineering references only. Their public knowledge is not claimed as Reprobe's private practice-derived knowledge.
