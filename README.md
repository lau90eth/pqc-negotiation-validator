# PQC Negotiation Validator

Detects silent post-quantum cryptography (PQC) downgrade in TLS 1.3 connections.

## Why

TLS 1.3 servers may advertise hybrid PQC groups (e.g. `X25519MLKEM768`) but silently fall back to classical `X25519` due to implementation bugs — most notably **CVE-2026-2673** in OpenSSL 3.5.x/3.6.x.

This tool verifies that the negotiated key exchange is *actually* PQC, not just advertised.

## Usage

    python3 audit.py [host1] [host2] ...

Default target is `cloudflare.com` if no arguments are provided.

## Example

    $ python3 audit.py cloudflare.com
    {
      "host": "cloudflare.com",
      "port": 443,
      "requested_group": "X25519MLKEM768",
      "pqc_negotiated": true,
      "fallback_classic": null,
      "vulnerable_to_downgrade": false,
      "timestamp": "2026-05-15T07:45:59.276907Z"
    }

## Requirements

- **OpenSSL 3.6.2+** with PQC support (or OQS-Provider)
- Python 3.8+

## Install

    git clone https://github.com/lau90eth/pqc-negotiation-validator.git
    cd pqc-negotiation-validator
    python3 audit.py your-target.com

## Author

[@lau90eth](https://github.com/lau90eth)
