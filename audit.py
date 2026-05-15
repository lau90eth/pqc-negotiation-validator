#!/usr/bin/env python3
"""
PQC Negotiation Validator — by lau90eth
Rileva se un endpoint TLS 1.3 negozia effettivamente un gruppo PQC ibrido
o cade silenziosamente su X25519 (downgrade bug tipo CVE-2026-2673).
"""
import subprocess, sys, json

OPENSSL_PQC = "/usr/local/bin/openssl-pqc"

def check(host, port=443, group="X25519MLKEM768"):
    cmd = [
        OPENSSL_PQC, "s_client", "-connect", f"{host}:{port}",
        "-tls1_3", "-groups", group, "-servername", host
    ]
    try:
        out = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=10)
        txt = out.stdout + out.stderr
        negotiated = group if group in txt else None
        fallback = "X25519" if ("X25519" in txt and not negotiated) else None
        return {
            "host": host,
            "port": port,
            "requested_group": group,
            "pqc_negotiated": negotiated is not None,
            "fallback_classic": fallback,
            "vulnerable_to_downgrade": fallback is not None,
            "timestamp": __import__('datetime').datetime.utcnow().isoformat() + "Z"
        }
    except Exception as e:
        return {"host": host, "error": str(e)}

if __name__ == "__main__":
    targets = sys.argv[1:] if len(sys.argv) > 1 else ["cloudflare.com"]
    for t in targets:
        print(json.dumps(check(t), indent=2))
