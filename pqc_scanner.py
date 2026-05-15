#!/usr/bin/env python3
"""
PQC Downgrade Scanner v2.2 — by lau90eth
Multi-target, multi-group TLS 1.3 PQC downgrade detection.
Baseline test to distinguish true TLS 1.3 from connection failures.
"""

import subprocess, sys, json, csv, datetime, argparse
from concurrent.futures import ThreadPoolExecutor, as_completed

OPENSSL = "/usr/local/bin/openssl-pqc"
GROUPS = [
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "X448MLKEM1024",
    "SecP384r1MLKEM1024"
]

def run_openssl(host, port, group=None):
    cmd = [OPENSSL, "s_client", "-connect", f"{host}:{port}", "-servername", host]
    if group:
        cmd += ["-tls1_3", "-groups", group]
    else:
        cmd += ["-tls1_3"]
    try:
        proc = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=15)
        out = proc.stdout + proc.stderr
        return {
            "has_group": group in out if group else False,
            "has_x25519": "X25519" in out,
            "has_tls13": "TLSv1.3" in out,
            "has_error": "error" in out.lower() or "failure" in out.lower(),
            "raw_tail": out[-500:]
        }
    except subprocess.TimeoutExpired:
        return {"error": "TIMEOUT"}
    except Exception as e:
        return {"error": str(e)}

def scan_one(host, port):
    row = {
        "host": host,
        "port": port,
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        "baseline_tls13": False,
        "tests": []
    }
    
    # 1. Baseline: does server speak TLS 1.3 at all?
    base = run_openssl(host, port, group=None)
    if "error" in base:
        row["baseline_status"] = base["error"]
        return row
    row["baseline_tls13"] = base.get("has_tls13", False)
    row["baseline_status"] = "TLS13_OK" if row["baseline_tls13"] else "NO_TLS13"
    
    # 2. Test each PQC group
    for group in GROUPS:
        res = run_openssl(host, port, group=group)
        if "error" in res:
            status = res["error"]
        elif not row["baseline_tls13"]:
            status = "NO_TLS13"
        elif res.get("has_group"):
            status = "OK"
        elif res.get("has_x25519"):
            status = "DEGRADED"
        else:
            status = "NO_PQC_GROUP"
        row["tests"].append({
            "group": group,
            "status": status,
            "negotiated": "PQC" if status=="OK" else ("X25519" if status=="DEGRADED" else "-")
        })
    return row

def main():
    parser = argparse.ArgumentParser(description="PQC Downgrade Scanner v2.2")
    parser.add_argument("--targets", "-t", default="targets.txt")
    parser.add_argument("--workers", "-w", type=int, default=6)
    parser.add_argument("--out", "-o", default="report")
    args = parser.parse_args()
    
    targets = []
    with open(args.targets) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(":")
            host = parts[0]
            port = int(parts[1]) if len(parts) > 1 else 443
            targets.append((host, port))
    
    all_results = []
    print(f"[*] Scanning {len(targets)} targets ({args.workers} workers)...")
    print(f"{'Host':30} | Baseline | OK | DEG | NO_PQC | TIMEOUT/ERR")
    print("-" * 70)
    
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futures = {ex.submit(scan_one, h, p): (h, p) for h, p in targets}
        for future in as_completed(futures):
            host, port = futures[future]
            try:
                result = future.result()
                all_results.append(result)
                ok = sum(1 for t in result["tests"] if t["status"] == "OK")
                deg = sum(1 for t in result["tests"] if t["status"] == "DEGRADED")
                nopqc = sum(1 for t in result["tests"] if t["status"] == "NO_PQC_GROUP")
                err = sum(1 for t in result["tests"] if t["status"] in ("TIMEOUT","ERROR"))
                base = result.get("baseline_status", "?")
                marker = "[+]" if ok > 0 else ("[!]" if deg > 0 else "[-]")
                print(f"{marker} {host:28} | {base:8} | {ok:2} | {deg:3} | {nopqc:6} | {err}")
            except Exception as e:
                print(f"[X] {host:28} | EXCEPTION: {e}")
    
    json_path = args.out + ".json"
    with open(json_path, "w") as f:
        json.dump(all_results, f, indent=2)
    
    csv_path = args.out + ".csv"
    with open(csv_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["host", "port", "timestamp", "baseline", "group", "status"])
        for r in all_results:
            for t in r.get("tests", []):
                writer.writerow([r["host"], r["port"], r["timestamp"], r.get("baseline_status",""), t["group"], t["status"]])
    
    print("-" * 70)
    print(f"[*] Reports: {json_path}, {csv_path}")
    ok_total = sum(1 for r in all_results for t in r.get("tests",[]) if t["status"]=="OK")
    deg_total = sum(1 for r in all_results for t in r.get("tests",[]) if t["status"]=="DEGRADED")
    print(f"[*] Global: {ok_total} OK groups | {deg_total} DEGRADED | {len(all_results)} hosts scanned")

if __name__ == "__main__":
    main()
