# Network traffic log analysis

Reads a packet-log CSV and produces a short triage report: who talked most, which ports were targeted, failed access on sensitive ports, and unusually large transfers. Written to practice the first pass an analyst does over firewall, Zeek or NetFlow exports.

## Run

```bash
python main.py --input sample_data/packets.csv
```

No dependencies. Expects columns: `timestamp,src_ip,dst_ip,dst_port,protocol,bytes,flag`.

## Sample output

```
Network Traffic Analysis Report
================================
Total packets analyzed: 16

Top talkers (source IP):
- 198.51.100.4: 4 packets, 1910 bytes
- 10.0.0.5: 3 packets, 2002700 bytes
- 185.12.1.9: 3 packets, 1870 bytes

Most targeted ports:
- Port 23: 4 hits
- Port 443: 3 hits
- Port 22: 3 hits

Suspicious events:
- 4 failed access attempt(s) on sensitive port 23 from 198.51.100.4
- 3 failed access attempt(s) on sensitive port 22 from 185.12.1.9
- 2 failed access attempt(s) on sensitive port 3389 from 91.22.4.10
- 2 failed access attempt(s) on sensitive port 5900 from 203.0.113.7
- Large transfer (2000000 bytes) from 10.0.0.5 to 172.16.0.12
```

## Rules applied

- Sensitive ports: 22 (SSH), 23 (Telnet), 3389 (RDP), 5900 (VNC). A `FAILED` flag on any of these is a failed remote-access attempt worth looking at.
- Any source sending 10 or more packets is listed as a possible scanner.
- Any single transfer over 1 MB is listed as a possible exfiltration indicator.
- Findings are grouped by source and destination, so one repeated attempt prints once with a count instead of once per packet.

## Limitations

- Thresholds are constants in the source; they should be command-line flags.
- Only four sensitive ports are covered.
- No baselining, so a genuinely busy server looks like a scanner.
- Reads the whole CSV into memory, which is fine for sample data and not for a real capture.

## Next

Move thresholds to `argparse`, add an `--json` output mode, and stream the CSV instead of loading it.
