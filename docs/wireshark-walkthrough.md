# Investigating the sample capture in Wireshark

The analyzer tells you *what* to look at; Wireshark lets you verify it packet by
packet. Every finding in the report comes with the display filter used below.

Install Wireshark (free, https://www.wireshark.org/) and open
`data/sample-capture.pcap`. Set **View → Time Display Format → UTC Date and Time of Day**.

## 1. Get the big picture first
| Menu | What to look for |
|---|---|
| Statistics → Capture File Properties | 2,691 packets, ~40 minutes |
| Statistics → Protocol Hierarchy | DNS, HTTP, FTP (cleartext!) next to TLS |
| Statistics → Conversations → IPv4, sort by *Bytes A→B* | `10.0.1.31 → 203.0.113.80` sends ~1.2 MB but receives very little |
| Statistics → Endpoints | external hosts the office talks to |

## 2. Port scan (NET-SCAN, T1046)
```
ip.src==203.0.113.50 && tcp.flags.syn==1 && tcp.flags.ack==0
```
One source, 120+ destination ports within ~18 seconds. Then
`ip.src==10.0.2.10 && tcp.flags.syn==1 && tcp.flags.ack==1` shows which ports
answered SYN-ACK (open: 22, 80, 443); the rest answer RST.
*Statistics → Conversations → TCP* makes the fan-out obvious.

## 3. Beaconing (NET-BEACON, T1071.001)
```
ip.dst==198.51.100.200 && tcp.flags.syn==1 && tcp.flags.ack==0
```
Add a column for *frame.time_delta_displayed*: every value is ~60 s. Right-click
a packet → **Follow → TCP Stream** to see `GET /gate.php?id=WS-FIN-07` with an
outdated `MSIE 7.0` user agent, which no real browser in 2026 sends.
*Statistics → I/O Graphs* with that filter shows the regular "heartbeat".

## 4. DNS tunnelling (NET-DNSTUNNEL, T1071.004 / T1048.003)
```
dns.qry.name contains "exfil-tunnel.example"
```
40 TXT queries whose first label is a 56-character hex string. Legitimate
software almost never does that. Compare with `dns.qry.name contains "contoso"`.
Add *dns.qry.name.len* as a column and sort.

## 5. Cleartext credentials (NET-CLEARTEXT-*, T1040 / T1552)
```
ftp.request.command == "USER" || ftp.request.command == "PASS"
http.authorization
```
FTP shows the password in plain text. For HTTP Basic, Wireshark decodes the
base64 under *Hypertext Transfer Protocol → Authorization → Credentials*.
Also try **Tools → Credentials**. In a report, never paste the password itself;
recommend rotating it and moving to SFTP/HTTPS.

## 6. Exfiltration (NET-EXFIL, T1041 / T1048)
```
ip.src==10.0.1.31 && ip.dst==203.0.113.80
```
~860 full-size segments in one session at 09:35. Check *Statistics →
Conversations* for the asymmetric byte counts. Correlate the source host with the
beaconing and DNS tunnelling above: the same machine (`WS-FIN-07`) shows C2, data
staging over DNS and bulk upload, which together point to one compromised host.

## Exercise
Take your own screenshots of steps 2–6, save them in `screenshots/wireshark/`,
and write a short timeline of the WS-FIN-07 compromise using only Wireshark.
Compare it with the tool's report.
