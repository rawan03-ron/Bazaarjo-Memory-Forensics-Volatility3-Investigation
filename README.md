# 🧠 Volatile Memory Forensics Report: Bazaarjo C2 Beacon Investigation

**Lead DFIR Analyst:** Rawan Semrin  
**Program:** NCSC — Masar Cybersecurity Training (Memory Forensics & Malware Triage)  
**Forensic Framework:** `Volatility 3` (`v2.28.1`) on Kali Linux  
**Evidence Source:** Physical Memory Snapshot (`dump.raw` — Acquired via `winpmem_mini_x64_rc2.exe`)  
**Classification:** `TLP:WHITE` — Educational & Forensic Portfolio Case Study  

---

## 1. Executive Summary

Following alerts of periodic, fixed-interval encrypted outbound traffic from a **Bazaarjo** workstation, a volatile memory snapshot (`dump.raw`) was analyzed using **Volatility 3**. The investigation uncovered a multi-stage **fileless intrusion** initiated by a masquerading dropper (`scvhost.exe`), which spawned a dedicated Command & Control (`C2`) beacon communicating over TCP port `8080` and injected executable shellcode directly into the memory space of a legitimate `powershell.exe` process (`PAGE_EXECUTE_READWRITE`) without writing a payload to disk.

---

## 2. Attack Chain & Process Tree Reconstruction (`PsTree`)

**Volatility Command:**
```bash
python3 vol.py -f ../dump.raw windows.pstree.PsTree
