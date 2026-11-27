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
```bash
python3 vol.py -f ../dump.raw windows.pstree.PsTree
```

* **Initial Execution (`PID 3744` — `scvhost.exe`):** User `dani` executed a masquerading binary (`scvhost.exe`, typosquatting legitimate `svchost.exe`) located at `C:\Users\dani\Desktop\scvhost.exe`.
* **Automated Child Process Spawning:**
  * **`PID 3644` (`scvhost.exe` — `2025-10-03 22:14:41 UTC`):** Spawned as a dedicated child process acting as the network C2 beacon.
  * **`PID 504` (`powershell.exe` — `2025-10-03 22:15:28 UTC`):** Spawned as a host container process for memory-resident shellcode injection.
* **Forensic Acquisition Verification (`PID 992` — `2025-10-03 22:15:58 UTC`):** `winpmem_mini_x64_rc2.exe` appears as a child of `PID 504`, confirming live memory capture during active infection.

<p align="center">
  <img src="images/01-pstree-malicious-processes.jpg" alt="Volatility PsTree Malicious Child Processes" width="850" />
</p>
<p align="center">
  <img src="images/02-pstree-winpmem-acquisition.jpg" alt="Volatility PsTree WinPmem Memory Acquisition" width="850" />
</p>

---

## 3. Network Discovery & C2 Beacon Analysis (`NetScan`)

**Volatility Command:**
```bash
python3 vol.py -f ../dump.raw windows.netscan.NetScan > netscan.txt && grep -v Local netscan.txt
```

* **C2 Socket Identification:** Network connection enumeration revealed an outbound `TCPv4` session (`192.168.75.128:49678` ➔ `192.168.75.129:8080`, timestamp `2025-10-03 22:15:50 UTC`) owned directly by child process **`PID 3644` (`scvhost.exe`)**.
* **Operational Significance:** Confirms `PID 3644` as the active beaconing implant responsible for periodic C2 heartbeats over HTTP/TCP port `8080`.

<p align="center">
  <img src="images/03-netscan-c2-beacon.jpg" alt="Volatility NetScan C2 Connection on Port 8080" width="850" />
</p>

---

## 4. Memory Injection & Fileless Malware Analysis (`Malfind` & `VadInfo`)

**Volatility Commands:**
```bash
python3 vol.py -f ../dump.raw windows.malfind.Malfind --pid 3644 504 --dump
python3 vol.py -f ../dump.raw windows.vadinfo.VadInfo --pid 504
```

* **RWX Memory Allocation (`PID 504`):** Both `malfind` and `vadinfo` flagged private memory segments (`VadS` tags at `0x2079b260000` and `0x7df4d1af0000`) inside `powershell.exe` (`PID 504`) configured with **`PAGE_EXECUTE_READWRITE` (`RWX`)** permissions—a classic indicator of dynamic shellcode injection.
* **Fileless Execution Proof:** The `File output` column reported **`N/A`** (`PrivateMemory: 1`), proving the injected code was never backed by a file on physical disk.

<p align="center">
  <img src="images/04-malfind-rwx-injection.jpg" alt="Volatility Malfind RWX Shellcode Injection" width="850" />
</p>
<p align="center">
  <img src="images/05-vadinfo-fileless-proof.jpg" alt="Volatility VadInfo Fileless Execution Proof" width="850" />
</p>

---

## 5. Injected Payload Extraction & Indicators of Compromise (IoCs)

Using `malfind --dump`, four memory segments were carved from `PID 504` (`total 796K`), with **`pid.504.vad.0x7df4d1b00000-0x7df4d1b9ffff.dmp` (`640K`)** identified as the primary injected payload.

<p align="center">
  <img src="images/06-carved-injected-payloads.png" alt="Carved Injected Memory Payloads" width="850" />
</p>

### Consolidated IoC & Execution Summary

| Indicator Category | Artifact / Value | Context & Forensic Significance |
| :--- | :--- | :--- |
| **Dropper Binary** | `C:\Users\dani\Desktop\scvhost.exe` | Typosquatted binary masquerading as `svchost.exe` |
| **Malicious Process IDs** | `PID 3744` (Parent), `PID 3644` (C2 Beacon), `PID 504` (Injected Shell) | Full multi-process execution hierarchy (`22:14–22:15 UTC`) |
| **C2 Infrastructure** | `192.168.75.129:8080` (`TCPv4`) | External C2 server receiving periodic beacons from `PID 3644` |
| **Memory Injection** | `PAGE_EXECUTE_READWRITE` (`0x7df4d1af0000` / `0x7df4d1b00000`) | Fileless code injection inside `powershell.exe` (`PID 504`) |
| **Carved Memory Dump** | `pid.504.vad.0x7df4d1b00000-0x7df4d1b9ffff.dmp` (`640 KB`) | Primary extracted memory-resident payload for static/RE analysis |
| **Persistence Audit Targets** | `HKCU\...\Run`, `RunOnce`, Scheduled Tasks (`scvhost.exe`) | Registry & task persistence locations requiring endpoint sweep |

---

## 6. Containment & Remediation Recommendations

1. **Immediate Host Quarantine:** Isolate user `dani`'s workstation from the corporate VLAN via EDR/firewall ACLs to sever outbound C2 traffic to `192.168.75.129:8080`.
2. **Persistence & Registry Sweep:** Inspect `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, `RunOnce`, and Windows Scheduled Tasks across the fleet for references to `scvhost.exe` or user `Desktop` executables, followed by a clean OS re-image.
3. **Credential Rotation:** Force an immediate password reset and session token revocation for local and domain accounts associated with user `dani`.
4. **EDR Behavioral Detection Tuning:** Deploy behavioral rules alerting on `powershell.exe` spawned by non-standard parent processes (`scvhost.exe`) and anomalous `PAGE_EXECUTE_READWRITE` (`RWX`) private memory allocations.
