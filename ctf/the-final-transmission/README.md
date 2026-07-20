# The Final Transmission — CTF Writeup

**Challenge:** The Final Transmission  
**Author:** arumugapandi  
**Points:** 500  
**Solves:** 2  
**Bug class:** Forensics / Archive Chain / Cryptography (XOR)  
**Flag:** `NGCTF{th3r3_w3r3_n0_h3r03s_0nly_s3cr3ts}`

---

## TL;DR

A sequential chain of 8 password-locked archives where each archive's password is hidden inside the previous archive's documents as a shared 2-character hex component embedded in two reference identifiers. The final stage yields an XOR-encrypted file decrypted with a 7-byte key assembled from all seven operations in chronological order.

---

## Challenge Structure

```
nexus_case_archive_player_v2_backup/
├── 00_CASEFILE.zip          ← no password (context)
├── 01_ECHO.zip              ← no password (start here)
├── 02_PHANTOM.7z
├── 03_BLACKVAULT.7z
├── 04_CIPHERFAIL.7z         ← filename LIES — internal name is CIPHERFALL
├── 05_DEEPTRACE.7z
├── 06_ZERODAY.7z
├── 07_NEXUS.7z
└── 08_FINAL_TRANSMISSION.7z
```

Each `.7z` archive uses AES-256 with header encryption (`-mhe=on`), so even the file listing is hidden until the correct password is supplied.

---

## Step 1 — Reconnaissance

Extract the unprotected archives first:

```bash
unzip 00_CASEFILE.zip -d 00_CASEFILE
unzip 01_ECHO.zip -d 01_ECHO
```

`00_CASEFILE` gives context (Operation BLACK CIPHER, 7 operational periods). The real clues start in `01_ECHO`.

---

## Step 2 — Discover the Password Pattern

Reading `01_ECHO/echo_archive_index.txt`:

```
MEETING SERIAL:   NX-MTG-7C
BUDGET CODE:      ECH-7C-ALLOC

ANALYST NOTE:
The meeting serial and budget code assigned to Operation ECHO
appear in two founding documents.
```

**Pattern discovered:** Each operation's TXT files contain **two reference identifiers** that share a common 2-character hex component. That hex code, appended to the operation name, unlocks the next archive.

```
Archive password = [CURRENT_OPERATION_NAME] + [2-char hex code found inside]
```

The meta-document `05_DEEPTRACE/master_key_guide.txt` later confirms the endgame:

> *"...each operation period contains a consistent identifier...the pattern holds across all seven operations...the result should be 14 characters...I believe it is the decryption key for the .enc file...XOR, repeating..."*

---

## Step 3 — Crack Each Archive

### ECHO → PHANTOM

**File:** `01_ECHO/echo_archive_index.txt`

```
MEETING SERIAL:   NX-MTG-7C
BUDGET CODE:      ECH-7C-ALLOC
```

Shared hex: **`7C`** → Password: **`ECHO7C`**

---

### PHANTOM → BLACKVAULT

**File:** `02_PHANTOM/phantom_archive_index.txt`

```
Security audit ticket:    PH-1A-SEC
Personnel exit reference: PHM-1A-EXIT
```

Shared hex: **`1A`** → Password: **`PHANTOM1A`**

---

### BLACKVAULT → CIPHERFALL

**File:** `03_BLACKVAULT/blackvault_archive_index.txt`

```
Asset tag:         BC-92-SRV
Recruitment serial: BV-92-R
```

Shared hex: **`92`** → Password: **`BLACKVAULT92`**

---

### CIPHERFAIL.7z → DEEPTRACE

> **Trap:** The file on disk is `04_CIPHERFAIL.7z` but the operation name inside is **CIPHERFALL**. Using the filename gives `CIPHERFAILF4` which fails. Always use the internal operation name.

**File:** `04_CIPHERFAIL/cipherfall_archive_index.txt`

```
Log marker:        CF-F4
Incident reference: CFL-F4-INC
```

Shared hex: **`F4`** → Password: **`CIPHERFALLF4`**

---

### DEEPTRACE → ZERODAY

**File:** `05_DEEPTRACE/deeptrace_archive_index.txt`

```
Analyst ticket:  DT-5B
VPN session tag: DTP-5B-VPN
```

Shared hex: **`5B`** → Password: **`DEEPTRACE5B`**

---

### ZERODAY → NEXUS

**File:** `06_ZERODAY/zeroday_archive_index.txt`

```
Final transmission ref: ZD-D1-TX
Operations shutdown log: ZRD1-OPS
```

Shared hex: **`D1`** → Password: **`ZERODAYD1`**

---

### NEXUS → FINAL TRANSMISSION

**File:** `07_NEXUS/nexus_archive_index.txt`

```
Vault reference: NX-9E
Cross-reference sheet: NXV-9E
```

Shared hex: **`9E`** → Password: **`NEXUS9E`**

---

## Step 4 — Assemble the XOR Key

Seven operations, seven hex codes, in chronological order:

| # | Operation | Hex Code |
|---|-----------|----------|
| 1 | ECHO | `7C` |
| 2 | PHANTOM | `1A` |
| 3 | BLACKVAULT | `92` |
| 4 | CIPHERFALL | `F4` |
| 5 | DEEPTRACE | `5B` |
| 6 | ZERODAY | `D1` |
| 7 | NEXUS | `9E` |

**XOR Key (7 bytes):** `7C 1A 92 F4 5B D1 9E`

> **Key insight:** The key is 7 raw bytes, not the 14-character ASCII string `"7C1A92F45BD19E"`. XOR with the ASCII string produces garbage; XOR with the actual byte values gives plaintext. The "14 characters" hint in `master_key_guide.txt` refers to the 14 hex characters that spell out the 7-byte key.

---

## Step 5 — Decrypt the Final File

Extract `08_FINAL_TRANSMISSION.7z` with password `NEXUS9E`:

```
08_FINAL_TRANSMISSION/final_transmission.enc   ← target
08_FINAL_TRANSMISSION/final_transmission_log.txt
08_FINAL_TRANSMISSION/master_key_derivation.txt
08_FINAL_TRANSMISSION/station_log.txt
```

Repeating-key XOR decryption:

```python
with open('08_FINAL_TRANSMISSION/final_transmission.enc', 'rb') as f:
    data = f.read()

key = bytes([0x7C, 0x1A, 0x92, 0xF4, 0x5B, 0xD1, 0x9E])
decrypted = bytes([data[i] ^ key[i % len(key)] for i in range(len(data))])

print(decrypted.decode('utf-8', errors='replace'))
```

---

## Step 6 — Flag

The decrypted file is Ghost Conductor's 7769-byte confession detailing the fall of Project NEXUS and Operation BLACK CIPHER. The final lines:

```
There were no heroes.
There were only secrets.

NGCTF{th3r3_w3r3_n0_h3r03s_0nly_s3cr3ts}
```

---

## Full Password Chain

| Archive | Password | Identifiers Found |
|---------|----------|-------------------|
| `01_ECHO.zip` | *(none)* | `NX-MTG-7C` / `ECH-7C-ALLOC` |
| `02_PHANTOM.7z` | `ECHO7C` | `PH-1A-SEC` / `PHM-1A-EXIT` |
| `03_BLACKVAULT.7z` | `PHANTOM1A` | `BC-92-SRV` / `BV-92-R` |
| `04_CIPHERFAIL.7z` | `BLACKVAULT92` | `CF-F4` / `CFL-F4-INC` |
| `05_DEEPTRACE.7z` | `CIPHERFALLF4` | `DT-5B` / `DTP-5B-VPN` |
| `06_ZERODAY.7z` | `DEEPTRACE5B` | `ZD-D1-TX` / `ZRD1-OPS` |
| `07_NEXUS.7z` | `ZERODAYD1` | `NX-9E` / `NXV-9E` |
| `08_FINAL_TRANSMISSION.7z` | `NEXUS9E` | — |

**XOR Key:** `[0x7C, 0x1A, 0x92, 0xF4, 0x5B, 0xD1, 0x9E]`

**Flag:** `NGCTF{th3r3_w3r3_n0_h3r03s_0nly_s3cr3ts}`

---

*Written by [BlackOuT](https://github.com/BlackOuTv2) — [@black0uTv1 on Medium](https://medium.com/@black0uTv1) — [LinkedIn](https://www.linkedin.com/in/black0ut/)*
