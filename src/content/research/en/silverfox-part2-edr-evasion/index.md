---
title: "Inside Silver Fox, Part 2: Failure Engineering and the EDR Vanishing Act"
description: "Silver Fox's second-stage loader men.exe is built to clear the ground while EDR is still online: it uses BYOVD to load a vulnerable signed driver and force-terminate protection in Ring 0, adds a malicious driver to blind and delete EDR, and uses staged drops, delayed decryption, and DACL anti-forensics to pave the way for the ValleyRAT core."
published: 2026-03-06
authors: [dinlon5566, leo]
reportId: OIS-2026-005

category: malware
attributionConfidence: high

lang: en
translationKey: silverfox-part2-edr-evasion
translationStatus: translated
translatedFrom: zh-TW

regions: [China, Taiwan, Japan, Korea, India, APAC]
industries: [Government, Critical infrastructure, Healthcare, Education & research, Finance, E-commerce, Gaming, Cybersecurity]
platforms: [Windows]

relatedEntities:
  - { type: actor, name: Silver Fox }
  - { type: malware, name: ValleyRAT }
  - { type: technique, name: BYOVD }
  - { type: vulnerability, name: NSecKrnl.sys (IOCTL 0x2248E0 → ZwTerminateProcess) }

mitre:
  - { tactic: Defense evasion, id: T1497.001, note: Reads GPU adapter info via Direct3D9 and checks VendorId (!=5140) and DeviceId (!=140); exits early on a Microsoft Basic Render Driver match to evade sandboxes }
  - { tactic: Defense evasion, id: T1027, note: Embeds a high-entropy, password-protected ZIP and obfuscates commands and strings with encoding and XOR }
  - { tactic: Defense evasion, id: T1140, note: Unpacks the embedded ZIP at runtime with a hardcoded password to obtain the next-stage payload }
  - { tactic: Discovery, id: T1518.001, note: Scans for endpoint protection and AV products as the target basis for the AV killer and deletion }
  - { tactic: Discovery, id: T1057, note: Enumerates processes against a built-in list and collects protection-software image paths for later deletion }
  - { tactic: Privilege escalation, id: T1548.002, note: bypass.exe performs a UAC bypass via the ICMLuaUtil interface to gain admin rights }
  - { tactic: Defense evasion, id: T1036.005, note: Names NVIDIA.exe and a task masqueraded as WindowsPowerShell.WbemScripting.SWbemLocator to resemble legitimate components }
  - { tactic: Defense evasion, id: T1211, note: Abuses the vulnerable signed driver NSecKrnl.sys, triggering ZwTerminateProcess via IOCTL 0x2248E0 to kill protection processes }
  - { tactic: Defense evasion, id: T1562.001, note: The AV killer scans and terminates endpoint protection processes, then deletes protection files to reduce visibility }
  - { tactic: Persistence, id: T1543.003, note: Creates and starts the rwdriver service to load a kernel driver and gain Ring 0 capability }
  - { tactic: Defense evasion, id: T1014, note: Loads a driver to tamper with the kernel callbacks list, blinding EDR at the kernel level }
  - { tactic: Persistence, id: T1053.005, note: Creates a logon-triggered task via COM that runs X.vbe with admin rights at user logon }
  - { tactic: Execution, id: T1059.005, note: Uses the VBScript X.vbe as the script payload triggered by the task }
  - { tactic: Execution, id: T1047, note: Uses WMI for management actions such as restoring network connectivity, reducing anomaly visibility from earlier restrictions }
  - { tactic: Defense evasion, id: T1564.001, note: Sets Hidden and System attributes on the working directory to hide dropped artifacts }
  - { tactic: Defense evasion, id: T1222.001, note: Modifies directory and file DACLs, adding an Everyone Deny ACE for FILE_DELETE_CHILD and DELETE }
  - { tactic: Execution, id: T1059.003, note: Chains cleanup through a batch file, delaying with ping before self-deleting with del }
  - { tactic: Defense evasion, id: T1070.004, note: Generates del.bat to delete men.exe and dropped files, reducing forensic residue }

keyFindings:
  - men.exe is the second-stage controller of the ValleyRAT loader chain; its job is to fully remove endpoint protection while third-party EDR is still online, paving the way for the trojan core to land.
  - It elevates via bypass.exe (UAC bypass) and chains NVIDIA.exe (an AV killer) that uses BYOVD to load the vulnerable signed driver NSecKrnl.sys and force-terminate common Chinese protection processes (360, Kingsoft, HIPS, Tencent QQ) with ZwTerminateProcess in Ring 0.
  - It then loads the open-source BlindEdr project's malicious drivers (rwdriver.sys and main.exe) to clear kernel callbacks and delete protection files so EDR disappears for good; the driver loads despite an expired signature because a pre-2015 cross-signature still satisfies the Windows driver-signing policy.
  - "It uses staged drops and delayed decryption: the most sensitive core loader and drivers (me.key) are extracted only after endpoint protection has been disabled, shrinking the detection window."
  - It finishes with DACL Deny ACEs (denying deletion), Hidden/System directory attributes, and a delayed self-deleting del.bat to harden persistence and raise forensic cost.

iocs:
  # File hashes (dropped in the second stage)
  - { type: md5, value: "A7B31B5B3B7214146EA115DAA5EFC064", firstSeen: "2025-09", lastVerified: "2026-03-06", confidence: high, note: "me.key — password-protected archive holding the ValleyRAT memory loader and drivers; extracted only after protection is disabled" }
  - { type: md5, value: "042BC3AF557A49A9A788F6785CA7E1AB", firstSeen: "2025-09", lastVerified: "2026-03-06", confidence: high, note: "tree.exe — archive carved out of men.exe itself, releasing the protection-removal module" }
  - { type: md5, value: "10A5C5B913D5D983AAA555B7F28344F7", firstSeen: "2025-09", lastVerified: "2026-03-06", confidence: high, note: "bypass.exe — UAC bypass / privilege escalation tool" }
  - { type: md5, value: "5D38C8A2E1786E464A368465D594D2B4", firstSeen: "2025-09", lastVerified: "2026-03-06", confidence: high, note: "NVIDIA.exe — AV killer (AVK) that disables EDR via BYOVD" }
  - { type: md5, value: "80961850786D6531F075B8A6F9A756AD", firstSeen: "2025-09", lastVerified: "2026-03-06", confidence: high, note: "NSecKrnl.sys — vulnerable signed driver (IOCTL 0x2248E0 → ZwTerminateProcess)" }
  - { type: md5, value: "5231A08C5286803E300AC657E37272F8", firstSeen: "2025-09", lastVerified: "2026-03-06", confidence: high, note: "rwdriver.sys — malicious driver (BlindEdr) that clears kernel callbacks to blind EDR" }
  - { type: md5, value: "8AA68B90C08578CA55CCA1011D3AA1A4", firstSeen: "2025-09", lastVerified: "2026-03-06", confidence: high, note: "rwdriver.cat — catalog signature file for rwdriver" }
  - { type: md5, value: "893EDFA3A3A71D71CA670424E554E04C", firstSeen: "2025-09", lastVerified: "2026-03-06", confidence: high, note: "main.exe — BlindEdr user-mode component that drives rwdriver for blinding" }
  - { type: md5, value: "BD979DD43BEE92F085E22086A07F1845", firstSeen: "2025-09", lastVerified: "2026-03-06", confidence: high, note: "X.vbe — persistence VBScript (logon-triggered task)" }
  - { type: md5, value: "BCEC4279D95D0B09EBCF4388CB9A4F64", firstSeen: "2025-09", lastVerified: "2026-03-06", confidence: high, note: "NtHandleCallback.exe — next-stage ValleyRAT memory loader (side-loads log.dll)" }
  - { type: md5, value: "04A781F089684FF2A9124708B0905EAB", firstSeen: "2025-09", lastVerified: "2026-03-06", confidence: high, note: "log.dll — malicious DLL side-loaded by NtHandleCallback.exe" }
  - { type: md5, value: "F3333DAB07B8D9D7A6B76B9DB8CEEE69", firstSeen: "2025-09", lastVerified: "2026-03-06", confidence: moderate, note: "kail.exe — 7z extraction tool (not used in this stage)" }
  # Host artifacts (confirmed in this case)
  - { type: path, value: "C:\\Users\\Public\\Pictures\\WindowsData\\me.key", firstSeen: "2025-09", lastVerified: "2026-03-06", confidence: high, note: "men.exe's run marker and fixed location for the core payload (its presence signals prior landing)" }
  - { type: string, value: "WindowsPowerShell.WbemScripting.SWbemLocator", firstSeen: "2025-09", lastVerified: "2026-03-06", confidence: high, note: "Masqueraded COM logon-trigger task name used by X.vbe for persistence" }

tlp: CLEAR
draft: false
---

![Silver Fox Part 2 cover, a wolf silhouette merged with circuit patterns (AI-generated)](./cover.png)

## Background

At the end of Part 1, the installer had completed two key actions: running the decoy `setup.exe` to lower the victim's guard, and launching `men.exe` in the background to place initial restrictions on Windows Defender. From Part 2 on, the chain's goal shifts to **landing the trojan core while third-party endpoint protection (EDR) is still online.**

This report focuses on how `men.exe` bypasses EDR — through decryption and decompression of an embedded archive, BYOVD, and a malicious driver that permanently removes endpoint protection — while using DACLs to raise persistence and forensic difficulty. Through staged drops and delayed decryption, the attacker holds the most sensitive loader and drivers back until endpoint protection has failed, and chains privilege escalation with an AV killer so that the next-stage core can land and run with almost no monitoring in the way.

> This report is intended only for defensive research, incident response, threat hunting, and educational purposes. The samples and tools referenced may be dangerous; test them only in isolated, restorable environments that are not connected to a production network. This report does not encourage, assist, or condone any unauthorized activity; third-party platform and product names are used only for technical description.

## Second-stage analysis

This stage dissects `men.exe`. As the process is long and deep, here is a summary of what the program does first:

1. **Stop the EDR** (using `bypass.exe` and `NVIDIA.exe`)
2. **Run the next-stage malware**
3. **Make the EDR disappear** (using `rwdriver.sys` and `main.exe`)
4. **Persistence and cleanup**

`men.exe` itself is a relatively linear execution flow, but to spread the risk of its malicious payloads being detected, the attacker splits files into segments and calls several external executables — so this analysis actually spans multiple samples.

### Initial sample analysis

The previous stage dropped `men.exe`. Before running it dynamically, a DIE (Detect It Easy) scan of the structure shows `men.exe` is written in C++.

![DIE scanning men.exe, identifying it as a C++-compiled PE executable](./die-scan.png)

An entropy analysis of the file reveals a section with markedly high entropy. High entropy usually indicates highly random data, common in encrypted or obfuscated content, so this section is likely an encrypted or obfuscated resource.

![DIE entropy graph showing a clearly high-entropy section inside men.exe](./die-entropy.png)

Switching to the Extractor view, the section shows ZIP archive characteristics. Dumping and attempting to extract the region prompts for a password, confirming the dump is a valid ZIP; taken together, the extraction password is very likely hardcoded inside `men.exe`.

(Note: DIE may sometimes misreport the Size field, so the actual region and size to dump should still be confirmed through disassembly or instruction analysis.)

![DIE Extractor view of the embedded section, showing a ZIP archive format](./die-extractor.png)

For static analysis, Capa can check for characteristics. The results flag many file-operation and obfuscation capabilities:

![Capa static analysis results for men.exe, listing file-operation and obfuscation capabilities](./capa-results.png)

### Advanced sample analysis

Tools such as Ghidra, IDA Pro, or x64dbg can recover the real execution logic of `men.exe`.

Analysis shows `men.exe` performs a **GPU device environment check** before the main flow, as part of its anti-analysis. It calls Direct3D9 APIs to read the system's adapter information and decide whether the environment might be a sandbox or virtualized. If the conditions match, it terminates. The check here targets the Microsoft Basic Render Driver (Microsoft's built-in software renderer):

- `VendorId != 5140`
- `DeviceId != 140`

A similar GPU-interface anti-analysis technique was mentioned on the Checkpoint blog; it is long-standing but rarely abused. If your VM happens to match this condition, patch out that instruction before dynamic analysis or the main logic will not run.

![men.exe reading adapter VendorId/DeviceId via Direct3D9 for its anti-sandbox check](./d3d9-antisandbox.png)

After entering the main logic, the first step confirms the working directory and prevents re-execution: it checks whether `C:\Users\Public\Pictures\WindowsData\me.key` exists and uses that as the fixed location for later drops and persistence.

- If the path does not exist, the prior payload has not landed yet.
- If the file already exists, the program may be running again.

In either case, the program tries to restore network connectivity via WMI, then terminates immediately to reduce accumulated anomalies and detection risk.

![men.exe checking whether me.key exists to determine the working directory and re-execution](./workdir-check.png)

The program then checks whether AV or EDR is running. If so, it grabs their image paths and adds them to an internal string list. The list is not used immediately — it serves as the reference path for wiping protection software in the final stage.

![men.exe detecting endpoint protection state and collecting image paths](./edr-discovery.png)

### Landing the protection-removal module

The program maps a `0xDB307`-byte section out of its own file and writes it as `tree.exe` (an archive), then extracts it with a default password. This file matches the content dumped earlier with DIE.

![men.exe carving the tree.exe archive out of itself](./tree-carve.png)

The files released by `tree.exe` — where `me.key` is itself an archive that continues to be extracted after protection is disabled:

![Files released after extracting tree.exe (multi-stage decompression, stage one)](./unpack-stage1.png)

The files `tree.exe` releases, used mainly for persistence and endpoint-protection removal:

- **`bypass.exe`**: privilege escalation tool, used to raise privileges for subsequent operations
- **`NVIDIA.exe`**: EDR-stopping tool, to lower the risk of detection or blocking in the chain
- **`X.vbe`**: persistence script
- **`me.key`**: archive holding the trojan core, for loading the main malicious logic later
- **`Kail.exe`**: a 7z extractor, not used in this stage

### Stealthy elevation and the BYOVD combo

At this point `men.exe` begins operating on the EDR, using `bypass.exe` (elevation) and `NVIDIA.exe` (AV stop) to try to shut down EDR-related services.

The program first launches `bypass.exe` with normal user privileges via `WdcRunTaskAsInteractiveUser`. `bypass.exe` then uses the `ICMLuaUtil` interface for a UAC bypass to elevate, and launches `NVIDIA.exe` to carry out the subsequent protection-stopping operations.

Because this call chain is triggered indirectly through a system mechanism, in the EDR's process-lineage view `bypass.exe`'s parent shows as `taskhost.exe` rather than `men.exe`. This design obscures the real process origin and complicates event tracing and behavioral correlation.

![Cortex XDR view showing bypass.exe's parent process as taskhost.exe](./cortex-xdr-chain.png)

`NVIDIA.exe` acts as an AV killer (AVK), terminating endpoint protection by loading a vulnerable driver. Since this sample's `NVIDIA.exe` largely matches external records, we only summarize the flow here and focus on the BYOVD usage:

> During threat-intelligence activities, we identified a new ValleyRAT campaign distributing fake application installers…（source: hexastrike.com — "ValleyRAT Exploiting BYOVD to Kill Endpoint Security")

`NVIDIA.exe` loads `NSecKrnl.sys` (a legitimately signed driver with a known vulnerability) to scan the host for specific AV or EDR. If it detects a target, it uses the driver's vulnerability to gain kernel privileges and force-terminate the process, disabling protection. Because the driver is legitimately signed but vulnerable, it usually evades the OS's driver-blocking mechanisms and loads successfully — this technique is **BYOVD (Bring Your Own Vulnerable Driver)**.

The EDR scan list leans toward consumer security software common in China:

- **360 family**: `ZhuDongFangYu.exe`, `360tray.exe`/`360Tray.exe`, `360sd.exe`, `360rp.exe`, `360Safe.exe`
- **Kingsoft**: `kxecenter.exe`, `kxemain.exe`, `kxetray.exe`, `kxescore.exe`
- **HIPS family**: `HipsMain.exe`, `HipsTray.exe`, `HipsDaemon.exe`
- **Tencent QQ (Tencent PC Manager)**: `QMDL.exe`, `QMPersonalCenter.exe`, `QQPCPatch.exe`, `QQPCRealTimeSpeedup.exe`, `QQPCRTP.exe`, `QQPCTray.exe`, `QQRepair.exe`

Because `ZwTerminateProcess` in the driver is insufficiently validated, any program can invoke it via IOCTL `0x2248E0` to terminate any process. The highlighted region below is the instruction in `NVIDIA.exe` that terminates the EDR process by calling this function through `DeviceIoControl`:

![NVIDIA.exe issuing IOCTL 0x2248E0 via DeviceIoControl to terminate EDR processes](./nvidia-killer.png)

On the `NSecKrnl.sys` side, when invoked it uses `ZwTerminateProcess` to force-terminate the specified process with Ring 0 kernel privileges.

![The vulnerable function in NSecKrnl.sys that calls ZwTerminateProcess](./nseckrnl-vuln.png)

> Driver `NSecKrnl.sys` MD5: `80961850786D6531F075B8A6F9A756AD`

### Checking the EDR's pulse

After running the AVK, `men.exe` keeps checking whether AV is still present, to wait for the AVK to take effect and confirm endpoint protection is off. Once it confirms all EDR on the device has stopped, it restores the infected device's networking via WMI.

![men.exe repeatedly confirming whether all EDR has stopped](./edr-recheck.png)

### Behavior after protection is stopped

Later analysis finds the program tries to launch `LetsPRO.exe`, but this sample does not actually drop it. The name was used in earlier ValleyRAT loaders, suggesting the sample retains historical call logic or shares behavior with a previous version.

![LetsPRO.exe-related instructions in men.exe (the file is not dropped in this sample)](./letspro-cmd.png)

Per Trend Micro reporting, the executable behind that name is typically used as a trojan loader. Its non-use here may relate to the `log.dll` loading flow, avoiding conflicts between components — indicating the sample was designed with module interaction in mind, keeping the call logic but not actually dropping the file.

> The Void Arachne group targets Chinese users, using popular software such as Simplified-Chinese Chrome, LetsVPN, and QuickVPN as lures, paired with AI tools like Deepfake, to trick users into downloading Winos…（source: trendmicro.com)

Next it decrypts the files in `me.key` with a password, yielding ValleyRAT's memory loader and drivers:

![Files after decrypting and extracting me.key (multi-stage decompression, stage two)](./unpack-stage2.png)

The program checks and launches `NtHandleCallback.exe`, ValleyRAT's memory loader for the next stage, which side-loads `log.dll` to launch the attack (analyzed in the next chapter).

For persistence, it uses COM to register `X.vbe` as a logon-triggered task with a name resembling the system component `WindowsPowerShell.WbemScripting.SWbemLocator`; at user logon the VBScript `X.vbe` runs with admin rights.

![X.vbe persistence script (before decoding, shown as garbled text)](./xvbe-encoded.png)

Although the persistence script looks garbled, it can be analyzed with a decoder. However, errors remain after decoding, so the script cannot complete persistence and pops an error window at each logon. Later sample analysis indicates SilverFox has fixed this, letting persistence run correctly at startup and completing the persistence and auto-run of the AVK and the trojan core.

![X.vbe after decoding](./xvbe-decoded.png)

![X.vbe behavior at runtime](./xvbe-runtime.png)

### Making the EDR disappear for good

To permanently remove EDR from the endpoint, the malware loads the malicious driver `rwdriver.sys` and uses `main.exe` to gain kernel privileges. The driver's registered name and filename identify it as an experimental open-source project:

- <https://github.com/NanoWraith/BlindEdr> (`main.exe`)
- <https://github.com/NanoWraith/rwdriver> (`rwdriver.sys`)

In essence, it loads the `MmCopyVirtualMemory` function via the driver to clear the EDR programs that are notified on event triggers from the kernel callbacks — typically to blind EDR. Here, though, the goal is to **prevent system calls from dereferencing pointers to the deleted EDR programs and crashing the system.** It then deletes the AV/endpoint-protection files directly (the paths gathered during the initial scan), making EDR disappear completely.

![The target kernel callbacks list, from BlindEdr](./blindedr-callbacks.png)

Normally, developing a driver requires enabling test mode to register and start it. Here, however, the loaded driver is signed but has an **expired validity date yet still loads**:

![An expired cross-signature still loaded by Windows](./expired-signature.png)

This is because, under the Windows driver-signing policy, meeting any one of its conditions allows a cross-signature to be used; this signature was issued before 2015, so it satisfies the policy and can load. This technique appears at multiple points in Silver Fox operations.

![The Driver Signing Policy documentation on Microsoft Learn](./driver-signing-policy.png)

### Wrapping up

At the end, the program calls two functions that modify folder permissions and delete its own files, to prevent easy opening and deletion and to raise forensic difficulty.

The first function sets Hidden and System attributes on the `C:\Users\Public\Pictures\WindowsData` directory to reduce the chance of an ordinary user finding it in File Explorer. It then takes the directory's DACL and adds an Everyone Deny ACE denying `FILE_DELETE_CHILD (0x40)` with inheritance, making child items harder to delete; it then adds Deny ACEs denying `DELETE (0x00010000)` on each of the 7 files inside so the files themselves are harder to delete.

![men.exe modifying the DACLs of the WindowsData directory and files, adding Deny ACEs](./dacl-modification.png)

The second function uses many command strings decrypted via XOR before execution. Besides hardening `X.vbe`'s persistence, the commands delete the files used during this run.

![The cleanup commands decrypted via XOR and executed](./xor-commands.png)

Finally it generates and runs `del.bat`, using `ping` to delay deleting itself so the file is not removed while still executing:

```bat
@echo off
ping -n 2 127.0.0.1 >nul          & rem delay execution
del /f /q "C:\ProgramData\WindowsData\men.exe"   & rem delete men.exe
del /f /q "%%0"                   & rem delete this batch file
```

That concludes the second stage. The next stage covers how `NtHandleCallback.exe` completes execution of the final ValleyRAT core through DLL-sideloading (white-plus-black) and several tactics.

## Technique summary

`men.exe`'s second stage spans anti-analysis, discovery, elevation and masquerading, defense impairment, persistence, and anti-forensics. The per-technique mapping to ATT&CK is in the MITRE ATT&CK mapping table at the end of this report. A tactic-level overview:

![ATT&CK Navigator heatmap of men.exe's second-stage techniques (Enterprise v18)](./tactic-overview.png)

Across long-term tracking of many samples and loader chains, the attacker swaps tools frequently: BYOVD, exploitation, persistence, and loading methods all get replaced quickly as defenders' detection rules and public disclosures appear, often favoring freshly disclosed or still-underground techniques to compress defenders' reaction time. Re-examining the sample through a tactic lens is what lets us recognize the stable, unchanging intent and flow across variants — even as tools and techniques keep changing, the behavioral structure still leaves observable traces.

## Execution-chain file map

Charting the first and second stages together gives a clearer view of which files the loader chain uses along the way (the part after `NtHandleCallback.exe` is covered in the next stage):

![Execution-chain file relationship map for Silver Fox Part 1 and Part 2, from Hysij.exe through men.exe's dropped bypass.exe, NVIDIA.exe, rwdriver.sys, NSecKrnl.sys, and NtHandleCallback.exe](./execution-chain-map.svg)

## Conclusion

This chapter analyzed how the attacker systematically removes endpoint protection during the evasion stage, completing persistence, self-protection, and anti-forensics along the way. `men.exe` chains a UAC bypass with an AV killer, lands a BYOVD driver, and terminates EDR processes in Ring 0; through staged drops and delayed decryption, the core modules land at a relatively safe moment; finally it adds a custom malicious driver for blinding and forensic countermeasures — clearing kernel callbacks, raising deletion difficulty with DACLs, and self-deleting to reduce on-host traces.

For defenders, the hardest part of this chain is that it is built from many combined techniques, forming an engineered flow designed to guarantee the next stage's success. Focusing only on the trojan body or a single indicator often means endpoint-protection visibility is already lost from the start.

In the next chapter we will analyze the trojan core loaders `NtHandleCallback.exe` and `log.dll` in detail, exploring how they load more rootkits and run in memory, using advanced hiding techniques to keep the trojan core off disk throughout execution.

## Sample and references

- Original article (Medium, OIS, Traditional Chinese): 《深入銀狐 Part 2：失效工程：EDR 消失術》
- Previous stage: [Inside Silver Fox, Part 1: Payload Landing — the Invisible Loader Chain of Inno Setup and Pascal](/en/research/silverfox-part1-inno-setup-loader/)
- [ValleyRAT Exploiting BYOVD to Kill Endpoint Security — Hexastrike Cybersecurity](https://www.hexastrike.com/)
- [Trend Micro: Void Arachne targets Simplified-Chinese users with Deepfake and VPN lures](https://www.trendmicro.com/)
- BlindEdr / rwdriver open-source projects: <https://github.com/NanoWraith/BlindEdr>, <https://github.com/NanoWraith/rwdriver>
- [Driver Signing Policy — Microsoft Learn](https://learn.microsoft.com/windows-hardware/drivers/install/kernel-mode-code-signing-policy--windows-vista-and-later-)
- [MITRE ATT&CK](https://attack.mitre.org/) — basis for the technique mapping
