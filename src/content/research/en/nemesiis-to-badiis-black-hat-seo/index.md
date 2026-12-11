---
title: "From NemesIIS to BadIIS: Uncovering an Automated Black Hat SEO Campaign"
description: "Within two days of the NemesIIS (CVE-2026-142748) advisory, we observed a black hat SEO actor folding the public exploit into an existing attack workflow. On compromised IIS hosts the attacker uses Potato-style techniques to obtain SYSTEM, then plants a BadIIS module disguised as a system DLL. Besides hijacking search engine traffic, the module is a backdoor that runs commands as SYSTEM. This article reconstructs the full chain from exploitation to module operation and provides protection and detection guidance."
published: 2026-12-11
authors: [dinlon5566]
reportId: OIS-2026-010
cover: ./cover.webp

category: campaign
attributionConfidence: moderate

lang: en
translationKey: nemesiis-to-badiis-black-hat-seo
translationStatus: translated
translatedFrom: zh-TW

regions: [Global]
industries: [Cross-sector]
platforms: [Windows, IIS]

relatedEntities:
  - { type: actor, name: NemesIIS-VBS-xmllite }
  - { type: campaign, name: NemesIIS }
  - { type: technique, name: IIS module DLL hijacking }

mitre:
  - { tactic: Initial access, id: T1190, note: "Exploits NemesIIS (CVE-2026-142748) to run commands inside w3wp.exe" }
  - { tactic: Execution, id: T1059.001, note: "Downloads and runs x.ps1 and i.ps1" }
  - { tactic: Execution, id: T1059.003, note: "Exploit commands wrapped in cmd /c; the module keeps a persistent cmd.exe /Q /K running as SYSTEM" }
  - { tactic: Execution, id: T1047, note: "x.ps1 and i.ps1 relaunch themselves in the background via Win32_Process.Create" }
  - { tactic: Execution, id: T1053.005, note: "Creates an XmJob<4 digits> scheduled task when WMI fails" }
  - { tactic: Persistence, id: T1505.004, note: "Plants the BadIIS module as inetsrv\\xmllite.dll" }
  - { tactic: Persistence, id: T1574.001, note: "Abuses the DLL search order so IIS loads the same-named DLL from inetsrv" }
  - { tactic: Privilege escalation, id: T1134.001, note: "Potato-style escalation, impersonation of the iisipm pipe, SYSTEM token theft" }
  - { tactic: Privilege escalation, id: T1134.002, note: "Starts a SYSTEM shell with CreateProcessWithTokenW" }
  - { tactic: Defense evasion, id: T1562.001, note: "Adds powershell.exe to Defender exclusions; disables real-time protection and script scanning" }
  - { tactic: Defense evasion, id: T1562.010, note: "Runs i.ps1 with powershell -Version 2" }
  - { tactic: Defense evasion, id: T1620, note: "Runs the .NET escalation tool in memory via Assembly.Load" }
  - { tactic: Defense evasion, id: T1070.006, note: "Sets the module's PE timestamp and file times to match iiscore.dll" }
  - { tactic: Defense evasion, id: T1070.004, note: "cl_<6 chars>.bat deletes scripts and temporary files" }
  - { tactic: Defense evasion, id: T1070.001, note: "Version 3 clears three event logs with wevtutil cl" }
  - { tactic: Discovery, id: T1518.001, note: "Checks for AV processes such as ccSvcHst, MsMpEng, and avp" }
  - { tactic: Command and control, id: T1105, note: "Downloads x.ps1 and i.ps1 from the delivery hosts" }
  - { tactic: Command and control, id: T1071.001, note: "Reports to the reporting endpoint over HTTPS POST; the management channel runs over HTTP" }
  - { tactic: Command and control, id: T1573.001, note: "Management channel bodies are encrypted with ChaCha20-Poly1305" }
  - { tactic: Command and control, id: T1572, note: "Module command 0x50 opens a TCP tunnel" }

keyFindings:
  - "Within two days of the NemesIIS advisory, the attacker had integrated the exploit into an existing automated privilege-escalation and BadIIS deployment workflow."
  - "During roughly 12 hours of sample collection we obtained at least three different versions of the attack script, showing the tooling kept evolving while the campaign was running."
  - "Beyond search engine traffic hijacking, this BadIIS sample has an encrypted remote management channel, privilege escalation, and high-privilege command execution."
  - "The tooling closes the original entry point and removes other webshells; we assess the goal is likely to keep exclusive control of the compromised host."
  - "There is not enough evidence to attribute this activity to any publicly disclosed BadIIS group, so we track it as a separate activity cluster, NemesIIS-VBS-xmllite."

iocs:
  - { type: ipv4, value: "149[.]104[.]83[.]63", firstSeen: "2026-12-10", lastVerified: "2026-12-11", status: active, confidence: high, note: "Delivery host" }
  - { type: ipv4, value: "130[.]94[.]109[.]54", firstSeen: "2026-12-10", lastVerified: "2026-12-11", status: active, confidence: high, note: "Mirror delivery host" }
  - { type: domain, value: "gitlabresource[.]com", firstSeen: "2026-12-10", lastVerified: "2026-12-11", status: active, confidence: high, note: "Reporting endpoint" }
  - { type: url, value: "hxxp://149[.]104[.]83[.]63/x.ps1", firstSeen: "2026-12-10", lastVerified: "2026-12-11", status: active, confidence: high }
  - { type: url, value: "hxxp://149[.]104[.]83[.]63/i.ps1", firstSeen: "2026-12-10", lastVerified: "2026-12-11", status: active, confidence: high }
  - { type: url, value: "hxxp://130[.]94[.]109[.]54/x.ps1", firstSeen: "2026-12-10", lastVerified: "2026-12-11", status: active, confidence: high }
  - { type: url, value: "hxxp://130[.]94[.]109[.]54/i.ps1", firstSeen: "2026-12-10", lastVerified: "2026-12-11", status: active, confidence: high }
  - { type: url, value: "hxxps://gitlabresource[.]com/iis.js", firstSeen: "2026-12-10", lastVerified: "2026-12-11", status: active, confidence: high }
  - { type: string, value: "xmllite-installer/1.0", firstSeen: "2026-12-10", confidence: high, note: "User-Agent" }
  - { type: sha256, value: "1d40ff787d0c23b70fd2f2c16c1d863b0579a549ef3a02661d1022db64a6155c", firstSeen: "2026-12-10", confidence: high, note: "x.ps1" }
  - { type: sha256, value: "2d21e9a8eb5c3ce00c1e24486c2553aedc05797c79b63dd7be259a5f1aa063ef", firstSeen: "2026-12-10", confidence: high, note: "x.ps1" }
  - { type: sha256, value: "410fc85f881eb864ccb56e5a24f1a019d69253aaad2d339f904cc5d5b3149c26", firstSeen: "2026-12-10", confidence: high, note: "x.ps1" }
  - { type: sha256, value: "dffb8d9dabf39a4c7acde03b7874cd697293aaa0526be7363fe3c68e1e72b764", firstSeen: "2026-12-10", confidence: high, note: "i.ps1" }
  - { type: sha256, value: "51ff965d1bb755ce8f9da03e46202f75ed3875fadee1a6de7118cdf6971bcdc7", firstSeen: "2026-12-10", confidence: high, note: "xmllite.dll" }
  - { type: sha256, value: "23b12f9cd7a3250d26bd329e4e3691028abf51f9061d9e6e9fc2cda1c7f73432", firstSeen: "2026-12-10", confidence: high, note: "xmllite.dll" }
  - { type: sha256, value: "eae2c9fb5158fcf58135f32912c6d53cae8ddf8c7022593463630b21a9f82cfe", firstSeen: "2026-12-10", confidence: high, note: "potato-print.exe" }
  - { type: sha256, value: "ad6d7f9e0724d8706e6ac13fb8fa08117754d34e33b6be4ef033e1617060d808", firstSeen: "2026-12-10", confidence: high, note: "potato-print.exe" }
  - { type: sha256, value: "f8fdc09c8f71936a0787f50a78dc60c5a4f20f48143ebaff94772dd62358654f", firstSeen: "2026-12-10", confidence: high, note: "potato-print-x86.exe" }
  - { type: sha256, value: "b490223b9215fbc9f5f72b67650b7acd641abeaaa68830454a0bc1928ca679db", firstSeen: "2026-12-10", confidence: high, note: "potato-print-x86.exe" }
  - { type: sha256, value: "41896ee19fcf61ba0c0d0b04e27e9bd1742567139f1536b5b460058061bd70b1", firstSeen: "2026-12-10", confidence: high, note: "potato-efs.exe" }
  - { type: sha256, value: "1118d6bcd9762ebdfa7be0d1f95b8b26f381bc39e184769a54adecdeb5fd3513", firstSeen: "2026-12-10", confidence: high, note: "potato-efs.exe" }
  - { type: sha256, value: "77a30e91d45c03cf6e3ce19c98e0a8ceb2eb5577975a11312a2a9a15c38596ef", firstSeen: "2026-12-10", confidence: high, note: "potato-efs-x86.exe" }
  - { type: sha256, value: "0fdf7b06ac2dc8d08268a83600f0bdf605b20e173b1a35a2f98189526ef0319d", firstSeen: "2026-12-10", confidence: high, note: "potato-orcb.exe" }
  - { type: sha256, value: "24163ebec3a7e821100d1fbf2a95975c847d43ec9254691bfc4ffaa77652baa5", firstSeen: "2026-12-10", confidence: high, note: "potato-orcb.exe" }
  - { type: sha256, value: "6437ae016f4c10949e9111609c56390d04cda6adde7080732cf252e52d17f4ca", firstSeen: "2026-12-10", confidence: high, note: "potato-orcb-x86.exe" }
  - { type: sha256, value: "28e71b49413b2f85154be7c66f1e3df37ebef35761a4d4ce9a35cfbefba4b3e0", firstSeen: "2026-12-10", confidence: high, note: "potato-orcb-x86.exe" }
  - { type: sha256, value: "6ccebd79320f20f0d1841c7b2661fc55f16be8dcc85e4d9f906fd3bc71def8dd", firstSeen: "2026-12-10", confidence: high, note: "jp64o.exe" }
  - { type: sha256, value: "725225fe02b687aa341f48fe3314f60e4e32b1e510c58b73da59a4ed54caf856", firstSeen: "2026-12-10", confidence: high, note: "spoolsvc.exe" }
  - { type: sha256, value: "377083d8801ca22df06ad3ff632988c062f3daaa398c85de7306b8d557bea7d1", firstSeen: "2026-12-10", confidence: high, note: "spoolsvc.exe" }
  - { type: sha256, value: "7bec02187477fa1531efc89b73b47fb2346930687815a507d4192efa4f002884", firstSeen: "2026-12-10", confidence: high, note: "svcnet.exe" }
  - { type: sha256, value: "e75e531b390f509ef6c1a63335f424c58fddf6b238d63c57243617bb5ba789bd", firstSeen: "2026-12-10", confidence: high, note: "svcnet.exe" }

tlp: CLEAR
draft: false
---

## Introduction

Microsoft published the security advisory for CVE-2026-142748 [[1]](#ref-1) on December 8, 2026; the security community calls the vulnerability NemesIIS. The flaw is in the ASP.NET component of .NET Framework, carries a CVSS 3.1 score of 9.8 (Critical), and affects Windows servers running IIS with ASP.NET enabled. An unauthenticated attacker only needs to send a crafted HTTP request to execute arbitrary code on the target server.

Starting on the afternoon of December 9, the OIS threat response team detected a steady stream of attempts to exploit the vulnerability, against targets in government, manufacturing, wholesale, and other sectors. After a public exploit [[7]](#ref-7) appeared on GitHub on December 9, exploitation attempts began at scale. On further analysis we confirmed that at least three separate attack operations are using this vulnerability for large-scale automated attacks.

One of these operations deserves particular attention. The attacker first exploits the vulnerability with an automated red-team framework and, once the target is confirmed exploitable, drops a malware loader to deploy BadIIS. BadIIS is a malicious IIS module that manipulates the compromised server's HTTP traffic, steering visitors to illegal gambling sites or malware delivery sites. It trades on the victim website's existing search engine reputation and traffic to achieve black hat search engine optimization (black hat SEO).

This article analyzes the payloads and malware used in that operation, reconstructs the full chain from automated exploitation and malware delivery to IIS traffic hijacking, and looks at how the attacker folded a newly disclosed vulnerability into an existing attack system within a short time, making it one more part of a black hat SEO revenue operation.

> This research is based on the NemesIIS attack activity observed by the OIS threat response team between December 9 and 11, 2026, and on malware samples obtained during the research period. It combines attack log analysis, malware reverse engineering, comparison of differences between sample versions, infrastructure analysis, and public threat intelligence to reconstruct the technical characteristics of this activity.
>
> The attack behavior described here includes both activity we actually observed and potential capabilities confirmed through malware analysis. Functions that we have not observed being executed are presented as capability analysis or intelligence assessment, not as intrusions that have taken place.
>
> To protect affected organizations, this article does not disclose information that could directly identify victims.

## Attack analysis

The figure below shows the infection flow from exploitation of NemesIIS to the BadIIS implant.

![Infection chain from NemesIIS to BadIIS](./infection-chain.png)

*Figure 1: The infection chain from NemesIIS exploitation to the BadIIS implant.*

## 1. Initial access

At the start of this operation, the attacker uses an automated red-team framework for vulnerability scanning and exploits NemesIIS along the way. Once the vulnerability is confirmed, cmd and PowerShell commands are run through w3wp.exe:

1. Download x.ps1 from `hxxp://149[.]104[.]83[.]63/x.ps1` and save it as C:\Windows\Temp\b.dat.
2. Rename b.dat to b.ps1.
3. Use `reg add` to change the current user's PowerShell execution policy to Bypass.
4. `powershell -NoProfile -WindowStyle Hidden -File C:\Windows\Temp\b.ps1 -Detachneng`.

These commands free the follow-on attack script from execution policy restrictions and run the `b.ps1` script in a hidden window.

During the attack, every command is wrapped as `"cmd" /c (…) > %TEMP%\o 2> %TEMP%\e & echo NEMESIIS-END>>%TEMP%\o`. This wrapper is a variant of the one in the public GitHub PoC [[7]](#ref-7), and was likely adapted from the code that project provides.

## 2. x.ps1: privilege escalation and tool deployment

Next, `x.ps1(b.ps1)` runs. The script calls itself potato-oneclick.ps1 and is a customized, automated Potato privilege-escalation bundle that combines reconnaissance, privilege escalation, and command execution. The script explicitly targets the IIS worker process, which shows the developer had a very specific use case in mind.

![Help comment and parameter block at the top of x.ps1](./x-ps1-synopsis.png)

*Figure 2: The help comment and parameter block at the top of x.ps1; the script calls itself potato-oneclick.ps1.*

The comment describes four functions:

1. Recon: OS build, spooler/efs/w3svc state, AV processes, privileges, identity.
2. Plan: pick the technique order for this build and service state.
3. Escalate: use an embedded payload (spawning a process), or an in-memory .NET assembly combined with Task Scheduler.
4. Action: run the command as SYSTEM and write the result to the current directory.

In the previous stage the attacker launched the script with the `-Detachneng` parameter; we think the attacker simply made a typo. Had `-Detach` been used as intended, the script would relaunch itself in the background through WMI with the working directory set to the script's folder, and the parent process would be WmiPrvSE.exe. If WMI fails, it falls back to creating a one-time scheduled task named `XmJob<1000~9999>` with schtasks.

![x.ps1 code that handles the -Detach parameter](./x-ps1-detach.png)

*Figure 3: The x.ps1 code that handles `-Detach`: relaunch in the background through WMI first, and create an `XmJob` scheduled task if that fails.*

In this case, without `-Detach`, x.ps1 runs directly under w3wp in the `inetsrv` directory, where the application pool identity cannot write the files needed later. A comment in a version released a few hours later mentions this very problem and fixes it. In addition, an application pool identity normally lacks permission to create a SYSTEM scheduled task, so the schtasks fallback would mostly fail as well.

Beyond `-Detachneng`, we found several more bugs in the script's design that affect the attack flow. As a result, while sampling from the attacker we saw the operator repeatedly fixing the malicious script and adding features.

### Stage 1: Environment reconnaissance

The script first checks privileges. If `SeImpersonatePrivilege` is enabled (which is usually the case for IIS services), privilege escalation with the [Potato family of tools](https://hacktricks.wiki/en/windows-hardening/windows-local-privilege-escalation/roguepotato-and-printspoofer.html) is possible:

```
whoami
whoami /priv
```

Notably, when the script uses `whoami /priv` to evaluate `SeImpersonatePrivilege`, it recognizes both the English `Disabled` and the Simplified Chinese `已禁用`, which is assembled from Unicode characters. This means the tool was designed to be compatible with Simplified Chinese Windows environments, either because hosts running Simplified Chinese are also treated as targets, or because of the developer's own environment.

It then collects system information through .NET APIs and PowerShell cmdlets, and checks whether the following antivirus services are present:

| Hard AV process | Product            |
| --------------- | ------------------ |
| `ccSvcHst`      | Symantec           |
| `MsMpEng`       | Microsoft Defender |
| `avp`           | Kaspersky          |
| `SavService`    | Sophos             |
| `ekrn`          | ESET               |
| `mcshield`      | McAfee             |

If any of these antivirus products is detected, the script switches to the in-memory task mode (using a scheduled task so the execution chain is harder to detect directly).

### Stage 2: Potato privilege escalation

The script carries several privilege-escalation modules, stored inside the script as base64. When used, a module is decoded and dropped into the current directory as `svc_<embedded payload name>`, disguising it as a system service.

| Embedded payload name  | Purpose                                                                                           |
| ---------------------- | ------------------------------------------------------------------------------------------------- |
| `jp64o.exe`            | JuicyPotato-type escalation                                                                       |
| `potato-print.exe`     | Print-type escalation                                                                             |
| `potato-efs.exe`       | EFS-type escalation                                                                               |
| `potato-orcb.exe`      | ORCB-type escalation (GodPotato)                                                                  |
| `potato-print-x86.exe` | x86 Print escalation                                                                              |
| `potato-efs-x86.exe`   | x86 EFS escalation                                                                                |
| `potato-orcb-x86.exe`  | x86 ORCB escalation                                                                               |
| `spoolsvc.exe`         | In-memory .NET escalation module; also able to create accounts, enable Remote Desktop, and dump lsass |

Which modules actually run depends on the Windows build, process architecture, service state, and antivirus findings from Stage 1; the script selects **several** escalation methods.

| Condition                         | Order                         |
| --------------------------------- | ----------------------------- |
| AV other than Defender present    | task → memspawn → efs → print |
| build ≥ 17763 (≥ Server 2019)     | orcb → efs → print            |
| build ≤ 9200 (≤ 2008 R2)          | juicy                         |
| 32-bit process                    | print → orcb                  |
| Otherwise                         | print → efs → orcb            |

After each escalation attempt, the script verifies its identity with `cmd.exe /c whoami`. If it gets `nt authority\system`, it moves on to the installation flow. If every attempt fails, the script logs the error and exits.

### Stage 3: Download the second-stage payload

In this stage the script downloads from `hxxp://149[.]104[.]83[.]63/i.ps1`, which is set in its parameter table, and saves the file as `xm_<6 chars>.ps1`.

### Stage 4: Disable protection and launch the installer

After downloading i.ps1, x.ps1 writes the bootstrap script embedded in it to `xm_boot_<6 chars>.ps1` and runs it as SYSTEM. The bootstrap script does the following, in order:

1. Create the `C:\ProgramData\<6 chars>\` folder.
2. Use `Add-MpPreference` to add that folder and `powershell.exe` to the Microsoft Defender exclusion list.
3. Use `Set-MpPreference` to turn off real-time protection and script scanning.
4. Copy i.ps1 to `C:\ProgramData\<6 chars>\<6 chars>.ps1`; if the copy fails, download it again as SYSTEM.
5. Run i.ps1 in a hidden window with the `-Detach` parameter.
6. Wait 10 seconds. If i.ps1 has not yet written the status file `C:\ProgramData\xmllite\install_status.txt`, run it again with `powershell -Version 2`. Our inference is that, because PowerShell 2.0 has no AMSI, the attacker uses it as a fallback for when disabling Defender fails.

After starting i.ps1, x.ps1 checks the status file every 2 seconds for up to 180 seconds, until `RESULT` appears in it, then copies the installation log back to its working directory.

![Bootstrap script embedded in x.ps1](./x-ps1-bootstrap-script.png)

*Figure 4: The bootstrap script embedded in x.ps1, which sets the Defender exclusions, turns off real-time protection, and launches i.ps1.*

### Stage 5: Close the entry point

Once i.ps1 is confirmed to have started, x.ps1 runs a single appcmd command as SYSTEM:

```
appcmd.exe set config -section:system.webServer/security/requestFiltering -+"denyUrlSequences.[sequence='..']" /commit:apphost
```

Once the setting takes effect, IIS rejects any request whose URL contains `..`. The NemesIIS exploit request path contains `..`, so other attackers can no longer get into this host through the same vulnerability, and incident responders may also conclude it has been patched because no further anomalies appear.

### Stage 6: Clean up traces and report

Finally, x.ps1 runs `cl_<6 chars>.bat` as SYSTEM. It deletes `*.ps1`, `xm_*.bat`, `xm_*.txt`, and `potato_probe_*.txt` under the script's folder and `C:\Windows\Temp\`, and removes the `C:\ProgramData\<6 chars>\` folder.

The cleanup in this script misses some items, so the following files stay on the host:

| File                                                        | Contents                                                |
| ----------------------------------------------------------- | ------------------------------------------------------- |
| `job_status.txt`                                            | x.ps1's step-by-step progress log                       |
| `svc_*.exe`, `jp_*.cmd`                                     | Escalation binaries and the JuicyPotato command file    |
| `install_status_<6 chars>.txt`, `install_log_<6 chars>.log` | Installation status and log copied back from i.ps1      |

The changes to Defender and IIS settings are not reverted either.

Throughout the flow, x.ps1 reports its progress at each key step with an HTTPS POST to `hxxps://gitlabresource[.]com/iis.js`. The User-Agent is fixed as `xmllite-installer/1.0`, the event name is `oneclick_stage`, and the body includes the hostname, domain, operating system, and bitness. A complete run reports at least 5 times:

| Reported status                               | When                                    |
| --------------------------------------------- | --------------------------------------- |
| `sys=<technique>`                             | Escalation succeeded                    |
| `boot=<technique>`                            | Bootstrap script started                |
| `stage=<last line of the status file>`        | Installation finished or wait timed out |
| `fix=applied` / `fix=already`                 | Entry point closed                      |
| `install=<status>\|fix=<status>\|cleanup=ok`  | Everything finished                     |

When a report fails, the script simply ignores it and the rest of the flow is unaffected. Blocking gitlabresource[.]com therefore cannot be treated as completing containment.

### Continuous revisions

We sampled several times on December 10 and saw at least three versions of x.ps1 appear on the delivery host within one day:

| Version | First seen (UTC+8) | Difference                                                                  |
| ------- | ------------------ | --------------------------------------------------------------------------- |
| 1       | 12/10 05:14        | The version this article mainly analyzes                                    |
| 2       | 12/10 09:04        | Downloads i.ps1 from a second delivery host, `130[.]94[.]109[.]54`, instead |
| 3       | 12/10 17:11        | Fixes execution problems and adds anti-forensics                            |

Main changes in version 3:

- A comment notes that when the script runs from IIS, the inherited working directory `inetsrv` is not writable, so it now probes candidate temporary directories one by one for write access.
- When Defender is present it switches to the in-memory memspawn and memefs techniques, and adds a .NET version of EfsPotato (`svcnet.exe`).
- After the implant is in place it runs `wevtutil cl` as SYSTEM to clear the Application, System, and Security event logs.
- The timestamps of the embedded PE files are changed to fake dates between 2019 and 2024, and the .NET programs' type names and description strings differ in every build.
- It reserves a mechanism for embedding `install.ps1`, so i.ps1 would no longer need to be downloaded from the network (not yet enabled in this version).

![Writable-directory test function in version 3 of x.ps1](./x-ps1-v3-stage-dir.png)

*Figure 5: The writable-directory test added in version 3 of x.ps1; the comment explains the problem of `inetsrv` not being writable.*

These fixes show the attacker keeps adjusting the tooling based on real-world results while the operation is under way.

## 3. i.ps1: the BadIIS installer

i.ps1 is launched with SYSTEM privileges by Stage 4 of x.ps1 in the previous phase, and acts as the installer for the BadIIS module in the infection chain.

![Code for the -Check and -PreCheck modes of i.ps1](./i-ps1-precheck.png)

*Figure 6: The `-Check` and `-PreCheck` modes of i.ps1, which check privileges, the IIS version, and the bitness of w3wp.exe before installation.*

The module itself is gzip-compressed, then base64-encoded and embedded in the script; its internal version string is `v2026.12.10.4`. x.ps1 runs i.ps1 with the `-Detach` parameter (spelled correctly this time). i.ps1 first relaunches itself in the background through WMI, then carries out the installation step by step, writing its progress to `C:\ProgramData\xmllite\install_status.txt`:

| Status         | Action                                                                                               |
| -------------- | ---------------------------------------------------------------------------------------------------- |
| `START`        | Confirm it is running with administrator privileges                                                  |
| `DETACHED`     | Relaunch in the background through WMI; the parent process is WmiPrvSE.exe                           |
| (none)         | Unpack the module to `%TEMP%\xmllite_<timenow>.dll` and check its PE format, size, and SHA-256        |
| `STOPPING_IIS` | Kill w3wp.exe and stop W3SVC, WAS, and AppHostSvc                                                    |
| `COPIED`       | Back up existing files, then write the module as `C:\Windows\System32\inetsrv\xmllite.dll`            |
| `STARTING_IIS` | Restart IIS and run a health check                                                                   |
| `SCANNING`     | Scan the inetsrv folder once more                                                                    |
| `RESULT: OK`   | Installation complete                                                                                |

When installation completes, i.ps1 sends an `xmllite_install` event to `hxxps://gitlabresource[.]com/iis.js`. The body includes every IP and MAC address on the host, the output of `appcmd list site`, the XML configuration of sites and application pools, the list of IIS modules, and the module's path and SHA-256. The site configuration contains the domains and ports bound to each website, so once the operator has this information they know which URL to connect to later to control the module.

During installation, i.ps1 also sets the module's PE timestamp and file times to match `iiscore.dll`.

i.ps1 additionally offers modes such as `-Uninstall`, `-PreCheck`, `-Check`, `-Info`, and `-ListBackups`, which shows it is an operations tool meant for the operator to use repeatedly across many hosts.

## 4. xmllite.dll: the BadIIS SEO module

### Loading

On a normal Windows system, xmllite.dll lives in `C:\Windows\System32\`, and the `inetsrv` folder does not contain this file. Because w3wp.exe is located in `inetsrv`, it searches its own folder first when loading DLLs. The attacker abuses this search order and places the malicious module as `inetsrv\xmllite.dll` to carry out DLL hijacking.

The DLL exports both `RegisterModule`, used by native IIS modules, and six functions of the genuine xmllite, including `CreateXmlReader`. Calls to the xmllite functions are forwarded to the system's original xmllite.dll, so IIS keeps working normally and the implant is unlikely to be noticed through execution failures.

### SEO functions

When the infected server is visited, the module first determines where each request comes from, then decides how to respond:

- Search engine crawlers: it injects a title, description, keywords, and a large number of links into the page, and also injects a sitemap, robots.txt, and OpenSearch. The victim website's search ranking and reputation are thereby used to promote the operator's sites.
- Visitors arriving from a search engine click: they are redirected to the URL set by the operator (`jumpurl`).

The page templates switch by language, with Vietnamese (`vi`) and Brazilian Portuguese (`pt-BR`) built in. The module can also generate a page imitating the Cloudflare verification screen; the CSS it needs is served by the module itself at `/lib/base.css`, which is also why i.ps1 moves the website's original `lib\base.css` out of the way.

The CSS for this fake Cloudflare page contains a comment in Simplified Chinese:

![Simplified Chinese comment in the CSS embedded in the module](./cloudflare-css-comment.png)

*Figure 7: The Simplified Chinese comment in the CSS embedded in the module.*

```
偏差④：固定高65px→弹性，验证态长文案不拥挤（样本原文 :1364 为固定高）
Deviation ④: Fixed height of 65px → Flexible, to ensure that long text in the validation state isn’t cramped (Sample original text: 1364 has a fixed height)
```

The phrase "样本原文" (original sample text) together with numbered deviation records indicates the author copied a real Cloudflare page and modified it deliberately.

### Core payload

Reverse engineering xmllite.dll, we found that besides its SEO functions it is also a complete remote-control backdoor. It lets the attacker connect in to the victim website to issue commands, so no fixed C2 is visible in its network behavior.

### The config.dat configuration file

The module looks for its configuration file in three locations, in order:

1. `C:\ProgramData\xmllite\config.dat`
2. `C:\Windows\Temp\xmllite\config.dat`
3. `%TEMP%\xmllite\config.dat` of the application pool identity

The configuration file looks like this:

```
XMC1
1
<serial number>
<HMAC-SHA256, 64 hex characters>
<base64 of the RC4 ciphertext>
```

> Because the keys contain intelligence-relevant content, they are masked here.

The HMAC-SHA256 key is hard-coded as `Get_Me_Tg_F*******` and is computed over `1|<serial number>|` followed by the ciphertext. The body is encrypted with RC4 using the hard-coded key `@f*******`. Once decrypted, it is a JSON configuration with fields such as the redirect URL, external domains, and the management channel path and key. When the operator pushes a new configuration, the module first writes `config.dat.tmp` and then swaps it in as `config.dat`, so the configuration remains effective after IIS restarts.

Because both keys are hard-coded in the DLL, once config.dat is found on a victim host the operator's full configuration can be decrypted offline, yielding new network indicators.

### Management channel

Every request entering IIS passes through the module first; only when the request path matches the operator-specified `ws_path` does it enter the management channel. Authentication works as follows:

- The request must carry four headers: `X-Token`, `X-Timestamp`, `X-Nonce`, and `X-Auth-Version`.
- Version 1 authentication: `X-Token` is an HMAC-SHA256 (64 hex characters) computed over the request body with the configured `ws_psk` as the key.
- Version 2 authentication (`X-Auth-Version: 2`): verification uses the password salt, verifier, and iteration count from the configuration; no plaintext password is stored in the configuration file.
- Requests that pass authentication are remembered for 1 hour, and replaying the same request within that window is rejected.
- Failed authentication returns `403 Forbidden`; success returns `200` with `application/octet-stream`.

The request body is additionally encrypted with ChaCha20-Poly1305, with the session key derived from `ws_psk`.

### Command set

The first byte of the decrypted traffic is the command code, and the dispatch function sub_2C23C2197 performs different functions depending on it:

![Decompiled command dispatch function](./command-dispatch.png)

*Figure 8: The command dispatch function branches on the command code.*

| Code          | Function                                                                       |
| ------------- | ------------------------------------------------------------------------------ |
| `0x10`        | Run a command; routed to the SYSTEM shell once a SYSTEM token has been obtained |
| `0x11`        | Query whether a SYSTEM token has been obtained                                 |
| `0x13`        | Connectivity test                                                              |
| `0x21`~`0x24` | Read file, write file, delete file, create folder                              |
| `0x31`        | Kill a process by PID                                                          |
| `0x41`        | Adjust the feature that removes other webshells                                |
| `0x50`        | Open a TCP tunnel (requires WebSocket)                                         |
| `0x70`~`0x7D` | SEO statistics and list pushes                                                 |
| `0xE0`        | Update page content by language                                                |

The command codes are grouped by function (`0x1x` system, `0x2x` files, `0x3x` processes, `0x4x` settings, `0x7x` SEO), which shows a planned protocol. An attacker who holds `ws_path` and `ws_psk` can run arbitrary commands as SYSTEM on the victim host, read and write files, and open TCP tunnels.

### The module escalates on its own

The module runs inside w3wp.exe as the application pool identity, and the SYSTEM privileges x.ps1 obtained during installation do not carry over. The module therefore escalates again by itself. `Elev_Init` first confirms the token has `SeImpersonatePrivilege`, then tries three methods in order:

1. **Impersonating the WAS IPC pipe:** it extracts the `iisipm` named pipe that w3wp.exe uses to talk to WAS from the w3wp.exe command line, enumerates its own process handles to find that pipe, calls `ImpersonateNamedPipeClient`, and checks whether what it obtained is SYSTEM. This method needs neither the Print Spooler, EFS, nor DCOM.
2. **Creating its own named pipe:** it creates a named pipe and waits for a SYSTEM service to connect, a Potato-style approach.
3. **Token theft:** it enables `SeDebugPrivilege`, enumerates processes, and opens a SYSTEM process to take its token.

Once it has a SYSTEM token, the module starts `cmd.exe /Q /K` with `CreateProcessWithTokenW`, with standard input and output attached to anonymous pipes, and executes commands through those pipes.

![Decompiled handler for command 0x11](./cmd-0x11-system-token.png)

*Figure 9: Command `0x11` reports whether a SYSTEM token has been obtained.*

## 5. Post-exploitation

Once the module is implanted, the attacker's use of the victim host falls into three layers. We have not yet observed the operator actually issuing commands after implantation; what follows assesses the possible uses based on the tooling's capabilities:

1. **Black hat SEO revenue:** the operator pushes configuration and lists through the management channel to decide what gets injected and where visitors are redirected. The configuration is stored encrypted as config.dat and stays effective after IIS restarts.
2. **Exclusive ownership of the host:**
   - x.ps1 closes the NemesIIS entry point with `denyUrlSequences`.
   - The module has a built-in feature for removing other attackers' webshells. Its configuration file is `C:\ProgramData\xmllite\clean.ini`, with three modes: report, quarantine, and delete. It scans the physical paths of IIS sites and `\inetpub\wwwroot`, scores files on strings such as `eval($_post`, `assert(`, `shell_exec`, `wscript.shell`, `frombase64string`, and `assembly.load`, moves suspicious files to `C:\ProgramData\xmllite\quarantine\<time>`, and records them in `manifest.jsonl`. The operator can also adjust these settings remotely with command `0x41`.
3. **Full control:** an operator holding the management channel key can run arbitrary commands as SYSTEM, read and write files, kill processes, and open TCP tunnels. Add the account creation, Remote Desktop enablement, and lsass dumping built into spoolsvc.exe, and the attacker is able to repurpose these hosts for lateral movement and other uses.

## Attribution

### Infrastructure

Looking up `gitlabresource[.]com`, we found the domain was registered 8 months before NemesIIS became public. This suggests the attacker may have had established infrastructure for some time, with NemesIIS merely a newly added intrusion channel. The domain sits behind Cloudflare, so its real IP address cannot currently be determined.

When visited directly, the home page returns a 302 redirect to the official gitlab.com, and a GET request to `/iis.js` only returns 404.

| Indicator              | Role                 | Observation                                                                                                                                             |
| ---------------------- | -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `149[.]104[.]83[.]63`  | Delivery host        | LightNode, Vietnam; nginx, default page as the home page                                                                                                |
| `130[.]94[.]109[.]54`  | Mirror delivery host | LightNode, Brazil; nginx version, i.ps1 hash, and update time all identical to the first host; also recorded scanning the internet on December 10       |
| `gitlabresource[.]com` | Reporting endpoint   | Registered April 20, 2026; hosted behind Cloudflare                                                                                                     |

### Attribution assessment

We refer to this attacker as the "NemesIIS-VBS-xmllite cluster." In its report updated on December 10 [[2]](#ref-2), Symantec describes the same activity as the first set of intrusions in its "NemesIIS-VBS" section and calls it an unidentified actor. Cisco Talos, in its NemesIIS advisory updated the same day [[3]](#ref-3), also lists the command that downloads x.ps1 and both delivery hosts, and labels x.ps1 as an installer script for a Potato privilege-escalation tool; its list of hashes, which carries no file names, includes two that match the second version of x.ps1 and the i.ps1 we obtained. Both reports focus on intrusion commands and IOCs and say little about the inner workings of x.ps1, i.ps1, and xmllite.dll. Symantec describes i.ps1 as a script that installs a PowerShell Empire-derived implant and disables Defender; based on our analysis of the samples, what i.ps1 actually installs is the BadIIS module disguised as xmllite.dll.

At present we assess with high confidence that the xmllite cluster profits from black hat SEO, and with moderate confidence that it is a Simplified Chinese-speaking criminal group:

- **Objective:** the module's main functions are SEO injection and redirection, and its development path is `/root/seo-docs/`.
- **Language:** x.ps1 evaluates Simplified Chinese system messages such as "已禁用" (disabled) and "重复" (duplicate), and the CSS of the fake Cloudflare page contains Simplified Chinese comments.
- **Preparation:** the reporting domain was registered back in April.
- **Development capability:** integration was completed within two days of the vulnerability advisory, the tooling was revised several times within a day, and fixes addressed problems actually encountered.
- **Victim distribution:** the sources and file names of open-source samples carry leads pointing to Vietnam and Brazil, and the module's templates have Vietnamese and Brazilian Portuguese built in.

We compared it with publicly known BadIIS groups:

| Group                                 | Comparison                                                                                                                                                                                                                                                                                                                                                                                                              |
| ------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Cisco Talos UAT-8099 [[8]](#ref-8) | Similar tradecraft (account creation, Remote Desktop, lsass dumping, squeezing out other attackers). However, based on our comparison of 22 public samples, UAT-8099's BadIIS is compiled with MSVC, exports only `RegisterModule`, and has its C2 hard-coded; the xmllite cluster's module is compiled with MinGW, disguises itself as xmllite.dll while forwarding the genuine functions, and has no hard-coded C2. Their imphash and vhash values do not match either |
| ESET GhostRedirector [[9]](#ref-9) | Also uses a .NET rewrite of EfsPotato, and its victims likewise include Vietnam and Brazil. But there is no overlap in tooling or infrastructure                                                                                                                                                                                                                                                                        |
| Unit 42 CL-UNK-1037 [[10]](#ref-10), Elastic REF4033 [[11]](#ref-11) | No overlap with publicly available IOCs                                                                                                                                                                                                                                                                                                                                                                                 |

Taking all of this together, we assess the xmllite cluster to be a black hat SEO group that has not yet been publicly named; the evidence so far is not sufficient to attribute it to a known group.

In addition, the two keys hard-coded in the module, `Get_Me_Tg_F*******` and `@F*******`, read as if they point to a Telegram account. We looked it up and confirmed the account exists, and Telegram shows it was online recently, but we cannot currently confirm the relationship between the account holder and this attacker.

![Telegram account matching the text of the keys](./telegram-account.jpg)

*Figure 10: The Telegram account matching the text of the keys (username masked).*

### How this differs from other NemesIIS attack operations

After NemesIIS went public, multiple groups of attackers used the same public PoC, so links between them need to be judged carefully:

- In the same report [[2]](#ref-2), Symantec separately lists activity that uses `cve.exe`, GodPotato, and Cobalt Strike. That activity is linked to the xmllite cluster only through the output marker of the public PoC; the tooling and infrastructure are different, and we do not treat the two as the same group.
- Among the variants catalogued by Field Effect [[5]](#ref-5) is one carrying the `ARTEX-P5-` marker. This marker also appears on other sources exploiting NemesIIS, and it has no overlap with the xmllite cluster's tooling.
- Cisco Talos [[3]](#ref-3) observed attackers who, after exploiting NemesIIS, used AI-assisted penetration frameworks such as ARTEX to deploy AV/EDR killers and webshells (`179[.]43[.]175[.]22`); Cynet [[6]](#ref-6) recorded activity carrying the `ARTEX-FLEET-` marker dropping webshells and the FleetAgent remote access trojan. The Talos advisory lists indicators for this activity alongside those of the xmllite cluster, but the two share no tooling or infrastructure.

## Protection and detection

### Protection recommendations

1. **Install the patch and reboot:** we observed hosts that had the update applied but had not yet been rebooted being compromised again. Always reboot after patching.
2. **Confirm patch status by KB:** the `denyUrlSequences ".."` setting applied by the attacker makes vulnerability scans judge a host as patched; confirm against the installed KBs instead.
3. **Turn on Defender tamper protection:** and alert on changes to the `MpPreference` exclusion list and to real-time protection.
4. **Remove Windows PowerShell 2.0:** to stop attackers from bypassing AMSI and script block logging with `powershell -Version 2`.
5. **Forward logs in real time:** forward Windows event logs to a SIEM or XDR platform in real time so they cannot be wiped locally.
6. **Monitor the inetsrv folder:** apply file integrity monitoring to `C:\Windows\System32\inetsrv\`; under normal conditions no new DLLs appear in this folder.

### Detection recommendations

The table below covers this attack, ordered from most to least resistant to variants:

| Priority | Detection point | When it stops working |
| -------- | --------------- | --------------------- |
| 1 | A DLL not signed by Microsoft appearing in `C:\Windows\System32\inetsrv\`; a DLL that exports both `RegisterModule` and `CreateXmlReader` | The second item fails if a different DLL name is impersonated |
| 2 | w3wp.exe spawning cmd.exe or powershell.exe; PowerShell running as SYSTEM executing `Add-MpPreference -ExclusionProcess powershell.exe` or `Set-MpPreference -DisableRealtimeMonitoring`; `powershell -Version 2`; `appcmd … denyUrlSequences` executed as SYSTEM | Child process names and arguments change if a different escalation or implant tool is used |
| 3 | WmiPrvSE.exe spawning powershell.exe with `-Worker -JobFile` on the command line; consecutive `wevtutil cl` executions followed by Security 1102 and System 104 events | Fails as soon as the parameter names change |
| 4 | Traces of the running module: a persistent `cmd.exe /Q /K` running as SYSTEM; `C:\ProgramData\xmllite\config.dat.tmp` being swapped in as `config.dat`; the same uncommon path appearing repeatedly in IIS logs with 200 or 403 responses; where the WAF logs headers, a 64-hex-character `X-Token` appearing together with `X-Auth-Version`, `X-Nonce`, and `X-Timestamp` | The shell arguments, file names, and header names are hard-coded, so this only fails after a recompiled new version |
| 5 | IIS logs: cs-uri-stem containing `Shared+Sub+New`, `#If+P=0`, or `WinSxS/amd64_netfx4-aspnet_webadmin`; cs(User-Agent) exactly `Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)` with cs-uri-query equal to `x` | Fails once the attacker changes the User-Agent or how the payload is written |
| 6 | Network: `gitlabresource[.]com` (block by DNS, SNI, and URL); User-Agent `xmllite-installer/1.0`; the IPs of the two delivery hosts | Fails if the domain changes or an embedded install script is used |
| 7 | File hashes | Change with every build |

In addition, every successful exploit request causes w3wp.exe to start vbc.exe to compile the page, leaving `App_Web_*.dll` under `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\`. These DLLs retain the attacker's exploit code and can serve as evidence of intrusion.

## Conclusion

In this operation, NemesIIS was not the starting point from which the attacker built a whole toolset; it was a new intrusion channel added to an existing black hat SEO revenue system. Given a reporting domain registered eight months before the vulnerability went public, and a malicious module with complete installation, operations, and remote management features, we assess that the attacker already had substantial tooling and infrastructure in place before this disclosure and can integrate a newly public vulnerability into an existing attack workflow in a short time.

During the research we also saw that the attacker is not simply mass-deploying fixed malware. While the operation is in progress, they keep fixing bugs, improving environment compatibility, and adding anti-forensics. Notably, the attacker even closes the very vulnerability they used once the malware is implanted, and uses the malicious module to remove other webshells that may be present. This behavior shows that, for attackers of this kind whose goal is long-term profit, gaining control of a host is only the first step; maintaining exclusive control of the victim host may be what really matters to their ongoing operations.

Furthermore, although the main objective of this attack is assessed to be black hat SEO, the implanted BadIIS module already has privilege escalation, remote command execution, file operations, and network tunneling capabilities. Besides being used for search engine traffic hijacking, a victim host may also become a stepping stone for later credential theft, lateral movement, or other attack operations. The severity of an incident should therefore not be underestimated just because of the attacker's current profit motive.

For defenders, this incident also highlights an issue worth noting: a vulnerability that can no longer be exploited, a website that still runs normally, and even the absence of further anomalous outbound connections do not mean a host has not been compromised. Besides shortening the time from vulnerability advisory to completed patching, organizations should also investigate retroactively for intrusions that may have occurred before patching, to confirm whether the attacker has already established persistent access.

The OIS threat response team will continue to track the NemesIIS-VBS-xmllite cluster's tooling evolution, infrastructure, and follow-on operations.

## References

1. <span id="ref-1"></span>Microsoft Security Response Center, "[CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)," 2026-12-08.
2. <span id="ref-2"></span>Symantec Threat Hunter Team, "[NemesIIS and IIS2Bleed: Critical Microsoft IIS Flaws Put Web Servers at Risk](https://www.security.com/threat-intelligence/nemesiis-iis2bleed-iis-vulnerabilities)," updated 2026-12-10.
3. <span id="ref-3"></span>Cisco Talos, "[CVE-2026-142748 (NemesIIS) and CVE-2026-145705 (IIS2Bleed)](https://blog.talosintelligence.com/cve-2026-142748-nemesiis-exploitation/)," published 2026-12-09, updated 2026-12-10.
4. <span id="ref-4"></span>Rapid7, "[NemesIIS (CVE-2026-142748): Critical Unauthenticated Remote Code Execution In Microsoft .NET Framework](https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework/)," 2026-12-09.
5. <span id="ref-5"></span>Field Effect, "[Mass exploitation of NemesIIS (CVE-2026-142748) against IIS servers](https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748)," published 2026-12-09, updated 2026-12-10.
6. <span id="ref-6"></span>Cynet, "[Beyond Recon: What Cynet Telemetry Reveals About NemesIIS (CVE-2026-142748) Ransomware Staging, ARTEX-FLEET, and Active Post-Exploitation](https://www.cynet.com/blog/beyond-recon-what-cynet-telemetry-reveals-about-nemesiis-cve-2026-142748-ransomware-staging-artex-fleet-and-active-post-exploitation/)," 2026-12-10.
7. <span id="ref-7"></span>AabyssZG, "[NemesIIS-CVE-2026-142748](https://github.com/AabyssZG/NemesIIS-CVE-2026-142748)" (public PoC on GitHub), 2026-12-09.
8. <span id="ref-8"></span>Cisco Talos, "[UAT-8099: Chinese-speaking cybercrime group targets high-value IIS for SEO fraud](https://blog.talosintelligence.com/uat-8099-chinese-speaking-cybercrime-group-seo-fraud/)," 2025-10-02.
9. <span id="ref-9"></span>ESET, "[GhostRedirector poisons Windows servers: Backdoors with a side of Potatoes](https://www.eset.com/blog/en/research/ghostredirector-poisons-windows-servers-backdoors-side-potatoes)," 2025-09-04.
10. <span id="ref-10"></span>Unit 42, "[Operation Rewrite: Chinese-Speaking Threat Actors Deploy BadIIS in a Wide Scale SEO Poisoning Campaign](https://unit42.paloaltonetworks.com/operation-rewrite-seo-poisoning-campaign/)," 2025-09-22.
11. <span id="ref-11"></span>Elastic Security Labs, "[BADIIS to the Bone: New Insights to a Global SEO Poisoning Campaign](https://www.elastic.co/security-labs/threat-command/badiis-to-the-bone-new-insights-to-global-seo-poisoning-campaign)," 2026-02-11.
