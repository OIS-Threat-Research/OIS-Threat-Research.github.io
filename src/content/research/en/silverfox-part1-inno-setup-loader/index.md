---
title: "Inside Silver Fox, Part 1: Payload Landing — the Invisible Loader Chain of Inno Setup and Pascal"
description: "Silver Fox APT wraps a malicious Pascal script inside an Inno Setup installer that performs environment reconnaissance, adds the entire C: drive to the Defender exclusion list, disables network adapters to block reporting, and then decrypts and drops the next-stage loader men.exe — this report reconstructs the landing stage of that seemingly normal installer."
published: 2026-02-11
authors: [dinlon5566]
reportId: OIS-2026-002

category: malware
attributionConfidence: high

lang: en
translationKey: silverfox-part1-inno-setup-loader
translationStatus: translated
translatedFrom: zh-TW

regions: [China, Taiwan, Japan, Korea, India, APAC]
industries: [Government, Critical infrastructure, Healthcare, Education & research, Finance, E-commerce, Gaming, Cybersecurity]
platforms: [Windows]

relatedEntities:
  - { type: actor, name: Silver Fox }
  - { type: malware, name: ValleyRAT }
  - { type: malware, name: KKRAT }
  - { type: technique, name: Inno Setup Pascal Script abuse }

mitre:
  - { tactic: Execution, id: T1204.002, note: Victim downloads and runs an Inno Setup installer disguised as messaging software }
  - { tactic: Execution, id: T1059, note: Abuses Inno Setup's embedded Pascal Script as a scripting execution framework }
  - { tactic: Execution, id: T1059.001, note: Uses PowerShell Add-MpPreference to set a Defender exclusion path }
  - { tactic: Execution, id: T1047, note: Queries Defender state, security processes, and network adapters via WMI and disables them }
  - { tactic: Discovery, id: T1518.001, note: Probes for the presence of MsMpEng, 360, QQ and other security software }
  - { tactic: Discovery, id: T1057, note: Enumerates processes such as MsMpEng.exe and 360tray.exe via WMI }
  - { tactic: Discovery, id: T1016, note: Collects and manipulates adapter configuration via Win32_NetworkAdapter }
  - { tactic: Defense evasion, id: T1027, note: Base64 encoding, LZMA compression, and password protection layer the payload }
  - { tactic: Defense evasion, id: T1140, note: Restores files during install via Base64 decode and password-protected extraction }
  - { tactic: Defense evasion, id: T1562.001, note: Adds the entire C:\ drive to the Windows Defender exclusion list }
  - { tactic: Defense evasion, id: T1562.006, note: Disables all network adapters when a security process is detected, blocking reporting and centralized analysis }

keyFindings:
  - Silver Fox has used this Inno Setup loader framework at scale since July 2025 and it remained active through December 2025; the sample here is a mid-evolution build that, roughly five months after collection (at time of writing), was still flagged by only 13 of 70 engines on VirusTotal.
  - The attacker treats Inno Setup's embedded Pascal Script as an execution framework, so unpacking, defense evasion, and reporting suppression all happen during "installation" — the first-layer file looks like ordinary software distribution.
  - "The script adds the entire C: drive to the Windows Defender exclusion list and, when it detects common Chinese security processes such as 360 or QQ, disables every enabled network adapter to cut off endpoint reporting and remote queries."
  - The next-stage loader men.exe is dropped to a fixed path, C:\ProgramData\WindowsData\, and launched alongside a legitimate LINE installer used as a decoy to keep the victim unaware.
  - Every sample in this loader framework shares the same extraction password, htLcENyRFYwXsHFnUnqK, which can serve as a cross-sample hunting pivot.

iocs:
  # File hashes
  - { type: md5, value: "7979B24EC49575A1F1A3367F7B888D0E", firstSeen: "2025-09", lastVerified: "2026-02-09", confidence: high, note: "hysij.exe — Inno Setup installer (main sample)" }
  - { type: md5, value: "0399D4A43E3343A938A9026FA4E1AF68", firstSeen: "2025-09", lastVerified: "2026-02-09", confidence: high, note: "men.exe — next-stage loader" }
  - { type: sha256, value: "7805188e266aa5ad28010ff02fb9dfa3ee163cb76131f636793c594d6610a89a", firstSeen: "2025-09", lastVerified: "2026-02-09", confidence: high, note: "CompiledCode.bin — malicious Pascal Script bytecode" }
  - { type: sha256, value: "5190c9a71e17771b693c4953d302bf27b0aff3d2744f10feb994636fad43f3f8", firstSeen: "2025-09", lastVerified: "2026-02-09", confidence: high, note: "funzip.b — Base64-encoded funzip.exe" }
  - { type: sha256, value: "14649123e05f47bd00bc994c819a894b9ab4bcdbcfdf0982e6275cde869770b0b", firstSeen: "2025-09", lastVerified: "2026-02-09", confidence: high, note: "main.xml — password-protected next-stage payload" }
  - { type: sha256, value: "82351bad16503d64e333cbbd99a30dbdcb68ca9f078a368d63b13b7a210f65ea", firstSeen: "2025-09", lastVerified: "2026-02-09", confidence: high, note: "Server.log" }
  - { type: sha256, value: "7ce9ee6c1dba672fa7c84c200db55aaf755bdd024258dc272141add97bacc4b7", firstSeen: "2025-09", lastVerified: "2026-02-09", confidence: high, note: "install_script.iss — install configuration" }
  - { type: sha256, value: "58a681af16a43d9af2f2e4f46c642116308bc8b2be67b851101b504b3b5b0131", firstSeen: "2025-09", lastVerified: "2026-02-09", confidence: moderate, note: "man.dat — padding file (bulks up size, low indicator value)" }
  # Host artifacts (confirmed in this case)
  - { type: path, value: "C:\\ProgramData\\WindowsData\\", firstSeen: "2025-09", lastVerified: "2026-02-09", confidence: high, note: "Fixed drop/execution directory — landing location for the decoy setup.exe and the loader men.exe" }
  - { type: path, value: "C:\\Users\\Public\\Pictures\\WindowsData\\", firstSeen: "2025-09", lastVerified: "2026-02-09", confidence: high, note: "Secondary directory created by the script, used to store Server.log" }
  - { type: string, value: "htLcENyRFYwXsHFnUnqK", firstSeen: "2025-09", lastVerified: "2026-02-09", confidence: high, note: "Extraction password for main.xml (-p argument), composed of two substrings; shared across all samples in this framework, usable as a cross-sample pivot" }
  - { type: md5, value: "4AD2FC6FFF2E693478EADC6793F76924", firstSeen: "2025-09", lastVerified: "2026-02-09", confidence: high, note: "setup.exe — legitimate official LINE installer, launched as a decoy (case artifact, not malicious)" }

tlp: CLEAR
draft: false
---

## Background

Since 2024 we have observed a large number of phishing sites impersonating LINE for PC, Telegram, and other messaging and office software in order to deliver remote-access trojans built on C2 frameworks such as ValleyRAT, KKRAT, and Sliver, mostly aimed at data theft, corporate espionage, and follow-on social engineering. This activity comes from the advanced persistent threat **Silver Fox**, an umbrella made up of multiple gray- and black-market groups across China and Southeast Asia. Its targets span China, Taiwan, Korea, Japan, India, and other Asia-Pacific countries, across a broad range of sectors — from government, critical infrastructure, healthcare, education and research, to finance, e-commerce, gaming, and the security industry itself.

We have tracked this threat entity for a long time and collected a large body of intelligence and malicious samples. Here we take one representative sample as a case study to demonstrate how to use a range of tools to analyze the malware Silver Fox delivers, reconstruct the design logic behind it, and share common questions and observations from the analysis.

The sample was collected in September 2025 from a phishing site operated by Silver Fox. It has robust core loading capabilities and a multi-stage anti-detection mechanism; at time of writing (February 2026) it is still flagged as malicious by only **13 of 70** engines on VirusTotal. Based on our long-term tracking, this family's loader framework can be traced back to March 2025, was adopted by Silver Fox at scale from July 2025, and remained active through December 2025, undergoing repeated mutation and feature upgrades along the way. The sample analyzed here is a mid-evolution build whose overall attack flow and technology choices are already mature.

We divide this sample's attack into four main chapters: **installer landing, core control and evasion, the ValleyRAT loader, and the rootkit driver set**. This chapter focuses on how, after the victim downloads and runs the installer from the phishing site, the malware completes the first stage of unpacking and landing, environment reconnaissance, and defense bypass on the endpoint, and quietly deploys the next-stage loader to a fixed location — turning a seemingly normal installation into the starting point of a persistent, expandable multi-stage attack.

> This report is intended only for defensive research, incident response, threat hunting, and educational purposes. The samples and tools referenced may be dangerous; test them only in isolated, restorable environments that are not connected to a production network. This report does not encourage, assist, or condone any unauthorized activity; third-party platform and product names are used only for technical description.

## Sample identification

After obtaining the sample, we first compute its MD5 to confirm the hash is correct and query open-source intelligence for scan information.

```text
File:     hysij.exe
Size:     116778195 (111 Mb)
MD5:      7979B24EC49575A1F1A3367F7B888D0E
Compiled: Sat, Oct 30 2010, 20:54:54 - 32 Bit EXE
```

![File Hash tool showing hysij.exe size, MD5, and compile time](./file-hash.png)

The file's compile time reads as 2010, clearly inconsistent with the collection date. This timestamp was deliberately forged and cannot be used to date the sample — a common obfuscation technique.

Malware analysis proceeds through static and dynamic methods, and the first step is to determine which approach the target suits. Scanning the target's characteristics with DIE (Detect It Easy) shows, in the Installer field, that the sample is packaged with **Inno Setup 5.3.10**; the language is Object Pascal (Delphi), and it carries an Inno Setup Installer data overlay.

![DIE scan results: Embarcadero Delphi, Object Pascal, Inno Setup Module 5.3.10, with an overlay](./die-scan.png)

Inno Setup is an open-source installer-authoring tool that can run Pascal scripts during installation. By writing and executing a malicious Pascal script, an attacker can achieve initial obfuscation and defense evasion at install time. Using Inno Setup or NSIS as an installer dates back to at least 2010, but early cases mostly installed the malware as an ordinary file without specifically abusing Pascal's logic capabilities. After the 2022 public disclosure of Inno Stealer's abuse of Pascal-script execution, many malware families began adopting the technique, and abuse rose sharply.

## Attack overview

This sample's installation stage can be abstracted as follows: on launch, it requests UAC to run with administrator privileges; the installer then drops files and uses the script to break down protections, decrypts files, executes the next-stage malware, and launches a decoy document to deceive the victim.

![Malicious Inno Setup loader chain: installer.exe produces installer.tmp on execution, drops a DropFile and executes the Pascal Script, which loads Loader.exe and shows the decoy Decoy.exe](./infection-chain.svg)

## Unpacking and script analysis

For files of this type, we can unpack the sample with InnoUnpacker (`innounp`) to obtain the resources and the execution script:

```text
innounp.exe -v -m -x -dmal hysij.exe
  -m: obtain the execution script
  -x: export files
  -d: folder name
```

If unpacking fails, try the latest version of InnoUnpacker to handle newer Inno Setup installers.

![innounp output: funzip.b, man.dat, main.xml, Server.log under {app}, and CompiledCode.bin, install_script.iss and others under embedded](./innounp-extract.png)

The unpack results roughly divide into the install configuration file in the main directory, the resources under `{app}`, and the install-time script under the `embedded` directory. The SHA256 of each file is as follows:

![SHA256 hash table of each unpacked file](./unpacked-sha256.png)

First we examine the install configuration file `install_script.iss` in the main directory. The primary files `funzip.b`, `man.dat`, `main.xml`, and `Server.log` are initially dropped into `C:\ProgramData\WindowsData`, and no interface is shown during installation. Although this looks suspicious, the configuration itself contains no actual malicious behavior; because the files at this stage are all encrypted or encoded, scan engines cannot directly detect whether malicious logic is present.

![install_script.iss contents: DefaultDirName points to C:\ProgramData\WindowsData, and the [Files] section drops funzip.b, man.dat, main.xml, Server.log](./install-script-iss.png)

Next we inspect `CompiledCode.bin`, which is the compiled bytecode of the Pascal Script. We can use `ifpsdasm` or the Inno Setup Decompiler to obtain the disassembly and reconstruct the script logic from it.

![Inno Setup Decompiler disassembling CompiledCode.bin; the left panel shows functions such as BASE64DECODE, ISDEFENDERRUNNING, ADDDEFENDEREXCLUSION, IS360PROCESSRUNNING, and DISABLENETWORKADAPTERS](./compiledcode-decompile.png)

After analyzing the Pascal Script, we can resolve the following behavior performed during installation:

1. Read `funzip.b`, decode it with Base64, and output it as `funzip.exe`.
2. Create the directories `C:\ProgramData\WindowsData\` and `C:\Users\Public\Pictures\WindowsData\`.
3. Check whether `C:\ProgramData\WindowsData\Server.log` exists, delete `C:\Users\Public\Pictures\WindowsData\Server.log` to avoid interference from an existing file, then move `Server.log` to that location.
4. Query via WMI whether Windows Defender is enabled. If it is, run `powershell.exe -Command "Add-MpPreference -ExclusionPath 'C:\'"` to add the entire `C:\` drive to the Defender exclusion list.
5. Query via WMI whether the following processes exist: `MsMpEng.exe`, `360tray.exe`, `360Tray.exe`, `QQPCRTP.exe`, `QQPCTRay.exe`, `kxetray.exe`. If any is detected, set every `Win32_NetworkAdapter` with `NetEnabled = TRUE` to Disable, taking down all enabled network interfaces — presumably to break the endpoint's real-time reporting and remote-query opportunities at install time.
6. Use `funzip.exe` to extract `main.xml`, passing the password argument `-phtLcENyRFYwXsHFnUnqK`; this password is composed of two substrings, and every sample under this framework uses it for protection.
7. Launch `C:\ProgramData\WindowsData\setup.exe`, which is the official LINE installer, to distract the victim.
8. Launch `C:\ProgramData\WindowsData\men.exe`, executing the next stage of the attack.

Abstracting the behavior, we reconstruct the following flow:

![InnoDrop processing flow: installer.tmp drops man.dat, main.xml, Server.log, funzip.b, which go through Base64 decode, file move, AV check, AV evasion, and file extraction, ultimately executing men.exe and setup.exe](./innodrop-flow.svg)

Among the dropped files, `man.dat` is unusually large and is never referenced by the install script or the subsequent flow. Given its common usage, we assess it to be a padding file used to inflate the sample's size and reduce the likelihood of upload to online sandboxes or to delay scan processing.

At this point the installer has completed unpacking and landing, environment reconnaissance, defense bypass, and the reporting-suppression mechanism, and only then executes the decoy and the next-stage loader. Through multi-stage packaging, it prevents static-analysis tools from detecting malicious behavior in the first layer, making it look just like a normal installer.

## Environment rebuild and dynamic sampling

If you want to build the "post-install" environment without executing the next-stage `men.exe`, run the following script in the same directory as the sample `hysij.exe` to build the environment:

```powershell
# unpack.ps1
$MalDir = 'mal'

$XmlPath = Join-Path -Path ".\$MalDir" -ChildPath '{app}\main.xml'
$OutDir  = Join-Path -Path ".\$MalDir" -ChildPath '{app}'
$manPath = Join-Path -Path ".\$MalDir" -ChildPath '{app}\men.exe'
$logPath = Join-Path -Path ".\$MalDir" -ChildPath '{app}\Server.log'

innounp -v -m -x "-d$MalDir" hysij.exe

if (-not (Test-Path -Path 'C:\ProgramData\WindowsData')) {
    mkdir 'C:\ProgramData\WindowsData'
    mkdir 'C:\Users\Public\Pictures\WindowsData'
}

7z x -y -phtLcENyRFYwXsHFnUnqK $XmlPath "-o$OutDir"

cp $manPath 'C:\ProgramData\WindowsData\men.exe'
cp $logPath 'C:\Users\Public\Pictures\WindowsData\Server.log'
```

For dynamic sampling, you can use API Monitor to set a breakpoint on `CreateProcess`; when execution reaches `men.exe`, choose Skip Call to obtain the files without running the next stage. Note that Silver Fox uses different launch methods in other variants, which will prevent direct interception through the Windows API `CreateProcess`.

![API Monitor intercepting CreateProcessW with lpCommandLine set to C:\ProgramData\WindowsData\men.exe; checking Skip Call lets you bypass execution](./api-monitor-createprocess.png)

## Variant observations

While tracking this sample family, we observed a number of interesting variants in the installer's execution script, such as:

- Splitting files into two or more sub-files and merging them with repeated `copy /b` commands, then using a PowerShell script to replace the payload content.
- Executing tools used previously, even though the installer never deployed those tools (this phenomenon was also observed in the next stage).
- Switching to NSIS or other installer software, and using the latest versions to raise the analysis difficulty for older tools.
- Corrupting the installer format so that it still executes normally but cannot be parsed by tools.
- Changing the launch from a direct start to a scheduled task, obscuring the PPID relationship.

## Technique summary

None of these techniques are new in themselves, but combined within the installation flow they form a loader-chain entry point that is hard to notice. What Silver Fox excels at is exactly this: combining multiple techniques within a single attack stage while mutating quickly and adopting emerging techniques, delaying detection and reporting. The mapping of each technique to ATT&CK is in the MITRE ATT&CK mapping table at the end of this report.

## Conclusion

This chapter presents the landing stage of the Silver Fox loader chain. Even though it looks like the most easily overlooked part of an installation, it is the most important first stage: the attacker treats the installer as a scripting execution framework, completing unpacking and landing, defense bypass, and reporting suppression in one pass, and defers the real malicious core — paving the way for the next-stage payload so that the important techniques and malicious components take longer to detect. This design hides the content most likely to be caught by static scanning, makes the first layer look more like legitimate software distribution, and scatters the correlating conditions that endpoint detection relies on.

In the next chapter we will continue analyzing the control-node behavior of `men.exe`, along with how accompanying components such as `bypass.exe` and `NVIDIA.exe` extend the evasion and execution chain, shifting the perspective from the installer to central control and reconstructing how it establishes multiple persistently operating tools on the endpoint and maintains its attack capability.

## Sample and references

- Analysis sample (tria.ge): <https://tria.ge/260209-clfbsahz8g/>, MD5 `7979B24EC49575A1F1A3367F7B888D0E`
- [MITRE ATT&CK](https://attack.mitre.org/) — basis for the technique mapping
- Original article (Medium, OIS, Traditional Chinese): [深入銀狐 Part 1：載荷落地，Inno Setup 與 Pascal 的隱形載入鏈](/zh-tw/research/silverfox-part1-inno-setup-loader/)
