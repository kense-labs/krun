---- MODULE WindowsArm64WhpProvision ----
\* sync: 1d1ffd48
\* Promise:
\*   1. A Windows x86_64 or aarch64 VMM never loads libkrun / enters WHP unless WHP is Ready.
\*   2. A loaded VMM always runs with a bundle whose architecture, sealed DLL digests, and
\*      on-disk PE32+ COFF machine (0x8664 vs 0xAA64) strictly match the host architecture.
\*   3. The boot-epoch-keyed whp-provision.json receipt reports reboot_pending only for the
\*      boot in which DISM staged HypervisorPlatform; after reboot, stale receipts never
\*      report reboot_pending.
\*   4. On Windows aarch64, x86-only PF_VIRT_FIRMWARE_ENABLED=0 never falsely blocks WHP
\*      provisioning with virtualization_disabled.
\*   5. An unsealed ARM64 bundle (missing valid 64-hex krun_dll_sha256 / libkrunfw_dll_sha256)
\*      is never admitted to LoadLibrary.
EXTENDS Naturals

CONSTANTS HostArches, MaxBoots

\* anchor hostArch: crates/krun-vm/src/native_windows.rs:119@1d1ffd48
\* anchor whpState: crates/krun-vm/src/native_windows.rs:597@1d1ffd48
\* anchor bootEpoch: crates/krun-vm/src/native_windows.rs:635@1d1ffd48
\* anchor receiptEpoch: crates/krun-vm/src/native_windows.rs:645@1d1ffd48
\* anchor dismStaged: crates/krun-vm/src/native_windows.rs:892@1d1ffd48
\* anchor virtFirmwareFlag: crates/krun-vm/src/native_windows.rs:154@1d1ffd48
\* anchor probeVirtBlocked: crates/krun-vm/src/native_windows.rs:150@1d1ffd48
\* anchor bundleArch: crates/krun-vm/src/native_windows.rs:116@1d1ffd48
\* anchor bundleSealed: crates/krun-vm/src/native_windows.rs:136@1d1ffd48
\* anchor dllPeMachine: crates/krun-vm/src/native_windows_pe.rs:33@1d1ffd48
\* anchor vmmLoaded: crates/krun-vm/src/native_windows.rs:556@1d1ffd48
VARIABLES hostArch, whpState, bootEpoch, receiptEpoch, dismStaged,
          virtFirmwareFlag, probeVirtBlocked, bundleArch, bundleSealed,
          dllPeMachine, vmmLoaded

vars == <<hostArch, whpState, bootEpoch, receiptEpoch, dismStaged,
          virtFirmwareFlag, probeVirtBlocked, bundleArch, bundleSealed,
          dllPeMachine, vmmLoaded>>

Init ==
    /\ hostArch \in HostArches
    /\ whpState \in {"missing", "inactive", "ready"}
    /\ bootEpoch = 1
    /\ receiptEpoch = 0
    /\ dismStaged = FALSE
    /\ virtFirmwareFlag \in BOOLEAN
    /\ probeVirtBlocked = FALSE
    /\ bundleArch = "none"
    /\ bundleSealed = FALSE
    /\ dllPeMachine \in {"x86_64", "aarch64", "corrupt"}
    /\ vmmLoaded = FALSE

\* anchor ProbeHost: crates/krun-vm/src/native_windows.rs:944@1d1ffd48
ProbeHost ==
    /\ ~vmmLoaded
    /\ probeVirtBlocked' = IF whpState = "ready" THEN FALSE
                           ELSE IF virtFirmwareFlag THEN FALSE
                           ELSE IF hostArch = "aarch64" THEN FALSE
                           ELSE TRUE
    /\ UNCHANGED <<hostArch, whpState, bootEpoch, receiptEpoch, dismStaged,
                   virtFirmwareFlag, bundleArch, bundleSealed, dllPeMachine, vmmLoaded>>

\* anchor EnableWhpStageDism: crates/krun-vm/src/native_windows.rs:892@1d1ffd48
EnableWhpStageDism ==
    /\ ~vmmLoaded
    /\ whpState # "ready"
    /\ ~probeVirtBlocked
    /\ (hostArch = "aarch64" \/ virtFirmwareFlag)
    /\ dismStaged' = TRUE
    /\ receiptEpoch' = bootEpoch
    /\ UNCHANGED <<hostArch, whpState, bootEpoch, virtFirmwareFlag, probeVirtBlocked,
                   bundleArch, bundleSealed, dllPeMachine, vmmLoaded>>

\* anchor HostReboot: crates/krun-vm/src/native_windows.rs:635@1d1ffd48
HostReboot ==
    /\ bootEpoch < MaxBoots
    /\ bootEpoch' = bootEpoch + 1
    /\ whpState' = IF dismStaged THEN "ready" ELSE whpState
    /\ dismStaged' = FALSE
    /\ vmmLoaded' = FALSE
    /\ probeVirtBlocked' = FALSE
    /\ UNCHANGED <<hostArch, receiptEpoch, virtFirmwareFlag, bundleArch, bundleSealed, dllPeMachine>>

\* anchor SealBundle: crates/krun-vm/src/main.rs:1326@1d1ffd48
SealBundle(arch, sealed) ==
    /\ ~vmmLoaded
    /\ arch \in HostArches
    /\ bundleArch' = arch
    /\ bundleSealed' = sealed
    /\ UNCHANGED <<hostArch, whpState, bootEpoch, receiptEpoch, dismStaged,
                   virtFirmwareFlag, probeVirtBlocked, dllPeMachine, vmmLoaded>>

\* anchor SwapDllOnDisk: model-only — attacker or operator swaps DLL binary on disk before LoadLibrary
SwapDllOnDisk(peMach) ==
    /\ ~vmmLoaded
    /\ peMach \in {"x86_64", "aarch64", "corrupt"}
    /\ dllPeMachine' = peMach
    /\ UNCHANGED <<hostArch, whpState, bootEpoch, receiptEpoch, dismStaged,
                   virtFirmwareFlag, probeVirtBlocked, bundleArch, bundleSealed, vmmLoaded>>

\* anchor BootAdmitVmm: crates/krun-vm/src/native_windows.rs:556@1d1ffd48
BootAdmitVmm ==
    /\ ~vmmLoaded
    /\ whpState = "ready"
    /\ bundleArch = hostArch
    /\ bundleSealed
    /\ dllPeMachine = hostArch
    /\ vmmLoaded' = TRUE
    /\ UNCHANGED <<hostArch, whpState, bootEpoch, receiptEpoch, dismStaged,
                   virtFirmwareFlag, probeVirtBlocked, bundleArch, bundleSealed, dllPeMachine>>

\* anchor StopVmm: crates/krun-vm/src/native_windows.rs:2820@1d1ffd48
StopVmm ==
    /\ vmmLoaded
    /\ vmmLoaded' = FALSE
    /\ UNCHANGED <<hostArch, whpState, bootEpoch, receiptEpoch, dismStaged,
                   virtFirmwareFlag, probeVirtBlocked, bundleArch, bundleSealed, dllPeMachine>>

Next ==
    \/ ProbeHost
    \/ EnableWhpStageDism
    \/ HostReboot
    \/ \E a \in HostArches, s \in BOOLEAN : SealBundle(a, s)
    \/ \E m \in {"x86_64", "aarch64", "corrupt"} : SwapDllOnDisk(m)
    \/ BootAdmitVmm
    \/ StopVmm

\* Invariant 1: VMM never enters WHP / loads libkrun unless WHP is Ready.
VmmOnlyLoadsWhenWhpReady ==
    vmmLoaded => whpState = "ready"

\* Invariant 2: A loaded VMM always matches hostArch across bundle metadata, sealed digests, and PE COFF machine.
VmmNeverLoadsCrossArchOrUnverifiedDll ==
    vmmLoaded => (bundleArch = hostArch /\ bundleSealed /\ dllPeMachine = hostArch)

\* Invariant 3: A reboot-pending receipt matching current bootEpoch is only active when DISM staged in this boot.
RebootPendingMatchesCurrentBootOnly ==
    (receiptEpoch > 0 /\ receiptEpoch = bootEpoch) => dismStaged

\* Invariant 4: Windows ARM64 is never falsely blocked by x86-specific PF_VIRT_FIRMWARE_ENABLED=0.
Arm64NeverFalseBlockedByX86Cpuid ==
    hostArch = "aarch64" => ~probeVirtBlocked

\* Invariant 5: Unsealed ARM64 bundle without valid DLL SHA-256 digests is never admitted.
UnsealedArm64BundleNeverAdmitted ==
    (hostArch = "aarch64" /\ ~bundleSealed) => ~vmmLoaded

====
