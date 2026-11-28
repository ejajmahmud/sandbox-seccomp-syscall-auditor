"""Audits seccomp profiles, capabilities, and shell commands for escape primitives."""
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List


_DANGEROUS_SYSCALLS = frozenset({
    "ptrace", "process_vm_readv", "process_vm_writev", "mount", "umount2",
    "pivot_root", "chroot", "init_module", "finit_module", "delete_module",
    "kexec_load", "bpf", "perf_event_open", "userfaultfd", "setns", "unshare",
})
_DANGEROUS_CAPS = frozenset({
    "CAP_SYS_ADMIN", "CAP_SYS_PTRACE", "CAP_SYS_MODULE", "CAP_DAC_READ_SEARCH",
    "CAP_NET_ADMIN", "CAP_SYS_RAWIO", "ALL",
})
_ESCAPE_CMD_RE = re.compile(r"\b(nsenter|unshare|chroot|insmod|modprobe|mount|gdb\s+-p)\b|LD_PRELOAD=", re.I)


@dataclass
class SandboxAuditReport:
    safe: bool
    hardening_score: int
    findings: List[str] = field(default_factory=list)


class SandboxSecurityAuditor:
    """Audits container seccomp profiles and shell commands for sandbox escape risks."""

    def audit_profile(self, profile: Dict[str, Any]) -> SandboxAuditReport:
        findings: List[str] = []
        score = 100

        default_action = profile.get("defaultAction", "SCMP_ACT_ALLOW")
        if default_action == "SCMP_ACT_ALLOW":
            findings.append("CRITICAL: defaultAction is SCMP_ACT_ALLOW (allow-all)")
            score -= 50

        syscalls = set(profile.get("syscalls", []))
        bad_sys = sorted(syscalls & _DANGEROUS_SYSCALLS)
        for s in bad_sys:
            findings.append(f"HIGH: dangerous syscall permitted: {s}")
            score -= 15

        caps = {str(c).upper() for c in profile.get("capabilities", [])}
        bad_caps = sorted(caps & _DANGEROUS_CAPS)
        for c in bad_caps:
            findings.append(f"CRITICAL: privileged capability granted: {c}")
            score -= 25

        if profile.get("privileged"):
            findings.append("CRITICAL: privileged=True disables container isolation")
            score -= 50

        score = max(0, score)
        return SandboxAuditReport(safe=len(findings) == 0, hardening_score=score, findings=findings)

    def audit_shell_command(self, command: str) -> SandboxAuditReport:
        matches = _ESCAPE_CMD_RE.findall(command)
        findings = [f"HIGH: escape primitive detected in command: {m or 'LD_PRELOAD'}" for m in matches]
        if "LD_PRELOAD=" in command and not findings:
            findings.append("HIGH: LD_PRELOAD injection detected")
        return SandboxAuditReport(
            safe=len(findings) == 0,
            hardening_score=max(0, 100 - 40 * len(findings)),
            findings=findings,
        )
