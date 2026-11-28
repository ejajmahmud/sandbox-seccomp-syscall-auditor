import unittest
from sandbox_seccomp_syscall_auditor import SandboxSecurityAuditor


class TestSandboxSeccompSyscallAuditor(unittest.TestCase):
    def test_flags_dangerous_syscalls_and_caps(self):
        a = SandboxSecurityAuditor()
        ok = a.audit_profile({"defaultAction": "SCMP_ACT_ERRNO", "syscalls": ["read", "write"], "capabilities": []})
        self.assertTrue(ok.safe)
        self.assertEqual(ok.hardening_score, 100)

        bad = a.audit_profile({"defaultAction": "SCMP_ACT_ALLOW", "syscalls": ["ptrace", "bpf"], "capabilities": ["CAP_SYS_ADMIN"]})
        self.assertFalse(bad.safe)
        self.assertLess(bad.hardening_score, 30)

    def test_shell_escape_scanner(self):
        a = SandboxSecurityAuditor()
        self.assertTrue(a.audit_shell_command("python -m unittest").safe)
        self.assertFalse(a.audit_shell_command("nsenter --target 1 --mount").safe)
        self.assertFalse(a.audit_shell_command("LD_PRELOAD=/tmp/x.so python").safe)


if __name__ == "__main__":
    unittest.main()
