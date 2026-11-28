"""CLI for Sandbox Seccomp Syscall Auditor."""
import argparse
import json
from .core import SandboxSecurityAuditor


def main():
    parser = argparse.ArgumentParser(description="Audit sandbox seccomp profile or shell command")
    parser.add_argument("--cmd", default="pytest -q")
    args = parser.parse_args()

    auditor = SandboxSecurityAuditor()
    res = auditor.audit_shell_command(args.cmd)
    print(json.dumps(res.__dict__, indent=2))


if __name__ == "__main__":
    main()
