---
name: kernel-bpf-ctf
description: >-
  Linux Kernel + BPF CTF playbook. Use when challenges involve cBPF/eBPF,
  socket filters, verifier edge cases, skb helpers, and kernel info leaks or
  privilege escalation chains.
---

# SKILL: Kernel + BPF CTF Playbook

> **AI LOAD INSTRUCTION**: Use this skill for authorized CTF tasks that involve Linux kernel and BPF attack surface (classic BPF, eBPF, socket filters, skb helpers, signedness/offset bugs, verifier boundary issues).

## 0. RELATED ROUTING

- [hack](../hack/SKILL.md) — top-level routing for challenge triage
- [kernel-exploitation](../kernel-exploitation/SKILL.md) — kernel primitives and privesc targets
- [heap-exploitation](../heap-exploitation/SKILL.md) — useful when bug leads to heap corruption

---

## 1. FAST TRIAGE CHECKLIST

1. Identify BPF entrypoint:
   - `SO_ATTACH_FILTER` / cBPF socket filter path
   - `bpf(BPF_PROG_LOAD, ...)` eBPF path
2. Identify bug class:
   - signedness mismatch
   - offset conversion confusion (`int`/`u32`)
   - bounds check bypass in skb helpers
   - verifier/runtime mismatch
3. Validate constraints in target VM:
   - unprivileged BPF availability
   - kernel config/mitigations
   - symbol visibility (`kallsyms`, `kptr_restrict`)

---

## 2. COMMON CTF PATTERN: cBPF OFFSET BUGS

When classic socket filters are translated and helpers are called with mixed signed/unsigned offset/headlen semantics, a typical result is runtime out-of-bounds reads from skb-adjacent memory.

### Typical signs

- Patch touches `net/core/filter.c`
- Change from `int` to `unsigned int` (or reverse) in helper args
- Checks like `if (headlen - offset >= len)` used before direct pointer read

### Practical exploitation shape

1. Build a 1-bit oracle filter (accept/drop packet based on leaked bit)
2. Reconstruct bytes by probing 8 bits
3. Use leaked memory to recover nearby secrets or sensitive strings
4. If challenge goal is file read, search memory windows for `flag`-like prefixes

---

## 3. WORKFLOW FOR REMOTE CTF VM

1. Establish reliable interaction first
   - some infra only allows raw `ssh user@host` and blocks remote command args
2. Expect delayed shell prompt due to booting ephemeral VM
3. Automate prompt-aware IO (`pexpect` recommended)
4. If `scp` is blocked, use shell upload fallback:
   - send hex/base64 chunks
   - reconstruct via `xxd -r -p` or `base64 -d`
5. Prefer static payloads when dynamic loader mismatch causes `not found`

---

## 4. EXPLOIT RELIABILITY NOTES

- Keep UDP loopback test deterministic (fixed ports, receive timeout)
- Always self-check leaked baseline bytes before large scans
- Treat dropped packet as `0`, received packet as `1` for stable oracle behavior
- Scan memory in page-sized steps and print only plausible ASCII ranges

---

## 5. SAFETY AND SCOPE

- Authorized CTF/lab use only
- Do not use this methodology on systems outside explicit permission
- Keep logs and scripts reproducible for post-event writeups

---

## Suggested Prompts

- "Analyze this `net/core/filter.c` patch for exploitable signedness bugs in BPF helpers."
- "Build a cBPF bit-oracle leak strategy for `SO_ATTACH_FILTER` challenge service."
- "I only have raw SSH TTY and no scp; propose robust upload-and-run workflow for exploit binary."
