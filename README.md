# bpf verifier: A Scalar the CPU Thinks Is a Pointer

CAP_BPF + CAP_PERFMON to root on Linux 6.18, same process. The same bug walks a
container out to the host.

The untrusted `PTR_TO_MEM` fast path in `adjust_ptr_min_max_vals()` returns
before it copies pointer state. Fine for `pointer += scalar`. For the commuted
`scalar += pointer` the destination register is still the old scalar, so the
verifier tracks it as scalar constant 0 while the CPU is holding a real pointer.
`bpf_rdonly_cast()` hands me that pointer, I add it to a verified map value, and
the verifier accepts the access at an offset it never bounds-checks. Leak the
base, leak the map, grab the current task, overwrite `cred`. 65534 to 0.

Found this one independently and early, but by the time I had the LPE working
Yiyang Chen had already posted the fix - shoutout to him. It landed in mainline as
[`cdf19b1b3c01`](https://github.com/torvalds/linux/commit/cdf19b1b3c01791de074ce282089131026f52261);
I reported the same day with a working root PoC and I'm `Tested-by` on it and the
sibling `a4c6f804b44c`
([CVE-2026-74720](https://nvd.nist.gov/vuln/detail/CVE-2026-74720)). No CVE on
this commit.

|            |                                                               |
|------------|---------------------------------------------------------------|
| CVE        | none assigned                                                 |
| Root cause | untrusted `PTR_TO_MEM` early return in `adjust_ptr_min_max_vals()` skips pointer-state propagation for the commuted `scalar += pointer` |
| Component  | `kernel/bpf/verifier.c`                                        |
| Introduced | `f2362a57aeff` ("bpf: allow void* cast using bpf_rdonly_cast()"), v6.17-rc1 |
| Fixed      | `cdf19b1b3c01`, mainline 2026-07-31, stable 6.18.45 / 7.1.9   |
| Trigger    | `r1 = x ; call bpf_rdonly_cast ; r6 = 0 ; r6 += r0 ; map_value += r6` |
| Privileges | `CAP_BPF` + `CAP_PERFMON`. not unprivileged                   |
| Target     | 6.18, KASLR on                                                |

## The Bug

For a legal `scalar += pointer`, `adjust_reg_min_max_vals()` calls
`adjust_ptr_min_max_vals()` with the pointer as the source and the scalar as the
destination. The untrusted fast path bails early:

```c
if (base_type(ptr_reg->type) == PTR_TO_MEM && (ptr_reg->type & PTR_UNTRUSTED))
        return 0;
```

For `pointer += scalar` the destination already holds the pointer, so returning
early is fine. For the commuted form the destination is the old scalar and never
receives the pointer state. The verifier keeps it as scalar constant 0; the CPU
writes a pointer-derived value into it. Add that to a bounds-checked map-value
pointer and every check that depends on it passes.

```text
r6 = 0 ; r6 += r0            verifier: r6 = 0       runtime: r6 = <kernel pointer>
r9 = map_value ; r9 += r6    verifier checks map_value + 0, the CPU goes anywhere
```

Fixed kernels reject the same program before any access:

```text
R0 pointer += pointer prohibited
```

## The Chain

Absolute kernel read/write from leaked anchors only - no hardcoded symbol, so
KASLR is irrelevant:

```text
leak array_map_ops   0xffffffff82425080   -> kernel base
heap self-leak       map value @ 0xffff...  -> absolute kernel read/write
bpf_get_current_task                       -> task_struct, then task->cred
overwrite cred       uid/gid 0, caps full   -> same process is root
```

The container build swaps the `cred` overwrite for a `modprobe_path` overwrite,
so the payload runs in the host init namespace. It reads a mode-600 host file the
container was never given - that is the escape.

## Demo

[![bpf verifier commuted ptr_untrusted to root](https://img.youtube.com/vi/Y_8Vczd5ElU/maxresdefault.jpg)](https://youtu.be/Y_8Vczd5ElU)

1:26. Also in [`demo/`](demo/demo.mp4).

| | before | after |
|---|---|---|
| `id` (lpe) | `uid=65534(nobody)` | `uid=0(root)` |
| container | isolated, cannot read host | host-only secret exfiltrated |
| `CapEff` | `000000c000000000` | root |

## Reliability

KASLR on, three boots, three different slides - root every boot, because the
chain hardcodes no kernel address. `CAP_PERFMON` is for `bpf_get_current_task`;
`CAP_BPF` is to load at all. With neither it dies at `BPF_MAP_CREATE`.

## Building

```bash
cd exploit
make KFUNC_ID=<bpf_rdonly_cast btf id for your kernel>
./lpe        # uid 65534 + CAP_BPF/CAP_PERFMON -> root
./escape     # from a CAP_BPF/CAP_PERFMON container -> host root
```

Resolve the kfunc id with `bpftool btf dump file vmlinux format raw | grep -w
bpf_rdonly_cast`. The constants in the source match the 6.18 build in the demo; a
different build shifts `array_map_ops`, the btf id and a couple of offsets. The
kernel image and initramfs aren't here.

## Credit

- My report, 2026-07-22. Fix `cdf19b1b3c01` by **Yiyang Chen**, committed by
  **Eduard Zingerman**. `Tested-by: Daniel Wade` on it and on the sibling
  `a4c6f804b44c` ([CVE-2026-74720](https://nvd.nist.gov/vuln/detail/CVE-2026-74720)).
- Introduced by `f2362a57aeff` in v6.17-rc1.

## Don't be stupid

Lab artifact, one pinned 6.18 image in a VM. Run it on systems you own. It needs
`CAP_BPF` + `CAP_PERFMON` - a container or eBPF agent handed those, not a plain
user. Patched since 6.18.45 / 7.1.9; patch past `cdf19b1b3c01`.

---

> **Disclaimer:** This exploit code is provided for security research and
> educational purposes. Do not use it against systems you do not own or have
> explicit authorization to test. The author is not responsible for misuse.

*Daniel Wade - [GitHub](https://github.com/Rat5ak) · [Twitter/X](https://x.com/Nadsec11) · [Bluesky](https://bsky.app/profile/nadsec.online) · [Mastodon](https://cyberplace.social/@Nadsec) · [Medium](https://medium.com/@Nadsec) · [nadsec.online](https://nadsec.online)*
