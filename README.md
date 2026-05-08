# Dirty Frag — Analysis & Live Code Corruption Variant

Analysis of **Dirty Frag** (disclosed May 7, 2026 by [Hyunwoo Kim / @v4bel](https://x.com/v4bel)) — a universal Linux LPE that chains two page-cache write vulnerabilities via splice-pinned SKB frags.

> **Status**: No CVE assigned. No patch in any distribution. Embargo was broken.

## The Bug Class

Dirty Frag belongs to the same family as [Dirty Pipe](https://dirtypipe.cm4all.com/) (2022) and [Copy Fail](https://copy.fail/) (2026). The core pattern:

```
splice() pins a page-cache page into a kernel buffer (pipe_buf / skb frag / SGL)
    → kernel performs in-place crypto on that buffer
    → STORE goes back to the page-cache page
    → file content is permanently modified in RAM
```

## Three Variants, One Technique

| Variant | Trigger Path | Module | Write | Needs userns | Since |
|---------|-------------|--------|-------|-------------|-------|
| **Copy Fail** | AF_ALG → authencesn | algif_aead | 4 bytes | No | 2017 |
| **Dirty Frag ESP** | UDP → xfrm → esp_input → authencesn | esp4/esp6 | 4 bytes | Yes | 2017 |
| **Dirty Frag RxRPC** | AF_RXRPC → rxkad_verify | rxrpc | 8 bytes | No | 2023 |

All three share the same **sink**: in-place crypto that STOREs bytes to splice-originated pages. The ESP variant reaches the same `authencesn` sequence-number rearrangement as Copy Fail, but via the IPsec input path instead of the AF_ALG interface.

## Root Cause: ESP Path

`esp_input()` has a fast path that skips `skb_cow_data()` when the SKB has frags but no frag_list:

```c
/* net/ipv4/esp4.c */
if (!skb_cloned(skb)) {
    if (!skb_is_nonlinear(skb)) {
        nfrags = 1;
        goto skip_cow;
    } else if (!skb_has_frag_list(skb)) {
        nfrags = skb_shinfo(skb)->nr_frags;
        nfrags++;
        goto skip_cow;    // ← BUG: frag may be a splice-pinned page-cache page
    }
}
```

When splice sends a file page via UDP (with `MSG_SPLICE_PAGES`), the page-cache page becomes `skb->frags[0]`. The `skip_cow` branch preserves this frag, and the subsequent `crypto_authenc_esn_decrypt()` performs an in-place STORE of the ESN high-order sequence number — directly onto the page-cache page.

The attacker controls both the **file offset** (via splice offset) and the **4-byte value** (via `XFRMA_REPLAY_ESN_VAL.seq_hi` set during SA registration).

## Root Cause: RxRPC Path

`rxkad_verify_packet_1()` performs a single-block `pcbc(fcrypt)` decrypt directly on top of the splice-pinned SKB frag, without copying first. The 8 decrypted bytes overwrite the page-cache page.

The attacker controls the value by choosing a session key (via `add_key("rxrpc", ...)`) such that `decrypt(ciphertext) = desired_plaintext`.

## Verified Exploitation

Tested on **kernel 6.12.79** (QEMU, `CONFIG_INET_ESP=y` built-in):

```
[su] installed 48 xfrm SAs
[su] wrote 192 bytes to /usr/bin/su starting at 0x0
[su] /usr/bin/su page-cache patched (entry 0x78 = shellcode)
# process 'su' launched '/bin/sh' with NULL argv
# uid=0(root)
```

48 XFRM SAs × 4-byte writes = 192-byte shellcode ELF injected into `/usr/bin/su` page cache. Deterministic, no race.

## Live Code Corruption Variant

The [published exploit](https://github.com/V4bel/dirtyfrag) corrupts **data files** (`/usr/bin/su` binary or `/etc/passwd`). Our [live code corruption technique](https://github.com/ikow/CVE-2026-31431-live-code-corruption) is directly applicable:

Instead of corrupting a binary on disk, corrupt **libc's `exit()` function** in page cache. Since `MAP_PRIVATE` clean code pages share the physical page-cache page, the corruption affects ALL running processes:

```
11 writes (4 bytes each) → libc exit() = JMP to shellcode
Any process calls exit() → setuid(0) + execve("/bin/sh") → root
```

See [`copyfail_livecode.c`](copyfail_livecode.c) — replace the `write4()` primitive with the ESP or RxRPC trigger for a Dirty Frag live code variant.

## Patch

The [proposed patch](https://git.kernel.org/pub/scm/linux/kernel/git/netdev/net.git/commit/?id=f4c50a4034e62ab75f1d5cdd191dd5f9c77fdff4) sets `SKBFL_SHARED_FRAG` on splice-originated page frags, forcing `skb_cow_data()` in the ESP input path.

## Mitigation (no distro patch yet)

```bash
printf 'install esp4 /bin/false\ninstall esp6 /bin/false\ninstall rxrpc /bin/false\n' \
  | sudo tee /etc/modprobe.d/dirtyfrag.conf
sudo rmmod esp4 esp6 rxrpc 2>/dev/null
```

Do NOT apply on IPsec/strongSwan/Libreswan hosts.

## Files

| File | Description |
|------|-------------|
| [`dirtyfrag_original.c`](dirtyfrag_original.c) | Original V4bel exploit (ESP + RxRPC, corrupts su/passwd) |
| [`copyfail_livecode.c`](copyfail_livecode.c) | Our live code corruption technique (corrupts libc exit()) |
| [`assets/write-up.md`](assets/write-up.md) | V4bel's full technical writeup |

## Timeline

- **2017-01-17**: ESP skip_cow fast path introduced (`cac2661c53f3`)
- **2023-06**: RxRPC rxkad in-place decrypt introduced (`2dc334f1a63a`)
- **2026-05-07**: Dirty Frag disclosed (embargo broken, no patch)
- **2026-05-07**: Verified on kernel 6.12.79 + live code corruption variant

## References

- [V4bel/dirtyfrag](https://github.com/V4bel/dirtyfrag) — Original disclosure & PoC
- [oss-security post](https://www.openwall.com/lists/oss-security/2026/05/07/8)
- [Our Copy Fail live code exploit](https://github.com/ikow/CVE-2026-31431-live-code-corruption)
- [Blog post: Live Code Corruption via Page Cache](https://www.ikow.cn/2026/05/cve-2026-31431-live-code-corruption/)

## Disclaimer

For authorized security research and educational purposes only.
