# lara-f2 fork — iOS 27.3 (24C69) port notes

## What was verified in the 27.3 kernelcache (iPhone15,2 / 24C69, H11 ANE kext)

- **ANE F2 plane-ID bug is alive in 27.3.** The 27.3 parser gate
  (`lsr x8, x23, #0x22; cbnz` at `0x8a64fd0` in
  `com.apple.driver.AppleH11ANEInterface`) only rejects plane ids `>= 2^34`;
  the working P values (`0x16d/0x16e/0x125/0x129/0x171`, `0x20000000`) pass.
- **F2-A/F2-B consumers unchanged**: identical `populateBindIO` shape at
  `0x89839b8-0x8983a04` (same `0x2bad` poison constant).
- **kwrite site shifted +0x48**: `str x21,[x20]` / `str x21,[x26,#0x1f68]`
  at `0x8a7cb50/0x8a7cb54` inside do_program_create analog `0x8a7c680`
  (24A435 H16 had `+0x1f20`).
- **kread helper**: `resource+0xa0` / `+0x70` deref unchanged; base term moved
  `0x1f28 -> 0x1f70` (`0x894b940`), sel0 caller store `str x0,[x22,#0x80]` at
  `0x8a7bb88`, call `bl 0x894b93c` at `0x8a7bb84`.
- **Both 27.x slide leaks are gone** (LZFSE bvxn + decmpfs CVE-2026-132412),
  so KASLR slide must come from cache/seed or the new oracle below.
- Reference anchors: complete_program_create `0x8a7cc18`,
  program_load (caller of do) `0x89c16d8`, populate analog `0x898388c`,
  HandleOperationCommand analog `0x8a64a80`.

## Fork changes

1. `offsets_profile.m` — `-profilelocal <path>`: loads an **unsigned local
   profile JSON** (envelope or bare profile) and applies it without the
   Ed25519 worker. This is the fast iteration path for new builds.
2. `libkrw.m` — `krw_slide_oracle_natural` (`slide_oracle.kind =
   "natural_out80"`): loads the benign model, calls sel0, scans the 0x88-byte
   out struct returned to userspace for kernel image-range pointers
   (`0xfffffff0...`), matches each against `slide_oracle.statics[]`
   (`slide = ptr - static`, 0x4000-aligned, inside slide window) and verifies
   the candidate with the KRW_HEADER_MAGIC read oracle. Panics only if a
   candidate static is wrong (candidates come from a mapped region by
   construction).
3. `libkrw.m` — `-f2only` flag + automatic legacy-F2 forcing when the profile
   carries `slide_oracle.kind = natural_out80` (Terminus bulk/relay statics
   are not yet derived for 24C69).
4. `libkrw.m` — PROC_WALK is non-fatal when the profile has no kernel anchor
   statics (allproc/kernproc/socket_pid_hash = 0): data-only kread/kwrite
   works without a self-proc anchor; post-exploit proc features stay off
   until the statics are filled in.

## Profile: profiles/lara/iphone15,2-24c69 fork profile

Base: upstream signed profile `iPhone15,2 / 24B156` (device-proven H11
geometry). Overrides for 24C69:

| field | value |
|---|---|
| `static_kernel_base` | `0xfffffff00700c000` |
| `text_exec_base` | `0xfffffff00a1d4000` |
| `image_size` | `0x3fe0000` |
| `kernel_uuid` | `EC5B92B3-D6EA-9C60-0AB4-8FBC7D200CA5` |
| `ane_template.store.offset/pc1/pc2` | `7968 (0x1f68)` / `0x8a7cb50` / `0x8a7cb54` |
| `ane_template.read.final_offset` | `7952 (0x1f70)` |
| `ane_template.read.delta28` | `0xffffe158` (benign second store -> resource+0xf0) |
| `ane_template.write.delta28` | `24` (scratch -> resource+0x1f80, avoids handle) |
| `ane_template.benign.delta28` | `8` (-> resource+0x1f70 base term, same as 24B156) |
| `ane_template.source.*` | 24C69 H11 addresses above |
| `slide_leak.preferred` | `none` |
| `slide_oracle` | `natural_out80` + probe statics |
| kernel anchor statics (allproc/kernproc/rootvnode/socket/scratch/trace) | 0 (TODO) |

Kept from 24B156 (device-proven, expected stable within the H11 family):
`ane_template.slots` (x20 369/370/367/368/373, x28 297/298/301), `read.delta20=8`,
`hwx_cpusubtype=6`, templates `read_s6_template`/`write_max_template`/
`write_exact6_template`/`zero_s6_template`, va_layout, remote_call,
carrier_offsets struct offsets, bulk_read/carrier bases.

## TODO / device verification checklist

1. Run with `-profilelocal <Documents>/profile_iphone15,2_24c69.json -krwlog`.
   The oracle log prints every sel0 out-struct qword — if no probe static
   matches, copy the printed image-range pointer minus a known kext static
   into `slide_oracle.statics` and retry (profile is local, edit + rerun).
2. Verify slots (x20/x28 P values) on device — frame layout of the 24C69
   populate/complete chain was NOT re-derived (kept 24B156). A wrong slot
   fails calibration (code -8/-9/-10) or panics; re-derive with Unicorn if so.
3. Fill kernel anchor statics (allproc/kernproc/rootvnode,
   socket_pid_hash_descriptor, scratch/trace) for full post-exploit features.
4. `hwx_cpusubtype=6` (h15, from the 24B156 device profile) — the 24C69 H11
   kext ANE device table needs a re-check if template retarget fails.
