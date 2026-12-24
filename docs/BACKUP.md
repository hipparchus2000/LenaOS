# Backup and restore

Jeff, 16 Dec 2026 (queued after app permissions). Category /
manifest layer over the LENABAK1 encrypted container
(`kernel/src/common/platform/backup.rs` +
`bundle1.rs`): PBKDF2-HMAC-SHA256 (20,000 iterations — the
vault default; benchmarked for the appliance, documented
trade-off), XChaCha20-Poly1305 in 64 KiB AEAD chunks with
index/final-flag AAD, encrypted verifier, per-file SHA-256.
Restore verifies passphrase, every chunk tag, archive
structure, every file hash, duplicate paths and the category
allowlist before writing anything.

## What is included

Default `backup create` collects, sorted, with a manifest
(`/BACKUP/MANIFEST.TXT` synthetic entry: created time,
category/path/size/SHA-256 per file, exclusions):

- **settings**: `/settings.cfg`, `/display.cfg`,
  `/BUNDLE2.TXT`, `/PODCAST.TXT`
- **schedules**: `/JOBS.TXT`, `/JOBS.LOG`
- **sync**: `/SYNC/CAL.TXT`, `/SYNC/MAIL.TXT` (indexes only;
  credentials are not stored and must be re-entered)
- **apps**: `/APPS/ADDED/REG.TXT` plus installed app code
- **appdata**: `/APPDATA/**` private data, `/WEBSTOR.TXT`
  partitioned web storage (cache and Trash excluded)
- **userfiles**: `/HOME/**` collections, `/TODO.TXT`,
  `/note.txt`
- **grants**: semantic export of permission grants
  (`/BACKUP/GRANTS.TXT` synthetic entry), re-signed with the
  target device key on restore; only grants whose signer
  matches and whose capability is still declared are imported.
  The device key itself is never backed up.
- **secrets** (opt-in `--secrets` only): WireGuard, VNC,
  notify, Drive, face-PIN, SMB and cookie config. Restoring
  them also needs `--secrets`; re-enable services deliberately.

Never included: kernel/boot/EFI/Pi boot files, store/OTA
trust roots, anti-rollback state, `/USERS.TXT`, `/SETUP.TXT`,
`/APPKEY.TXT`, the vault image, cache, or the backup
destination itself. The vault is already encrypted at rest;
users must be recreated on a fresh device before restore.
Models, knowledge packs and maps are re-downloadable and not
backed up. Caps: 1024 files, 64 MiB plaintext; preflight
refuses with the reason rather than silently skipping —
including the collection caps (900 files / depth 5),
which used to truncate the default set silently.
Paths may be FAT long names (bounded: 192 bytes total,
128 per component, no FAT-illegal characters or `~`
aliases; dot-prefixed components are refused, so dotfiles
are not backed up); before 1.1 slice B the 8.3-only rule made one
long-named file under `/HOME` fail the whole backup. Slice B
also taught the FAT32 write path to create LFN entries
(`write_file`/`create_dir`, generated `~N` alias): reads
always understood long names, but without LFN writes a
long-named file could be backed up yet never restored
onto a fresh disk. Rename and streaming writes remain
8.3-only.

## Commands

```
backup create <passphrase> [--to /data/BACKUP.BIN] [--secrets] [path...]
backup list|verify <passphrase> [archive]
backup restore <passphrase> [archive]
               [--category settings|schedules|sync|apps|appdata|userfiles|grants|secrets]
               [--dry-run] [--secrets]
backup status
backup schedule daily HH:MM <passphrase> [--to /data] [--keep N]
backup schedule off
```

- Create writes a temp archive, reads it back and verifies it,
  then replaces the destination — the previous backup survives
  until the new one verifies. A same-disk destination warns
  that it does not protect against disk loss; prefer
  `--to /data/…` or copy the archive off-device.
  `/data` is the GPT data partition when the boot disk
  has one, else a second FAT32/exFAT drive (slice B:
  previously only the GPT partition mounted, so a
  second-drive backup silently landed in a `DATA`
  directory on the boot disk). Master slice C closed the
  remaining silent cases, via the pure planner in
  `platform/backup_plan.rs` (GUID component
  `backup-second-drive-plan`, mirrored=no): `--to /data/…`
  with nothing mounted at `/data` is now refused instead
  of landing in that boot-disk `DATA` directory with the
  warning suppressed; a GPT data partition at `/data`
  warns as same-disk (only a physically separate second
  drive is reported off-disk, tracked by
  `fs::boot_disk::data_origin`); destinations that are
  system/settings/secret files, under `/linux`, or inside
  a backed-up tree (`/HOME`, `/APPDATA`, …) are refused
  rather than overwritten by the archive. Reading
  (list/verify/restore) an archive under an unmounted
  `/data` warns but still works, so archives written by
  older builds are not stranded. Second-drive mount
  eligibility/order (non-boot device, non-ESP, non-ext4,
  ≥4096 sectors) is the same planner, wired into
  `try_mount_second_drive_data` with mount-failure
  fall-through to the next candidate. Restore selection
  is planned before any write (caps, duplicate paths,
  exact new/overwrite/unchanged/skipped counts; the
  manifest is no longer counted as a restored file in
  `--dry-run`). Host tests:
  `tests/smp_backup_slice_c_host_test.rs`.
- Restore cross-checks the manifest against the archive
  entries (every entry listed once, category/size/SHA-256
  matching, nothing unlisted or ghost-listed) before
  writing; legacy archives without a manifest still
  restore. An unknown `--category` is refused by name
  (it used to select only the manifest and report
  "restore complete: 0 file(s)"). Read-back verification
  failure rolls back, like write failure.
- Restore is selective by category, supports `--dry-run`
  (new/overwrite/unchanged), creates parent directories
  recursively, snapshots overwritten files for rollback on any
  write failure, and read-back hash-verifies restored files.
  Settings, jobs and grants are reloaded in memory afterwards
  (jobs re-anchored so overdue jobs do not fire immediately;
  past one-offs disabled); reboot is recommended for
  sync/services.
- Status (last success/failure, destination, size, archive
  SHA-256, schedule) is kept in `/BACKUP.TXT` and shown in
  Settings → Backup.
- Scheduled backup rotates `BACKUP1..BACKUP<keep>` in the
  destination directory. The passphrase is stored wrapped
  under a key derived from the device key: the archive alone
  stays encrypted, but anyone with both the archive and this
  disk can decrypt it. If that is not acceptable, use manual
  backups only.
- Passphrases are serial arguments (visible in serial logs,
  one token). Use a long passphrase; there is no recovery key.

Legacy LENABAK1 archives without a manifest still restore,
subject to the stricter category allowlist.

Tests: backup fixtures in `bundle1test`, plus
`tests/backup_restore.py` QEMU 16/16 (create/list/verify,
wrong passphrase, protected-path refusal, delete + selective
restore, dry-run, status, schedule on/off) and Bundle 1
QEMU 22/22 (16 Dec 2026). Real-disk proof (1.1 slice B):
`tests/backup_real_disk.py` — create to a second drive,
discard the boot image entirely, restore onto a brand-new
image under a different admin user, guest + host-side
SHA-256 verification, wrong-passphrase/bogus-category/
bit-flipped/truncated refusals with sentinel files
untouched. Host legs: `tests/slice_b_host_test.rs`.
