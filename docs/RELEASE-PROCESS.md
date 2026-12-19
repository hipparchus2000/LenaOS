# LenaOS release process (from Beta 1.01)

1. Freeze list — Jeff approves scope. Polish over rush.
2. Implement slices: prove bugs before fixing, push
   verified work to master, report hashes afterwards.
   One active pipeline stream; queue the rest.
3. Soak on the release artefacts themselves; heap slope,
   largest free block and panic evidence recorded with
   numbers, including what is not proven.
4. Update documents together: URS, FS, README (status,
   download link at top, how to run), The LenaOS Book
   (markdown first, then .jdoc/PDF regenerated through
   LenaOS's own wordprocessor), release notes with honest
   limits. Screenshots refreshed, including languages;
   PNGs go up via the GitHub web UI (snapshot pushes are
   text-only).
5. Bump the displayed version everywhere it appears, in
   the release commit only — master keeps the last
   released version string until then.
6. Build images (x86_64, Pi 3/4/5) + QEMU bundles +
   SHA256SUMS; boot-verify what emulation allows and
   label the rest plainly (Pi 4/5, installers).
7. Jeff manual test — on a real Pi, instead of Linux, is
   the real test. Only then publish the GitHub release;
   announcement only on Jeff's go-ahead, with text he has
   approved. Nothing throws shade, especially at young
   programmers: celebrate the tools removing drudgery.
