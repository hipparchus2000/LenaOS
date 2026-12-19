@echo off
rem LenaOS QEMU launcher (Windows).
rem UI-speedup (19 Dec 2026): try WHPX hardware acceleration first
rem (kernel-irqchip=off: Jeff's earlier WHPX attempt crashed with
rem VP exit code 4 without it), fall back to TCG emulation if WHPX
rem is unavailable or fails to start. Default display 1280x720
rem (2.25x fewer pixels than 1920x1080, much faster full redraws
rem under emulation); for 1920x1080 change xres/yres
rem below to 1920/1080.
set VGA=-vga none -device VGA,xres=1280,yres=720
set COMMON=-bios OVMF.fd -drive format=raw,file=webbos.img,if=ide -m 1024M -smp 1 %VGA% -serial stdio
echo Starting LenaOS with WHPX acceleration...
qemu-system-x86_64.exe %COMMON% -accel whpx,kernel-irqchip=off -cpu host
if %ERRORLEVEL% EQU 0 goto :eof
echo WHPX unavailable or failed (exit %ERRORLEVEL%); retrying with TCG emulation (slower)...
qemu-system-x86_64.exe %COMMON% -accel tcg -cpu qemu64
