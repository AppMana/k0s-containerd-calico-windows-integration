# escape=`
# Windows image volume data image, built like the unity-plugin-overlay
# windows/amd64 image: a builder stage writes the files and the final stage
# copies them onto the pinned nanoserver ltsc2022 base.
FROM mcr.microsoft.com/windows/servercore@sha256:e10503b9a4f7faafa30aa0f5d0e8e7f7ca30a4496b3b87d61178b4d7c6815fb5 AS builder
RUN ["C:/Windows/System32/sc.exe", "config", "wuauserv", "start=", "disabled"]
SHELL ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop';"]
RUN $d='C:\out\data'; New-Item -ItemType Directory -Force $d | Out-Null; `
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create(); $buf=New-Object byte[] 4194304; `
    foreach($f in 'large.bin','append.bin'){ $s=[IO.File]::Create((Join-Path $d $f)); try { for($i=0;$i -lt 512;$i++){ $rng.GetBytes($buf); $s.Write($buf,0,$buf.Length) } } finally { $s.Dispose() } }; `
    $utf8=New-Object Text.UTF8Encoding($false); $nl=[string][char]10; `
    [IO.File]::WriteAllText((Join-Path $d 'hello.txt'), 'image content'+$nl, $utf8); `
    [IO.File]::WriteAllText((Join-Path $d 'settings.asset'), 'settings v1'+$nl, $utf8); `
    [IO.File]::WriteAllText((Join-Path $d 'obsolete.txt'), 'obsolete'+$nl, $utf8); `
    Get-ChildItem $d | Format-Table Name, Length

FROM mcr.microsoft.com/windows/nanoserver:ltsc2022@sha256:62d28cb7771b0cf1b37db2662e468dad76e7ef15ca4ef52b2ab73c102a23da98
COPY --from=builder C:/out/ /
USER ContainerUser
