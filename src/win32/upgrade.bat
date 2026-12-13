@ECHO off

IF "%1"=="B" GOTO background

COPY upgrade\upgrade.bat . > NUL
COPY upgrade\do_upgrade.ps1 . > NUL
IF EXIST upgrade\vindex-agent*.msi (
    COPY upgrade\vindex-agent*.msi . > NUL
) ELSE (
    COPY upgrade\wazuh-agent*.msi . > NUL
)

START /B upgrade.bat B
GOTO end

:background
SLEEP 5 2> NUL || ping -n 5 127.0.0.1 > NUL
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "& {Start-Process -FilePath 'powershell.exe' -WindowStyle Hidden -ArgumentList '-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File','.\do_upgrade.ps1'}"

DEL upgrade.bat

:end
