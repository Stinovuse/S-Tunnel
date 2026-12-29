; Ярлык в меню «Пуск», который сразу открывает виджет
!macro customInstall
  CreateShortCut "$SMPROGRAMS\S Tunnel Widget.lnk" "$INSTDIR\${APP_EXECUTABLE_FILENAME}" "--widget"
!macroend

; S Tunnel: при удалении программы (но не при обновлении) снимаем всё, что она поставила
!macro customUnInstall
  Delete "$SMPROGRAMS\S Tunnel Widget.lnk"
  ${ifNot} ${isUpdated}
    ; ПЕРВЫМ делом возвращаем интернет: при удалении с включённым туннелем программу закрывают
    ; принудительно, и блокировка брандмауэра иначе осталась бы навсегда. Файлы программы здесь
    ; ещё на месте (их удаляют после этого шага). Скрипту нужен 64-битный PowerShell.
    StrCpy $R7 "$WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
    IfFileExists "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" 0 +2
      StrCpy $R7 "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
    DetailPrint "Возвращаю обычный интернет…"
    nsExec::Exec '"$R7" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\resources\scripts\emergency-restore.ps1"'
    Pop $R7
    nsExec::Exec 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "Stop-ScheduledTask -TaskName \"S Tunnel Guard\" -ErrorAction SilentlyContinue; Unregister-ScheduledTask -TaskName \"S Tunnel Guard\" -Confirm:$$false -ErrorAction SilentlyContinue; Remove-NetFirewallRule -Group STunnelOnly -ErrorAction SilentlyContinue; Remove-NetFirewallRule -Group STunnelLock -ErrorAction SilentlyContinue; Remove-NetFirewallRule -Group STunnelApps -ErrorAction SilentlyContinue; Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $$env:ProgramData \"STunnel\apps.json\"),(Join-Path $$env:ProgramData \"STunnel\guard.ps1\"),(Join-Path $$env:ProgramData \"STunnel\health.json\")"'
    nsExec::Exec 'schtasks.exe /Delete /F /TN "S Tunnel"'
    ; «Обход блокировок»: останавливаем zapret и TG WS Proxy, удаляем скачанные утилиты
    nsExec::Exec 'taskkill.exe /F /IM winws.exe /IM winws2.exe'
    nsExec::Exec 'taskkill.exe /F /IM TgWsProxy.exe'
    nsExec::Exec 'sc.exe stop WinDivert'
    nsExec::Exec 'sc.exe stop WinDivert14'
    nsExec::Exec 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "Remove-Item -Recurse -Force -ErrorAction SilentlyContinue (Join-Path $$env:ProgramData \"STunnel-Bypass\"),(Join-Path $$env:ProgramData \"STunnel-Update\")"'
  ${endIf}
!macroend
