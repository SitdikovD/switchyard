; Установщик Switchyard. Собирается командой: makensis -INPUTCHARSET UTF8 -DSTAGE=<папка с файлами> installer.nsi
Unicode true
!include "MUI2.nsh"
!include "x64.nsh"
!include "LogicLib.nsh"

!ifndef VERSION
  !define VERSION "1.2.4"
!endif
!define APP "Switchyard"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\Switchyard"
!define RUN_KEY "Software\Microsoft\Windows\CurrentVersion\Run"

Name "${APP}"
OutFile "${OUT}"
InstallDir "$PROGRAMFILES64\Switchyard"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
ManifestDPIAware true
BrandingText "Switchyard ${VERSION}"
ShowInstDetails show
ShowUninstDetails show

VIProductVersion "${VERSION}.0"
VIAddVersionKey /LANG=1049 "ProductName" "Switchyard"
VIAddVersionKey /LANG=1049 "FileDescription" "Установка Switchyard"
VIAddVersionKey /LANG=1049 "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=1049 "ProductVersion" "${VERSION}"
VIAddVersionKey /LANG=1049 "LegalCopyright" "sing-box: GPL-3.0, github.com/Leadaxe/sing-box-lx"

!define MUI_ICON "${STAGE}\app.ico"
!define MUI_UNICON "${STAGE}\app.ico"
!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TEXT "Switchyard держит туннель AmneziaWG или WireGuard, делит трафик между VPN и прямым подключением и закрывает интернет, если VPN упал.$\r$\n$\r$\nБудут установлены программа, служба Windows и sing-box. Конфиг сервера (.conf) загружается потом, в окне программы.$\r$\n$\r$\nЕсли стоит VPNKit, он будет заменён: сервер и списки перенесутся, VPN на время установки отключится.$\r$\n$\r$\nПеред установкой закрой клиент AmneziaVPN и выключи в нём Kill Switch."
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_TEXT "Открыть Switchyard"
!define MUI_FINISHPAGE_RUN_FUNCTION LaunchApp

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "Russian"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "Switchyard работает только в 64-разрядной Windows." /SD IDOK
    Abort
  ${EndIf}
  SetRegView 64
  ; Прежний набор скриптов меняет тот же брандмауэр: вдвоём они запутают друг друга
  nsExec::ExecToStack 'schtasks.exe /Query /TN "VPN-SingBox"'
  Pop $0
  Pop $1
  ${If} $0 == 0
    MessageBox MB_ICONSTOP "Найден прежний набор скриптов (задача VPN-SingBox).$\r$\n$\r$\nСначала запусти его uninstall.cmd, потом установи Switchyard." /SD IDOK
    Abort
  ${EndIf}
FunctionEnd

Function LaunchApp
  ; через проводник, чтобы программа запустилась без прав администратора
  Exec '"$WINDIR\explorer.exe" "$INSTDIR\switchyard.exe"'
FunctionEnd

Section "Switchyard" SecMain
  SectionIn RO
  SetRegView 64
  SetShellVarContext all

  ; VPNKit, прежнее имя программы: его удаление возвращает брандмауэр, а настройки остаются
  ; в ProgramData\VPNKit, откуда их заберёт «switchyard.exe install»
  ${If} ${FileExists} "$PROGRAMFILES64\VPNKit\uninstall.exe"
    DetailPrint "Убираю VPNKit (до минуты), настройки перенесу"
    ExecWait '"$PROGRAMFILES64\VPNKit\uninstall.exe" /S _?=$PROGRAMFILES64\VPNKit' $0
    ${If} $0 != 0
      MessageBox MB_ICONSTOP "Не удалось убрать VPNKit.$\r$\n$\r$\nУдали его сам: Параметры, «Приложения», VPNKit. Потом запусти установку Switchyard снова." /SD IDOK
      Abort
    ${EndIf}
    Delete "$PROGRAMFILES64\VPNKit\uninstall.exe"
    RMDir "$PROGRAMFILES64\VPNKit"
  ${EndIf}

  ; обновление: сначала останавливаем работающую копию
  ${If} ${FileExists} "$INSTDIR\switchyard.exe"
    DetailPrint "Останавливаю прежнюю версию"
    nsExec::ExecToLog '"$INSTDIR\switchyard.exe" stop'
    Pop $0
  ${EndIf}
  nsExec::ExecToStack 'taskkill.exe /F /IM switchyard.exe'
  Pop $0
  Pop $1
  Sleep 700

  SetOutPath "$INSTDIR"
  File "${STAGE}\switchyard.exe"
  File "${STAGE}\sing-box.exe"
  File "${STAGE}\libcronet.dll"
  File "${STAGE}\LICENSE-sing-box.txt"
  File "${STAGE}\README.txt"
  SetOutPath "$INSTDIR\ps"
  File "${STAGE}\ps\firewall.ps1"
  File "${STAGE}\ps\fw.ps1"
  SetOutPath "$INSTDIR\rules"
  File "${STAGE}\rules\geosite-ru.srs"
  File "${STAGE}\rules\geoip-ru.srs"
  SetOutPath "$INSTDIR\tools"
  File "${STAGE}\tools\Switchyard-Test.ps1"
  File "${STAGE}\tools\Run-Test.cmd"
  SetOutPath "$INSTDIR"

  WriteUninstaller "$INSTDIR\uninstall.exe"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayName" "Switchyard"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINST_KEY}" "Publisher" "Switchyard"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\switchyard.exe"
  WriteRegStr HKLM "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINST_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${UNINST_KEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoRepair" 1
  WriteRegDWORD HKLM "${UNINST_KEY}" "EstimatedSize" 86000

  CreateShortcut "$SMPROGRAMS\Switchyard.lnk" "$INSTDIR\switchyard.exe"
  ; автопроверка: скрипт сам гоняет тесты и кладёт отчёт на рабочий стол
  CreateShortcut "$SMPROGRAMS\Switchyard, автопроверка.lnk" "$INSTDIR\tools\Run-Test.cmd" "" "$INSTDIR\switchyard.exe"
  ; значок возле часов при входе в Windows
  WriteRegStr HKLM "${RUN_KEY}" "Switchyard" '"$INSTDIR\switchyard.exe" tray'

  DetailPrint "Запускаю службу Switchyard"
  nsExec::ExecToLog '"$INSTDIR\switchyard.exe" install'
  Pop $0
  ${If} $0 != 0
    ReadEnvStr $1 ProgramData
    MessageBox MB_ICONEXCLAMATION "Файлы установлены, но служба Switchyard не запустилась.$\r$\n$\r$\nПричина записана в файле:$\r$\n$1\Switchyard\install.log" /SD IDOK
  ${EndIf}
SectionEnd

Section "Ярлык на рабочем столе" SecDesktop
  SetShellVarContext all
  CreateShortcut "$DESKTOP\Switchyard.lnk" "$INSTDIR\switchyard.exe"
SectionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecMain} "Программа, служба Windows и sing-box."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop} "Ярлык для открытия окна Switchyard."
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Function un.onInit
  SetRegView 64
FunctionEnd

Section "Uninstall"
  SetRegView 64
  SetShellVarContext all

  DetailPrint "Останавливаю VPN и возвращаю брандмауэр (до минуты)"
  nsExec::ExecToLog '"$INSTDIR\switchyard.exe" uninstall'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONEXCLAMATION "Не удалось автоматически вернуть настройки брандмауэра.$\r$\n$\r$\nЕсли после удаления не будет интернета, открой PowerShell от имени администратора и выполни:$\r$\nSet-NetFirewallProfile -All -DefaultOutboundAction Allow" /SD IDOK
  ${EndIf}
  nsExec::ExecToStack 'taskkill.exe /F /IM switchyard.exe'
  Pop $0
  Pop $1
  Sleep 700

  Delete "$SMPROGRAMS\Switchyard.lnk"
  Delete "$SMPROGRAMS\Switchyard, автопроверка.lnk"
  Delete "$DESKTOP\Switchyard.lnk"
  DeleteRegValue HKLM "${RUN_KEY}" "Switchyard"
  DeleteRegKey HKLM "${UNINST_KEY}"

  Delete "$INSTDIR\switchyard.exe"
  Delete "$INSTDIR\sing-box.exe"
  Delete "$INSTDIR\libcronet.dll"
  Delete "$INSTDIR\LICENSE-sing-box.txt"
  Delete "$INSTDIR\README.txt"
  Delete "$INSTDIR\ps\firewall.ps1"
  Delete "$INSTDIR\ps\fw.ps1"
  RMDir "$INSTDIR\ps"
  Delete "$INSTDIR\rules\geosite-ru.srs"
  Delete "$INSTDIR\rules\geoip-ru.srs"
  RMDir "$INSTDIR\rules"
  Delete "$INSTDIR\tools\Switchyard-Test.ps1"
  Delete "$INSTDIR\tools\Run-Test.cmd"
  RMDir "$INSTDIR\tools"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"

  ; служебные файлы окна (WebView2) в профиле пользователя
  SetShellVarContext current
  RMDir /r "$LOCALAPPDATA\Switchyard"
  SetShellVarContext all

  ReadEnvStr $1 ProgramData
  ${If} $1 != ""
  ${AndIf} ${FileExists} "$1\Switchyard\*.*"
    MessageBox MB_YESNO|MB_ICONQUESTION "Удалить конфиг сервера, списки и журналы?$\r$\n$\r$\nЕсли собираешься ставить Switchyard снова, их можно оставить." /SD IDNO IDNO keepdata
    RMDir /r "$1\Switchyard"
    keepdata:
  ${EndIf}
SectionEnd
