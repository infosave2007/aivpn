Unicode True

!include "MUI2.nsh"

!ifndef APP_VERSION
!error "APP_VERSION is required"
!endif

!ifndef STAGE_DIR
!error "STAGE_DIR is required"
!endif

!ifndef OUTPUT_EXE
!error "OUTPUT_EXE is required"
!endif

!include "${STAGE_DIR}/routing-bootstrap.nsh"

!define APP_NAME "AIVPN"
!define COMPANY_NAME "AIVPN"
!define START_MENU_DIR "$SMPROGRAMS\AIVPN"
!define UNINSTALL_REG_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\AIVPN"
!define UNINSTALL_EXE "$INSTDIR\uninstall-aivpn.exe"

Name "${APP_NAME}"
OutFile "${OUTPUT_EXE}"
InstallDir "$PROGRAMFILES64\AIVPN"
RequestExecutionLevel admin
BrandingText "AIVPN ${APP_VERSION}"
ShowInstDetails show
ShowUnInstDetails show

!define MUI_ABORTWARNING
!define MUI_ICON "${STAGE_DIR}/aivpn.ico"
!define MUI_UNICON "${STAGE_DIR}/aivpn.ico"

!insertmacro MUI_PAGE_WELCOME
!define MUI_DIRECTORYPAGE_VERIFYONLEAVE
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_UNPAGE_FINISH

!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "Russian"

Section "Install" SecInstall
  SetShellVarContext all
  SetRegView 64
  SetOutPath "$INSTDIR"

  Delete "$INSTDIR\uninstall.cmd"
  Delete "$INSTDIR\uninstall-aivpn.cmd"
  Delete "$INSTDIR\uninstall-aivpn.ps1"
  Delete "$INSTDIR\start-client.ps1"
  Delete "$INSTDIR\stop-client.ps1"
  Delete "$INSTDIR\smoke-test.ps1"
  Delete "$INSTDIR\Launch-AIVPN.vbs"
  Delete "$INSTDIR\AivpnTray.ps1"
  Delete "$INSTDIR\README_WINDOWS.md"
  Delete "${START_MENU_DIR}\AIVPN.lnk"
  Delete "${START_MENU_DIR}\Uninstall AIVPN.lnk"
  Delete "$DESKTOP\AIVPN.lnk"

  File "${STAGE_DIR}/aivpn.exe"
  File "${STAGE_DIR}/aivpn-client.exe"
  File "${STAGE_DIR}/aivpn-routing-service.exe"
  File "${STAGE_DIR}/aivpn-packet-worker.exe"
  File "${STAGE_DIR}/aivpn-app-control.exe"
  File "${STAGE_DIR}/wintun.dll"
  File "${STAGE_DIR}/aivpn.ico"

!if ${ROUTING_ENABLED} == 1
  InitPluginsDir
  SetOutPath "$PLUGINSDIR"
  File "${STAGE_DIR}/routing-setup.ps1"
  File "${STAGE_DIR}/routing-manifest.json"
  File "${STAGE_DIR}/aivpn-routing-service.exe"
  File "${STAGE_DIR}/aivpn-packet-worker.exe"
  File "${STAGE_DIR}/aivpn-app-control.exe"
  File "${STAGE_DIR}/aivpn-app-routing.sys"
  System::Call 'kernel32::SetEnvironmentVariableW(w "AIVPN_SETUP_SOURCE", w "$PLUGINSDIR")'
  System::Call 'kernel32::SetEnvironmentVariableW(w "AIVPN_SETUP_ACTION", w "Install")'
  ClearErrors
  ExecWait `"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "${ROUTING_BOOTSTRAP}"` $0
  IfErrors routing_install_failed
  StrCmp $0 0 routing_install_done
  StrCmp $0 3010 routing_install_reboot
routing_install_failed:
  DetailPrint "Не удалось установить службу split. Сведения для восстановления сохранены."
  SetErrorLevel 1
  Abort
routing_install_reboot:
  SetRebootFlag true
  SetErrorLevel 3010
routing_install_done:
  SetOutPath "$INSTDIR"
!endif

  WriteUninstaller "${UNINSTALL_EXE}"
  WriteRegStr HKLM "${UNINSTALL_REG_KEY}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKLM "${UNINSTALL_REG_KEY}" "Publisher" "${COMPANY_NAME}"
  WriteRegStr HKLM "${UNINSTALL_REG_KEY}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKLM "${UNINSTALL_REG_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINSTALL_REG_KEY}" "UninstallString" "${UNINSTALL_EXE}"
  WriteRegStr HKLM "${UNINSTALL_REG_KEY}" "DisplayIcon" "$INSTDIR\aivpn.ico"
  WriteRegDWORD HKLM "${UNINSTALL_REG_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINSTALL_REG_KEY}" "NoRepair" 1

  CreateDirectory "${START_MENU_DIR}"
  CreateShortcut "${START_MENU_DIR}\AIVPN.lnk" "$INSTDIR\aivpn.exe" "" "$INSTDIR\aivpn.ico" 0
  CreateShortcut "${START_MENU_DIR}\Uninstall AIVPN.lnk" "${UNINSTALL_EXE}" "" "${UNINSTALL_EXE}" 0
  CreateShortcut "$DESKTOP\AIVPN.lnk" "$INSTDIR\aivpn.exe" "" "$INSTDIR\aivpn.ico" 0
SectionEnd

Section "Uninstall"
  SetShellVarContext all
  SetRegView 64

  ; Очистка нужна и при обновлении полного комплекта обычным клиентом.
  InitPluginsDir
  SetOutPath "$PLUGINSDIR"
  File "${STAGE_DIR}/routing-setup.ps1"
  File "${STAGE_DIR}/routing-manifest.json"
  System::Call 'kernel32::SetEnvironmentVariableW(w "AIVPN_SETUP_SOURCE", w "$PLUGINSDIR")'
  System::Call 'kernel32::SetEnvironmentVariableW(w "AIVPN_SETUP_ACTION", w "Uninstall")'
  ClearErrors
  ExecWait `"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "${ROUTING_BOOTSTRAP}"` $0
  IfErrors routing_remove_failed
  StrCmp $0 0 routing_remove_done
  StrCmp $0 3010 routing_reboot_required
routing_remove_failed:
  DetailPrint "Не удалось удалить службу split. Файлы приложения сохранены."
  SetErrorLevel 1
  Abort
routing_reboot_required:
  DetailPrint "Перезагрузите Windows и повторите удаление для завершения очистки драйвера."
  SetRebootFlag true
  SetErrorLevel 3010
  Abort
routing_remove_done:

  ; Встроенный клиент восстанавливает только сохраненные им настройки.
  ; Удаленный или замененный файл в каталоге установки для этого не используется.
  InitPluginsDir
  SetOutPath "$PLUGINSDIR"
  File /oname=aivpn-cleanup.exe "${STAGE_DIR}/aivpn-client.exe"
  ClearErrors
  ExecWait '"$PLUGINSDIR\aivpn-cleanup.exe" kill-switch clear' $0
  IfErrors cleanup_failed
  StrCmp $0 0 cleanup_done
cleanup_failed:
  DetailPrint "Не удалось восстановить настройки защиты сети. Файлы приложения сохранены."
  SetErrorLevel 1
  Abort
cleanup_done:

  Delete "$DESKTOP\AIVPN.lnk"
  Delete "${START_MENU_DIR}\AIVPN.lnk"
  Delete "${START_MENU_DIR}\Uninstall AIVPN.lnk"
  RMDir "${START_MENU_DIR}"

  Delete "$INSTDIR\aivpn.exe"
  Delete "$INSTDIR\aivpn-client.exe"
  Delete "$INSTDIR\aivpn-routing-service.exe"
  Delete "$INSTDIR\aivpn-packet-worker.exe"
  Delete "$INSTDIR\aivpn-app-control.exe"
  Delete "$INSTDIR\wintun.dll"
  Delete "$INSTDIR\aivpn.ico"
  Delete "$INSTDIR\uninstall.cmd"
  Delete "$INSTDIR\uninstall-aivpn.cmd"
  Delete "$INSTDIR\uninstall-aivpn.ps1"
  Delete "$INSTDIR\start-client.ps1"
  Delete "$INSTDIR\stop-client.ps1"
  Delete "$INSTDIR\smoke-test.ps1"
  Delete "$INSTDIR\Launch-AIVPN.vbs"
  Delete "$INSTDIR\AivpnTray.ps1"
  Delete "$INSTDIR\README_WINDOWS.md"
  Delete "${UNINSTALL_EXE}"
  RMDir "$INSTDIR"

  DeleteRegKey HKLM "${UNINSTALL_REG_KEY}"
SectionEnd
