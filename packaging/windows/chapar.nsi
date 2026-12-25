; Installer for Windows 10 and 11, 64-bit. Built on Linux by packaging/build-inside.sh:
;   makensis -DVERSION=1.2.3 -DDIST=<folder with the programs> -DOUT=<setup.exe> chapar.nsi
; License: GPL-3.0-or-later.
Unicode true
SetCompressor /SOLID lzma
!include MUI2.nsh
!include x64.nsh
!include LogicLib.nsh
!include WinVer.nsh

!define SERVICE "ChaparHelper"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\Chapar"

Name "Chapar"
OutFile "${OUT}"
; Program Files is writable by administrators only, which protects the service's program. No folder page:
; in a folder that users can write to, any program could replace what runs as SYSTEM.
InstallDir "$PROGRAMFILES64\Chapar"
RequestExecutionLevel admin
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "Chapar"
VIAddVersionKey "FileDescription" "Chapar setup"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "GPL-3.0-or-later"

!define MUI_ICON "${DIST}\chapar.ico"
!define MUI_UNICON "${DIST}\chapar.ico"
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_FUNCTION StartAsUser
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!define MUI_UNCONFIRMPAGE_TEXT_TOP "Chapar will be removed from this computer. To remove your saved sign-in as well, choose Cancel, sign out in Chapar (Settings), then remove it."
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

; The setup runs as administrator; Explorer starts the window as the normal user.
Function StartAsUser
  Exec '"$WINDIR\explorer.exe" "$INSTDIR\chapar.exe"'
FunctionEnd

Function .onInit
  ${IfNot} ${RunningX64}
  ${OrIfNot} ${AtLeastWin10}
    MessageBox MB_OK|MB_ICONSTOP "Chapar needs 64-bit Windows 10 or 11." /SD IDOK
    Abort
  ${EndIf}
  SetRegView 64
  SetShellVarContext all
  ; The command line can name another folder (/D=C:\somewhere). Never: see InstallDir above.
  StrCpy $INSTDIR "$PROGRAMFILES64\Chapar"
FunctionEnd

Function un.onInit
  SetRegView 64
  SetShellVarContext all
  StrCpy $INSTDIR "$PROGRAMFILES64\Chapar"
FunctionEnd

Section "Chapar"
  ; An update: stop the old programs, or their files cannot be replaced. Both fail harmlessly on a first install.
  nsExec::ExecToLog '"$SYSDIR\net.exe" stop ${SERVICE}'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /IM chapar.exe'
  Pop $0
  Sleep 500

  SetOutPath "$INSTDIR"
  File "${DIST}\chapar.exe"
  File "${DIST}\chapar-helper.exe"
  File "${DIST}\LICENSE.txt"
  File "${DIST}\THIRD-PARTY-NOTICES.txt"

  nsExec::ExecToLog '"$INSTDIR\chapar-helper.exe" -install'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_OK|MB_ICONSTOP "The Chapar service could not be installed. Restart the computer and run this setup again." /SD IDOK
    SetErrorLevel 2
    Abort
  ${EndIf}

  CreateShortcut "$SMPROGRAMS\Chapar.lnk" "$INSTDIR\chapar.exe"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayName" "Chapar"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "Publisher" "Chapar"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\chapar.exe"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${UNINSTALL_KEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINSTALL_KEY}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /IM chapar.exe'
  Pop $0
  ; Stops the service and removes the kill switch, so the computer is not left offline.
  nsExec::ExecToLog '"$INSTDIR\chapar-helper.exe" -uninstall'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_OK|MB_ICONEXCLAMATION "The Chapar service could not be removed completely. Restart the computer." /SD IDOK
  ${EndIf}
  Sleep 500
  Delete /REBOOTOK "$INSTDIR\chapar.exe"
  Delete /REBOOTOK "$INSTDIR\chapar-helper.exe"
  Delete "$INSTDIR\LICENSE.txt"
  Delete "$INSTDIR\THIRD-PARTY-NOTICES.txt"
  Delete "$INSTDIR\uninstall.exe"
  RMDir /REBOOTOK "$INSTDIR"
  Delete "$SMPROGRAMS\Chapar.lnk"
  DeleteRegKey HKLM "${UNINSTALL_KEY}"
  ; Files in user folders stay: this runs as an administrator, who can be another person than the user, and
  ; must not delete in a folder that a user controls. The page before asks to sign out in the app first.
SectionEnd
