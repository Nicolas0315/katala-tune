Unicode true
Name "Katala Tune GPUI Preview (Local)"
OutFile "katala-tune-gpui-preview-x64-setup.exe"
RequestExecutionLevel user
InstallDir "$LOCALAPPDATA\Katala Tune GPUI Local Package"
ShowInstDetails show

!include "x64.nsh"
!include "pin.nsh"
!define PACKAGE_DIR "$LOCALAPPDATA\Katala Tune GPUI Local Package"
!define MARKER ".katala-gpui-${GPUI_PACKAGE_PIN}"

Var Stage
Var StageOwned
Var Failure

Page instfiles
UninstPage uninstConfirm
UninstPage instfiles

Function .onInit
  SetShellVarContext current
  StrCpy $INSTDIR "${PACKAGE_DIR}"
  ; The NSIS native-machine check distinguishes AMD64 from emulated x64.
  ${IfNot} ${IsNativeAMD64}
    SetErrorLevel 10
    MessageBox MB_OK|MB_ICONSTOP "The local Preview installer requires native AMD64 Windows." /SD IDOK
    Abort
  ${EndIf}
  System::Call 'kernel32::GetFileAttributesW(w "$INSTDIR") i .r0'
  IntCmpU $0 0xFFFFFFFF ready
  SetErrorLevel 11
  MessageBox MB_OK|MB_ICONSTOP "A local Preview package already exists. Run its uninstaller before installing again." /SD IDOK
  Abort
ready:
FunctionEnd

; Only the files embedded by this installer are eligible for cleanup.
Function RemoveStage
  StrCmp $StageOwned "1" 0 finished
  SetOutPath "$LOCALAPPDATA"
  Delete "$Stage\katala-tune-gpui.exe"
  Delete "$Stage\tune.exe"
  Delete "$Stage\tune-agent.exe"
  Delete "$Stage\manifest.json"
  Delete "$Stage\launch-gpui-preview.cmd"
  Delete "$Stage\uninstall.exe"
  Delete "$Stage\${MARKER}"
  RMDir "$Stage"
  StrCpy $StageOwned "0"
finished:
FunctionEnd

Section
  ; Build the package in a fresh sibling and publish it only when complete.
  ; MoveFileW without REPLACE_EXISTING refuses a concurrently installed copy.
  StrCpy $StageOwned "0"
  StrCpy $Failure "20"
  ClearErrors
  GetTempFileName $Stage "$LOCALAPPDATA"
  IfErrors failed
  StrCmp $Stage "" failed
  StrCpy $Failure "21"
  Delete "$Stage"
  IfErrors failed
  StrCpy $Failure "22"
  System::Call 'kernel32::CreateDirectoryW(w "$Stage", p 0) i .r0'
  IntCmp $0 0 failed
  StrCpy $StageOwned "1"
  StrCpy $Failure "23"
  ClearErrors
  SetOutPath "$Stage"
  File "katala-tune-gpui.exe"
  File "tune.exe"
  File "tune-agent.exe"
  File "manifest.json"
  File "launch-gpui-preview.cmd"
  IfErrors failed
  StrCpy $Failure "24"
  WriteUninstaller "$Stage\uninstall.exe"
  IfErrors failed
  StrCpy $Failure "25"
  FileOpen $0 "$Stage\${MARKER}" w
  IfErrors failed
  FileWrite $0 "${GPUI_PACKAGE_PIN}"
  FileClose $0
  IfErrors failed
  StrCpy $Failure "26"
  SetOutPath "$LOCALAPPDATA"
  ; Leave the source directory before renaming it on Windows.
  System::Call 'kernel32::SetCurrentDirectoryW(w "$LOCALAPPDATA") i .r0'
  IntCmp $0 0 failed
  StrCpy $Failure "27"
  System::Call 'kernel32::MoveFileW(w "$Stage", w "$INSTDIR") i .r0'
  IntCmp $0 0 failed
  StrCpy $StageOwned "0"
  DetailPrint 'Open "$INSTDIR\launch-gpui-preview.cmd" to start the GPUI Preview.'
  Goto finished
failed:
  Call RemoveStage
  SetErrorLevel $Failure
  Abort "Could not install the local Preview package (stage $Failure)."
finished:
SectionEnd

Function un.onInit
  SetShellVarContext current
  StrCmp $INSTDIR "${PACKAGE_DIR}" 0 refused
  ; Refuse a junction or symlink in place of the package and require the
  ; marker for these installed files before removing anything.
  System::Call 'kernel32::GetFileAttributesW(w "$INSTDIR") i .r0'
  IntCmpU $0 0xFFFFFFFF refused
  IntOp $0 $0 & 0x410
  IntCmp $0 0x10 +2
    Goto refused
  System::Call 'kernel32::GetFileAttributesW(w "$INSTDIR\${MARKER}") i .r0'
  IntCmpU $0 0xFFFFFFFF refused
  IntOp $0 $0 & 0x410
  IntCmp $0 0 read_marker
  Goto refused
read_marker:
  ClearErrors
  FileOpen $0 "$INSTDIR\${MARKER}" r
  IfErrors refused
  FileSeek $0 0 END $2
  IfErrors close_refused
  IntCmp $2 64 0 close_refused close_refused
  FileSeek $0 0 SET
  IfErrors close_refused
  FileRead $0 $1
  IfErrors close_refused
  FileClose $0
  StrCmpS $1 "${GPUI_PACKAGE_PIN}" ready refused
close_refused:
  FileClose $0
refused:
  SetErrorLevel 30
  MessageBox MB_OK|MB_ICONSTOP "The local Preview installation does not match this uninstaller." /SD IDOK
  Abort
ready:
FunctionEnd

Section "Uninstall"
  SetOutPath "$LOCALAPPDATA"
  ClearErrors
  Delete "$INSTDIR\katala-tune-gpui.exe"
  IfErrors blocked
  Delete "$INSTDIR\tune.exe"
  Delete "$INSTDIR\tune-agent.exe"
  Delete "$INSTDIR\manifest.json"
  Delete "$INSTDIR\launch-gpui-preview.cmd"
  IfErrors blocked
  ; Keep the uninstaller available when the marker cannot be removed.
  Delete "$INSTDIR\${MARKER}"
  IfErrors blocked
  Delete "$INSTDIR\uninstall.exe"
  IfErrors restore_marker
  ; Keep any non-package files and the separate profile directory.
  RMDir "$INSTDIR"
  Goto finished
restore_marker:
  ; Restore the authorization for another attempt. Do not replace a marker
  ; that appeared since deletion, or write through a redirected package root.
  System::Call 'kernel32::GetFileAttributesW(w "$INSTDIR") i .r0'
  IntCmpU $0 0xFFFFFFFF restore_failed
  IntOp $0 $0 & 0x410
  IntCmp $0 0x10 +2
    Goto restore_failed
  System::Call 'kernel32::GetFileAttributesW(w "$INSTDIR\${MARKER}") i .r0'
  IntCmpU $0 0xFFFFFFFF +2
    Goto restore_failed
  ClearErrors
  FileOpen $0 "$INSTDIR\${MARKER}" w
  IfErrors restore_failed
  FileWrite $0 "${GPUI_PACKAGE_PIN}"
  FileClose $0
  IfErrors restore_failed
  Goto blocked
restore_failed:
  SetErrorLevel 32
  Abort "Could not restore the Preview package marker after an uninstall error."
blocked:
  SetErrorLevel 31
  Abort "Could not remove the local Preview package. Close its running applications and retry."
finished:
SectionEnd
