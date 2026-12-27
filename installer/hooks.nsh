; T114 - what the DNet Engine installer adds to the Tauri NSIS template (bundle > windows > nsis >
; installerHooks, in installer/tauri.installer.json). Checked against the template in @tauri-apps/cli
; 2.13.0 (installer/nsis/installer.nsi): PREINSTALL runs in "Section Install" before the window's files are copied, POSTINSTALL after
; the shortcuts, PREUNINSTALL first in "Section Uninstall"; $UpdateMode and $DeleteAppDataCheckboxState
; are the template's own variables.
;
; The payload comes from `cargo xtask stage-installer` (target\payload). Files are named here only by
; folder or wildcard: the service, the cores and the adapter library all go to the install folder,
; beside each other, which is the layout dnetd and its start-up recovery depend on.
;
; The service registers and removes itself (`dnetd install` / `dnetd uninstall`), so the checks that
; matter (an install folder ordinary users cannot change, a private data folder, the network restored
; before the service is removed) live in tested Rust, not here.

!define DNET_PAYLOAD "${__FILEDIR__}\..\target\payload"
!define DNET_RUN_KEY "Software\Microsoft\Windows\CurrentVersion\Run"

; The app and the command line hold their own files open. The template's own check asks Windows to close the app,
; which Windows refuses from another session: the updater runs as the system account, so every update with the app
; open stopped partway, after the service had been replaced (T249). Both hold nothing that closing loses, and they
; are closed before anything is changed. taskkill answers 128 when there was none.
!macro DNET_CLOSE_PROGRAM EXE
  nsExec::Exec '"$SYSDIR\taskkill.exe" /F /IM "${EXE}"'
  Pop $0
  ${If} $0 S== "0"
    Sleep 1000
  ${ElseIf} $0 S!= "128"
    MessageBox MB_ICONSTOP "DNet Engine is open and could not be closed. Close it and run this again. Nothing was changed." /SD IDOK
    Abort
  ${EndIf}
!macroend

!macro DNET_CLOSE_PROGRAMS
  !insertmacro DNET_CLOSE_PROGRAM "${MAINBINARYNAME}.exe"
  !insertmacro DNET_CLOSE_PROGRAM "dnetctl.exe"
!macroend

!macro NSIS_HOOK_PREINSTALL
  !insertmacro DNET_CLOSE_PROGRAMS
  ; An upgrade over a running service: stop it so its files can be replaced. It takes its tunnel down
  ; first, and comes back connected if it was left on. Only the program Windows has registered as the service is run:
  ; a folder that merely holds a file of that name may be one anybody can write into (T249). Only an administrator can
  ; write the registration, and the service refuses to register from a folder others can change.
  Push $1
  Push $2
  ReadRegStr $1 HKLM "SYSTEM\CurrentControlSet\Services\DNetEngine" "ImagePath"
  StrCpy $2 ""
  ${If} $1 == '"$INSTDIR\dnetd.exe"'
  ${OrIf} $1 == '$INSTDIR\dnetd.exe'
    StrCpy $2 "registered"
  ${EndIf}
  ${If} $2 == "registered"
  ${AndIf} ${FileExists} "$INSTDIR\dnetd.exe"
    nsExec::ExecToLog '"$INSTDIR\dnetd.exe" stop'
    Pop $0
    ${If} $0 != 0
      MessageBox MB_ICONSTOP "The running DNet Engine service could not be stopped, so it cannot be updated. Restart Windows and run this installer again." /SD IDOK
      Abort
    ${EndIf}
  ${EndIf}
  Pop $2
  Pop $1
  SetOutPath "$INSTDIR"
  File "${DNET_PAYLOAD}\app\*.*"
  SetOutPath "$INSTDIR\licences"
  File /r "${DNET_PAYLOAD}\licences\*.*"
  SetOutPath "$INSTDIR"
!macroend

!macro NSIS_HOOK_POSTINSTALL
  nsExec::ExecToLog '"$INSTDIR\dnetd.exe" install'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "The DNet Engine service could not be set up (code $0). The installer's details list the reason. This computer's network settings were not changed." /SD IDOK
    Abort
  ${EndIf}
  ; The tray for everyone who signs in. It holds no privilege: the service does the work, and keeps
  ; doing it whether or not the tray is running.
  WriteRegStr HKLM "${DNET_RUN_KEY}" "${PRODUCTNAME}" '"$INSTDIR\${MAINBINARYNAME}.exe" --background'
  ; For anyone who cannot see the tray icon: one click for the ordinary network, with nothing of DNet Engine running.
  ; The name it had before 0.2.0 goes, so an upgrade does not leave two.
  Delete "$SMPROGRAMS\Quit DNet Engine (use my normal network).lnk"
  CreateShortcut "$SMPROGRAMS\Quit DNet Engine completely.lnk" "$INSTDIR\${MAINBINARYNAME}.exe" "--quit"
  ; Windows' "Uninstall" opens the project's own window (ADR-0015, T249). A silent uninstall stays the NSIS
  ; uninstaller, which winget and the installation tests run.
  ${If} ${FileExists} "$INSTDIR\dnet-uninstall.exe"
    WriteRegStr SHCTX "${UNINSTKEY}" "UninstallString" '"$INSTDIR\dnet-uninstall.exe"'
    WriteRegStr SHCTX "${UNINSTKEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  ${EndIf}
  ; A silent or passive install (winget passes /S or /P) closed the tray above without asking: start it again, as the
  ; signed-in person and not elevated (T247). With /R the template starts it itself; an ordinary install offers it on
  ; the last page. An update (/UPDATE) starts nothing here: the service that ran it, or the setup window, does (T249).
  ${If} $UpdateMode <> 1
    ${If} $PassiveMode = 1
    ${OrIf} ${Silent}
      ClearErrors
      ${GetOptions} $CMDLINE "/R" $0
      ${If} ${Errors}
        nsis_tauri_utils::RunAsUser "$INSTDIR\${MAINBINARYNAME}.exe" "--background"
      ${EndIf}
      ClearErrors
    ${EndIf}
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  !insertmacro DNET_CLOSE_PROGRAMS
  ; The service first: it restores the network before it is removed, and refuses to be removed if it
  ; cannot, so an uninstall never leaves this computer with a route or name server nobody will undo.
  ${If} ${FileExists} "$INSTDIR\dnetd.exe"
    ${If} $DeleteAppDataCheckboxState = 1
    ${AndIf} $UpdateMode <> 1
      nsExec::ExecToLog '"$INSTDIR\dnetd.exe" uninstall --remove-settings'
    ${Else}
      nsExec::ExecToLog '"$INSTDIR\dnetd.exe" uninstall'
    ${EndIf}
    Pop $0
    ${If} $0 != 0
      MessageBox MB_ICONSTOP "DNet Engine could not restore this computer's network settings, so it was not removed. Restart Windows and try again." /SD IDOK
      Abort
    ${EndIf}
  ${EndIf}
  Delete "$SMPROGRAMS\Quit DNet Engine completely.lnk"
  Delete "$SMPROGRAMS\Quit DNet Engine (use my normal network).lnk"
  Delete "$INSTDIR\dnetd.exe"
  Delete "$INSTDIR\dnetctl.exe"
  Delete "$INSTDIR\primary-core.exe"
  Delete "$INSTDIR\amneziawg-go.exe"
  Delete "$INSTDIR\*.dll"
  Delete "$INSTDIR\server-pins.json"
  Delete "$INSTDIR\dnet-uninstall.exe"
  RMDir /r "$INSTDIR\licences"
  ${If} $UpdateMode <> 1
    DeleteRegValue HKLM "${DNET_RUN_KEY}" "${PRODUCTNAME}"
  ${EndIf}
!macroend
