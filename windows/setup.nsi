Unicode True
!include "MUI2.nsh"
!include "x64.nsh"
!include "WinVer.nsh"
!include "LogicLib.nsh"

!define PRODUCT "UniVPN Desktop 2"
!define VERSION "2.0.0-preview.${PREVIEW}"
; Keep the refreshed preview.5 separate from the original installation.
!define APPDIR "$INSTDIR\app-${VERSION}-r2"
!define UNKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\UniVPNDesktop2"
!include "${DELETE_LIST}"
Name "UniVPN Desktop 2.0 · 原生 Windows 版"
OutFile "${OUTPUT}"
RequestExecutionLevel admin
InstallDir "$PROGRAMFILES64\UniVPN Desktop 2"
SetCompressor /SOLID lzma
SetCompressorDictSize 16
VIProductVersion "2.0.0.${PREVIEW}"
VIAddVersionKey "ProductName" "UniVPN Desktop 2"
VIAddVersionKey "FileDescription" "UniVPN Desktop 2.0 · Windows 安装程序"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Open source community contributors"
!define MUI_ICON "${ICON}"
!define MUI_UNICON "${ICON}"
!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TITLE "安装 UniVPN Desktop 2.0"
!define MUI_WELCOMEPAGE_TEXT "Windows 原生预览版$\r$\n$\r$\n无需 Docker、WSL 或单独安装 Python。启动时请求一次管理员授权，用于创建专用网卡。$\r$\n$\r$\n可与旧版分开安装。安装后，在管理器按 Ctrl+I 导入旧版连接，或新建连接。不会自动登录，也不会移除现有 VPN。"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "${STAGE}\LICENSE.txt"
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_TEXT "请从桌面打开 UniVPN Desktop 2。若之前的管理器仍在运行，请从托盘退出管理器并保留连接，再打开新版本。$\r$\n$\r$\n点击「检查网关」可在不发送账号密码的情况下核对连接协议。在同一目标网段上使用前，请先停止 Docker 版对应的连接。"
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "SimpChinese"

!macro checkBusy
    System::Call 'kernel32::OpenMutexW(i 0x100000, i 0, w "Local\UniVPNDesktop2Manager") p.r0'
    System::Call 'kernel32::OpenMutexW(i 0x100000, i 0, w "Local\UniVPNDesktop2Engine") p.r1'
    ${If} $0 != 0
    ${OrIf} $1 != 0
        MessageBox MB_OK|MB_ICONEXCLAMATION "请先停止 2.0 连接并关闭管理器，旧版本不受影响。" /SD IDOK
        SetErrorLevel 2
        Abort
    ${EndIf}
!macroend

Function .onInit
    ${IfNot} ${RunningX64}
    ${OrIfNot} ${AtLeastWin10}
        MessageBox MB_OK "需要 Windows 10 或更高版本的 64 位系统。" /SD IDOK
        Abort
    ${EndIf}
    SetRegView 64
    SetShellVarContext all
    StrCpy $INSTDIR "$PROGRAMFILES64\UniVPN Desktop 2"
    ; Do not touch an older manager or a running tunnel on upgrade.
    ${If} ${FileExists} "${APPDIR}\UniVPN-Manager.exe"
        !insertmacro checkBusy
    ${EndIf}
FunctionEnd

Section
    SetOutPath "${APPDIR}"
    ClearErrors
    File /r "${STAGE}\*"
    IfErrors 0 +3
        SetErrorLevel 1
        Abort "文件安装失败，请关闭运行中的管理器后重试。"
    WriteUninstaller "$INSTDIR\Uninstall.exe"
    CreateShortcut "$DESKTOP\UniVPN Desktop 2.lnk" "${APPDIR}\UniVPN-Manager.exe"
    CreateShortcut "$DESKTOP\UniVPN 2 - 顺序连接.lnk" "${APPDIR}\UniVPN-Manager.exe" "--labs"
    CreateDirectory "$SMPROGRAMS\UniVPN Desktop 2"
    CreateShortcut "$SMPROGRAMS\UniVPN Desktop 2\UniVPN Desktop 2.lnk" "${APPDIR}\UniVPN-Manager.exe"
    CreateShortcut "$SMPROGRAMS\UniVPN Desktop 2\卸载.lnk" "$INSTDIR\Uninstall.exe"
    WriteRegStr HKLM "${UNKEY}" "DisplayName" "UniVPN Desktop 2.0 (Windows 原生预览版)"
    WriteRegStr HKLM "${UNKEY}" "DisplayVersion" "${VERSION}"
    WriteRegStr HKLM "${UNKEY}" "InstallLocation" "$INSTDIR"
    WriteRegStr HKLM "${UNKEY}" "DisplayIcon" "${APPDIR}\UniVPN-Manager.exe"
    WriteRegStr HKLM "${UNKEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
    WriteRegDWORD HKLM "${UNKEY}" "NoModify" 1
    WriteRegDWORD HKLM "${UNKEY}" "NoRepair" 1
SectionEnd

Function un.onInit
    SetRegView 64
    SetShellVarContext all
    StrCmp $INSTDIR "$PROGRAMFILES64\UniVPN Desktop 2" +2
    Abort
    !insertmacro checkBusy
FunctionEnd

; Earlier previews also shipped the terminal library license. An old process can still own
; a live tunnel, so only clean these directories during idle uninstall.
!macro RemovePreviousPreview Number
    ${If} ${FileExists} "$INSTDIR\app-2.0.0-preview.${Number}\UniVPN-Manager.exe"
    ${AndIf} ${FileExists} "$INSTDIR\app-2.0.0-preview.${Number}\UniVPN-Engine.exe"
        Delete "$INSTDIR\app-2.0.0-preview.${Number}\licenses\golang.org-x-term.txt"
        !insertmacro RemovePayload "$INSTDIR\app-2.0.0-preview.${Number}"
        RMDir "$INSTDIR\app-2.0.0-preview.${Number}"
    ${EndIf}
!macroend

Section "Uninstall"
    Delete "$DESKTOP\UniVPN Desktop 2.lnk"
    Delete "$DESKTOP\UniVPN 2 - 顺序连接.lnk"
    Delete "$SMPROGRAMS\UniVPN Desktop 2\UniVPN Desktop 2.lnk"
    Delete "$SMPROGRAMS\UniVPN Desktop 2\卸载.lnk"
    RMDir "$SMPROGRAMS\UniVPN Desktop 2"
    !insertmacro RemovePayload "${APPDIR}"
    RMDir "${APPDIR}"
    !insertmacro RemovePreviousPreview 3
    !insertmacro RemovePreviousPreview 4
    !insertmacro RemovePreviousPreview 5
    !insertmacro RemovePreviousPreview 6
    ; Previews 1 and 2 used the same payload layout at the root.
    ${If} ${FileExists} "$INSTDIR\UniVPN-Manager.exe"
    ${AndIf} ${FileExists} "$INSTDIR\UniVPN-Engine.exe"
        Delete "$INSTDIR\licenses\golang.org-x-term.txt"
        !insertmacro RemovePayload "$INSTDIR"
    ${EndIf}
    Delete "$INSTDIR\Uninstall.exe"
    RMDir "$INSTDIR"
    DeleteRegKey HKLM "${UNKEY}"
SectionEnd
