; The download launcher holds the maintenance mutex through setup and validation.
; This inner setup never starts the UI, writes data or changes the firewall.
[Setup]
AppId={{{#ProductId}}
AppName=Netcheck Center
AppVersion={#ProductVersion}
AppPublisher=Netcheck Center
AppPublisherURL=https://github.com/sebia1993/Netcheck-Center
DefaultDirName={localappdata}\Programs\{#Product}
UsePreviousAppDir=no
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.22000
ShowLanguageDialog=no
LanguageDetectionMethod=uilanguage
DisableWelcomePage=yes
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableReadyPage=yes
DisableFinishedPage=yes
DisableStartupPrompt=yes
OutputBaseFilename=Netcheck-Setup
SetupIconFile={#AppIcon}
VersionInfoVersion={#ProductVersion}.0
Uninstallable=yes
UninstallDisplayIcon={app}\{#Product}.exe
CloseApplications=no
RestartApplications=no
SetupMutex=Local\{#Product}.Setup.{#ProductId}
Compression=lzma2
SolidCompression=yes

[Languages]
Name: "korean"; MessagesFile: "compiler:Languages\Korean.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
; The launcher clears this after it has verified the installed executable.
Source: "{#Marker}"; DestDir: "{app}"; DestName: "netcheck-incomplete.flag"; Flags: ignoreversion
Source: "{#Payload}\{#Product}.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Payload}\_internal\*"; DestDir: "{app}\_internal"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#Marker}"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{userprograms}\Netcheck Center"; Filename: "{app}\{#Product}.exe"; WorkingDir: "{app}"; AppUserModelID: "{#Product}.Desktop"
Name: "{userdesktop}\Netcheck Center"; Filename: "{app}\{#Product}.exe"; WorkingDir: "{app}"; AppUserModelID: "{#Product}.Desktop"

[Code]
const
  Maintenance = 'Local\{#Product}.Maintenance.{#ProductId}';

function ValidLocation: Boolean;
begin
  Result := not IsAdminInstallMode and not IsAdmin and
    (CompareText(ExpandConstant('{app}'), ExpandConstant('{localappdata}\Programs\{#Product}')) = 0);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Key, Current: String;
  Existing, Candidate: Int64;
begin
  Result := 'Run the downloaded Netcheck Center EXE as the current standard user.';
  if not ValidLocation or not CheckForMutexes(Maintenance) or
     (GetEnv('NETCHECK_SETUP_BUILD') <> '{#Commit}') then Exit;
  Key := 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{' +
         '{#ProductId}' + '}_is1';
  if RegKeyExists(HKCU, Key) then begin
    Result := 'The installed version is newer or could not be verified.';
    if not RegQueryStringValue(HKCU, Key, 'DisplayVersion', Current) then Exit;
    if not StrToVersion(Current, Existing) or not StrToVersion('{#ProductVersion}', Candidate) then Exit;
    if ComparePackedVersion(Existing, Candidate) > 0 then Exit;
  end;
  Result := '';
end;

function ReviewRequested: Boolean;
var
  I: Integer;
begin
  Result := True;
  if not UninstallSilent then Exit;
  { Automated desktop tests suppress Inno dialogs only. This option still
    requires an interactive choice in the application's own review window. }
  for I := 1 to ParamCount do
    if CompareText(ParamStr(I), '/review') = 0 then Exit;
  Result := False;
end;

function RuntimeReleased: Boolean;
var
  Attempt: Integer;
  Stream: TFileStream;
begin
  Result := False;
  for Attempt := 1 to 80 do begin
    try
      { Open existing EXE read/write with exclusive sharing. Never truncate. }
      Stream := TFileStream.Create(ExpandConstant('{app}\{#Product}.exe'), $0012);
      Stream.Free;
      Result := True;
      Exit;
    except
      Sleep(100);
    end;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Code: Integer;
  Command: String;
  Review: Boolean;
begin
  if CurUninstallStep <> usUninstall then Exit;
  if not ValidLocation or CheckForMutexes(Maintenance) then Abort;
  CreateMutex(Maintenance);
  Review := ReviewRequested;
  if Review then Command := '--internal-uninstall-review'
  else Command := '--internal-uninstall-keep';
  Code := -1;
  if not Exec(ExpandConstant('{app}\{#Product}.exe'), Command, ExpandConstant('{app}'),
              SW_SHOWNORMAL, ewWaitUntilTerminated, Code) then Code := -1;
  if (Code = 0) or (Review and (Code = 10)) then begin
    if RuntimeReleased then Exit;
  end;
  if (Code <> 11) and not UninstallSilent then
    MsgBox('Netcheck Center를 안전하게 종료하거나 제거 범위를 확인할 수 없습니다. 진행 중인 점검이 끝난 뒤 다시 시도하세요.', mbError, MB_OK);
  Abort;
end;
