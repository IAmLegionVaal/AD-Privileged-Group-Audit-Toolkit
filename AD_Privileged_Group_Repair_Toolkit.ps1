[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$GroupIdentity,
    [Parameter(Mandatory=$true)][string]$MemberIdentity,
    [switch]$AddMember,
    [switch]$RemoveMember,
    [switch]$DryRun,
    [switch]$Yes,
    [string]$LogDirectory="$env:ProgramData\IAmLegionVaal\ADPrivilegedGroupRepair"
)

$ErrorActionPreference='Stop'
$ExitInvalidInput=2; $ExitPrerequisite=3; $ExitCancelled=4; $ExitActionFailure=5; $ExitVerificationFailure=6
function Test-Admin {$p=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent());$p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)}
function Write-Log([string]$Message){$line="{0:u} {1}" -f (Get-Date),$Message;Write-Host $line;Add-Content -LiteralPath $script:LogPath -Value $line}

if(($AddMember -and $RemoveMember) -or -not($AddMember -or $RemoveMember)){Write-Error 'Choose exactly one of -AddMember or -RemoveMember.';exit $ExitInvalidInput}
if(-not(Test-Admin)){Write-Error 'Run from an elevated PowerShell session.';exit $ExitPrerequisite}
try{Import-Module ActiveDirectory -ErrorAction Stop}catch{Write-Error "ActiveDirectory module unavailable: $($_.Exception.Message)";exit $ExitPrerequisite}

New-Item -ItemType Directory -Path $LogDirectory -Force|Out-Null
$stamp=Get-Date -Format 'yyyyMMdd_HHmmss';$script:LogPath=Join-Path $LogDirectory "ADPrivilegedGroupRepair_$stamp.log";$backupPath=Join-Path $LogDirectory "GroupMembers_$stamp.xml"
try{$group=Get-ADGroup -Identity $GroupIdentity -Properties SID,DistinguishedName;$member=Get-ADObject -Filter "SamAccountName -eq '$($MemberIdentity.Replace("'","''"))'" -Properties SamAccountName,ObjectSID,DistinguishedName,ObjectClass | Select-Object -First 1;if(-not $member){$member=Get-ADObject -Identity $MemberIdentity -Properties SamAccountName,ObjectSID,DistinguishedName,ObjectClass};$members=@(Get-ADGroupMember -Identity $group.DistinguishedName)}
catch{Write-Error "Unable to resolve group or member: $($_.Exception.Message)";exit $ExitInvalidInput}

$current=@($members|Where-Object DistinguishedName -eq $member.DistinguishedName).Count -gt 0
if($AddMember -and $current){Write-Error 'The selected member is already a direct member of the group.';exit $ExitInvalidInput}
if($RemoveMember -and -not $current){Write-Error 'The selected object is not a direct member of the group.';exit $ExitInvalidInput}
if($RemoveMember -and $member.SamAccountName -ieq $env:USERNAME){Write-Error 'The current signed-in account cannot remove itself from a privileged group with this tool.';exit $ExitInvalidInput}
if($RemoveMember -and $member.ObjectSID -and $member.ObjectSID.Value -match '-500$'){Write-Error 'The built-in domain Administrator account is excluded from automated removal.';exit $ExitInvalidInput}
if($RemoveMember -and $members.Count -le 1){Write-Error 'Refusing to remove the last direct member of the selected group.';exit $ExitInvalidInput}

[pscustomobject]@{Group=$group;Members=$members;TargetMember=$member}|Export-Clixml -LiteralPath $backupPath
Write-Log "Saved group and direct-membership evidence to $backupPath"
$verb=if($AddMember){'add'}else{'remove'}
if($DryRun){Write-Log "[DRY-RUN] Would $verb '$MemberIdentity' $(if($AddMember){'to'}else{'from'}) '$GroupIdentity'.";exit 0}
if(-not $Yes){$answer=Read-Host ("Proceed to {0} '{1}' {2} privileged group '{3}'? [y/N]" -f $verb,$MemberIdentity,$(if($AddMember){'to'}else{'from'}),$GroupIdentity);if($answer -notmatch '^(?i)y(es)?$'){Write-Log '[CANCELLED] No changes were made.';exit $ExitCancelled}}

try{
    if($AddMember){Write-Log "[ACTION] Adding '$MemberIdentity' to '$GroupIdentity'";Add-ADGroupMember -Identity $group.DistinguishedName -Members $member.DistinguishedName}
    else{Write-Log "[ACTION] Removing '$MemberIdentity' from '$GroupIdentity'";Remove-ADGroupMember -Identity $group.DistinguishedName -Members $member.DistinguishedName -Confirm:$false}
}catch{Write-Log "[FAILED] $($_.Exception.Message)";exit $ExitActionFailure}

$verifyFailed=$false
try{$after=@(Get-ADGroupMember -Identity $group.DistinguishedName);$present=@($after|Where-Object DistinguishedName -eq $member.DistinguishedName).Count -gt 0;Write-Log "[VERIFY] Direct membership present: $present";if($AddMember -and -not $present){$verifyFailed=$true};if($RemoveMember -and $present){$verifyFailed=$true}}
catch{Write-Log "[VERIFY-FAILED] $($_.Exception.Message)";$verifyFailed=$true}
if($verifyFailed){exit $ExitVerificationFailure}
Write-Log '[COMPLETE] Privileged group membership repair and verification completed.'
exit 0
