# AD Privileged Group Audit Toolkit

A PowerShell toolkit for auditing Active Directory privileged group membership and applying explicit, guarded membership corrections.

## Repair

Preview a removal:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\AD_Privileged_Group_Repair_Toolkit.ps1 -GroupIdentity 'Domain Admins' -MemberIdentity legacyAdmin -RemoveMember -DryRun
```

Examples:

```powershell
.\AD_Privileged_Group_Repair_Toolkit.ps1 -GroupIdentity 'Domain Admins' -MemberIdentity approvedAdmin -AddMember
.\AD_Privileged_Group_Repair_Toolkit.ps1 -GroupIdentity 'Server Operators' -MemberIdentity legacyAdmin -RemoveMember
```

## Repair behavior

- Requires elevation, domain connectivity and the RSAT Active Directory module.
- Adds or removes one explicitly selected direct member from one explicitly selected group.
- Saves the group, current direct membership and selected member to CLIXML before modification.
- Refuses duplicate additions, removal of non-members, self-removal, removal of the built-in domain Administrator and removal of the group's last direct member.
- Supports `-DryRun`, confirmation or `-Yes`, timestamped action logs and post-change membership verification.
- Returns `0` for success, `2` for invalid or unsafe input, `3` for missing privileges or prerequisites, `4` for cancellation, `5` for action failure and `6` for verification failure.

## Safety

Privileged group changes can remove administrative access or expand attack surface. Confirm role ownership, emergency-access coverage and nested membership before making a change. The script does not bulk-remediate audit findings or modify nested groups automatically.

## Author

Dewald Pretorius — L2 IT Support Engineer
