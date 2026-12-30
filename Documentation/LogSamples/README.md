# RPC Filter Audit Log Samples

This directory contains sample logs of [PsExec](https://learn.microsoft.com/en-us/sysinternals/downloads/psexec)
being audited by RPC filters on the [MS-SCMR](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-scmr/705b624a-13de-43cc-b8a2-99573da3635f)
protocol. They can be used to test event parsers without a lab.

Each scenario is stored in two files:

| File type | Content |
|-----------|---------|
| `.evtx`   | Event ID 5712 exported from the `Security` log (provider `Microsoft-Windows-Security-Auditing`). |
| `.etl`    | Event trace of the `Microsoft-Windows-RPC-Audit` ETW provider. |

All files can be read by the [Get-RpcFilterEvent](../PowerShell/Get-RpcFilterEvent.md) cmdlet:

```powershell
Get-RpcFilterEvent -LogFilePath '.\27H1_AuditParameters_Permit.etl' |
    Format-List -Property TimeCreated,Allowed,UserSid,RemoteIPAddress,Transport,Operation,FilterKey,IsNdr,Buffer
```

## Scenarios

The file names follow the `<Windows release>_<Audit mode>_<Action>` pattern.
A single RPC filter was active on the target computer during each capture:

```powershell
New-RpcFilter -WellKnownProtocol ServiceControlManager -Action <Action> -Audit <Audit>
```

| `-Audit`            | `-Action` | Result of PsExec |
|---------------------|-----------|------------------|
| `Enabled`           | `Permit`  | The remote command was executed. |
| `Enabled`           | `Block`   | `Could not start PSEXESVC service: Access is denied.` |
| `EnabledWithParams` | `Permit`  | The remote command was executed. |
| `EnabledWithParams` | `Block`   | `Could not start PSEXESVC service: Access is denied.` |

The audit policy of the `RPC Events` subcategory was set to `Success and Failure` on both target computers.
PsExec 2.43 was executed on a third computer as follows:

```cmd
PsExec.exe \\<Target> -accepteula -nobanner cmd.exe /c hostname
```

## Captured Files

### Windows 25H2

The target is a Windows Server 2025 domain controller with November 2026 updates (build 26100.33822).
The RPC calls were primarily made over TCP (`ncacn_ip_tcp`).
When the TCP calls were blocked, the service control manager client retried over named pipes (`ncacn_np`).

| File                                | Events | Description |
|-------------------------------------|-------:|-------------|
| `25H2_Audit_Permit.evtx`           |      8 | Successful calls from `ROpenSCManager2` and `RCreateServiceW` to `RDeleteService`. |
| `25H2_Audit_Permit.etl`            |     17 | Event 1, version 0. The argument buffers are empty. |
| `25H2_Audit_Block.evtx`           |      4 | Blocked `ROpenSCManager2` calls, 2 over TCP and 2 over named pipes. |
| `25H2_Audit_Block.etl`            |      4 | Event 2, version 0, with the error code 5 (`ERROR_ACCESS_DENIED`). |
| `25H2_AuditParameters_Permit.evtx` |      8 | Same as in the `Audit` mode, as the `Security` log never contains the arguments. |
| `25H2_AuditParameters_Permit.etl`  |     18 | Event 1, version 0, including the argument buffers. |
| `25H2_AuditParameters_Block.evtx` |      4 | Blocked `ROpenSCManager2` calls. |
| `25H2_AuditParameters_Block.etl`  |      4 | Event 2, version 0. Blocked calls do not contain the argument buffers. |

> [!NOTE]
> The numbers of events do not include the header record that is present in every `.etl` file.

### Windows 27H1

The target is a Windows 11 Insider Preview Experimental (Future Platforms) released in November 2026 (build 29712.1013) workgroup computer.
The service control manager client tried TCP, where it only authenticated as `ANONYMOUS LOGON` (`S-1-5-7`), and used named pipes for the actual work.
The named pipe calls are reported with the `None` authentication type and the `Default` authentication level,
which is one of the [known issues](../../.github/README.md#named-pipe-authentication).

| File                                | Events | Description |
|-------------------------------------|-------:|-------------|
| `27H1_Audit_Permit.evtx`           |     14 | 2 anonymous `ROpenSCManager2` calls over TCP and 12 calls of the local administrator over named pipes, all permitted by the filter. |
| `27H1_Audit_Permit.etl`            |     20 | 18 × event 1, version 2, with empty argument buffers. 2 × event 2, version 1, for the anonymous calls, which were permitted by the filter but rejected by the server with the error code 5. |
| `27H1_Audit_Block.evtx`           |      4 | Blocked `ROpenSCManager2` calls, 2 over TCP and 2 over named pipes. |
| `27H1_Audit_Block.etl`            |      4 | Event 2, version 1, including the key of the matching filter. |
| `27H1_AuditParameters_Permit.evtx` |     14 | Same as in the `Audit` mode. |
| `27H1_AuditParameters_Permit.etl`  |     20 | 18 × event 1, version 2, including the argument buffers, data representation, filter key, and NDR transfer syntax. 2 × event 2, version 1. |
| `27H1_AuditParameters_Block.evtx` |      4 | Blocked `ROpenSCManager2` calls. |
| `27H1_AuditParameters_Block.etl`  |      4 | Event 2, version 1. Blocked calls do not contain the argument buffers. |
