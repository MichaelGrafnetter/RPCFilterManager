---
external help file: DSInternals.RpcFilters.Auditing-help.xml
Module Name: DSInternals.RpcFilters
online version: https://github.com/MichaelGrafnetter/RPCFilterManager/blob/main/Documentation/PowerShell/Get-RpcFilterEvent.md
schema: 2.0.0
---

# Get-RpcFilterEvent

## SYNOPSIS
Gets RPC audit events from the Security log, from event log files, or from existing event log records.

## SYNTAX

### Online (Default)
```
Get-RpcFilterEvent [[-ComputerName] <String>] [[-MaxEvents] <Int64>] [-ResolveSecurityIdentifier]
 [-ResolveProcessIdentifier] [<CommonParameters>]
```

### LogFile
```
Get-RpcFilterEvent -LogFilePath <String> [[-MaxEvents] <Int64>] [-ResolveSecurityIdentifier]
 [-ResolveProcessIdentifier] [<CommonParameters>]
```

### InputObject
```
Get-RpcFilterEvent [-InputObject] <EventLogRecord[]> [-ResolveSecurityIdentifier] [-ResolveProcessIdentifier]
 [<CommonParameters>]
```

## DESCRIPTION
This cmdlet retrieves RPC audit events from the Security log on the specified computer. By default, it retrieves events from the local computer. The maximum number of events to retrieve can be specified using the -MaxEvents parameter.
The cmdlet must be run with elevated privileges to access the Security log.

The events can alternatively be loaded from a saved event log (.evtx) file or from an event trace log (.etl) file, by using the -LogFilePath parameter.
Event log records that have already been retrieved by the Get-WinEvent cmdlet can be sent to this cmdlet through the pipeline. Unrelated events are silently skipped.

Two kinds of events are supported: Event ID 5712 (A Remote Procedure Call was attempted) from the Security log
and the RPC parameter audit events emitted by the Microsoft-Windows-RPC-Audit ETW provider, which can be captured using the Start-RpcFilterTrace cmdlet.
The RPC parameter audit events of successful calls contain the argument buffer. Depending on the Windows version, they also contain the key of the matching RPC filter or the remote IP address.
They identify the user only by SID and the server process only by ID; use the -ResolveSecurityIdentifier and -ResolveProcessIdentifier parameters to translate these to names.

## EXAMPLES

### Example 1
```powershell
PS C:\> Get-RpcFilterEvent
```

Retrieves RPC audit events from the Security log on the local computer.

### Example 2
```powershell
PS C:\> Get-RpcFilterEvent -ComputerName RemotePC -MaxEvents 100
```

Retrieves the last 100 RPC audit events from the Security log on the specified remote computer.

### Example 3
```powershell
PS C:\> Get-RpcFilterEvent -LogFilePath security.evtx
```

Retrieves RPC audit events from a saved Security log.

### Example 4
```powershell
PS C:\> Get-RpcFilterEvent -LogFilePath rpc-audit.etl
```

Retrieves RPC parameter audit events from an event trace log, which was previously captured using the Start-RpcFilterTrace and Stop-RpcFilterTrace cmdlets.

### Example 5
```powershell
PS C:\> Get-WinEvent -FilterHashtable @{ LogName = 'Security'; ProviderName = 'Microsoft-Windows-Security-Auditing'; Id = 5712 } |
            Get-RpcFilterEvent
```

Converts event log records fetched by the Get-WinEvent cmdlet to RPC audit events.

### Example 6
```powershell
PS C:\> Get-WinEvent -Path 'C:\PerfLogs\RpcParameterAudit.etl' -Oldest |
            Get-RpcFilterEvent |
            Format-List -Property TimeCreated,UserSid,Protocol,Operation,FilterKey,Buffer
```

Displays the RPC parameter audit events from an event trace log, including the argument buffers of the RPC calls.

## PARAMETERS

### -ComputerName
The name of the computer to query.

```yaml
Type: String
Parameter Sets: Online
Aliases:

Required: False
Position: 1
Default value: Localhost
Accept pipeline input: True (ByValue)
Accept wildcard characters: False
```

### -InputObject
The event log records to convert, as returned by the Get-WinEvent cmdlet.
Records that are not RPC audit events are skipped.

```yaml
Type: EventLogRecord[]
Parameter Sets: InputObject
Aliases: EventRecord

Required: True
Position: 1
Default value: None
Accept pipeline input: True (ByValue)
Accept wildcard characters: False
```

### -LogFilePath
The path to a saved event log (.evtx) file or to an event trace log (.etl) file.
The path is resolved and validated by the Get-WinEvent cmdlet, so wildcard characters are permitted.
Events from .evtx files are returned from the newest to the oldest, while events from .etl files are returned in the chronological order.

```yaml
Type: String
Parameter Sets: LogFile
Aliases: LogFile, Path, FilePath

Required: True
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: True
```

### -MaxEvents
The maximum number of events to retrieve from each computer or from the log file.
In event trace log (.etl) files, events that are not RPC audit events count towards this limit.

```yaml
Type: Int64
Parameter Sets: Online, LogFile
Aliases:

Required: False
Position: 2
Default value: 9223372036854775807
Accept pipeline input: False
Accept wildcard characters: False
```

### -ResolveProcessIdentifier
Indicates that process IDs should be translated to process names.
This is only needed for RPC parameter audit events, as the Security log events already contain the process names.
The process IDs are matched against the processes that are still running on the local computer, so the results are only meaningful for events that have been logged by this computer.

```yaml
Type: SwitchParameter
Parameter Sets: (All)
Aliases: ResolvePid, ResolveProcessId, ResolveProcess, ResolveProcessName

Required: False
Position: Named
Default value: False
Accept pipeline input: False
Accept wildcard characters: False
```

### -ResolveSecurityIdentifier
Indicates that security identifiers (SIDs) should be translated to user names and domains.
This is only needed for RPC parameter audit events, as the Security log events already contain the user names.
The translation is performed by the local computer.

```yaml
Type: SwitchParameter
Parameter Sets: (All)
Aliases: ResolveSid, ResolveUser, ResolveUserName

Required: False
Position: Named
Default value: False
Accept pipeline input: False
Accept wildcard characters: False
```

### CommonParameters
This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable, -InformationAction, -InformationVariable, -OutVariable, -OutBuffer, -PipelineVariable, -Verbose, -WarningAction, and -WarningVariable. For more information, see [about_CommonParameters](http://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

### System.String
### System.Diagnostics.Eventing.Reader.EventLogRecord[]
## OUTPUTS

### DSInternals.Win32.RpcFilters.PowerShell.RpcAuditEventLogRecord
## NOTES

## RELATED LINKS

[ConvertTo-RpcAuditEventLogRecord](ConvertTo-RpcAuditEventLogRecord.md)
[Enable-RpcFilterAuditing](Enable-RpcFilterAuditing.md)
[Start-RpcFilterTrace](Start-RpcFilterTrace.md)
[Stop-RpcFilterTrace](Stop-RpcFilterTrace.md)
[New-RpcFilter](New-RpcFilter.md)
