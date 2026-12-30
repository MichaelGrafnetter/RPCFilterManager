---
external help file: DSInternals.RpcFilters.Auditing-help.xml
Module Name: DSInternals.RpcFilters
online version: https://github.com/MichaelGrafnetter/RPCFilterManager/blob/main/Documentation/PowerShell/ConvertTo-RpcAuditEventLogRecord.md
schema: 2.0.0
---

# ConvertTo-RpcAuditEventLogRecord

## SYNOPSIS
Converts generic event log records to RPC audit events, while skipping unrelated events.

## SYNTAX

```
ConvertTo-RpcAuditEventLogRecord [-EventRecord] <EventLogRecord> [-ResolveSecurityIdentifier]
 [-ResolveProcessIdentifier] [<CommonParameters>]
```

## DESCRIPTION
This cmdlet converts event log records, which have been retrieved by the Get-WinEvent cmdlet, to RPC audit events with most identifiers translated into human-readable names.

Two kinds of events are supported: Event ID 5712 (A Remote Procedure Call was attempted) from the Security log
and the RPC parameter audit events emitted by the Microsoft-Windows-RPC-Audit ETW provider, which can be captured using the Start-RpcFilterTrace cmdlet.
All other events are silently skipped, so the input does not need to be filtered beforehand.

## EXAMPLES

### Example 1
```powershell
PS C:\> Get-WinEvent -FilterHashtable @{ LogName = 'Security'; ProviderName = 'Microsoft-Windows-Security-Auditing'; Id = 5712 } |
            ConvertTo-RpcAuditEventLogRecord
```

Converts the RPC audit events from the Security log of the local computer.

### Example 2
```powershell
PS C:\> Get-WinEvent -Path 'C:\PerfLogs\RpcParameterAudit.etl' -Oldest |
            ConvertTo-RpcAuditEventLogRecord -ResolveSecurityIdentifier -ResolveProcessIdentifier
```

Converts the RPC parameter audit events from an event trace log and translates the SIDs and process IDs they contain to names.

## PARAMETERS

### -EventRecord
The event log record to be converted, as returned by the Get-WinEvent cmdlet.

```yaml
Type: EventLogRecord
Parameter Sets: (All)
Aliases:

Required: True
Position: 1
Default value: None
Accept pipeline input: True (ByValue)
Accept wildcard characters: False
```

### -ResolveProcessIdentifier
Indicates that process IDs should be translated to process names.
This is only needed for RPC parameter audit events, as the Security log events already contain the process names.
The process IDs are matched against the processes that are still running on the local computer, so the results are only meaningful for events that have been logged by this computer.

```yaml
Type: SwitchParameter
Parameter Sets: (All)
Aliases:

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
Aliases:

Required: False
Position: Named
Default value: False
Accept pipeline input: False
Accept wildcard characters: False
```

### CommonParameters
This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable, -InformationAction, -InformationVariable, -OutVariable, -OutBuffer, -PipelineVariable, -Verbose, -WarningAction, and -WarningVariable. For more information, see [about_CommonParameters](http://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

### System.Diagnostics.Eventing.Reader.EventLogRecord
## OUTPUTS

### DSInternals.Win32.RpcFilters.PowerShell.RpcAuditEventLogRecord
## NOTES

## RELATED LINKS

[Get-RpcFilterEvent](Get-RpcFilterEvent.md)
[Start-RpcFilterTrace](Start-RpcFilterTrace.md)
[Enable-RpcFilterAuditing](Enable-RpcFilterAuditing.md)
