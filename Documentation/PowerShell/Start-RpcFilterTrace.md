---
external help file: DSInternals.RpcFilters.Auditing-help.xml
Module Name: DSInternals.RpcFilters
online version: https://github.com/MichaelGrafnetter/RPCFilterManager/blob/main/Documentation/PowerShell/Start-RpcFilterTrace.md
schema: 2.0.0
---

# Start-RpcFilterTrace

## SYNOPSIS
Starts an ETW trace session that captures RPC parameter audit events.

## SYNTAX

```
Start-RpcFilterTrace [-Path] <String> [<CommonParameters>]
```

## DESCRIPTION
This cmdlet starts an Event Tracing for Windows (ETW) session called RpcParameterAudit, which collects events from the Microsoft-Windows-RPC-Audit provider and stores them in an event trace log (.etl) file.
These events contain the argument buffers of RPC calls that match RPC filters created with the -Audit EnabledWithParams option.
The cmdlet is a wrapper around the built-in Start-EtwTraceSession and Add-EtwTraceProvider cmdlets and must be run as SYSTEM or NETWORK SERVICE.
The trace session keeps running until it is stopped using the Stop-RpcFilterTrace cmdlet or until the computer is restarted.

## EXAMPLES

### Example 1
```powershell
PS C:\> New-RpcFilter -Name 'SCMR-Audit' -WellKnownProtocol ServiceControlManager -Action Permit -Audit EnabledWithParams
PS C:\> Start-RpcFilterTrace -Path 'C:\PerfLogs\RpcParameterAudit.etl'
PS C:\> # Reproduce the RPC operation, then stop and flush the trace.
PS C:\> Stop-RpcFilterTrace
PS C:\> Get-RpcFilterEvent -LogFilePath 'C:\PerfLogs\RpcParameterAudit.etl'
```

Captures the parameters of all Service Control Manager Remote Protocol (MS-SCMR) calls into the C:\PerfLogs\RpcParameterAudit.etl file and then displays the captured events.

### Example 2
```powershell
PS C:\> Start-RpcFilterTrace .\RpcAudit.etl
```

Starts the RPC parameter audit trace session and stores the captured events in a file in the current directory.

## PARAMETERS

### -Path
The path to the event trace log (.etl) file to be created.

```yaml
Type: String
Parameter Sets: (All)
Aliases: OutputPath, FilePath

Required: True
Position: 1
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### CommonParameters
This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable, -InformationAction, -InformationVariable, -OutVariable, -OutBuffer, -PipelineVariable, -Verbose, -WarningAction, and -WarningVariable. For more information, see [about_CommonParameters](http://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

## OUTPUTS

### None
## NOTES

## RELATED LINKS

[Stop-RpcFilterTrace](Stop-RpcFilterTrace.md)
[New-RpcFilter](New-RpcFilter.md)
