---
external help file: DSInternals.RpcFilters.Auditing-help.xml
Module Name: DSInternals.RpcFilters
online version: https://github.com/MichaelGrafnetter/RPCFilterManager/blob/main/Documentation/PowerShell/Stop-RpcFilterTrace.md
schema: 2.0.0
---

# Stop-RpcFilterTrace

## SYNOPSIS
Stops the ETW trace session that captures RPC parameter audit events.

## SYNTAX

```
Stop-RpcFilterTrace [<CommonParameters>]
```

## DESCRIPTION
This cmdlet stops the RpcParameterAudit Event Tracing for Windows (ETW) session, which was previously started using the Start-RpcFilterTrace cmdlet, and flushes the captured events to the event trace log (.etl) file.
The cmdlet is a wrapper around the built-in Stop-EtwTraceSession cmdlet and must be run as SYSTEM or NETWORK SERVICE.
The resulting .etl file can then be opened in Windows Event Viewer or processed by the Get-WinEvent cmdlet.

## EXAMPLES

### Example 1
```powershell
PS C:\> Stop-RpcFilterTrace
```

Stops the RPC parameter audit trace session.

### Example 2
```powershell
PS C:\> Start-RpcFilterTrace -Path 'C:\PerfLogs\RpcParameterAudit.etl'
PS C:\> # Reproduce the RPC operation, then stop and flush the trace.
PS C:\> Stop-RpcFilterTrace
PS C:\> Get-WinEvent -Path 'C:\PerfLogs\RpcParameterAudit.etl' -Oldest
```

Captures RPC parameter audit events into an event trace log file and lists them after the trace session is stopped.

## PARAMETERS

### CommonParameters
This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable, -InformationAction, -InformationVariable, -OutVariable, -OutBuffer, -PipelineVariable, -Verbose, -WarningAction, and -WarningVariable. For more information, see [about_CommonParameters](http://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

## OUTPUTS

### None
## NOTES

## RELATED LINKS

[Start-RpcFilterTrace](Start-RpcFilterTrace.md)
[New-RpcFilter](New-RpcFilter.md)
