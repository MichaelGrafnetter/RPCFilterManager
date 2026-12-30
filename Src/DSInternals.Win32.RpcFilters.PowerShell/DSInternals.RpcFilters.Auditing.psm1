#
# Script module file for the 'DSInternals.RpcFilters' module.
#
# Copyright (c) Michael Grafnetter
#

# Check if the current OS is Windows.
if ($env:OS -ne 'Windows_NT') {
    Write-Error -Message 'The DSInternals.RpcFilters PowerShell module is only supported on Windows.' `
                -Category ([System.Management.Automation.ErrorCategory]::NotImplemented)
}

#region Constants

# Name of the ETW trace session that captures the RPC parameter audit events.
[string] $script:RpcTraceSessionName = 'RpcParameterAudit'

# Name of the audit policy subcategory that controls the RPC audit events in the Security log.
[string] $script:RpcAuditSubcategoryName = 'RPC Events'

#endregion Constants

#region Script cmdlets

<#
.SYNOPSIS
    Gets RPC audit events from the Security log, from event log files, or from existing event log records.

.PARAMETER ComputerName
    The name of the computer to query.

.PARAMETER LogFilePath
    One or more paths to saved event log (.evtx) files or to event trace log (.etl) files.

.PARAMETER InputObject
    The event log records to convert, as returned by the Get-WinEvent cmdlet.

.PARAMETER MaxEvents
    The maximum number of events to retrieve.

.PARAMETER ResolveSecurityIdentifier
    Indicates that security identifiers (SIDs) should be translated to user names and domains.
    This is only needed for RPC parameter audit events, as the Security log events already contain the user names.
    The translation is performed by the local computer.

.PARAMETER ResolveProcessIdentifier
    Indicates that process IDs should be translated to process names.
    This is only needed for RPC parameter audit events, as the Security log events already contain the process names.
    The process IDs are matched against the processes that are still running on the local computer,
    so the results are only meaningful for events that have been logged by this computer.

#>
function Get-RpcFilterEvent {
    [CmdletBinding(DefaultParameterSetName = 'Online')]
    [OutputType([DSInternals.Win32.RpcFilters.PowerShell.RpcAuditEventLogRecord])]
    param(
        [Parameter(Mandatory = $false, Position = 0, ValueFromPipeline = $true, ParameterSetName = 'Online')]
        [ValidateNotNullOrEmpty()]
        [string] $ComputerName,

        [Parameter(Mandatory = $true, ParameterSetName = 'LogFile')]
        [ValidateNotNullOrEmpty()]
        [SupportsWildcards()]
        [Alias('LogFile', 'Path', 'FilePath')]
        [string[]] $LogFilePath,

        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ParameterSetName = 'InputObject')]
        [ValidateNotNull()]
        [Alias('EventRecord')]
        [System.Diagnostics.Eventing.Reader.EventLogRecord[]] $InputObject,

        [Parameter(Mandatory = $false, Position = 1, ParameterSetName = 'Online')]
        [Parameter(Mandatory = $false, Position = 1, ParameterSetName = 'LogFile')]
        [long] $MaxEvents = [long]::MaxValue,

        [Parameter(Mandatory = $false)]
        [Alias('ResolveSid', 'ResolveUser', 'ResolveUserName')]
        [switch] $ResolveSecurityIdentifier,

        [Parameter(Mandatory = $false)]
        [Alias('ResolvePid', 'ResolveProcessId', 'ResolveProcess', 'ResolveProcessName')]
        [switch] $ResolveProcessIdentifier
    )

    process {
        switch ($PSCmdlet.ParameterSetName) {
            'InputObject' {
                # Convert the events that have already been fetched by the caller.
                $InputObject | ConvertTo-RpcAuditEventLogRecord `
                    -ResolveSecurityIdentifier:$ResolveSecurityIdentifier.IsPresent `
                    -ResolveProcessIdentifier:$ResolveProcessIdentifier.IsPresent
            }
            'LogFile' {
                # Resolve wildcards only for format detection. Get-WinEvent remains responsible for validating and reporting path errors.
                [string[]] $resolvedLogFilePaths =
                    Resolve-Path -Path $LogFilePath -ErrorAction SilentlyContinue |
                        ForEach-Object -MemberName ProviderPath

                # Event trace logs can only be read in the chronological order.
                [bool] $isTraceLog = @(
                    $LogFilePath + $resolvedLogFilePaths |
                        Where-Object { [System.IO.Path]::GetExtension($PSItem) -ieq '.etl' }
                ).Count -gt 0

                # Only the RPC audit events are returned, so the trace header and other unrelated events do not count towards the limit.
                Get-WinEvent -Path $LogFilePath -FilterXPath ([DSInternals.Win32.RpcFilters.PowerShell.RpcAuditEventLogRecord]::RpcEventXPathFilter) -MaxEvents $MaxEvents -Oldest:$isTraceLog |
                    ConvertTo-RpcAuditEventLogRecord `
                        -ResolveSecurityIdentifier:$ResolveSecurityIdentifier.IsPresent `
                        -ResolveProcessIdentifier:$ResolveProcessIdentifier.IsPresent
            }
            default {
                [hashtable] $computerNameParameter = @{}

                if ($null -ne $ComputerName) {
                    # Use parameter splatting in order to support empty ComputerName
                    # The Get-WinEvent command behaves slightly differently with "localhost" as ComputerName value.
                    $computerNameParameter = @{ ComputerName = $ComputerName }
                }

                # Fetch the corresponding events and convert them to a human-readable format.
                Get-WinEvent @computerNameParameter -FilterHashtable @{
                    LogName = 'Security'
                    ProviderName = [DSInternals.Win32.RpcFilters.PowerShell.RpcAuditEventLogRecord]::SecurityAuditingProviderName
                    Id = [DSInternals.Win32.RpcFilters.PowerShell.RpcAuditEventLogRecord]::RpcEventId
                } -MaxEvents $MaxEvents | ConvertTo-RpcAuditEventLogRecord `
                    -ResolveSecurityIdentifier:$ResolveSecurityIdentifier.IsPresent `
                    -ResolveProcessIdentifier:$ResolveProcessIdentifier.IsPresent
            }
        }
    }
}

<#
.SYNOPSIS
    Converts generic event log records to RPC audit events, while skipping unrelated events.

.PARAMETER EventRecord
    The event log record to be converted, as returned by the Get-WinEvent cmdlet.

.PARAMETER ResolveSecurityIdentifier
    Indicates that security identifiers (SIDs) should be translated to user names and domains.

.PARAMETER ResolveProcessIdentifier
    Indicates that process IDs should be translated to process names.

#>
function ConvertTo-RpcAuditEventLogRecord {
    [CmdletBinding()]
    [OutputType([DSInternals.Win32.RpcFilters.PowerShell.RpcAuditEventLogRecord])]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        [System.Diagnostics.Eventing.Reader.EventLogRecord] $EventRecord,

        [Parameter(Mandatory = $false)]
        [switch] $ResolveSecurityIdentifier,

        [Parameter(Mandatory = $false)]
        [switch] $ResolveProcessIdentifier
    )

    process {
        if (-not [DSInternals.Win32.RpcFilters.PowerShell.RpcAuditEventLogRecord]::IsRpcAuditEvent($EventRecord)) {
            # Event trace logs and unfiltered event logs might contain unrelated events, which are silently skipped.
            return
        }

        try {
            [DSInternals.Win32.RpcFilters.PowerShell.RpcAuditEventLogRecord] $rpcEvent =
                [DSInternals.Win32.RpcFilters.PowerShell.RpcAuditEventLogRecord]::new($EventRecord)

            # The translation is performed on a best-effort basis, so its failures are not reported.
            if ($ResolveSecurityIdentifier.IsPresent) {
                $rpcEvent.TryResolveUserName() > $null
            }

            if ($ResolveProcessIdentifier.IsPresent) {
                $rpcEvent.TryResolveProcessName() > $null
            }

            return $rpcEvent
        }
        catch {
            # Report the malformed event and continue with the next one.
            Write-Error -Exception $PSItem.Exception `
                        -ErrorId 'RpcFilterEventParsingFailed' `
                        -Category ([System.Management.Automation.ErrorCategory]::InvalidData) `
                        -TargetObject $EventRecord
        }
    }
}

<#
.SYNOPSIS
    Enables security auditing for RPC events.

#>
function Enable-RpcFilterAuditing {
    [CmdletBinding()]
    [OutputType('None')]
    param()

    # Run the native command and drop the output
    Invoke-AuditPol -ErrorId 'RpcFilterAuditingEnableFailed' -ArgumentList @(
        '/set', "/subcategory:$script:RpcAuditSubcategoryName", '/success:enable', '/failure:enable'
    ) > $null
}

<#
.SYNOPSIS
    Disables security auditing for RPC events.

#>
function Disable-RpcFilterAuditing {
    [CmdletBinding()]
    [OutputType('None')]
    param()

    # Run the native command and drop the output
    Invoke-AuditPol -ErrorId 'RpcFilterAuditingDisableFailed' -ArgumentList @(
        '/set', "/subcategory:$script:RpcAuditSubcategoryName", '/success:disable', '/failure:disable'
    ) > $null
}

<#
.SYNOPSIS
    Gets the current auditing settings for RPC events.

#>
function Get-RpcFilterAuditing {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param()

    # Run the native command and convert the CSV output to objects
    Invoke-AuditPol -ErrorId 'RpcFilterAuditingQueryFailed' -ArgumentList @(
        '/get', "/subcategory:$script:RpcAuditSubcategoryName", '/r'
    ) | ConvertFrom-Csv -Delimiter ','
}

<#
.SYNOPSIS
    Starts an ETW trace session that captures RPC parameter audit events.

.PARAMETER Path
    The path to the event trace log (.etl) file to be created.

#>
function Start-RpcFilterTrace {
    [CmdletBinding()]
    [OutputType('None')]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [Alias('OutputPath', 'FilePath')]
        [string] $Path
    )

    # Translate a possibly relative PowerShell path to an absolute file system path.
    [string] $fullPath = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($Path)

    [bool] $traceFileExisted = Test-Path -LiteralPath $fullPath -PathType Leaf
    [bool] $sessionStarted = $false

    try {
        Start-EtwTraceSession -Name $script:RpcTraceSessionName -LocalFilePath $fullPath -ErrorAction Stop > $null
        $sessionStarted = $true

        # Capture successful and failed RPC calls (keywords 0x3) at the Informational level (4).
        Add-EtwTraceProvider -SessionName $script:RpcTraceSessionName `
                             -Guid ([DSInternals.Win32.RpcFilters.PowerShell.RpcAuditEventLogRecord]::RpcAuditProviderId.ToString('B')) `
                             -MatchAnyKeyword 0x3 `
                             -Level 4 `
                             -ErrorAction Stop > $null
    }
    catch {
        if ($sessionStarted) {
            # The provider can only be enabled by SYSTEM or NETWORK SERVICE.
            # Do not leave an empty trace session and an empty trace file behind.
            Stop-EtwTraceSession -Name $script:RpcTraceSessionName -ErrorAction SilentlyContinue

            if (-not $traceFileExisted) {
                Remove-Item -LiteralPath $fullPath -ErrorAction SilentlyContinue
            }
        }

        Write-Error -ErrorRecord $PSItem
    }
}

<#
.SYNOPSIS
    Stops the ETW trace session that captures RPC parameter audit events.

#>
function Stop-RpcFilterTrace {
    [CmdletBinding()]
    [OutputType('None')]
    param()

    Stop-EtwTraceSession -Name $script:RpcTraceSessionName
}

#endregion Script cmdlets

#region Helper functions

<#
.SYNOPSIS
    Runs the auditpol.exe utility and translates its failures to PowerShell errors.

.PARAMETER ArgumentList
    The command line arguments to be passed to auditpol.exe.

.PARAMETER ErrorId
    The identifier of the error to be reported if auditpol.exe fails.

#>
function Invoke-AuditPol {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string[]] $ArgumentList,

        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $ErrorId
    )

    # Windows PowerShell would turn the redirected error stream into a terminating error if the caller used -ErrorAction Stop,
    # so the error action preference of the caller is temporarily overridden.
    [System.Management.Automation.ActionPreference] $callerErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = [System.Management.Automation.ActionPreference]::Continue

    # Run the native command and drop its error stream, as the failure reason is derived from the exit code.
    [string[]] $output = auditpol.exe @ArgumentList 2> $null
    [int] $exitCode = $LASTEXITCODE

    $ErrorActionPreference = $callerErrorActionPreference

    if ($exitCode -eq 0) {
        # The command completed successfully, so pass its output to the caller.
        return $output
    }

    # The exit code is a Win32 error code, so translate the most common ones to the corresponding error categories.
    [System.Management.Automation.ErrorCategory] $category = switch ($exitCode) {
        5       { [System.Management.Automation.ErrorCategory]::PermissionDenied } # ERROR_ACCESS_DENIED
        1314    { [System.Management.Automation.ErrorCategory]::PermissionDenied } # ERROR_PRIVILEGE_NOT_HELD
        87      { [System.Management.Automation.ErrorCategory]::InvalidArgument }  # ERROR_INVALID_PARAMETER
        default { [System.Management.Automation.ErrorCategory]::InvalidOperation }
    }

    # Let the runtime translate the error code to an exception with the corresponding system message.
    [System.Management.Automation.ErrorRecord] $errorRecord = [System.Management.Automation.ErrorRecord]::new(
        [System.ComponentModel.Win32Exception]::new($exitCode),
        $ErrorId,
        $category,
        $script:RpcAuditSubcategoryName
    )

    Write-Error -ErrorRecord $errorRecord
}

#endregion Helper functions

# Export script functions
Export-ModuleMember -Function @(
    'Get-RpcFilterEvent',
    'ConvertTo-RpcAuditEventLogRecord',
    'Enable-RpcFilterAuditing',
    'Disable-RpcFilterAuditing',
    'Get-RpcFilterAuditing',
    'Start-RpcFilterTrace',
    'Stop-RpcFilterTrace'
)
