<#
.SYNOPSIS
    Tests for the Get-RpcFilterEvent cmdlet of the DSInternals.RpcFilters module.
.DESCRIPTION
    The Get-WinEvent cmdlet is mocked, so these tests do not require administrative privileges.
.PARAMETER ModulePath
    Path to the compiled module directory.
#>

#Requires -Version 5.1
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

param(
    [Parameter(Mandatory = $false)]
    [ValidateNotNullOrEmpty()]
    [string] $ModulePath
)

if ([string]::IsNullOrWhiteSpace($ModulePath)) {
    # No path has been provided, so use a the default value
    $ModulePath = Join-Path -Path $PSScriptRoot -ChildPath '..\..\..\Build\bin\DSInternals.Win32.RpcFilters.PowerShell\Release\DSInternals.RpcFilters' -Resolve -ErrorAction Stop
}

BeforeDiscovery {
    Import-Module -Name $ModulePath -ErrorAction Stop -Force
}

Describe 'Get-RpcFilterEvent' {
    BeforeAll {
        # The other test files reload the module during their discovery, which leaves stale instances of the nested module behind.
        # Start with a clean state, so that the mocks are injected into the instance that is actually being tested.
        Get-Module -Name DSInternals.RpcFilters* -All | Remove-Module -Force
        Import-Module -Name $ModulePath -ErrorAction Stop

        # The script cmdlets are implemented in a nested module, where the Get-WinEvent cmdlet needs to be mocked.
        [string] $AuditingModuleName = 'DSInternals.RpcFilters.Auditing'

        # The view is selected by the type name, so it can be tested without a real event log record.
        function New-RpcAuditTraceEvent {
            param([string] $UserAccount)

            return [pscustomobject] @{
                PSTypeName = 'DSInternals.Win32.RpcFilters.PowerShell.RpcAuditEventLogRecord'
                MachineName = 'CONTOSO-DC.contoso.com'
                TimeCreated = [datetime]::new(2026, 12, 11, 12, 56, 4)
                Allowed = $true
                UserSid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-21-3288850392-3299536932-2614793081-1000')
                UserAccount = $UserAccount
                ProcessName = $null
                Protocol = 'MS-SCMR'
                Operation = 'RCreateServiceW'
                Transport = 'ncacn_ip_tcp'
                RemoteIPAddress = $null
                AuthenticationType = 'NTLM'
                AuthenticationLevel = 'PacketPrivacy'
            }
        }
    }

    Context 'Security log' {
        BeforeEach {
            Mock -CommandName Get-WinEvent -ModuleName $AuditingModuleName
        }

        It 'reads the Security log of the local computer by default' {
            Get-RpcFilterEvent -MaxEvents 10 | Should -BeNullOrEmpty

            Should -Invoke -CommandName Get-WinEvent -ModuleName $AuditingModuleName -Times 1 -Exactly -ParameterFilter {
                $FilterHashtable[0].LogName -eq 'Security' -and
                $FilterHashtable[0].ProviderName -eq 'Microsoft-Windows-Security-Auditing' -and
                $FilterHashtable[0].Id -eq 5712 -and
                $MaxEvents -eq 10
            }
        }

        It 'accepts positional parameters' {
            Get-RpcFilterEvent PC01 5

            Should -Invoke -CommandName Get-WinEvent -ModuleName $AuditingModuleName -Times 1 -Exactly -ParameterFilter {
                $ComputerName -eq 'PC01' -and $MaxEvents -eq 5
            }
        }

        It 'accepts computer names from the pipeline' {
            'PC01', 'PC02' | Get-RpcFilterEvent

            Should -Invoke -CommandName Get-WinEvent -ModuleName $AuditingModuleName -Times 2 -Exactly
            Should -Invoke -CommandName Get-WinEvent -ModuleName $AuditingModuleName -Times 1 -Exactly -ParameterFilter { $ComputerName -eq 'PC01' }
            Should -Invoke -CommandName Get-WinEvent -ModuleName $AuditingModuleName -Times 1 -Exactly -ParameterFilter { $ComputerName -eq 'PC02' }
        }
    }

    Context 'Log files' {
        BeforeEach {
            Mock -CommandName Get-WinEvent -ModuleName $AuditingModuleName
        }

        It 'reads saved event log files' {
            [string] $logFilePath = Join-Path -Path $TestDrive -ChildPath 'Security.evtx'
            Set-Content -Path $logFilePath -Value 'Dummy event log'

            Get-RpcFilterEvent -LogFilePath $logFilePath | Should -BeNullOrEmpty

            Should -Invoke -CommandName Get-WinEvent -ModuleName $AuditingModuleName -Times 1 -Exactly -ParameterFilter {
                $Path.Count -eq 1 -and
                $Path[0] -eq $logFilePath -and
                $FilterXPath -like "*Provider?@Guid='{54849625-5478-4994-A5BA-3E3B0328C30D}'? and EventID=5712*" -and
                -not $Oldest
            }
        }

        It 'reads event trace log files in the chronological order' {
            [string] $logFilePath = Join-Path -Path $TestDrive -ChildPath 'RpcAudit.etl'
            Set-Content -Path $logFilePath -Value 'Dummy event trace log'

            Get-RpcFilterEvent -LogFilePath $logFilePath | Should -BeNullOrEmpty

            Should -Invoke -CommandName Get-WinEvent -ModuleName $AuditingModuleName -Times 1 -Exactly -ParameterFilter {
                $Path.Count -eq 1 -and
                $Path[0] -eq $logFilePath -and
                $FilterXPath -like "*Provider?@Guid='{3C578D57-F85A-5FC9-DEA0-8C663CCFF942}'? and (EventID=1 or EventID=2)*" -and
                $Oldest
            }
        }

        It 'detects event trace logs through wildcards' {
            [string] $logFilePath = Join-Path -Path $TestDrive -ChildPath 'RpcAudit.etl'
            Set-Content -Path $logFilePath -Value 'Dummy event trace log'

            [string] $logFilePattern = Join-Path -Path $TestDrive -ChildPath 'RpcAudit.et?'
            Get-RpcFilterEvent -LogFilePath $logFilePattern | Should -BeNullOrEmpty

            Should -Invoke -CommandName Get-WinEvent -ModuleName $AuditingModuleName -Times 1 -Exactly -ParameterFilter {
                $Path.Count -eq 1 -and
                $Path[0] -eq $logFilePattern -and
                $Oldest
            }
        }

        It 'reads mixed event log formats in chronological order' {
            [string] $logFileBasePath = Join-Path -Path $TestDrive -ChildPath 'RpcAudit'
            Set-Content -Path "$logFileBasePath.etl","$logFileBasePath.evtx" -Value 'Dummy log'

            [string] $logFilePattern = "$logFileBasePath.*"
            Get-RpcFilterEvent -LogFilePath $logFilePattern | Should -BeNullOrEmpty

            Should -Invoke -CommandName Get-WinEvent -ModuleName $AuditingModuleName -Times 1 -Exactly -ParameterFilter {
                $Path.Count -eq 1 -and
                $Path[0] -eq $logFilePattern -and
                $Oldest
            }
        }

        It 'leaves the event count limit to the Get-WinEvent cmdlet' {
            Get-RpcFilterEvent -LogFilePath 'Security.evtx' -MaxEvents 7
            Get-RpcFilterEvent -LogFilePath 'RpcAudit.etl' -MaxEvents 7

            Should -Invoke -CommandName Get-WinEvent -ModuleName $AuditingModuleName -Times 2 -Exactly -ParameterFilter {
                $MaxEvents -eq 7
            }
        }

        It 'leaves the path resolution to the Get-WinEvent cmdlet' {
            Get-RpcFilterEvent -LogFilePath '.\Relative.etl'

            Should -Invoke -CommandName Get-WinEvent -ModuleName $AuditingModuleName -Times 1 -Exactly -ParameterFilter {
                $Path.Count -eq 1 -and $Path[0] -eq '.\Relative.etl' -and $Oldest
            }
        }

        It 'accepts multiple log files' {
            [string] $firstLogFilePath = Join-Path -Path $TestDrive -ChildPath 'First.evtx'
            [string] $secondLogFilePath = Join-Path -Path $TestDrive -ChildPath 'Second.etl'
            Set-Content -Path $firstLogFilePath,$secondLogFilePath -Value 'Dummy log'

            (Get-Command -Name Get-RpcFilterEvent).Parameters['LogFilePath'].ParameterType | Should -Be ([string[]])
            Get-RpcFilterEvent -LogFilePath $firstLogFilePath,$secondLogFilePath | Should -BeNullOrEmpty
            Should -Invoke -CommandName Get-WinEvent -ModuleName $AuditingModuleName -Times 1 -Exactly -ParameterFilter {
                $Path.Count -eq 2 -and
                $Path[0] -eq $firstLogFilePath -and
                $Path[1] -eq $secondLogFilePath -and
                $Oldest
            }
        }

        It 'does not suppress the error of the Get-WinEvent cmdlet when the log file contains no RPC events' {
            Mock -CommandName Get-WinEvent -ModuleName $AuditingModuleName -MockWith {
                # Pester mocks do not inherit the caller's ErrorActionPreference in Windows PowerShell.
                Write-Error -Message 'No events were found that match the specified selection criteria.' `
                    -ErrorId 'NoMatchingEventsFound' `
                    -ErrorAction Stop
            }

            [string] $logFilePath = Join-Path -Path $TestDrive -ChildPath 'Empty.evtx'
            Set-Content -Path $logFilePath -Value 'Dummy event log'

            try {
                Get-RpcFilterEvent -LogFilePath $logFilePath -ErrorAction Stop
            } catch {
                [System.Management.Automation.ErrorRecord] $actualError = $PSItem
            }

            $actualError | Should -Not -BeNullOrEmpty
            $actualError.FullyQualifiedErrorId | Should -BeLike 'NoMatchingEventsFound*'
        }

        It 'reports an error when the log file cannot be read' {
            Mock -CommandName Get-WinEvent -ModuleName $AuditingModuleName -MockWith {
                throw [System.IO.InvalidDataException]::new('The event log file is corrupted.')
            }

            [string] $logFilePath = Join-Path -Path $TestDrive -ChildPath 'Corrupted.evtx'
            Set-Content -Path $logFilePath -Value 'Dummy event log'

            { Get-RpcFilterEvent -LogFilePath $logFilePath -ErrorAction Stop } | Should -Throw -ExpectedMessage 'The event log file is corrupted.'
        }
    }

    Context 'Log file validation' {
        # The Get-WinEvent cmdlet is not mocked here, as it is responsible for validating the path.
        It 'reports an error when the log file does not exist' {
            [string] $logFilePath = Join-Path -Path $TestDrive -ChildPath 'Missing.evtx'

            try {
                Get-RpcFilterEvent -LogFilePath $logFilePath -ErrorAction Stop
            } catch {
                [System.Management.Automation.ErrorRecord] $actualError = $PSItem
            }

            $actualError | Should -Not -BeNullOrEmpty
            $actualError.CategoryInfo.Category | Should -Be ([System.Management.Automation.ErrorCategory]::ObjectNotFound)
            $actualError.Exception.Message | Should -BeLike '*Missing.evtx*'

            { Get-RpcFilterEvent -LogFilePath $logFilePath -ErrorAction Stop } | Should -Throw
        }
    }

    Context 'Pipeline input' {
        BeforeEach {
            Mock -CommandName Get-WinEvent -ModuleName $AuditingModuleName
        }

        It 'skips unrelated events' {
            # The cmdlet is only mocked in the nested module, so this call reads some real events.
            [System.Diagnostics.Eventing.Reader.EventLogRecord[]] $unrelatedEvents =
                Get-WinEvent -LogName Application -MaxEvents 3 -ErrorAction SilentlyContinue

            if ($unrelatedEvents.Count -eq 0) {
                Set-ItResult -Skipped -Because 'the Application log is empty or inaccessible.'
                return
            }

            $unrelatedEvents | Get-RpcFilterEvent -ErrorAction Stop | Should -BeNullOrEmpty
            Get-RpcFilterEvent -InputObject $unrelatedEvents -ErrorAction Stop | Should -BeNullOrEmpty
            Should -Invoke -CommandName Get-WinEvent -ModuleName $AuditingModuleName -Times 0 -Exactly
        }

        It 'accepts event log records as a positional parameter' {
            [System.Diagnostics.Eventing.Reader.EventLogRecord[]] $unrelatedEvents =
                Get-WinEvent -LogName Application -MaxEvents 3 -ErrorAction SilentlyContinue

            if ($unrelatedEvents.Count -eq 0) {
                Set-ItResult -Skipped -Because 'the Application log is empty or inaccessible.'
                return
            }

            Get-RpcFilterEvent $unrelatedEvents -ErrorAction Stop | Should -BeNullOrEmpty
            Get-RpcFilterEvent $unrelatedEvents[0] -ErrorAction Stop | Should -BeNullOrEmpty

            # The records would otherwise be treated as a computer name, whose Security log would be queried.
            Should -Invoke -CommandName Get-WinEvent -ModuleName $AuditingModuleName -Times 0 -Exactly
        }

        It 'does not accept the MaxEvents parameter' {
            (Get-Command -Name Get-RpcFilterEvent).ParameterSets |
                Where-Object Name -eq 'InputObject' |
                ForEach-Object { $PSItem.Parameters.Name } |
                Should -Not -Contain 'MaxEvents'
        }
    }

    Context 'ConvertTo-RpcAuditEventLogRecord' {
        It 'is exported by the module' {
            Get-Command -Name ConvertTo-RpcAuditEventLogRecord -Module DSInternals.RpcFilters -ErrorAction SilentlyContinue |
                Should -Not -BeNullOrEmpty
        }

        It 'accepts event log records from the pipeline' {
            [System.Management.Automation.ParameterMetadata] $parameter =
                (Get-Command -Name ConvertTo-RpcAuditEventLogRecord).Parameters['EventRecord']

            $parameter.ParameterType | Should -Be ([System.Diagnostics.Eventing.Reader.EventLogRecord])
            $parameter.Attributes.Where({ $PSItem -is [System.Management.Automation.ParameterAttribute] }).ValueFromPipeline | Should -BeTrue
        }

        It 'skips unrelated events' {
            [System.Diagnostics.Eventing.Reader.EventLogRecord[]] $unrelatedEvents =
                Get-WinEvent -LogName Application -MaxEvents 3 -ErrorAction SilentlyContinue

            if ($unrelatedEvents.Count -eq 0) {
                Set-ItResult -Skipped -Because 'the Application log is empty or inaccessible.'
                return
            }

            $unrelatedEvents |
                ConvertTo-RpcAuditEventLogRecord -ResolveSecurityIdentifier -ResolveProcessIdentifier -ErrorAction Stop |
                Should -BeNullOrEmpty
        }
    }

    Context 'RPC parameter audit events' {
        It 'are displayed with the user SID' {
            [string] $table = New-RpcAuditTraceEvent | Format-Table | Out-String -Width 300

            $table | Should -BeLike '*S-1-5-21-3288850392-3299536932-2614793081-1000*RCreateServiceW*'
        }
    }

    Context 'Name resolution' {
        It 'is controlled by the <Name> switch parameter' -TestCases @(
            @{ Name = 'ResolveSecurityIdentifier'; Aliases = @('ResolveSid', 'ResolveUser', 'ResolveUserName') },
            @{ Name = 'ResolveProcessIdentifier'; Aliases = @('ResolvePid', 'ResolveProcessId', 'ResolveProcess', 'ResolveProcessName') }
        ) {
            param([string] $Name, [string[]] $Aliases)

            [System.Management.Automation.ParameterMetadata] $parameter = (Get-Command -Name Get-RpcFilterEvent).Parameters[$Name]

            $parameter | Should -Not -BeNullOrEmpty
            $parameter.SwitchParameter | Should -BeTrue
            $parameter.Aliases | Should -Be $Aliases
            $parameter.ParameterSets.Keys | Should -Be '__AllParameterSets'
        }

        It 'displays the translated user names' {
            [string] $table = New-RpcAuditTraceEvent -UserAccount 'CONTOSO\Admin' | Format-Table | Out-String -Width 300

            $table | Should -BeLike '*CONTOSO\Admin*RCreateServiceW*'
            $table | Should -Not -BeLike '*S-1-5-21-*'
        }
    }
}
