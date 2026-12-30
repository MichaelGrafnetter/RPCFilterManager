#
# Module manifest for module 'DSInternals.RpcFilters'
#

@{

# Script module or binary module file associated with this manifest.
RootModule = if ($PSEdition -eq 'Core') {
    'net8.0-windows\DSInternals.Win32.RpcFilters.PowerShell.dll'
} else {
    'net48\DSInternals.Win32.RpcFilters.PowerShell.dll'
}

# Version number of this module.
ModuleVersion = '1.4'

# Supported PSEditions
CompatiblePSEditions = 'Core', 'Desktop'

# ID used to uniquely identify this module
GUID = '1f8db900-dbb8-4332-971e-5e529e9ea3ae'

# Author of this module
Author = 'Michael Grafnetter'

# Company or vendor of this module
CompanyName = 'DSInternals'

# Copyright statement for this module
Copyright = 'Copyright (c) 2024-2026 Michael Grafnetter. All rights reserved.'

# Description of the functionality provided by this module
Description = 'Commands for managing RPC filters in the Windows Filtering Platform.'

# Minimum version of the PowerShell engine required by this module
PowerShellVersion = '5.1'

# Processor architecture (None, X86, Amd64) required by this module
ProcessorArchitecture = 'MSIL'

# Assemblies that must be loaded prior to importing this module
RequiredAssemblies = @()

# Modules that must be in the global session state.
RequiredModules = @('Microsoft.PowerShell.Diagnostics')

# Type files (.ps1xml) to be loaded when importing this module
TypesToProcess = @()

# Format files (.ps1xml) to be loaded when importing this module
FormatsToProcess = @(
    'DSInternals.RpcFilter.format.ps1xml',
    'DSInternals.RpcAuditEventLogRecord.format.ps1xml'
)

# Modules to import as nested modules of the module specified in RootModule/ModuleToProcess
NestedModules = @('DSInternals.RpcFilters.Auditing.psm1')

# Functions to export from this module, for best performance, do not use wildcards and do not delete the entry, use an empty array if there are no functions to export.
FunctionsToExport = @(
    'Get-RpcFilterEvent',
    'ConvertTo-RpcAuditEventLogRecord',
    'Enable-RpcFilterAuditing',
    'Disable-RpcFilterAuditing',
    'Get-RpcFilterAuditing',
    'Start-RpcFilterTrace',
    'Stop-RpcFilterTrace'
)

# Cmdlets to export from this module, for best performance, do not use wildcards and do not delete the entry, use an empty array if there are no cmdlets to export.
CmdletsToExport = @(
    'Get-RpcFilter',
    'New-RpcFilter',
    'Remove-RpcFilter'
)

# Variables to export from this module
VariablesToExport = @()

# Aliases to export from this module, for best performance, do not use wildcards and do not delete the entry, use an empty array if there are no aliases to export.
AliasesToExport = @('Add-RpcFilter')

# DSC resources to export from this module
DscResourcesToExport = @()

# List of all modules packaged with this module
ModuleList = @()

# List of all files packaged with this module
FileList = @(
    'net8.0-windows\DSInternals.Win32.RpcFilters.dll',
    'net8.0-windows\DSInternals.Win32.RpcFilters.PowerShell.dll'
    'net48\DSInternals.Win32.RpcFilters.dll',
    'net48\DSInternals.Win32.RpcFilters.PowerShell.dll'
    'net48\System.Runtime.CompilerServices.Unsafe.dll',
    'net48\System.Numerics.Vectors.dll',
    'net48\System.Buffers.dll',
    'net48\System.Memory.dll',
    'en-US\about_DSInternals.RpcFilters.help.txt',
    'en-US\DSInternals.RpcFilters.Auditing-help.xml',
    'en-US\DSInternals.Win32.RpcFilters.PowerShell.dll-Help.xml'
)

# Private data to pass to the module specified in RootModule/ModuleToProcess. This may also contain a PSData hashtable with additional module metadata used by PowerShell.
PrivateData = @{

    PSData = @{

        # Tags applied to this module. These help with module discovery in online galleries.
        Tags = @('Windows', 'PSEdition_Desktop', 'PSEdition_Core', 'PSModule', 'RPC', 'Security', 'Firewall', 'WFP')

        # A URL to the license for this module.
        LicenseUri = 'https://github.com/MichaelGrafnetter/RPCFilterManager/blob/main/LICENSE'

        # A URL to the main website for this project.
        ProjectUri = 'https://github.com/MichaelGrafnetter/RPCFilterManager'

        # A URL to an icon representing this module.
        IconUri = 'https://raw.githubusercontent.com/MichaelGrafnetter/DSInternals/master/Src/Icons/module_black.png'

        # ReleaseNotes of this module
        ReleaseNotes = @'
- Added the Start-RpcFilterTrace and Stop-RpcFilterTrace cmdlets for capturing RPC parameter audit events.
- The Get-RpcFilterEvent cmdlet now reads saved event log (.evtx) or event trace log (.etl) files.
- Added the ConvertTo-RpcAuditEventLogRecord cmdlet for converting events fetched by the Get-WinEvent cmdlet.
- Fixed Get-RpcFilterEvent to distinguish RPC server failures from calls blocked by WFP.
'@

        # Prerelease string of this module
        # Prerelease = ''

        # Flag to indicate whether the module requires explicit user acceptance for install/update/save
        RequireLicenseAcceptance = $false

        # External dependent modules of this module
        ExternalModuleDependencies = @('Microsoft.PowerShell.Diagnostics')

    } # End of PSData hashtable

} # End of PrivateData hashtable

# HelpInfo URI of this module
# HelpInfoURI = ''

# Default prefix for commands exported from this module. Override the default prefix using Import-Module -Prefix.
# DefaultCommandPrefix = ''

}

