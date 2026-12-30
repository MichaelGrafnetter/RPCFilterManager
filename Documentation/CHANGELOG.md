# Changelog

All notable changes to this project will be documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]

### Added

- Added the `Start-RpcFilterTrace` and `Stop-RpcFilterTrace` cmdlets for capturing RPC parameter audit events.
- Added support for reading saved event log (`.evtx`) and event trace log (`.etl`) files with `Get-RpcFilterEvent`.
- Added the `ConvertTo-RpcAuditEventLogRecord` cmdlet for converting events returned by `Get-WinEvent`.

### Changed

- Replaced `RpcEventLogRecord` with `RpcAuditEventLogRecord`. This is a breaking type-name change.

### Fixed

- `Get-RpcFilterEvent` now correctly distinguishes RPC server failures from calls blocked by WFP.

## [1.3] - 2026-01-28

### Added

- More RPC protocols and operation numbers are now translated to human-readable names.

### Changed

- The process name is now displayed by default when auditing RPC filter events using PowerShell.

## [1.2] - 2026-01-08

### Added

- Support for auditing RPC parameter buffers in filters. This feature requires Windows 11 25H2 or newer.
- Added the `Get-RpcFilterAuditing` cmdlet to check the current auditing settings of RPC filter events.
- More RPC protocols and operation numbers are now translated to human-readable names.

## [1.1] - 2025-09-26

### Added

- The `-AuthenticationLevelMatchType` parameter of the `New-RpcFilter` cmdlet can now be used to audit or enforce packet encryption in a more straightforward way.
- The `-SecurityDescriptorNegativeMatch` parameter of the `New-RpcFilter` cmdlet simplifies auditing or blocking traffic based on group membership.

### Fixed

- The `Get-RpcFilterEvent` cmdlet now correctly bypasses firewall on localhost.

## [1.0] - 2025-09-26

- Initial release

[Unreleased]: https://github.com/MichaelGrafnetter/RPCFilterManager/compare/v1.3...HEAD
[1.3]: https://github.com/MichaelGrafnetter/RPCFilterManager/compare/v1.2...1.3
[1.2]: https://github.com/MichaelGrafnetter/RPCFilterManager/compare/v1.1...1.2
[1.1]: https://github.com/MichaelGrafnetter/RPCFilterManager/compare/v1.0...1.1
[1.0]: https://github.com/MichaelGrafnetter/RPCFilterManager/releases/tag/v1.0
