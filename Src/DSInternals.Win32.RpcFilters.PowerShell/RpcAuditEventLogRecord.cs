using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Principal;

namespace DSInternals.Win32.RpcFilters.PowerShell;

/// <summary>
/// Represents a single RPC filter audit event.
/// </summary>
/// <remarks>
/// Two kinds of events are supported: Event ID 5712 from the Security log
/// and the RPC parameter audit events emitted by the Microsoft-Windows-RPC-Audit ETW provider.
/// </remarks>
#if NET5_0_OR_GREATER
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
#endif
public class RpcAuditEventLogRecord
{
    /// <summary>
    /// Event ID 5712: A Remote Procedure Call (RPC) was attempted.
    /// </summary>
    public const int RpcEventId = 5712;

    /// <summary>
    /// Name of the provider that writes the event ID 5712 to the Security log.
    /// </summary>
    public const string SecurityAuditingProviderName = "Microsoft-Windows-Security-Auditing";

    /// <summary>
    /// Identifier of the Microsoft-Windows-Security-Auditing provider.
    /// </summary>
    public static readonly Guid SecurityAuditingProviderId = new("54849625-5478-4994-A5BA-3E3B0328C30D");

    /// <summary>
    /// Event ID 1 of the Microsoft-Windows-RPC-Audit provider: An RPC call matching an audit filter succeeded.
    /// </summary>
    public const int RpcAuditTraceSuccessEventId = 1;

    /// <summary>
    /// Event ID 2 of the Microsoft-Windows-RPC-Audit provider: An RPC call matching an audit filter failed.
    /// </summary>
    public const int RpcAuditTraceFailureEventId = 2;

    /// <summary>
    /// Identifier of the Microsoft-Windows-RPC-Audit ETW provider.
    /// </summary>
    public static readonly Guid RpcAuditProviderId = new("3C578D57-F85A-5FC9-DEA0-8C663CCFF942");

    /// <summary>
    /// XPath filter that selects the RPC audit events from the Security log and the RPC parameter audit events.
    /// </summary>
    /// <remarks>
    /// The providers are matched by their identifiers, as their names are not available on systems that lack the provider manifests.
    /// </remarks>
    public static readonly string RpcEventXPathFilter = FormattableString.Invariant(
        $"*[System[(Provider[@Guid='{SecurityAuditingProviderId:B}'] and EventID={RpcEventId}) or (Provider[@Guid='{RpcAuditProviderId:B}'] and (EventID={RpcAuditTraceSuccessEventId} or EventID={RpcAuditTraceFailureEventId}))]]");

    /// <summary>
    /// Identifier of the Network Data Representation (NDR) transfer syntax.
    /// </summary>
    public static readonly Guid NdrTransferSyntaxId = new("8A885D04-1CEB-11C9-9FE8-08002B104860");

    /// <summary>
    /// Identifier of the 64-bit Network Data Representation (NDR64) transfer syntax.
    /// </summary>
    public static readonly Guid Ndr64TransferSyntaxId = new("71710533-BEBA-4937-8319-B5DBEF9CCC36");

    /// <summary>
    /// Mask of the integer representation, which is stored in the upper 4 bits of the first byte of the NDR format label.
    /// </summary>
    private const byte IntegerRepresentationMask = 0xF0;

    /// <summary>
    /// The little-endian integer representation in the NDR format label. Big-endian is represented by 0.
    /// </summary>
    private const byte LittleEndianIntegerRepresentation = 0x10;

    /// <summary>
    /// The latest known version of the Microsoft-Windows-RPC-Audit events.
    /// </summary>
    private const byte LatestRpcAuditTraceEventVersion = 2;

    /// <summary>
    /// Minimum number of data fields in a version 0 success or failure event.
    /// </summary>
    private const int RpcAuditTraceVersion0MinimumFieldCount = 15;

    /// <summary>
    /// Minimum number of data fields in a version 1 success event.
    /// </summary>
    private const int RpcAuditTraceSuccessVersion1MinimumFieldCount = RpcAuditTraceVersion0MinimumFieldCount + 2;

    /// <summary>
    /// Minimum number of data fields in a version 2 success event.
    /// </summary>
    private const int RpcAuditTraceSuccessVersion2MinimumFieldCount = RpcAuditTraceSuccessVersion1MinimumFieldCount + 3;

    /// <summary>
    /// Minimum number of data fields in a version 1 or 2 failure event.
    /// </summary>
    private const int RpcAuditTraceFailureVersion1MinimumFieldCount = RpcAuditTraceVersion0MinimumFieldCount + 1;

    /// <summary>
    /// ID of the System process, which is the same on all supported versions of Windows.
    /// </summary>
    private const uint SystemProcessId = 4;

    /// <summary>
    /// Name of the System process.
    /// </summary>
    private const string SystemProcessName = "System";

    /// <summary>
    /// Account names of the already translated SIDs. Unresolvable SIDs are cached with <see langword="null"/> values.
    /// </summary>
    private static readonly ConcurrentDictionary<string, string?> AccountNameCache = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Gets the time that the event was created.
    /// </summary>
    public DateTime? TimeCreated { get; private set; }

    /// <summary>
    /// Gets a value indicating whether the RPC call was permitted.
    /// </summary>
    public bool Allowed { get; private set; }

    /// <summary>
    /// Gets the name of the computer on which this event was logged.
    /// </summary>
    public string? MachineName { get; private set; }

    /// <summary>
    /// Gets the security identifier (SID) of the user who attempted the RPC call.
    /// </summary>
    public SecurityIdentifier? UserSid { get; private set; }

    /// <summary>
    /// Gets the name of the user who attempted the RPC call.
    /// </summary>
    /// <remarks>
    /// User names are only present in the Security log events.
    /// The RPC parameter audit events only contain the SID, which can be translated by the <see cref="TryResolveUserName"/> method.
    /// </remarks>
    public string? UserName { get; private set; }

    /// <summary>
    /// Gets the domain of the user who attempted the RPC call.
    /// </summary>
    /// <remarks>
    /// User domains are only present in the Security log events.
    /// The RPC parameter audit events only contain the SID, which can be translated by the <see cref="TryResolveUserName"/> method.
    /// </remarks>
    public string? UserDomain { get; private set; }

    /// <summary>
    /// Gets the account name of the user who attempted the RPC call, in the DOMAIN\user format.
    /// </summary>
    /// <remarks>The account name is only available if the <see cref="UserName"/> is known.</remarks>
    public string? UserAccount => string.IsNullOrEmpty(this.UserName) ?
        null :
        new NTAccount(this.UserDomain ?? string.Empty, this.UserName).Value;

    /// <summary>
    /// Gets the logon ID of the user who attempted the RPC call.
    /// </summary>
    public ulong UserLogonId { get; private set; }

    /// <summary>
    /// Gets the remote port number used for the RPC call.
    /// </summary>
    public ushort? RemotePort { get; private set; }

    /// <summary>
    /// Gets the remote IP address used for the RPC call.
    /// </summary>
    /// <remarks>IP addresses are only populated when a TCP/IP binding is used.</remarks>
    public IPAddress? RemoteIPAddress { get; private set; }

    /// <summary>
    /// Gets the UUID of the RPC interface used.
    /// </summary>
    public Guid InterfaceUUID { get; private set; }

    /// <summary>
    /// Gets the name of the RPC interface used for the RPC call, if available.
    /// </summary>
    public string? Protocol => WellKnownProtocolTranslator.ToProtocolName(this.InterfaceUUID, false);

    /// <summary>
    /// Gets the operation number of the RPC call.
    /// </summary>
    /// <remarks>OpNums are only populated since Windows 11 24H2 or Windows Server 2025</remarks>
    public ushort? OperationNumber { get; private set; }

    /// <summary>
    /// Gets the name of the RPC operation used for the RPC call, if available.
    /// </summary>
    public string? Operation => WellKnownProtocolTranslator.ToOperationName(this.InterfaceUUID, this.OperationNumber, false);

    /// <summary>
    /// Gets the transport protocol sequence used for the RPC call.
    /// </summary>
    public RpcProtocolSequence Transport { get; private set; }

    /// <summary>
    /// Gets the authentication type used for the RPC call.
    /// </summary>
    public RpcAuthenticationType AuthenticationType { get; private set; }

    /// <summary>
    /// Gets the authentication level used for the RPC call.
    /// </summary>
    public RpcAuthenticationLevel AuthenticationLevel { get; private set; }

    /// <summary>
    /// Gets the name of the RPC server process.
    /// </summary>
    /// <remarks>
    /// Process names are only present in the Security log events.
    /// The RPC parameter audit events only contain the process ID, which can be translated by the <see cref="TryResolveProcessName"/> method.
    /// </remarks>
    public string? ProcessName { get; private set; }

    /// <summary>
    /// Gets the ID of the RPC server process.
    /// </summary>
    public uint ProcessId { get; private set; }

    /// <summary>
    /// Gets the key of the RPC filter that triggered the event.
    /// </summary>
    /// <remarks>Filter keys are only populated in version 1 and newer of the RPC parameter audit events.</remarks>
    public Guid? FilterKey { get; private set; }

    /// <summary>
    /// Gets the error code of a failed RPC call.
    /// </summary>
    /// <remarks>Error codes are only populated in the RPC parameter audit events.</remarks>
    public uint? ErrorCode { get; private set; }

    /// <summary>
    /// Gets the buffer containing the marshalled arguments of the RPC call.
    /// </summary>
    /// <remarks>Argument buffers are only populated in the RPC parameter audit events.</remarks>
#pragma warning disable CA1819 // Properties should not return arrays
    public byte[]? Buffer { get; private set; }

    /// <summary>
    /// Gets the NDR format label (drep) of the <see cref="Buffer"/>,
    /// which specifies its integer, character, and floating-point representation.
    /// </summary>
    /// <remarks>Data representations are only populated in version 1 and newer of the successful RPC parameter audit events.</remarks>
    public byte[]? DataRepresentation { get; private set; }
#pragma warning restore CA1819 // Properties should not return arrays

    /// <summary>
    /// Gets a value indicating whether the integers in the <see cref="Buffer"/> are stored in the little-endian byte order.
    /// </summary>
    /// <remarks>The value is only available if the <see cref="DataRepresentation"/> is known.</remarks>
    public bool? IsLittleEndian => this.DataRepresentation is { Length: > 0 } label ?
        (label[0] & IntegerRepresentationMask) == LittleEndianIntegerRepresentation :
        null;

    /// <summary>
    /// Gets the UUID of the transfer syntax that was used to marshal the <see cref="Buffer"/>, e.g., NDR or NDR64.
    /// </summary>
    /// <remarks>Transfer syntaxes are only populated in version 2 and newer of the successful RPC parameter audit events.</remarks>
    public Guid? TransferSyntaxUUID { get; private set; }

    /// <summary>
    /// Gets the version of the transfer syntax that was used to marshal the <see cref="Buffer"/>.
    /// </summary>
    /// <remarks>Transfer syntaxes are only populated in version 2 and newer of the successful RPC parameter audit events.</remarks>
    public Version? TransferSyntaxVersion { get; private set; }

    /// <summary>
    /// Gets a value indicating whether the <see cref="Buffer"/> is marshalled using the NDR transfer syntax.
    /// </summary>
    /// <remarks>The value is only available if the <see cref="TransferSyntaxUUID"/> is known.</remarks>
    public bool? IsNdr => this.TransferSyntaxUUID?.Equals(NdrTransferSyntaxId);

    /// <summary>
    /// Gets a value indicating whether the <see cref="Buffer"/> is marshalled using the NDR64 transfer syntax.
    /// </summary>
    /// <remarks>The value is only available if the <see cref="TransferSyntaxUUID"/> is known.</remarks>
    public bool? IsNdr64 => this.TransferSyntaxUUID?.Equals(Ndr64TransferSyntaxId);

    /// <summary>
    /// Creates a new instance of the <see cref="RpcAuditEventLogRecord"/> class from a generic <see cref="EventLogRecord" /> instance.
    /// </summary>
    /// <exception cref="ArgumentNullException"></exception>
    /// <exception cref="ArgumentOutOfRangeException"></exception>
    public RpcAuditEventLogRecord(EventLogRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);

        if (IsRpcAuditTraceEvent(record))
        {
            this.LoadRpcAuditTraceEvent(record);
        }
        else if (IsSecurityAuditEvent(record))
        {
            this.LoadSecurityAuditEvent(record);
        }
        else
        {
            throw new ArgumentOutOfRangeException(nameof(record), record.Id, "The event is not an RPC filter audit event.");
        }
    }

    /// <summary>
    /// Creates a new instance of the <see cref="RpcAuditEventLogRecord"/> class
    /// from the already extracted values of a Microsoft-Windows-RPC-Audit event.
    /// </summary>
    /// <remarks>
    /// This constructor only exists for unit tests, as <see cref="EventLogRecord"/> instances cannot be created from code.
    /// </remarks>
    /// <exception cref="ArgumentNullException"></exception>
    /// <exception cref="ArgumentOutOfRangeException"></exception>
    internal RpcAuditEventLogRecord(int eventId, byte? version, DateTime? timeCreated, string? machineName, int? processId, IReadOnlyList<object?> data)
    {
        ArgumentNullException.ThrowIfNull(data);

        this.LoadRpcAuditTraceEvent(eventId, version, timeCreated, machineName, processId, data);
    }

    /// <summary>
    /// Checks whether an event log record is an RPC filter audit event that can be converted to <see cref="RpcAuditEventLogRecord"/>.
    /// </summary>
    /// <param name="record">The event log record to check.</param>
    /// <returns><see langword="true"/> if the record is a supported RPC filter audit event; otherwise, <see langword="false"/>.</returns>
    public static bool IsRpcAuditEvent(EventLogRecord? record)
    {
        return record != null && (IsSecurityAuditEvent(record) || IsRpcAuditTraceEvent(record));
    }

    /// <summary>
    /// Translates the <see cref="UserSid"/> to the <see cref="UserName"/> and <see cref="UserDomain"/>, unless they are already populated.
    /// </summary>
    /// <remarks>
    /// The SID is translated by the local computer at the time of the call,
    /// so SIDs of local accounts of other computers and of deleted accounts cannot be resolved.
    /// Results are cached for the lifetime of the process.
    /// </remarks>
    /// <returns><see langword="true"/> if the user name is available; otherwise, <see langword="false"/>.</returns>
    public bool TryResolveUserName()
    {
        if (!string.IsNullOrEmpty(this.UserName))
        {
            // The name is already known, typically from a Security log event.
            return true;
        }

        if (this.UserSid == null)
        {
            return false;
        }

        string? accountName = AccountNameCache.GetOrAdd(this.UserSid.Value, TranslateSid);

        if (accountName == null)
        {
            return false;
        }

        // Account names are returned in the DOMAIN\user format, with the exception of some well-known SIDs, e.g., Everyone.
        int separatorIndex = accountName.IndexOf('\\');

        if (separatorIndex >= 0)
        {
            this.UserDomain = accountName[..separatorIndex];
            this.UserName = accountName[(separatorIndex + 1)..];
        }
        else
        {
            this.UserName = accountName;
        }

        return true;
    }

    /// <summary>
    /// Translates the <see cref="ProcessId"/> to the <see cref="ProcessName"/>, unless it is already populated.
    /// </summary>
    /// <remarks>
    /// The process ID is matched against the processes that are currently running on the local computer,
    /// so the result is only meaningful for events that have been logged by this computer.
    /// As process IDs get reused over time, the name is only resolved
    /// if the process has already been running at the time the event was logged.
    /// The only exception is the System process, whose ID is the same on every computer.
    /// </remarks>
    /// <returns><see langword="true"/> if the process name is available; otherwise, <see langword="false"/>.</returns>
    public bool TryResolveProcessName()
    {
        if (!string.IsNullOrEmpty(this.ProcessName))
        {
            // The name is already known, typically from a Security log event.
            return true;
        }

        if (this.ProcessId == SystemProcessId)
        {
            // The ID of the System process is the same on every computer and it never gets reused.
            // Moreover, the properties of this process are inaccessible to non-elevated callers.
            this.ProcessName = SystemProcessName;
            return true;
        }

        if (this.TimeCreated == null)
        {
            // The process ID cannot be reliably matched to a currently running process.
            return false;
        }

        try
        {
            using Process process = Process.GetProcessById(unchecked((int)this.ProcessId));

            if (process.StartTime > this.TimeCreated.Value)
            {
                // The process ID has been reused by a process that started after the event was logged.
                return false;
            }

            this.ProcessName = process.ProcessName;
            return !string.IsNullOrEmpty(this.ProcessName);
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or Win32Exception or NotSupportedException)
        {
            // The process is no longer running or its properties are inaccessible to the current user.
            return false;
        }
    }

    /// <summary>
    /// Translates a SID to an account name.
    /// </summary>
    /// <returns>The account name or <see langword="null"/> if the SID cannot be translated.</returns>
    private static string? TranslateSid(string sid)
    {
        try
        {
            return new SecurityIdentifier(sid).Translate(typeof(NTAccount)).Value;
        }
        catch (Exception e) when (e is IdentityNotMappedException or SystemException)
        {
            // The SID is unknown or the lookup failed, e.g., because the domain is unreachable.
            return null;
        }
    }

    private static bool IsSecurityAuditEvent(EventLogRecord record)
    {
        return record.Id == RpcEventId && record.ProviderId == SecurityAuditingProviderId;
    }

    private static bool IsRpcAuditTraceEvent(EventLogRecord record)
    {
        return (record.Id == RpcAuditTraceSuccessEventId || record.Id == RpcAuditTraceFailureEventId) &&
            record.ProviderId == RpcAuditProviderId;
    }

    /// <summary>
    /// Loads the properties of the event ID 5712 from the Security log.
    /// </summary>
    private void LoadSecurityAuditEvent(EventLogRecord record)
    {
        // Process system properties
        this.TimeCreated = record.TimeCreated;
        this.MachineName = record.MachineName;
        this.Allowed = ((StandardEventKeywords)(record.Keywords ?? default)).HasFlag(StandardEventKeywords.AuditSuccess);

        // Process event data
        this.UserSid = (SecurityIdentifier)record.Properties[0].Value;
        this.UserName = (string)record.Properties[1].Value;
        this.UserDomain = (string)record.Properties[2].Value;
        this.UserLogonId = (ulong)record.Properties[3].Value;
        this.ProcessId = (uint)record.Properties[4].Value;
        this.ProcessName = (string)record.Properties[5].Value;
        this.InterfaceUUID = (Guid)record.Properties[8].Value;
        this.AuthenticationType = (RpcAuthenticationType)record.Properties[10].Value;
        this.AuthenticationLevel = (RpcAuthenticationLevel)record.Properties[11].Value;

        // Try parsing the transport protocol sequence value from string
        Enum.TryParse<RpcProtocolSequence>((string)record.Properties[9].Value, true, out RpcProtocolSequence protocolSequence);
        this.Transport = protocolSequence;

        // IP addresses and ports might not be unavailable for named pipe connections
        bool ipParseSuccessful = IPAddress.TryParse((string?)record.Properties[6].Value, out IPAddress? parsedAddress);
        if (ipParseSuccessful && !IPAddress.Any.Equals(parsedAddress))
        {
            this.RemoteIPAddress = parsedAddress;
        }

        // Port number is stored as a string in the event data
        bool portParseSuccessful = UInt16.TryParse((string?)record.Properties[7].Value, out var parsedPort);
        if (portParseSuccessful && parsedPort != default)
        {
            this.RemotePort = parsedPort;
        }

        if (record.Properties.Count >= 13)
        {
            // RPC operation number is only available since Windows 11 24H2 or Windows Server 2025
            // Event data stores OpNums as UInt32, but the actual data range should not exceed UInt16
            this.OperationNumber = (ushort?)((uint?)record.Properties[12].Value);
        }
    }

    /// <summary>
    /// Loads the properties of an RPC audit trace event from an event log record.
    /// </summary>
    private void LoadRpcAuditTraceEvent(EventLogRecord record)
    {
        object?[] data = [.. record.Properties.Select(property => property.Value)];
        this.LoadRpcAuditTraceEvent(record.Id, record.Version, record.TimeCreated, record.MachineName, record.ProcessId, data);
    }

    /// <summary>
    /// Loads the properties of an RPC audit trace event from the values of an event log record.
    /// </summary>
    /// <remarks>
    /// Newer versions of the events only append fields to the older ones. Versions 0 to 2 are supported.
    /// </remarks>
    /// <exception cref="ArgumentOutOfRangeException">The event ID or version is not supported.</exception>
    /// <exception cref="ArgumentException">The event data does not contain the minimum number of fields required by the event ID and version.</exception>
    private void LoadRpcAuditTraceEvent(int eventId, byte? version, DateTime? timeCreated, string? machineName, int? processId, IReadOnlyList<object?> data)
    {
        // Process system properties
        this.TimeCreated = timeCreated;
        this.MachineName = machineName;

        // The event is emitted by the RPC runtime of the server process.
        this.ProcessId = (uint)(processId ?? default);

        if (version is null or > LatestRpcAuditTraceEventVersion)
        {
            throw new ArgumentOutOfRangeException(nameof(version), version, "The version of the RPC audit trace event is not supported.");
        }

        int minimumFieldCount = eventId switch
        {
            RpcAuditTraceSuccessEventId => version switch
            {
                0 => RpcAuditTraceVersion0MinimumFieldCount,
                1 => RpcAuditTraceSuccessVersion1MinimumFieldCount,
                _ => RpcAuditTraceSuccessVersion2MinimumFieldCount
            },
            RpcAuditTraceFailureEventId => version == 0 ?
                RpcAuditTraceVersion0MinimumFieldCount :
                RpcAuditTraceFailureVersion1MinimumFieldCount,
            _ => throw new ArgumentOutOfRangeException(nameof(eventId), eventId, "The event ID of the RPC audit trace event is not supported.")
        };

        if (data.Count < minimumFieldCount)
        {
            throw new ArgumentException(
                FormattableString.Invariant($"The RPC audit trace event data has {data.Count} fields, but at least {minimumFieldCount} are required for event ID {eventId}, version {version}."),
                nameof(data));
        }

        // Fields that are present in all versions of both events: InterfaceUuid, OpNum, SubjectUserSid, SubjectLogonId,
        // LocalIpAddressLength, LocalIpAddress, RemoteIpAddressLength, RemoteIpAddress,
        // ProtocolSequence, AuthenticationService, AuthenticationLevel, Endpoint, RemoteHost
        this.InterfaceUUID = (Guid)data[0]!;
        this.UserSid = data[2] as SecurityIdentifier;
        this.UserLogonId = Convert.ToUInt64(data[3], CultureInfo.InvariantCulture);
        this.SetRemoteEndpoint(data[7] as byte[]);
        this.Transport = (RpcProtocolSequence)Convert.ToUInt32(data[8], CultureInfo.InvariantCulture);
        this.AuthenticationType = (RpcAuthenticationType)Convert.ToUInt32(data[9], CultureInfo.InvariantCulture);
        this.AuthenticationLevel = (RpcAuthenticationLevel)Convert.ToUInt32(data[10], CultureInfo.InvariantCulture);

        // Event data stores OpNums as UInt32, but the actual data range should not exceed UInt16
        this.OperationNumber = unchecked((ushort)Convert.ToUInt32(data[1], CultureInfo.InvariantCulture));

        if (eventId == RpcAuditTraceSuccessEventId)
        {
            // Success event: BufferSize, Buffer
            // Added in version 1: drep, FilterKey
            // Added in version 2: TransferSyntaxGuid, TransferSyntaxMajorVersion, TransferSyntaxMinorVersion
            this.Allowed = true;
            this.Buffer = data[14] as byte[];

            if (version >= 1)
            {
                this.DataRepresentation = data[15] as byte[];
                this.FilterKey = data[16] as Guid?;
            }

            if (version >= 2)
            {
                this.TransferSyntaxUUID = data[17] as Guid?;
                this.TransferSyntaxVersion = new Version(
                    Convert.ToUInt16(data[18], CultureInfo.InvariantCulture),
                    Convert.ToUInt16(data[19], CultureInfo.InvariantCulture));
            }
        }
        else
        {
            // Failure event: ErrorCode, IsBlockedByWFP
            // Added in version 1: FilterKey
            this.ErrorCode = Convert.ToUInt32(data[13], CultureInfo.InvariantCulture);
            this.Allowed = !Convert.ToBoolean(data[14], CultureInfo.InvariantCulture);

            if (version >= 1)
            {
                this.FilterKey = data[15] as Guid?;
            }
        }
    }

    /// <summary>
    /// Sets the remote IP address and port from a binary SOCKADDR structure.
    /// </summary>
    private void SetRemoteEndpoint(byte[]? socketAddress)
    {
        IPEndPoint? remoteEndpoint = ParseSocketAddress(socketAddress);

        // IP addresses and ports might be unavailable for named pipe and local connections
        if (remoteEndpoint != null &&
            !IPAddress.Any.Equals(remoteEndpoint.Address) &&
            !IPAddress.IPv6Any.Equals(remoteEndpoint.Address))
        {
            this.RemoteIPAddress = remoteEndpoint.Address;
        }

        if (remoteEndpoint != null && remoteEndpoint.Port != default)
        {
            this.RemotePort = (ushort)remoteEndpoint.Port;
        }
    }

    /// <summary>
    /// Parses a binary SOCKADDR_IN or SOCKADDR_IN6 structure, which might be padded to the size of SOCKADDR_STORAGE.
    /// </summary>
    /// <returns>The IP address and port or <see langword="null"/> if the buffer does not contain an IPv4 or IPv6 socket address.</returns>
    private static IPEndPoint? ParseSocketAddress(byte[]? socketAddress)
    {
        // Layout of SOCKADDR_IN: family (2 bytes), port (2 bytes), address (4 bytes), padding (8 bytes)
        const int PortOffset = 2;
        const int IPv4AddressOffset = 4;
        const int IPv4AddressLength = 4;

        // Layout of SOCKADDR_IN6: family (2 bytes), port (2 bytes), flow info (4 bytes), address (16 bytes), scope ID (4 bytes)
        const int IPv6AddressOffset = 8;
        const int IPv6AddressLength = 16;
        const int IPv6ScopeIdOffset = IPv6AddressOffset + IPv6AddressLength;
        const int IPv6SocketAddressLength = IPv6ScopeIdOffset + sizeof(uint);

        if (socketAddress == null || socketAddress.Length < IPv4AddressOffset + IPv4AddressLength)
        {
            return null;
        }

        // The address family is stored in the host byte order, while the port is in the network byte order.
        ReadOnlySpan<byte> buffer = socketAddress;
        ushort addressFamily = BinaryPrimitives.ReadUInt16LittleEndian(buffer);
        ushort port = BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(PortOffset));

        if (addressFamily == (ushort)AddressFamily.InterNetwork)
        {
            ReadOnlySpan<byte> address = buffer.Slice(IPv4AddressOffset, IPv4AddressLength);
#if NET5_0_OR_GREATER
            return new IPEndPoint(new IPAddress(address), port);
#else
            // The span-based constructor is not available in .NET Framework.
            return new IPEndPoint(new IPAddress(address.ToArray()), port);
#endif
        }

        if (addressFamily == (ushort)AddressFamily.InterNetworkV6 && buffer.Length >= IPv6SocketAddressLength)
        {
            ReadOnlySpan<byte> address = buffer.Slice(IPv6AddressOffset, IPv6AddressLength);
            uint scopeId = BinaryPrimitives.ReadUInt32LittleEndian(buffer.Slice(IPv6ScopeIdOffset));
#if NET5_0_OR_GREATER
            return new IPEndPoint(new IPAddress(address, scopeId), port);
#else
            // The span-based constructor is not available in .NET Framework.
            return new IPEndPoint(new IPAddress(address.ToArray(), scopeId), port);
#endif
        }

        // Other address families are not expected.
        return null;
    }
}
