using System.Diagnostics;
using System.Security.Principal;
using DSInternals.Win32.RpcFilters.PowerShell;

namespace DSInternals.Win32.RpcFilters.Tests;

/// <summary>
/// Tests the parsing of the Microsoft-Windows-RPC-Audit events.
/// </summary>
/// <remarks>
/// The <see cref="System.Diagnostics.Eventing.Reader.EventLogRecord"/> instances cannot be created from code,
/// so the tests supply the event data in the same form as it is exposed by the event log records.
/// </remarks>
[TestClass]
public class RpcAuditEventLogRecordTester
{
    private const string MachineName = "CONTOSO-DC.contoso.com";
    private const string UserSid = "S-1-5-21-3288850392-3299536932-2614793081-1000";
    private const int ProcessId = 1236;

    /// <summary>
    /// Size of the SOCKADDR_STORAGE structure, to which the IP addresses are padded.
    /// </summary>
    private const int SocketAddressStorageSize = 128;

    /// <summary>
    /// SOCKADDR_IN6: family 23, port 64228, flow info, address ::1, scope ID
    /// </summary>
    private const string LoopbackSocketAddress = "1700FAE4000000000000000000000000000000000000000100000000";

    private static readonly DateTime TimeCreated = new(2026, 12, 11, 12, 56, 4, DateTimeKind.Local);
    private static readonly Guid FilterKey = new("edd08c51-06b7-48a0-9456-4234177d11d2");
    private static readonly byte[] ArgumentBuffer = [0x00, 0x00, 0x00, 0x00, 0x1C, 0x25, 0x3B, 0x46];
    private static readonly byte[] DataRepresentation = [0x10, 0x00, 0x00, 0x00];

    [TestMethod]
    public void RpcAuditEventLogRecord_TraceEvent_Version0_Success()
    {
        // An EvtRpcGetChannelList call over TCP from the local computer.
        RpcAuditEventLogRecord rpcEvent = CreateVersion0SuccessEvent();

        Assert.IsTrue(rpcEvent.Allowed);
        Assert.AreEqual(MachineName, rpcEvent.MachineName);
        Assert.AreEqual(TimeCreated, rpcEvent.TimeCreated);
        Assert.AreEqual((uint)ProcessId, rpcEvent.ProcessId);
        Assert.AreEqual(UserSid, rpcEvent.UserSid?.Value);
        Assert.AreEqual(421580ul, rpcEvent.UserLogonId);
        Assert.AreEqual(WellKnownProtocolTranslator.EVEN6, rpcEvent.InterfaceUUID);
        Assert.AreEqual("MS-EVEN6", rpcEvent.Protocol);
        Assert.AreEqual((ushort?)19, rpcEvent.OperationNumber);
        Assert.AreEqual("EvtRpcGetChannelList", rpcEvent.Operation);
        Assert.AreEqual("::1", rpcEvent.RemoteIPAddress?.ToString());
        Assert.AreEqual((ushort?)64228, rpcEvent.RemotePort);
        Assert.AreEqual(RpcProtocolSequence.ncacn_ip_tcp, rpcEvent.Transport);
        Assert.AreEqual(RpcAuthenticationType.Negotiate, rpcEvent.AuthenticationType);
        Assert.AreEqual(RpcAuthenticationLevel.PacketPrivacy, rpcEvent.AuthenticationLevel);
        Assert.IsNull(rpcEvent.ErrorCode);
        CollectionAssert.AreEqual(ArgumentBuffer, rpcEvent.Buffer);

        // Filter keys and data representations are only present since version 1.
        Assert.IsNull(rpcEvent.FilterKey);
        Assert.IsNull(rpcEvent.DataRepresentation);
        Assert.IsNull(rpcEvent.IsLittleEndian);

        // Transfer syntaxes are only present since version 2.
        Assert.IsNull(rpcEvent.TransferSyntaxUUID);
        Assert.IsNull(rpcEvent.TransferSyntaxVersion);
        Assert.IsNull(rpcEvent.IsNdr);
        Assert.IsNull(rpcEvent.IsNdr64);

        // Names are not resolved while parsing.
        Assert.IsNull(rpcEvent.UserName);
        Assert.IsNull(rpcEvent.UserDomain);
        Assert.IsNull(rpcEvent.UserAccount);
        Assert.IsNull(rpcEvent.ProcessName);
    }

    [TestMethod]
    public void RpcAuditEventLogRecord_TraceEvent_Version0_Failure()
    {
        // The failure event ends with the ErrorCode and IsBlockedByWFP fields instead of the argument buffer.
        object?[] data = CreateEventData(UserSid, CreateSocketAddress(LoopbackSocketAddress), 5u, true);

        RpcAuditEventLogRecord rpcEvent = new(RpcAuditEventLogRecord.RpcAuditTraceFailureEventId, 0, TimeCreated, MachineName, ProcessId, data);

        Assert.IsFalse(rpcEvent.Allowed);
        Assert.AreEqual(UserSid, rpcEvent.UserSid?.Value);
        Assert.AreEqual("MS-EVEN6", rpcEvent.Protocol);
        Assert.AreEqual("EvtRpcGetChannelList", rpcEvent.Operation);
        Assert.AreEqual("::1", rpcEvent.RemoteIPAddress?.ToString());
        Assert.AreEqual(5u, rpcEvent.ErrorCode);
        Assert.IsNull(rpcEvent.Buffer);
    }

    [TestMethod]
    [DataRow((byte)0, DisplayName = "Version 0")]
    [DataRow((byte)1, DisplayName = "Version 1")]
    public void RpcAuditEventLogRecord_TraceEvent_FailurePermittedByWfp(byte version)
    {
        object?[] data = version == 0
            ? CreateEventData(UserSid, CreateSocketAddress(LoopbackSocketAddress), 5u, false)
            : CreateEventData(UserSid, CreateSocketAddress(LoopbackSocketAddress), 5u, false, FilterKey);

        RpcAuditEventLogRecord rpcEvent = new(RpcAuditEventLogRecord.RpcAuditTraceFailureEventId, version, TimeCreated, MachineName, ProcessId, data);

        Assert.IsTrue(rpcEvent.Allowed);
        Assert.AreEqual(5u, rpcEvent.ErrorCode);
        Assert.IsNull(rpcEvent.Buffer);
    }

    [TestMethod]
    public void RpcAuditEventLogRecord_TraceEvent_Version1_Success()
    {
        // Version 1 appends the drep and FilterKey fields.
        object?[] data = CreateEventData(UserSid, CreateSocketAddress(LoopbackSocketAddress), (uint)ArgumentBuffer.Length, ArgumentBuffer, DataRepresentation, FilterKey);

        RpcAuditEventLogRecord rpcEvent = new(RpcAuditEventLogRecord.RpcAuditTraceSuccessEventId, 1, TimeCreated, MachineName, ProcessId, data);

        Assert.IsTrue(rpcEvent.Allowed);
        Assert.AreEqual(FilterKey, rpcEvent.FilterKey);
        Assert.AreEqual("EvtRpcGetChannelList", rpcEvent.Operation);
        Assert.AreEqual("::1", rpcEvent.RemoteIPAddress?.ToString());
        Assert.IsNull(rpcEvent.ErrorCode);
        CollectionAssert.AreEqual(ArgumentBuffer, rpcEvent.Buffer);
        CollectionAssert.AreEqual(DataRepresentation, rpcEvent.DataRepresentation);

        // Transfer syntaxes are only present since version 2.
        Assert.IsNull(rpcEvent.TransferSyntaxUUID);
        Assert.IsNull(rpcEvent.TransferSyntaxVersion);
        Assert.IsNull(rpcEvent.IsNdr);
        Assert.IsNull(rpcEvent.IsNdr64);
    }

    [TestMethod]
    // Integer representation (upper 4 bits), character representation (lower 4 bits), floating-point representation, reserved
    [DataRow(new byte[] { 0x10, 0x00, 0x00, 0x00 }, true, DisplayName = "Little-endian, ASCII, IEEE")]
    [DataRow(new byte[] { 0x00, 0x00, 0x00, 0x00 }, false, DisplayName = "Big-endian, ASCII, IEEE")]
    [DataRow(new byte[] { 0x11, 0x00, 0x00, 0x00 }, true, DisplayName = "Little-endian, EBCDIC, IEEE")]
    [DataRow(new byte[] { 0x01, 0x03, 0x00, 0x00 }, false, DisplayName = "Big-endian, EBCDIC, IBM")]
    [DataRow(new byte[] { }, null, DisplayName = "Empty label")]
    [DataRow(null, null, DisplayName = "Missing label")]
    public void RpcAuditEventLogRecord_TraceEvent_DataRepresentation(byte[]? dataRepresentation, bool? expectedLittleEndian)
    {
        object?[] data = CreateEventData(UserSid, CreateSocketAddress(LoopbackSocketAddress), (uint)ArgumentBuffer.Length, ArgumentBuffer, dataRepresentation, FilterKey);

        RpcAuditEventLogRecord rpcEvent = new(RpcAuditEventLogRecord.RpcAuditTraceSuccessEventId, 1, TimeCreated, MachineName, ProcessId, data);

        CollectionAssert.AreEqual(dataRepresentation, rpcEvent.DataRepresentation);
        Assert.AreEqual(expectedLittleEndian, rpcEvent.IsLittleEndian);
    }

    [TestMethod]
    public void RpcAuditEventLogRecord_TraceEvent_Version1_Failure()
    {
        // Version 1 appends the FilterKey field.
        object?[] data = CreateEventData(UserSid, CreateSocketAddress(LoopbackSocketAddress), 5u, true, FilterKey);

        RpcAuditEventLogRecord rpcEvent = new(RpcAuditEventLogRecord.RpcAuditTraceFailureEventId, 1, TimeCreated, MachineName, ProcessId, data);

        Assert.IsFalse(rpcEvent.Allowed);
        Assert.AreEqual(FilterKey, rpcEvent.FilterKey);
        Assert.AreEqual("EvtRpcGetChannelList", rpcEvent.Operation);
        Assert.AreEqual(5u, rpcEvent.ErrorCode);
        Assert.IsNull(rpcEvent.Buffer);

        // The failure event does not describe the argument buffer.
        Assert.IsNull(rpcEvent.DataRepresentation);
        Assert.IsNull(rpcEvent.IsLittleEndian);
        Assert.IsNull(rpcEvent.TransferSyntaxUUID);
    }

    [TestMethod]
    public void RpcAuditEventLogRecord_TraceEvent_Version2_Success()
    {
        // Version 2 appends the transfer syntax fields.
        object?[] data = CreateEventData(
            UserSid,
            CreateSocketAddress(LoopbackSocketAddress),
            (uint)ArgumentBuffer.Length,                        // BufferSize
            ArgumentBuffer,                                     // Buffer
            DataRepresentation,                                 // drep
            FilterKey,                                          // FilterKey
            RpcAuditEventLogRecord.NdrTransferSyntaxId,                                  // TransferSyntaxGuid
            (ushort)2,                                          // TransferSyntaxMajorVersion
            (ushort)0);                                         // TransferSyntaxMinorVersion

        RpcAuditEventLogRecord rpcEvent = new(RpcAuditEventLogRecord.RpcAuditTraceSuccessEventId, 2, TimeCreated, MachineName, ProcessId, data);

        Assert.IsTrue(rpcEvent.Allowed);
        Assert.AreEqual(MachineName, rpcEvent.MachineName);
        Assert.AreEqual(TimeCreated, rpcEvent.TimeCreated);
        Assert.AreEqual((uint)ProcessId, rpcEvent.ProcessId);
        Assert.AreEqual(UserSid, rpcEvent.UserSid?.Value);
        Assert.AreEqual(421580ul, rpcEvent.UserLogonId);
        Assert.AreEqual("MS-EVEN6", rpcEvent.Protocol);
        Assert.AreEqual("EvtRpcGetChannelList", rpcEvent.Operation);
        Assert.AreEqual("::1", rpcEvent.RemoteIPAddress?.ToString());
        Assert.AreEqual((ushort?)64228, rpcEvent.RemotePort);
        Assert.AreEqual(RpcProtocolSequence.ncacn_ip_tcp, rpcEvent.Transport);
        Assert.AreEqual(RpcAuthenticationType.Negotiate, rpcEvent.AuthenticationType);
        Assert.AreEqual(RpcAuthenticationLevel.PacketPrivacy, rpcEvent.AuthenticationLevel);
        Assert.AreEqual(FilterKey, rpcEvent.FilterKey);
        Assert.IsNull(rpcEvent.ErrorCode);
        CollectionAssert.AreEqual(ArgumentBuffer, rpcEvent.Buffer);
        CollectionAssert.AreEqual(DataRepresentation, rpcEvent.DataRepresentation);
        Assert.AreEqual(RpcAuditEventLogRecord.NdrTransferSyntaxId, rpcEvent.TransferSyntaxUUID);
        Assert.AreEqual(new Version(2, 0), rpcEvent.TransferSyntaxVersion);
        Assert.AreEqual(true, rpcEvent.IsNdr);
        Assert.AreEqual(false, rpcEvent.IsNdr64);
    }

    [TestMethod]
    public void RpcAuditEventLogRecord_TraceEvent_Version2_Ndr64()
    {
        object?[] data = CreateEventData(
            UserSid,
            CreateSocketAddress(LoopbackSocketAddress),
            (uint)ArgumentBuffer.Length,                        // BufferSize
            ArgumentBuffer,                                     // Buffer
            DataRepresentation,                                 // drep
            FilterKey,                                          // FilterKey
            RpcAuditEventLogRecord.Ndr64TransferSyntaxId,                                // TransferSyntaxGuid
            (ushort)1,                                          // TransferSyntaxMajorVersion
            (ushort)0);                                         // TransferSyntaxMinorVersion

        RpcAuditEventLogRecord rpcEvent = new(RpcAuditEventLogRecord.RpcAuditTraceSuccessEventId, 2, TimeCreated, MachineName, ProcessId, data);

        Assert.AreEqual(RpcAuditEventLogRecord.Ndr64TransferSyntaxId, rpcEvent.TransferSyntaxUUID);
        Assert.AreEqual(new Version(1, 0), rpcEvent.TransferSyntaxVersion);
        Assert.AreEqual(false, rpcEvent.IsNdr);
        Assert.AreEqual(true, rpcEvent.IsNdr64);
    }

    [TestMethod]
    [DataRow(3, DisplayName = "Future version")]
    [DataRow(null, DisplayName = "Missing version")]
    public void RpcAuditEventLogRecord_TraceEvent_UnsupportedVersion(int? version)
    {
        object?[] data = CreateEventData(UserSid, CreateSocketAddress(LoopbackSocketAddress), (uint)ArgumentBuffer.Length, ArgumentBuffer);

        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() =>
        {
            _ = new RpcAuditEventLogRecord(RpcAuditEventLogRecord.RpcAuditTraceSuccessEventId, (byte?)version, TimeCreated, MachineName, ProcessId, data);
        });
    }

    [TestMethod]
    [DataRow(RpcAuditEventLogRecord.RpcAuditTraceSuccessEventId, (byte)0, 15, DisplayName = "Success version 0")]
    [DataRow(RpcAuditEventLogRecord.RpcAuditTraceSuccessEventId, (byte)1, 17, DisplayName = "Success version 1")]
    [DataRow(RpcAuditEventLogRecord.RpcAuditTraceSuccessEventId, (byte)2, 20, DisplayName = "Success version 2")]
    [DataRow(RpcAuditEventLogRecord.RpcAuditTraceFailureEventId, (byte)0, 15, DisplayName = "Failure version 0")]
    [DataRow(RpcAuditEventLogRecord.RpcAuditTraceFailureEventId, (byte)1, 16, DisplayName = "Failure version 1")]
    [DataRow(RpcAuditEventLogRecord.RpcAuditTraceFailureEventId, (byte)2, 16, DisplayName = "Failure version 2")]
    public void RpcAuditEventLogRecord_TraceEvent_InsufficientData(int eventId, byte version, int minimumFieldCount)
    {
        object?[] data = eventId == RpcAuditEventLogRecord.RpcAuditTraceSuccessEventId
            ? CreateEventData(
                UserSid,
                CreateSocketAddress(LoopbackSocketAddress),
                (uint)ArgumentBuffer.Length,
                ArgumentBuffer,
                DataRepresentation,
                FilterKey,
                RpcAuditEventLogRecord.NdrTransferSyntaxId,
                (ushort)2,
                (ushort)0)
            : CreateEventData(
                UserSid,
                CreateSocketAddress(LoopbackSocketAddress),
                5u,
                true,
                FilterKey);

        Assert.ThrowsExactly<ArgumentException>(() =>
        {
            _ = new RpcAuditEventLogRecord(eventId, version, TimeCreated, MachineName, ProcessId, data[..(minimumFieldCount - 1)]);
        });
    }

    [TestMethod]
    [DataRow(LoopbackSocketAddress, "::1", 64228, DisplayName = "IPv6 address")]
    // SOCKADDR_IN6 with a link-local address and scope ID 5
    [DataRow("1700C00000000000FE80000000000000000000000000000105000000", "fe80::1%5", 49152, DisplayName = "Scoped IPv6 address")]
    // SOCKADDR_IN: family 2, port 49152, address 192.0.2.1
    [DataRow("0200C000C0000201", "192.0.2.1", 49152, DisplayName = "IPv4 address")]
    // The address is not available for local connections
    [DataRow("", null, null, DisplayName = "Unspecified address")]
    [DataRow("0200000000000000", null, null, DisplayName = "Zero IPv4 address")]
    [DataRow("0100FAE4C0000201", null, null, DisplayName = "Unsupported address family")]
    public void RpcAuditEventLogRecord_TraceEvent_RemoteAddress(string socketAddress, string? expectedAddress, int? expectedPort)
    {
        RpcAuditEventLogRecord rpcEvent = CreateVersion0SuccessEvent(remoteAddress: CreateSocketAddress(socketAddress));

        Assert.AreEqual(expectedAddress, rpcEvent.RemoteIPAddress?.ToString());
        Assert.AreEqual(expectedPort, (int?)rpcEvent.RemotePort);
    }

    [TestMethod]
    [DataRow(null, DisplayName = "Missing address")]
    [DataRow("0200C000", DisplayName = "Truncated IPv4 address")]
    [DataRow("1700FAE4000000000000000000000000", DisplayName = "Truncated IPv6 address")]
    public void RpcAuditEventLogRecord_TraceEvent_RemoteAddress_Truncated(string? socketAddress)
    {
        // The structure is not padded to the size of SOCKADDR_STORAGE.
        byte[]? remoteAddress = socketAddress == null ? null : CreateSocketAddress(socketAddress, socketAddress.Length / 2);
        object?[] data = CreateEventData(UserSid, remoteAddress, (uint)ArgumentBuffer.Length, ArgumentBuffer);

        RpcAuditEventLogRecord rpcEvent = new(RpcAuditEventLogRecord.RpcAuditTraceSuccessEventId, 0, TimeCreated, MachineName, ProcessId, data);

        Assert.IsNull(rpcEvent.RemoteIPAddress);
        Assert.IsNull(rpcEvent.RemotePort);

        // The rest of the event is still parsed.
        Assert.AreEqual("EvtRpcGetChannelList", rpcEvent.Operation);
        CollectionAssert.AreEqual(ArgumentBuffer, rpcEvent.Buffer);
    }

    [TestMethod]
    public void RpcAuditEventLogRecord_Constructor_Null()
    {
        Assert.ThrowsExactly<ArgumentNullException>(() =>
        {
            _ = new RpcAuditEventLogRecord(null!);
        });
    }

    [TestMethod]
    public void RpcAuditEventLogRecord_RpcEventXPathFilter()
    {
        // Both providers are matched by their identifiers.
        Assert.AreEqual(
            "*[System[(Provider[@Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'] and EventID=5712) or " +
            "(Provider[@Guid='{3c578d57-f85a-5fc9-dea0-8c663ccff942}'] and (EventID=1 or EventID=2))]]",
            RpcAuditEventLogRecord.RpcEventXPathFilter);
    }

    [TestMethod]
    public void RpcAuditEventLogRecord_IsRpcAuditEvent_Null()
    {
        Assert.IsFalse(RpcAuditEventLogRecord.IsRpcAuditEvent(null));
    }

    [TestMethod]
    public void RpcAuditEventLogRecord_TryResolveUserName_WellKnownSid()
    {
        // The SID of the Local System account can be translated on any computer, but its name is localized.
        const string systemSid = "S-1-5-18";
        string systemAccountName = new SecurityIdentifier(systemSid).Translate(typeof(NTAccount)).Value;

        RpcAuditEventLogRecord rpcEvent = CreateVersion0SuccessEvent(userSid: systemSid);

        Assert.IsTrue(rpcEvent.TryResolveUserName());
        Assert.IsFalse(string.IsNullOrEmpty(rpcEvent.UserName));
        Assert.AreEqual(systemAccountName, rpcEvent.UserAccount);

        // The account name is composed of the domain and user names.
        Assert.AreEqual(systemAccountName, new NTAccount(rpcEvent.UserDomain ?? string.Empty, rpcEvent.UserName!).Value);

        // The original SID is preserved.
        Assert.AreEqual(systemSid, rpcEvent.UserSid?.Value);
    }

    [TestMethod]
    public void RpcAuditEventLogRecord_TryResolveUserName_UnknownSid()
    {
        const string unknownSid = "S-1-5-21-1-2-3-1000";

        RpcAuditEventLogRecord rpcEvent = CreateVersion0SuccessEvent(userSid: unknownSid);

        Assert.IsFalse(rpcEvent.TryResolveUserName());
        Assert.IsNull(rpcEvent.UserName);
        Assert.IsNull(rpcEvent.UserDomain);
        Assert.IsNull(rpcEvent.UserAccount);
        Assert.AreEqual(unknownSid, rpcEvent.UserSid?.Value);
    }

    [TestMethod]
    public void RpcAuditEventLogRecord_TryResolveProcessName_RunningProcess()
    {
        using Process currentProcess = Process.GetCurrentProcess();

        // An event that has just been logged by the current process.
        RpcAuditEventLogRecord rpcEvent = CreateVersion0SuccessEvent(processId: currentProcess.Id, timeCreated: DateTime.Now);

        Assert.IsTrue(rpcEvent.TryResolveProcessName());
        Assert.AreEqual(currentProcess.ProcessName, rpcEvent.ProcessName);
        Assert.AreEqual((uint)currentProcess.Id, rpcEvent.ProcessId);
    }

    [TestMethod]
    public void RpcAuditEventLogRecord_TryResolveProcessName_SystemProcess()
    {
        // This process ID is the same on every computer and it never gets reused,
        // so it is even translated in old events from other computers.
        RpcAuditEventLogRecord rpcEvent = CreateVersion0SuccessEvent(processId: 4);

        Assert.AreEqual(MachineName, rpcEvent.MachineName);
        Assert.IsTrue(rpcEvent.TryResolveProcessName());
        Assert.AreEqual("System", rpcEvent.ProcessName);
        Assert.AreEqual(4u, rpcEvent.ProcessId);
    }

    [TestMethod]
    public void RpcAuditEventLogRecord_TryResolveProcessName_ReusedProcessId()
    {
        using Process currentProcess = Process.GetCurrentProcess();

        // The current process could not have logged an event before it started.
        RpcAuditEventLogRecord rpcEvent = CreateVersion0SuccessEvent(
            processId: currentProcess.Id,
            timeCreated: new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Local));

        Assert.IsFalse(rpcEvent.TryResolveProcessName());
        Assert.IsNull(rpcEvent.ProcessName);
    }

    [TestMethod]
    public void RpcAuditEventLogRecord_TryResolveProcessName_NotRunning()
    {
        // Process IDs are multiples of 4, so this one cannot exist.
        RpcAuditEventLogRecord rpcEvent = CreateVersion0SuccessEvent(processId: unchecked((int)4294967293), timeCreated: DateTime.Now);

        Assert.IsFalse(rpcEvent.TryResolveProcessName());
        Assert.IsNull(rpcEvent.ProcessName);
    }

    /// <summary>
    /// Creates a version 0 success event of an EvtRpcGetChannelList call.
    /// </summary>
    private static RpcAuditEventLogRecord CreateVersion0SuccessEvent(
        string userSid = UserSid,
        int processId = ProcessId,
        DateTime? timeCreated = null,
        byte[]? remoteAddress = null)
    {
        object?[] data = CreateEventData(
            userSid,
            remoteAddress ?? CreateSocketAddress(LoopbackSocketAddress),
            (uint)ArgumentBuffer.Length,    // BufferSize
            ArgumentBuffer);                // Buffer

        return new RpcAuditEventLogRecord(RpcAuditEventLogRecord.RpcAuditTraceSuccessEventId, 0, timeCreated ?? TimeCreated, MachineName, processId, data);
    }

    /// <summary>
    /// Creates the data of an event, with the same value types as in the real event log records.
    /// </summary>
    /// <param name="userSid">The SID of the caller.</param>
    /// <param name="remoteAddress">The binary SOCKADDR structure with the address of the caller.</param>
    /// <param name="trailingFields">The fields that depend on the event ID and version, starting with BufferSize and Buffer (success) or ErrorCode and IsBlockedByWFP (failure).</param>
    private static object?[] CreateEventData(string userSid, byte[]? remoteAddress, params object?[] trailingFields)
    {
        return
        [
            WellKnownProtocolTranslator.EVEN6,                                                  // InterfaceUuid
            19u,                                                                                // OpNum
            new SecurityIdentifier(userSid),                                                    // SubjectUserSid
            421580ul,                                                                           // SubjectLogonId
            (uint)SocketAddressStorageSize,                                                     // LocalIpAddressLength
            CreateSocketAddress("1700C202000000000000000000000000000000000000000100000000"),    // LocalIpAddress
            (uint)SocketAddressStorageSize,                                                     // RemoteIpAddressLength
            remoteAddress,                                                                      // RemoteIpAddress
            (uint)RpcProtocolSequence.ncacn_ip_tcp,                                             // ProtocolSequence
            (uint)RpcAuthenticationType.Negotiate,                                              // AuthenticationService
            (uint)RpcAuthenticationLevel.PacketPrivacy,                                         // AuthenticationLevel
            "49666",                                                                            // Endpoint
            string.Empty,                                                                       // RemoteHost
            .. trailingFields
        ];
    }

    /// <summary>
    /// Converts a hex-encoded SOCKADDR structure to its binary form and pads it with zeros.
    /// </summary>
    private static byte[] CreateSocketAddress(string hexString, int size = SocketAddressStorageSize)
    {
        byte[] result = new byte[size];

        for (int i = 0; i < hexString.Length / 2; i++)
        {
            result[i] = Convert.ToByte(hexString.Substring(2 * i, 2), 16);
        }

        return result;
    }
}
