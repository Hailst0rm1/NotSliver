"""Server-compatible protobuf message definitions for Sliver.

sliver-py 0.0.19 ships proto definitions with field numbers that differ from
current Sliver servers.  This module builds runtime descriptors matching the
server's actual schema so we can correctly serialize/deserialize profile
messages over gRPC.

Key mismatches between sliver-py 0.0.19 and current Sliver server:
  ImplantProfile:  Name=1,Config=2  ->  ID=1,Name=2,Config=3
  ImplantC2:       Priority=1,URL=2 ->  ID=1,Priority=2,URL=3,Options=4
  ImplantConfig:   IsBeacon 2->4, GOOS 5->7, many fields renumbered/removed
  Loot:            Type=1,LootID=2,Name=3,CredentialType=4,...
                -> ID=1,Name=2,FileType=3,OriginHostUUID=4,Size=5,File=9
"""

from google.protobuf import descriptor_pb2
from google.protobuf import descriptor_pool
from google.protobuf import message_factory


def _build_file_descriptor() -> descriptor_pb2.FileDescriptorProto:
    """Build a FileDescriptorProto matching the Sliver server's schema."""
    fdp = descriptor_pb2.FileDescriptorProto()
    fdp.name = "sliver_compat.proto"
    fdp.syntax = "proto3"
    fdp.package = "sliverpb_compat"

    # --- OutputFormat enum ---
    enum = fdp.enum_type.add()
    enum.name = "OutputFormat"
    for name, num in [
        ("SHARED_LIB", 0), ("SHELLCODE", 1), ("EXECUTABLE", 2),
        ("SERVICE", 3), ("THIRD_PARTY", 4),
    ]:
        v = enum.value.add()
        v.name = name
        v.number = num

    # --- ImplantC2 ---
    msg = fdp.message_type.add()
    msg.name = "ImplantC2"
    for name, num, typ in [
        ("ID", 1, 9), ("Priority", 2, 13), ("URL", 3, 9), ("Options", 4, 9),
    ]:
        f = msg.field.add()
        f.name, f.number, f.type, f.label = name, num, typ, 1

    # --- ImplantConfig ---
    msg = fdp.message_type.add()
    msg.name = "ImplantConfig"
    # Scalar fields (type 9=string, 8=bool, 3=int64, 13=uint32)
    for name, num, typ in [
        ("ID", 1, 9), ("ImplantProfileID", 3, 9),
        ("IsBeacon", 4, 8), ("BeaconInterval", 5, 3), ("BeaconJitter", 6, 3),
        ("GOOS", 7, 9), ("GOARCH", 8, 9),
        ("Debug", 10, 8), ("Evasion", 11, 8), ("ObfuscateSymbols", 12, 8),
        ("TemplateName", 13, 9), ("SGNEnabled", 14, 8),
        ("IncludeHTTP", 16, 8), ("IncludeWG", 17, 8),
        ("IncludeDNS", 18, 8), ("IncludeNamePipe", 19, 8), ("IncludeTCP", 20, 8),
        ("WGPeerTunIP", 32, 9), ("WGKeyExchangePort", 33, 13),
        ("WGTcpCommsPort", 34, 13),
        ("ReconnectInterval", 40, 3), ("MaxConnectionErrors", 41, 13),
        ("PollTimeout", 42, 3),
        ("ConnectionStrategy", 52, 9), ("IncludeMTLS", 53, 8),
        ("LimitDomainJoined", 60, 8), ("LimitDatetime", 61, 9),
        ("LimitHostname", 62, 9), ("LimitUsername", 63, 9),
        ("LimitFileExists", 64, 9), ("LimitLocale", 65, 9),
        ("IsSharedLib", 101, 8), ("IsService", 103, 8),
        ("IsShellcode", 104, 8), ("RunAtLoad", 105, 8),
        ("DebugFile", 106, 9),
    ]:
        f = msg.field.add()
        f.name, f.number, f.type, f.label = name, num, typ, 1

    # exports (repeated string) — field 107
    f = msg.field.add()
    f.name, f.number, f.type, f.label = "exports", 107, 9, 3

    for name, num, typ in [
        ("HTTPC2ConfigName", 150, 9), ("NetGoEnabled", 151, 8),
        ("TrafficEncodersEnabled", 152, 8),
    ]:
        f = msg.field.add()
        f.name, f.number, f.type, f.label = name, num, typ, 1

    # C2 (repeated ImplantC2) — field 50
    f = msg.field.add()
    f.name, f.number, f.type = "C2", 50, 11
    f.type_name = ".sliverpb_compat.ImplantC2"
    f.label = 3  # LABEL_REPEATED

    # CanaryDomains (repeated string) — field 51
    f = msg.field.add()
    f.name, f.number, f.type, f.label = "CanaryDomains", 51, 9, 3

    # Format (enum) — field 100
    f = msg.field.add()
    f.name, f.number, f.type = "Format", 100, 14
    f.type_name = ".sliverpb_compat.OutputFormat"
    f.label = 1

    # --- ImplantProfile ---
    msg = fdp.message_type.add()
    msg.name = "ImplantProfile"
    for name, num, typ in [("ID", 1, 9), ("Name", 2, 9)]:
        f = msg.field.add()
        f.name, f.number, f.type, f.label = name, num, typ, 1
    f = msg.field.add()
    f.name, f.number, f.type = "Config", 3, 11
    f.type_name = ".sliverpb_compat.ImplantConfig"
    f.label = 1

    # --- ImplantProfiles wrapper ---
    msg = fdp.message_type.add()
    msg.name = "ImplantProfiles"
    f = msg.field.add()
    f.name, f.number, f.type = "Profiles", 1, 11
    f.type_name = ".sliverpb_compat.ImplantProfile"
    f.label = 3

    # --- GenerateReq (wraps ImplantConfig for the Generate RPC) ---
    msg = fdp.message_type.add()
    msg.name = "GenerateReq"
    f = msg.field.add()
    f.name, f.number, f.type = "Config", 1, 11
    f.type_name = ".sliverpb_compat.ImplantConfig"
    f.label = 1
    f = msg.field.add()
    f.name, f.number, f.type, f.label = "Name", 2, 9, 1

    # --- FileType enum (for Loot) ---
    enum = fdp.enum_type.add()
    enum.name = "FileType"
    for name, num in [("NO_FILE", 0), ("BINARY", 1), ("TEXT", 2)]:
        v = enum.value.add()
        v.name = name
        v.number = num

    # --- LootFile (commonpb.File equivalent) ---
    msg = fdp.message_type.add()
    msg.name = "LootFile"
    for name, num, typ in [("Name", 1, 9), ("Data", 2, 12)]:
        f = msg.field.add()
        f.name, f.number, f.type, f.label = name, num, typ, 1

    # --- Loot (server-compatible: ID=1, Name=2, FileType=3, ..., File=9) ---
    msg = fdp.message_type.add()
    msg.name = "Loot"
    for name, num, typ in [
        ("ID", 1, 9),           # string
        ("Name", 2, 9),         # string
        ("OriginHostUUID", 4, 9),  # string
        ("Size", 5, 3),         # int64
    ]:
        f = msg.field.add()
        f.name, f.number, f.type, f.label = name, num, typ, 1
    # FileType enum — field 3
    f = msg.field.add()
    f.name, f.number, f.type = "FileType", 3, 14
    f.type_name = ".sliverpb_compat.FileType"
    f.label = 1
    # File (LootFile) — field 9
    f = msg.field.add()
    f.name, f.number, f.type = "File", 9, 11
    f.type_name = ".sliverpb_compat.LootFile"
    f.label = 1

    # --- AllLoot wrapper ---
    msg = fdp.message_type.add()
    msg.name = "AllLoot"
    f = msg.field.add()
    f.name, f.number, f.type = "Loot", 1, 11
    f.type_name = ".sliverpb_compat.Loot"
    f.label = 3  # LABEL_REPEATED

    # --- Host (for resolving OriginHostUUID -> Hostname) ---
    msg = fdp.message_type.add()
    msg.name = "Host"
    for name, num, typ in [
        ("ID", 1, 9),           # string
        ("Hostname", 2, 9),     # string
        ("HostUUID", 3, 9),     # string
        ("OSVersion", 4, 9),    # string
        ("Locale", 7, 9),       # string
        ("FirstContact", 8, 3), # int64
    ]:
        f = msg.field.add()
        f.name, f.number, f.type, f.label = name, num, typ, 1

    # --- AllHosts wrapper ---
    msg = fdp.message_type.add()
    msg.name = "AllHosts"
    f = msg.field.add()
    f.name, f.number, f.type = "Hosts", 1, 11
    f.type_name = ".sliverpb_compat.Host"
    f.label = 3  # LABEL_REPEATED

    # --- ImplantBuilds (map<string, ImplantConfig>) ---
    # Protobuf maps are encoded as repeated nested "entry" messages.
    msg = fdp.message_type.add()
    msg.name = "ImplantBuilds"
    # Nested ConfigsEntry map entry
    entry = msg.nested_type.add()
    entry.name = "ConfigsEntry"
    entry.options.CopyFrom(descriptor_pb2.MessageOptions(map_entry=True))
    f = entry.field.add()
    f.name, f.number, f.type, f.label = "key", 1, 9, 1      # string key
    f = entry.field.add()
    f.name, f.number, f.type = "value", 2, 11                 # ImplantConfig value
    f.type_name = ".sliverpb_compat.ImplantConfig"
    f.label = 1
    # Configs field (repeated ConfigsEntry = map)
    f = msg.field.add()
    f.name, f.number, f.type = "Configs", 1, 11
    f.type_name = ".sliverpb_compat.ImplantBuilds.ConfigsEntry"
    f.label = 3  # LABEL_REPEATED

    # --- Request (commonpb.Request equivalent) ---
    msg = fdp.message_type.add()
    msg.name = "Request"
    for name, num, typ in [
        ("Async", 1, 8),        # bool
        ("Timeout", 2, 3),      # int64
        ("BeaconID", 8, 9),     # string — field 8 on server
        ("SessionID", 9, 9),    # string — field 9 on server
    ]:
        f = msg.field.add()
        f.name, f.number, f.type, f.label = name, num, typ, 1

    # --- Response (commonpb.Response equivalent) ---
    msg = fdp.message_type.add()
    msg.name = "Response"
    for name, num, typ in [
        ("Err", 1, 9),          # string
        ("Async", 2, 8),        # bool
        ("BeaconID", 8, 9),     # string
        ("TaskID", 9, 9),       # string
    ]:
        f = msg.field.add()
        f.name, f.number, f.type, f.label = name, num, typ, 1

    # --- MigrateReq ---
    msg = fdp.message_type.add()
    msg.name = "MigrateReq"
    f = msg.field.add()
    f.name, f.number, f.type, f.label = "Pid", 1, 13, 1      # uint32
    f = msg.field.add()
    f.name, f.number, f.type = "Config", 2, 11                 # ImplantConfig
    f.type_name = ".sliverpb_compat.ImplantConfig"
    f.label = 1
    # Encoder field 3 (enum) omitted — we use NONE (0) by default
    f = msg.field.add()
    f.name, f.number, f.type, f.label = "Name", 4, 9, 1       # string — implant name for cached shellcode lookup
    f = msg.field.add()
    f.name, f.number, f.type, f.label = "ProcName", 5, 9, 1   # string — target process name
    f = msg.field.add()
    f.name, f.number, f.type = "Request", 9, 11                # Request
    f.type_name = ".sliverpb_compat.Request"
    f.label = 1

    # --- Migrate (response) ---
    msg = fdp.message_type.add()
    msg.name = "Migrate"
    f = msg.field.add()
    f.name, f.number, f.type, f.label = "Success", 1, 8, 1    # bool
    f = msg.field.add()
    f.name, f.number, f.type, f.label = "Pid", 2, 13, 1       # uint32
    f = msg.field.add()
    f.name, f.number, f.type = "Response", 9, 11               # Response
    f.type_name = ".sliverpb_compat.Response"
    f.label = 1

    return fdp


# Register the file descriptor and build message classes once at import time
_pool = descriptor_pool.Default()
_pool.Add(_build_file_descriptor())

ImplantC2 = message_factory.GetMessageClass(
    _pool.FindMessageTypeByName("sliverpb_compat.ImplantC2")
)
ImplantConfig = message_factory.GetMessageClass(
    _pool.FindMessageTypeByName("sliverpb_compat.ImplantConfig")
)
ImplantProfile = message_factory.GetMessageClass(
    _pool.FindMessageTypeByName("sliverpb_compat.ImplantProfile")
)
ImplantProfiles = message_factory.GetMessageClass(
    _pool.FindMessageTypeByName("sliverpb_compat.ImplantProfiles")
)
GenerateReq = message_factory.GetMessageClass(
    _pool.FindMessageTypeByName("sliverpb_compat.GenerateReq")
)
LootFile = message_factory.GetMessageClass(
    _pool.FindMessageTypeByName("sliverpb_compat.LootFile")
)
Loot = message_factory.GetMessageClass(
    _pool.FindMessageTypeByName("sliverpb_compat.Loot")
)
AllLoot = message_factory.GetMessageClass(
    _pool.FindMessageTypeByName("sliverpb_compat.AllLoot")
)
Host = message_factory.GetMessageClass(
    _pool.FindMessageTypeByName("sliverpb_compat.Host")
)
AllHosts = message_factory.GetMessageClass(
    _pool.FindMessageTypeByName("sliverpb_compat.AllHosts")
)
ImplantBuilds = message_factory.GetMessageClass(
    _pool.FindMessageTypeByName("sliverpb_compat.ImplantBuilds")
)
Request = message_factory.GetMessageClass(
    _pool.FindMessageTypeByName("sliverpb_compat.Request")
)
Response = message_factory.GetMessageClass(
    _pool.FindMessageTypeByName("sliverpb_compat.Response")
)
MigrateReq = message_factory.GetMessageClass(
    _pool.FindMessageTypeByName("sliverpb_compat.MigrateReq")
)
MigrateResponse = message_factory.GetMessageClass(
    _pool.FindMessageTypeByName("sliverpb_compat.Migrate")
)
