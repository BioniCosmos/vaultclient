const std = @import("std");
const crypto = std.crypto;
const debug = std.debug;
const heap = std.heap;
const http = std.http;
const Io = std.Io;
const json = std.json;
const log = std.log;
const math = std.math;
const mem = std.mem;
const posix = std.posix;
const process = std.process;
const Aes256 = crypto.core.aes.Aes256;
const Aes256Gcm = crypto.aead.aes_gcm.Aes256Gcm;
const HkdfSha256 = crypto.kdf.hkdf.HkdfSha256;
const HmacSha256 = crypto.auth.hmac.sha2.HmacSha256;
const P256 = crypto.ecc.P256;
const Sha256 = crypto.hash.sha2.Sha256;

const build = @import("build");
const c = @import("c");
const zbor = @import("zbor");

pub fn main(init: std.process.Init) !void {
    const arena = init.arena;
    const io = init.io;

    const app = "VaultClient " ++ build.version;

    const max_input_size = 2048;
    var in_buf: [max_input_size]u8 = undefined;
    var stdin = Io.File.stdin().reader(io, &in_buf);
    const in = &stdin.interface;
    var out_buf: [1024]u8 = undefined;
    var stdout = Io.File.stdout().writer(io, &out_buf);
    const out = &stdout.interface;

    const args = try init.minimal.args.toSlice(arena.allocator());
    if (args.len > 1) {
        if (mem.eql(u8, args[1], "login")) {
            return login(arena.allocator(), io, out, in);
        }
        if (mem.eql(u8, args[1], "manifest")) {
            const home = init.environ_map.get("HOME").?;
            if (args.len > 2 and (mem.eql(u8, args[2], "-d") or mem.eql(u8, args[2], "--delete"))) {
                return deleteManifest(arena.allocator(), io, home);
            }
            return manifest(arena.allocator(), io, home);
        }
        if (mem.eql(u8, args[1], "help") or
            mem.eql(u8, args[1], "-h") or
            mem.eql(u8, args[1], "--help"))
        {
            try out.print(
                \\{s}
                \\
                \\Without any subcommands or arguments, the programme will work on the agent mode.
                \\
                \\Commands:
                \\  login                     Log in your Bitwarden account, retrive the information, and store it to Keychain.
                \\  manifest [-d/--delete]    Create or delete the native messaging host manifest file for Chrome.
                \\  help/-h/--help            Display this help message.
                \\
            , .{app});
            try out.flush();
            return;
        }
    }

    const startup =
        \\{ "command": "connected" }
    ;
    try out.writeInt(u32, startup.len, .little);
    try out.writeAll(startup);
    try out.flush();

    var state = State{};

    while (true) {
        const size = in.takeInt(u32, .little) catch |err|
            if (err == Io.Reader.Error.EndOfStream) break else return err;
        if (size > max_input_size) {
            return Error.MaxInputSizeExceeded;
        }
        const input = in.take(size) catch |err|
            if (err == Io.Reader.Error.EndOfStream) break else return err;
        log.info("> {s}", .{input});

        const ipc_message = try json.parseFromSliceLeaky(IPCMessage, arena.allocator(), input, .{});
        defer _ = arena.reset(.free_all);
        const item = try zbor.DataItem.new(ipc_message.message.payload);
        const frame = try zbor.parse(Frame, item, .{ .allocator = arena.allocator() });
        log.info("> frame = {}", .{frame});

        switch (frame) {
            .HandshakeStart => try send(
                arena.allocator(),
                out,
                try handshake(io, &frame.HandshakeStart, &state),
                null,
            ),
            .TransportFrame => {
                const req = try decrypt(arena.allocator(), &frame.TransportFrame, &state);
                if (mem.eql(u8, req.request_type, "DiscoverRequest")) {
                    try send(
                        arena.allocator(),
                        out,
                        try encrypt(
                            arena.allocator(),
                            RPCResponseMessage(struct { version: []const u8 }){
                                .result = .{ .Ok = .{ .version = app } },
                                .request_id = req.request_id,
                                .request_type = req.request_type,
                            },
                            &state,
                        ),
                        req.response_topic,
                    );
                }
                if (mem.eql(u8, req.request_type, "GetBiometricsStatus")) {
                    const user_exists = try queryUserKey(req.request.?.user_id);
                    try send(
                        arena.allocator(),
                        out,
                        try encrypt(
                            arena.allocator(),
                            RPCResponseMessage([]const u8){
                                .result = .{ .Ok = if (user_exists) "Available" else "NotEnabled" },
                                .request_id = req.request_id,
                                .request_type = req.request_type,
                            },
                            &state,
                        ),
                        req.response_topic,
                    );
                }
                if (mem.eql(u8, req.request_type, "UnlockBiometrics")) {
                    var auth = BiometricAuth{ .io = io };
                    c.perform_biometric_auth(&BiometricAuth.afterAuth, &auth);
                    auth.wait();
                    if (auth.err) |err| {
                        log.err("unlock: {s}", .{err});
                        continue;
                    }
                    var user_key = try readUserKey(req.request.?.user_id);
                    defer crypto.secureZero(u8, &user_key);
                    try send(
                        arena.allocator(),
                        out,
                        try encrypt(
                            arena.allocator(),
                            RPCResponseMessage(struct { user_key: []const u8 }){
                                .result = .{ .Ok = .{ .user_key = &user_key } },
                                .request_id = req.request_id,
                                .request_type = req.request_type,
                            },
                            &state,
                        ),
                        req.response_topic,
                    );
                }
            },
            else => log.err("invalid frame", .{}),
        }
    }
}

const Error = error{
    MaxInputSizeExceeded,
    UnsupportedNoiseProto,
    NonceMismatch,
    NonceExhausted,
    Server,
    UnsupportedKDF,
    UnsupportedEncString,
    MACMismatch,
    Keychain,
    CFUnknown,
    NoUserKey,
    InvalidUserKey,
    InvalidAESCiphertext,
    InvalidPKCS7Padding,
};
const State = struct {
    rx_key: [32]u8 = undefined,
    tx_key: [32]u8 = undefined,
    rx_nonce: u64 = 1,
    tx_nonce: u64 = 0,
};

const IPCMessage = struct { type: []const u8 = "bitwarden-ipc-message", message: OutgoingMessage };
const ForwardedIPCMessage = struct {
    type: []const u8 = "forwarded-bitwarden-ipc-message",
    message: OutgoingMessage,
    originalSource: Endpoint = .DesktopRenderer,
};
const OutgoingMessage = struct {
    payload: []const u8,
    destination: Endpoint,
    topic: ?[]const u8 = null,
};
const Endpoint = union(enum) {
    const Self = @This();

    BrowserBackground: struct { id: struct { Id: i32 } },
    DesktopRenderer,

    pub fn jsonParse(
        allocator: mem.Allocator,
        source: *json.Scanner,
        options: json.ParseOptions,
    ) !Self {
        switch (try source.peekNextTokenType()) {
            .string => {
                const token = try source.nextAlloc(allocator, .alloc_if_needed);
                switch (token) {
                    .string, .allocated_string => |s| {
                        const type_info = @typeInfo(Self).@"union";
                        inline for (type_info.field_names, type_info.field_types) |name, T| {
                            if (T == void and mem.eql(u8, s, name)) {
                                return @unionInit(Self, name, {});
                            }
                        }
                        return json.ParseFromValueError.UnknownField;
                    },
                    else => unreachable,
                }
            },
            else => return json.innerParse(Self, allocator, source, options),
        }
    }

    pub fn jsonStringify(value: Self, stream: *json.Stringify) !void {
        switch (value) {
            inline else => |variant| {
                if (@TypeOf(variant) == void) {
                    try stream.write(@tagName(value));
                } else {
                    try stream.beginObject();
                    try stream.objectField(@tagName(value));
                    try stream.write(variant);
                    try stream.endObject();
                }
            },
        }
    }
};

const Frame = union(enum) {
    const Self = @This();

    HandshakeStart: HandshakeStartMessage,
    HandshakeFinish: HandshakeFinishMessage,
    TransportFrame: TransportFrame,

    pub fn cborParse(item: zbor.DataItem, options: zbor.Options) !Self {
        var iter = item.map().?;
        const key = iter.next().?.key.string().?;
        const union_type = @typeInfo(Self).@"union";
        inline for (union_type.field_names, union_type.field_types) |variant, T| {
            if (mem.eql(u8, key, variant)) {
                const Wrapper = @Struct(.auto, null, &.{variant}, &.{T}, &.{.{}});
                const wrapper = try zbor.parse(Wrapper, item, options);
                return @unionInit(Self, variant, @field(wrapper, variant));
            }
        }
        return zbor.ParseError.NoUnionMemberMatched;
    }

    pub fn cborStringify(value: *const Self, options: zbor.Options, out: *Io.Writer) !void {
        const union_type = @typeInfo(Self).@"union";
        inline for (union_type.field_names) |variant| {
            if (mem.eql(u8, @tagName(value.*), variant)) {
                try zbor.builder.writeMap(out, 1);
                try zbor.builder.writeTextString(out, variant);
                try zbor.stringify(@field(value, variant), options, out);
                return;
            }
        }
    }
};
const HandshakeStartMessage = struct { ciphersuite: []const u8, noise_frame: []const u8 };
const HandshakeFinishMessage = struct {
    const Self = @This();
    items: [65 + Aes256Gcm.tag_length]u8,
    pub fn cborStringify(value: Self, _: zbor.Options, out: *Io.Writer) !void {
        try zbor.builder.writeArray(out, value.items.len);
        for (value.items) |item| {
            try zbor.builder.writeInt(out, item);
        }
    }
};
const TransportFrame = struct { payload: []u8, nonce: u64 };

const RPCRequestMessage = struct {
    request: ?struct { user_id: []const u8 },
    request_id: []const u8,
    request_type: []const u8,
    response_topic: []const u8,
};
fn RPCResponseMessage(T: type) type {
    return struct { result: struct { Ok: T }, request_id: []const u8, request_type: []const u8 };
}

fn handshake(io: Io, message: *const HandshakeStartMessage, state: *State) !Frame {
    const proto = "Noise_NN_P256_AESGCM_SHA256";
    if (!mem.eql(u8, message.ciphersuite, proto)) {
        return Error.UnsupportedNoiseProto;
    }

    var out: [65 + Aes256Gcm.tag_length]u8 = undefined;
    var h: [Sha256.digest_length]u8 = @splat(0);
    defer crypto.secureZero(u8, &h);

    // HandshakeState.Initialize(...)
    // SymmetricState.InitializeSymmetric(protocol_name)
    @memcpy(h[0..proto.len], proto);
    var ck = h;
    defer crypto.secureZero(u8, &ck);
    // SymmetricState.MixHash(prologue) (`prologue` is empty.)
    Sha256.hash(&h, &h, .{});

    // HandshakeState.ReadMessage(...)
    const r_pub_encoded = message.noise_frame;
    // SymmetricState.MixHash(re.public_key)
    var hasher = Sha256.init(.{});
    hasher.update(&h);
    hasher.update(r_pub_encoded);
    hasher.final(&h);
    // SymmetricState.DecryptAndHash("") -> SymmetricState.MixHash("")
    Sha256.hash(&h, &h, .{});

    // HandshakeState.WriteMessage(...)
    // GENERATE_KEYPAIR()
    var priv = P256.scalar.random(io, .big);
    defer crypto.secureZero(u8, &priv);
    const pub_encoded = (try P256.basePoint.mul(priv, .big)).toUncompressedSec1();
    @memcpy(out[0..65], &pub_encoded);
    // SymmetricState.MixHash(e.public_key)
    hasher = Sha256.init(.{});
    hasher.update(&h);
    hasher.update(&pub_encoded);
    hasher.final(&h);
    // SymmetricState.MixKey(DH(e, re))
    const r_pub = try P256.fromSec1(r_pub_encoded);
    var shared = (try r_pub.mul(priv, .big)).affineCoordinates().x.toBytes(.big);
    defer crypto.secureZero(u8, &shared);
    // ck, temp_k = HKDF(ck, input_key_material, 2)
    var key: [64]u8 = undefined;
    HkdfSha256.expand(&key, "", HkdfSha256.extract(&ck, &shared));
    ck = key[0..32].*;
    // InitializeKey(temp_k)
    var k = key[32..].*;
    defer crypto.secureZero(u8, &k);
    // EncryptAndHash(payload) (`payload` is empty.)
    // EncryptWithAd(h, plaintext) -> ENCRYPT(k, n++, ad, plaintext) (ad = h)
    var tag: [Aes256Gcm.tag_length]u8 = undefined;
    Aes256Gcm.encrypt("", &tag, "", &h, @splat(0), k);
    // MixHash(ciphertext)
    hasher = Sha256.init(.{});
    hasher.update(&h);
    hasher.update(&tag);
    hasher.final(&h);
    @memcpy(out[65..], &tag);
    // SymmetricState.Split()
    // temp_k1, temp_k2 = HKDF(ck, zerolen, 2)
    HkdfSha256.expand(&key, "", HkdfSha256.extract(&ck, ""));
    // c1.InitializeKey(temp_k1)
    state.rx_key = key[0..32].*;
    // c2.InitializeKey(temp_k2).
    state.tx_key = key[32..].*;

    return .{ .HandshakeFinish = .{ .items = out } };
}

fn decrypt(
    arena: mem.Allocator,
    transport: *const TransportFrame,
    state: *State,
) !RPCRequestMessage {
    if (transport.nonce != state.rx_nonce) {
        return Error.NonceMismatch;
    }
    var nonce: [Aes256Gcm.nonce_length]u8 = @splat(0);
    mem.writeInt(u64, nonce[4..], transport.nonce, .big);

    const req_len = transport.payload.len - Aes256Gcm.tag_length;
    const req_json = transport.payload[0..req_len];
    const tag = transport.payload[req_len..][0..Aes256Gcm.tag_length].*;

    try Aes256Gcm.decrypt(req_json, req_json, tag, "", nonce, state.rx_key);
    state.rx_nonce = math.add(u64, state.rx_nonce, 1) catch return Error.NonceExhausted;
    log.debug("> req = {s}", .{req_json});

    return json.parseFromSliceLeaky(
        RPCRequestMessage,
        arena,
        req_json,
        .{ .ignore_unknown_fields = true },
    );
}

fn encrypt(allocator: mem.Allocator, res: anytype, state: *State) !Frame {
    const res_json = try json.Stringify.valueAlloc(allocator, res, .{});
    defer {
        crypto.secureZero(u8, res_json);
        allocator.free(res_json);
    }
    log.debug("< res = {s}", .{res_json});

    const nonce = state.tx_nonce;
    var nonce_bytes: [Aes256Gcm.nonce_length]u8 = @splat(0);
    mem.writeInt(u64, nonce_bytes[4..], nonce, .big);

    const payload = try allocator.alloc(u8, res_json.len + Aes256Gcm.tag_length);
    Aes256Gcm.encrypt(
        payload[0..res_json.len],
        payload[res_json.len..][0..16],
        res_json,
        "",
        nonce_bytes,
        state.tx_key,
    );
    state.tx_nonce = math.add(u64, nonce, 1) catch return Error.NonceExhausted;
    return .{ .TransportFrame = .{ .payload = payload, .nonce = nonce } };
}

const BiometricAuth = struct {
    const Self = @This();

    io: Io,
    semaphore: Io.Semaphore = Io.Semaphore{},
    err_buf: [256]u8 = undefined,
    err: ?[]const u8 = null,

    pub export fn afterAuth(any: ?*anyopaque, err_message: ?[*:0]const u8) void {
        const self: *Self = @ptrCast(@alignCast(any));
        if (err_message) |err| {
            const err_slice = mem.span(err);
            @memcpy(self.err_buf[0..err_slice.len], err_slice);
            self.err = self.err_buf[0..err_slice.len];
        }
        self.semaphore.post(self.io);
    }

    pub fn wait(self: *Self) void {
        self.semaphore.waitUncancelable(self.io);
    }
};

fn queryUserKey(id: []const u8) !bool {
    const account = c.CFStringCreateWithFormat(
        null,
        null,
        c.CFSTR("%.*s_user_biometric"),
        id.len,
        id.ptr,
    );
    if (account == null) {
        return Error.CFUnknown;
    }
    defer c.CFRelease(account);

    var keys = [_]?*const anyopaque{ c.kSecClass, c.kSecAttrAccount };
    var values = [_]?*const anyopaque{ c.kSecClassGenericPassword, account };
    comptime debug.assert(keys.len == values.len);
    const query = c.CFDictionaryCreate(null, &keys, &values, keys.len, null, null);
    if (query == null) {
        return Error.CFUnknown;
    }
    defer c.CFRelease(query);

    const status = c.SecItemCopyMatching(query, null);
    if (status == c.errSecItemNotFound) {
        return false;
    }
    if (status != c.errSecSuccess) {
        const err = c.SecCopyErrorMessageString(status, c.nil);
        if (err != null) {
            defer c.CFRelease(err);
            var buf: [256]u8 = undefined;
            if (c.CFStringGetCString(err, &buf, buf.len, c.kCFStringEncodingUTF8) == c.TRUE) {
                log.err("queryUserKey: {s}", .{mem.sliceTo(&buf, 0)});
                return Error.Keychain;
            }
        }
        log.err("queryUserKey: {}", .{status});
        return Error.Keychain;
    }
    return true;
}

const user_key_base64_len = 88;

fn readUserKey(id: []const u8) ![user_key_base64_len]u8 {
    const account = c.CFStringCreateWithFormat(
        null,
        null,
        c.CFSTR("%.*s_user_biometric"),
        id.len,
        id.ptr,
    );
    if (account == null) {
        return Error.CFUnknown;
    }
    defer c.CFRelease(account);

    var keys = [_]?*const anyopaque{ c.kSecClass, c.kSecAttrAccount, c.kSecReturnData };
    var values = [_]?*const anyopaque{ c.kSecClassGenericPassword, account, c.kCFBooleanTrue };
    comptime debug.assert(keys.len == values.len);
    const query = c.CFDictionaryCreate(null, &keys, &values, keys.len, null, null);
    if (query == null) {
        return Error.CFUnknown;
    }
    defer c.CFRelease(query);

    var item_any: c.CFTypeRef = null;
    const status = c.SecItemCopyMatching(query, &item_any);
    if (status == c.errSecItemNotFound) {
        log.err("No `user_key` in Keychain. Log in first.", .{});
        return Error.NoUserKey;
    }
    if (status != c.errSecSuccess) {
        const err = c.SecCopyErrorMessageString(status, c.nil);
        if (err != null) {
            defer c.CFRelease(err);
            var buf: [256]u8 = undefined;
            if (c.CFStringGetCString(err, &buf, buf.len, c.kCFStringEncodingUTF8) == c.TRUE) {
                log.err("readUserKey: {s}", .{mem.sliceTo(&buf, 0)});
                return Error.Keychain;
            }
        }
        log.err("readUserKey: {}", .{status});
        return Error.Keychain;
    }
    defer c.CFRelease(item_any);

    if (c.CFGetTypeID(item_any) != c.CFDataGetTypeID()) {
        log.err("The type of the returned Keychain item is not `CFData`.", .{});
        return Error.InvalidUserKey;
    }
    const item = @as(c.CFDataRef, @ptrCast(item_any));
    const len = c.CFDataGetLength(item);
    if (len != user_key_base64_len) {
        log.err("The length of `user_key` is `{}` but not `{}`.", .{ len, user_key_base64_len });
        return Error.InvalidUserKey;
    }
    var key: [user_key_base64_len]u8 = undefined;
    c.CFDataGetBytes(item, c.CFRangeMake(0, len), &key);
    return key;
}

fn addUserKey(id: []const u8, key: []const u8) !void {
    const account = c.CFStringCreateWithFormat(
        null,
        null,
        c.CFSTR("%.*s_user_biometric"),
        id.len,
        id.ptr,
    );
    if (account == null) {
        return Error.CFUnknown;
    }
    defer c.CFRelease(account);

    const key_data = c.CFDataCreateWithBytesNoCopy(
        null,
        key.ptr,
        @intCast(key.len),
        c.kCFAllocatorNull,
    );
    if (key_data == null) {
        return Error.CFUnknown;
    }
    defer c.CFRelease(key_data);

    var keys = [_]?*const anyopaque{
        c.kSecClass,
        c.kSecAttrAccount,
        c.kSecAttrService,
        c.kSecAttrLabel,
        c.kSecValueData,
    };
    var values = [_]?*const anyopaque{
        c.kSecClassGenericPassword,
        account,
        c.CFSTR("Bitwarden_biometric"),
        c.CFSTR("Bitwarden_biometric"),
        key_data,
    };
    comptime debug.assert(keys.len == values.len);
    const attrs = c.CFDictionaryCreate(null, &keys, &values, keys.len, null, null);
    if (attrs == null) {
        return Error.CFUnknown;
    }
    defer c.CFRelease(attrs);

    const status = c.SecItemAdd(attrs, null);
    if (status != c.errSecSuccess) {
        const err = c.SecCopyErrorMessageString(status, c.nil);
        if (err != null) {
            defer c.CFRelease(err);
            var buf: [256]u8 = undefined;
            if (c.CFStringGetCString(err, &buf, buf.len, c.kCFStringEncodingUTF8) == c.TRUE) {
                log.err("addUserKey: {s}", .{mem.sliceTo(&buf, 0)});
                return Error.Keychain;
            }
        }
        log.err("addUserKey: {}", .{status});
        return Error.Keychain;
    }
}

fn send(arena: mem.Allocator, out: *Io.Writer, frame: Frame, topic: ?[]const u8) !void {
    var writer = Io.Writer.Allocating.init(arena);
    try zbor.stringify(frame, .{}, &writer.writer);
    const ipc_message = try json.Stringify.valueAlloc(
        arena,
        ForwardedIPCMessage{
            .message = .{
                .payload = writer.written(),
                .destination = .{ .BrowserBackground = .{ .id = .{ .Id = 0 } } },
                .topic = topic,
            },
        },
        .{},
    );
    try out.writeInt(u32, @intCast(ipc_message.len), .little);
    try out.writeAll(ipc_message);
    try out.flush();
    log.info("< {s}", .{ipc_message});
}

fn login(base_allocator: mem.Allocator, io: Io, out: *Io.Writer, in: *Io.Reader) !void {
    var arena = heap.ArenaAllocator.init(base_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    defer crypto.secureZero(u8, in.buffer);

    try out.print("self-host server URL: ", .{});
    try out.flush();
    const server = try allocator.dupe(u8, (try in.takeDelimiter('\n')).?);

    try out.print("email: ", .{});
    try out.flush();
    const email = try allocator.dupe(u8, (try in.takeDelimiter('\n')).?);
    defer crypto.secureZero(u8, email);

    try out.print("password: ", .{});
    try out.flush();
    const stdin = Io.File.stdin().handle;
    const original_attrs = try posix.tcgetattr(stdin);
    var attrs = original_attrs;
    attrs.lflag.ECHO = false;
    try posix.tcsetattr(stdin, .NOW, attrs);
    defer posix.tcsetattr(stdin, .NOW, original_attrs) catch {};
    const password = try allocator.dupe(u8, (try in.takeDelimiter('\n')).?);
    defer crypto.secureZero(u8, password);

    try out.print("\n", .{});
    try out.flush();

    var client = http.Client{ .allocator = allocator, .io = io };
    defer client.deinit();

    var uri = try std.Uri.parse(try allocator.print("{s}/identity/accounts/prelogin", .{server}));
    var body = Io.Writer.Allocating.init(allocator);
    const payload = try allocator.print("{{ \"email\": \"{s}\" }}", .{email});
    var res = try client.fetch(.{
        .response_writer = &body.writer,
        .location = .{ .uri = uri },
        .method = .POST,
        .payload = payload,
        .headers = .{ .content_type = .{ .override = "application/json" } },
    });
    if (res.status != .ok) {
        log.debug("\n{s}", .{body.written()});
        log.err("failed to query user’s KDF settings", .{});
        return Error.Server;
    }
    const kdf = try json.parseFromSliceLeaky(
        struct { kdf: u8, kdfIterations: u32, kdfMemory: u32, kdfParallelism: u24 },
        allocator,
        body.written(),
        .{ .ignore_unknown_fields = true },
    );
    if (kdf.kdf != 1) {
        log.err("unsupported KDF algorithm: {}", .{kdf.kdf});
        return Error.UnsupportedKDF;
    }

    var email_hash: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(email, &email_hash, .{});
    var master_key: [32]u8 = undefined;
    defer crypto.secureZero(u8, &master_key);
    try crypto.pwhash.argon2.kdf(
        allocator,
        &master_key,
        password,
        &email_hash,
        .{ .t = kdf.kdfIterations, .m = kdf.kdfMemory * 1024, .p = kdf.kdfParallelism },
        .argon2id,
        io,
    );

    var password_hash: [32]u8 = undefined;
    defer crypto.secureZero(u8, &password_hash);
    try crypto.pwhash.pbkdf2(&password_hash, &master_key, password, 1, HmacSha256);
    var password_hash_base64 = try base64Encode(&password_hash, .{ .constant_time = true });
    defer crypto.secureZero(u8, &password_hash_base64);

    uri.path = .{ .raw = "/identity/connect/token" };
    body = Io.Writer.Allocating.init(allocator);
    res = try client.fetch(.{
        .response_writer = &body.writer,
        .location = .{ .uri = uri },
        .method = .POST,
        .payload = try percent_encode(allocator, &.{
            .{ "grant_type", "password" },
            .{ "client_id", "" },
            .{ "password", &password_hash_base64 },
            .{ "scope", "api offline_access" },
            .{ "username", email },
            .{ "device_identifier", "" },
            .{ "device_name", "" },
            .{ "device_type", "" },
        }),
        .headers = .{ .content_type = .{ .override = "application/x-www-form-urlencoded" } },
    });
    if (res.status != .ok) {
        log.debug("\n{s}", .{body.written()});
        log.err("failed to query `user_key`", .{});
        return Error.Server;
    }
    const user = try json.parseFromSliceLeaky(
        struct { Key: []const u8, access_token: []const u8 },
        allocator,
        body.written(),
        .{ .ignore_unknown_fields = true },
    );

    var access_key_parts = mem.splitScalar(u8, user.access_token, '.');
    _ = access_key_parts.next();
    const id = (try json.parseFromSliceLeaky(
        struct { sub: []const u8 },
        allocator,
        try base64Decode(access_key_parts.next().?, null, .{ .allocator = allocator }),
        .{ .ignore_unknown_fields = true },
    )).sub;

    const user_key_enc_str = user.Key;
    if (user_key_enc_str[0] != '2') {
        log.err(
            "The `user_key` is encrypted with unsupported encryption algorithm. ({})",
            .{user_key_enc_str[0]},
        );
        return Error.UnsupportedEncString;
    }
    var user_key_enc_str_parts = mem.splitScalar(u8, user_key_enc_str[2..], '|');
    const iv_base64 = user_key_enc_str_parts.next().?;
    const encrypted_user_key_base64 = user_key_enc_str_parts.next().?;
    const mac_base64 = user_key_enc_str_parts.next().?;

    const iv = try base64Decode(iv_base64, 16, .{ .constant_time = true });
    var user_key = try base64Decode(encrypted_user_key_base64, 64 + 16, .{ .constant_time = true });
    defer crypto.secureZero(u8, &user_key);
    const mac = try base64Decode(mac_base64, HmacSha256.mac_length, .{ .constant_time = true });

    var enc_key: [32]u8 = undefined;
    var mac_key: [32]u8 = undefined;
    HkdfSha256.expand(&enc_key, "enc", master_key);
    HkdfSha256.expand(&mac_key, "mac", master_key);
    defer crypto.secureZero(u8, &enc_key);

    var hmac = HmacSha256.init(&mac_key);
    hmac.update(&iv);
    hmac.update(&user_key);
    if (!crypto.timing_safe.eql([HmacSha256.mac_length]u8, hmac.finalResult(), mac)) {
        return Error.MACMismatch;
    }

    const len = try aes256CBCDecrypt(&user_key, enc_key, &iv);
    var user_key_base64 = try base64Encode(user_key[0..len][0..64], .{ .constant_time = true });
    defer crypto.secureZero(u8, &user_key_base64);
    try addUserKey(id, &user_key_base64);
}

const manifest_file_name = "com.8bit.bitwarden.json";
const manifest_relative_dir = "Library/Application Support/Google/Chrome/NativeMessagingHosts/";

fn manifestFilePath(allocator: mem.Allocator, home: []const u8) ![]const u8 {
    return Io.Dir.path.join(allocator, &.{ home, manifest_relative_dir ++ manifest_file_name });
}

fn manifest(allocator: mem.Allocator, io: Io, home: []const u8) !void {
    const template = @embedFile(manifest_file_name ++ ".tmpl");
    const exec_path = try process.executablePathAlloc(io, allocator);
    defer allocator.free(exec_path);

    const path = try manifestFilePath(allocator, home);
    defer allocator.free(path);
    const file = try Io.Dir.createFileAbsolute(io, path, .{});
    defer file.close(io);

    var buf: [512]u8 = undefined;
    var writer = file.writer(io, &buf);
    try writer.interface.print(template, .{exec_path});
    try writer.flush();
}

fn deleteManifest(allocator: mem.Allocator, io: Io, home: []const u8) !void {
    const path = try manifestFilePath(allocator, home);
    defer allocator.free(path);
    Io.Dir.deleteFileAbsolute(io, path) catch |e|
        if (e != Io.Dir.DeleteFileError.FileNotFound) return e;
}

const Base64Options = struct {
    constant_time: bool = false,
    allocator: ?mem.Allocator = null,

    fn encodeFn(self: *const @This()) *const fn ([]u8, []const u8) void {
        return if (self.constant_time) constantTimeEncode else encode;
    }

    fn encode(out: []u8, in: []const u8) void {
        _ = std.base64.standard.Encoder.encode(out, in);
    }

    fn constantTimeEncode(out: []u8, in: []const u8) void {
        _ = crypto.codecs.base64.encode(out, in, .{}) catch unreachable;
    }

    fn decodeFn(self: *const @This()) *const fn ([]u8, []const u8) std.base64.Error!void {
        return if (self.constant_time) constantTimeDecode else decode;
    }

    fn decode(out: []u8, in: []const u8) !void {
        _ = try std.base64.standard.Decoder.decode(out, in);
    }

    fn constantTimeDecode(out: []u8, in: []const u8) !void {
        _ = try crypto.codecs.base64.decode(out, in, .{});
    }
};

fn isArray(In: type) bool {
    return @typeInfo(In).pointer.size == .one;
}

fn Base64EncodeOutArray(In: type) type {
    const in_len = @typeInfo(@typeInfo(In).pointer.child).array.len;
    return [std.base64.standard.Encoder.calcSize(in_len)]u8;
}

fn Base64EncodeOut(In: type) type {
    return if (isArray(In)) Base64EncodeOutArray(In) else []u8;
}

fn base64Encode(in: anytype, options: Base64Options) !Base64EncodeOut(@TypeOf(in)) {
    const In = @TypeOf(in);
    if (comptime isArray(In)) {
        var out: Base64EncodeOutArray(In) = undefined;
        options.encodeFn()(&out, in);
        return out;
    }
    const out = try options.allocator.?.alloc(u8, std.base64.standard.Encoder.calcSize(in.len));
    options.encodeFn()(out, in);
    return out;
}

fn Base64DecodeOut(out_len: ?comptime_int) type {
    return if (out_len) |len| [len]u8 else []u8;
}

fn base64Decode(
    in: []const u8,
    out_len: ?comptime_int,
    options: Base64Options,
) !Base64DecodeOut(out_len) {
    if (out_len) |len| {
        var out: [len]u8 = undefined;
        try options.decodeFn()(&out, in);
        return out;
    }
    const len = try std.base64.standard.Decoder.calcSizeForSlice(in);
    const out = try options.allocator.?.alloc(u8, len);
    try options.decodeFn()(out, in);
    return out;
}

fn percent_encode(
    allocator: mem.Allocator,
    queries: []const struct { []const u8, []const u8 },
) ![]const u8 {
    var alloc_writer = Io.Writer.Allocating.init(allocator);
    defer alloc_writer.deinit();
    const writer = &alloc_writer.writer;
    for (queries, 0..) |query, i| {
        if (i > 0) {
            try writer.writeByte('&');
        }
        const k, const v = query;
        try std.Uri.Component.formatEscaped(.{ .raw = k }, writer);
        try writer.writeByte('=');
        try std.Uri.Component.formatEscaped(.{ .raw = v }, writer);
    }
    return alloc_writer.toOwnedSlice();
}

const block_size = Aes256.block.block_length;

fn aes256CBCDecrypt(data: []u8, key: [Aes256.key_bits / 8]u8, iv: *const [block_size]u8) !usize {
    if (data.len == 0 or data.len % block_size != 0) {
        return Error.InvalidAESCiphertext;
    }
    const ctx = Aes256.initDec(key);
    var i: usize = 0;
    var block = data[i .. i + block_size][0..block_size];
    var prev_cipher = block.*;
    ctx.decrypt(block, block);
    @memcpy(block, &Aes256.block.fromBytes(block).xorBytes(iv));
    i += block_size;
    while (i < data.len) {
        block = data[i .. i + block_size][0..block_size];
        const current_cipher = block.*;
        ctx.decrypt(block, block);
        @memcpy(block, &Aes256.block.fromBytes(block).xorBytes(&prev_cipher));
        prev_cipher = current_cipher;
        i += block_size;
    }
    return pkcs7Unpad(data);
}

fn pkcs7Unpad(data: []const u8) !usize {
    const len = data[data.len - 1];
    if (len == 0 or len > data.len) {
        return Error.InvalidPKCS7Padding;
    }
    const start = data.len - len;
    if (!mem.allEqual(u8, data[start..], len)) {
        return Error.InvalidPKCS7Padding;
    }
    return start;
}
