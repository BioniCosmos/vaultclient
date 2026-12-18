const std = @import("std");
const base64 = std.base64;
const crypto = std.crypto;
const debug = std.debug;
const fmt = std.fmt;
const heap = std.heap;
const http = std.http;
const Io = std.Io;
const json = std.json;
const log = std.log;
const math = std.math;
const mem = std.mem;
const posix = std.posix;
const process = std.process;
const Aes256Gcm = crypto.aead.aes_gcm.Aes256Gcm;
const argon2 = crypto.pwhash.argon2;
const HkdfSha256 = crypto.kdf.hkdf.HkdfSha256;
const HmacSha256 = crypto.auth.hmac.sha2.HmacSha256;
const P256 = crypto.ecc.P256;
const Sha256 = crypto.hash.sha2.Sha256;

const c = @import("c");
const zbor = @import("zbor");

var session_key: [64]u8 = undefined;

pub fn main(init: process.Init) !void {
    const arena = init.arena;
    const io = init.io;

    const max_input_size = 2048;
    var in_buf: [max_input_size]u8 = undefined;
    var stdin = Io.File.stdin().reader(io, &in_buf);
    const in = &stdin.interface;
    var out_buf: [1024]u8 = undefined;
    var stdout = Io.File.stdout().writer(io, &out_buf);
    const out = &stdout.interface;

    try initCrypto();

    const args = try init.minimal.args.toSlice(arena.allocator());
    if (args.len > 1 and mem.eql(u8, args[1], "login")) {
        return login(arena.allocator(), io, out, in);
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

        const ipc_message = try json.parseFromSlice(IPCMessage, arena.allocator(), input, .{});
        defer _ = arena.reset(.free_all);
        const item = try zbor.DataItem.new(ipc_message.value.message.payload);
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
                                .result = .{ .Ok = .{ .version = "VaultClient 0.1.0" } },
                                .request_id = req.request_id,
                                .request_type = req.request_type,
                            },
                            &state,
                        ),
                        req.response_topic,
                    );
                }
                if (mem.eql(u8, req.request_type, "GetBiometricsStatus")) {
                    try send(
                        arena.allocator(),
                        out,
                        try encrypt(
                            arena.allocator(),
                            RPCResponseMessage([]const u8){
                                .result = .{ .Ok = "Available" },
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
                    const user_key = try readUserKey(arena.allocator());
                    try send(
                        arena.allocator(),
                        out,
                        try encrypt(
                            arena.allocator(),
                            RPCResponseMessage(struct { user_key: []const u8 }){
                                .result = .{ .Ok = .{ .user_key = user_key } },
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
    log.info("> req = {s}", .{req_json});

    const req = try json.parseFromSlice(
        RPCRequestMessage,
        arena,
        req_json,
        .{ .ignore_unknown_fields = true },
    );
    return req.value;
}

fn encrypt(allocator: mem.Allocator, res: anytype, state: *State) !Frame {
    const res_json = try json.Stringify.valueAlloc(allocator, res, .{});
    defer allocator.free(res_json);
    log.info("< res = {s}", .{res_json});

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

const EncString = struct {
    const Self = @This();
    const Fields = struct {
        encryptedString: []const u8,
        encryptionType: u8 = 2,
        data: []const u8,
        iv: [24]u8,
        mac: [44]u8,
    };

    fields: Fields,
    arena: ?heap.ArenaAllocator = null,

    fn deinit(self: *const Self) void {
        self.arena.?.deinit();
    }
};

const ReceiveWrapper = struct { message: json.Value, appId: []const u8 };

const Receive = struct {
    command: []const u8,
    messageId: i32,
    userId: []const u8,
    timestamp: i64,
    publicKey: ?[]const u8 = null,
};

const Send = struct {
    appId: []const u8,
    messageId: i32,
    command: ?[]const u8 = null,
    sharedSecret: ?[]const u8 = null,
    message: ?EncString.Fields = null,
};

const SendInner = struct {
    command: []const u8,
    messageId: i32,
    response: json.Value,
    timestamp: i64 = 0,
    userKeyB64: ?[]const u8 = null,
};

fn setupEncryption(allocator: mem.Allocator, io: Io, message: *const Receive, appId: []const u8) !void {
    var public_key: [294]u8 = undefined;
    try base64.standard.Decoder.decode(&public_key, message.publicKey.?);

    var secret: [64]u8 = undefined;
    io.random(&secret);
    session_key = secret;

    var ciphertext_store: [512]u8 = undefined;
    const ciphertext = try rsaEncrypt(&secret, &public_key, &ciphertext_store);

    const encoded = try base64Encode(allocator, ciphertext);
    defer allocator.free(encoded);

    try send(allocator, .{
        .appId = appId,
        .messageId = -1,
        .command = message.command,
        .sharedSecret = encoded,
    });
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

fn readUserKey(allocator: mem.Allocator) ![]const u8 {
    var keys = [_]?*const anyopaque{ c.kSecClass, c.kSecAttrLabel, c.kSecReturnData };
    var values = [_]?*const anyopaque{
        c.kSecClassGenericPassword,
        c.CFSTR("Bitwarden_biometric"),
        c.kCFBooleanTrue,
    };
    const query = c.CFDictionaryCreate(null, &keys, &values, 3, null, null);
    defer c.CFRelease(query);

    var item: c.CFTypeRef = null;
    defer if (item) |_| {
        c.CFRelease(item);
    };

    const status = c.SecItemCopyMatching(query, &item);
    if (status == c.errSecItemNotFound) {
        return error.SecretNotFound;
    }
    if (status != c.errSecSuccess) {
        const err = c.SecCopyErrorMessageString(status, c.nil);
        defer c.CFRelease(err);

        var buf: [256]u8 = undefined;
        if (c.CFStringGetCString(err, &buf, buf.len, c.kCFStringEncodingUTF8) == c.true) {
            log.err("readUserKey: {s}", .{mem.sliceTo(&buf, 0)});
        } else {
            log.err("readUserKey: {}", .{status});
        }

        return Error.Keychain;
    }

    return allocator.dupe(u8, mem.span(c.CFDataGetBytePtr(@ptrCast(@alignCast(item)))));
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

fn decryptMessage(allocator: mem.Allocator, enc: *const EncString.Fields, key: *const [64]u8) !json.Parsed(Receive) {
    const enc_key = key[0..32];

    var iv: [16]u8 = undefined;
    try base64.standard.Decoder.decode(&iv, &enc.iv);

    const encrypted_bytes = try base64Decode(allocator, enc.data);
    defer allocator.free(encrypted_bytes);

    const json_encoded = try aesDecrypt(@constCast(encrypted_bytes), enc_key, &iv);
    log.info("decrypted: {s}", .{json_encoded});

    return try json.parseFromSlice(Receive, allocator, json_encoded, .{ .allocate = .alloc_always });
}

fn encryptMessage(allocator: mem.Allocator, io: Io, message: SendInner, key: *const [64]u8) !EncString {
    const json_encoded = try json.Stringify.valueAlloc(allocator, message, .{});
    defer allocator.free(json_encoded);

    const enc_key = key[0..32];
    const auth_key = key[32..];

    var iv: [16]u8 = undefined;
    io.random(&iv);

    const encrypted = try aesEncrypt(allocator, json_encoded, enc_key, &iv);
    defer allocator.free(encrypted);

    const mac = hmacGenerate(&.{ &iv, encrypted }, auth_key);

    var arena = heap.ArenaAllocator.init(allocator);
    const alloc = arena.allocator();

    const base64_encoded_encrypted = try base64Encode(alloc, encrypted);

    var encoded_iv: [24]u8 = undefined;
    _ = base64.standard.Encoder.encode(&encoded_iv, &iv);

    var encoded_mac: [44]u8 = undefined;
    _ = base64.standard.Encoder.encode(&encoded_mac, &mac);

    return .{
        .fields = .{
            .encryptedString = try fmt.allocPrint(
                alloc,
                "2.{s}|{s}|{s}",
                .{ encoded_iv, base64_encoded_encrypted, encoded_mac },
            ),
            .data = base64_encoded_encrypted,
            .iv = encoded_iv,
            .mac = encoded_mac,
        },
        .arena = arena,
    };
}

fn sendInner(allocator: mem.Allocator, io: Io, message: SendInner, appId: []const u8) !void {
    var mut = message;
    mut.timestamp = Io.Clock.real.now(io).toMilliseconds();

    const enc = try encryptMessage(allocator, io, mut, &session_key);
    defer enc.deinit();

    try send(allocator, .{ .appId = appId, .messageId = mut.messageId, .message = enc.fields });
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
    const kdf = (try json.parseFromSlice(
        struct { kdf: u8, kdfIterations: u32, kdfMemory: u32, kdfParallelism: u24 },
        allocator,
        body.written(),
        .{ .ignore_unknown_fields = true },
    )).value;
    if (kdf.kdf != 1) {
        log.err("unsupported KDF algorithm: {}", .{kdf.kdf});
        return Error.UnsupportedKDF;
    }

    var email_hash: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(email, &email_hash, .{});
    var master_key: [32]u8 = undefined;
    defer crypto.secureZero(u8, &master_key);
    try argon2.kdf(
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
    const password_hash_base64 = try crypto.codecs.base64.encode(
        try allocator.alloc(u8, crypto.codecs.base64.encodedLen(password_hash.len, .{})),
        &password_hash,
        .{},
    );
    defer crypto.secureZero(u8, @constCast(password_hash_base64));

    uri.path = .{ .raw = "/identity/connect/token" };
    body = Io.Writer.Allocating.init(allocator);
    res = try client.fetch(.{
        .response_writer = &body.writer,
        .location = .{ .uri = uri },
        .method = .POST,
        .payload = try percent_encode(allocator, &.{
            .{ "grant_type", "password" },
            .{ "client_id", "" },
            .{ "password", password_hash_base64 },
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
    const user = (try json.parseFromSlice(
        struct { Key: []const u8, access_token: []const u8 },
        allocator,
        body.written(),
        .{ .ignore_unknown_fields = true },
    )).value;

    var access_key_parts = mem.splitScalar(u8, user.access_token, '.');
    _ = access_key_parts.next();
    const id = (try json.parseFromSlice(
        struct { sub: []const u8 },
        allocator,
        try base64Decode(allocator, access_key_parts.next().?),
        .{ .ignore_unknown_fields = true },
    )).value.sub;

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

    const iv = try crypto.codecs.base64.decode(
        try allocator.alloc(u8, try crypto.codecs.base64.decodedLen(iv_base64.len, .{})),
        iv_base64,
        .{},
    );
    const user_key = @constCast(try crypto.codecs.base64.decode(
        try allocator.alloc(
            u8,
            try crypto.codecs.base64.decodedLen(encrypted_user_key_base64.len, .{}),
        ),
        encrypted_user_key_base64,
        .{},
    ));
    defer crypto.secureZero(u8, user_key);
    const mac = try crypto.codecs.base64.decode(
        try allocator.alloc(u8, try crypto.codecs.base64.decodedLen(mac_base64.len, .{})),
        mac_base64,
        .{},
    );

    var enc_key: [32]u8 = undefined;
    var mac_key: [32]u8 = undefined;
    HkdfSha256.expand(&enc_key, "enc", master_key);
    HkdfSha256.expand(&mac_key, "mac", master_key);
    defer crypto.secureZero(u8, &enc_key);

    var hmac = HmacSha256.init(&mac_key);
    hmac.update(iv);
    hmac.update(user_key);
    if (!crypto.timing_safe.eql(
        [HmacSha256.mac_length]u8,
        hmac.finalResult(),
        mac[0..HmacSha256.mac_length].*,
    )) {
        return Error.MACMismatch;
    }

    const user_key_base64 = try crypto.codecs.base64.encode(
        try allocator.alloc(u8, crypto.codecs.base64.encodedLen(user_key.len, .{})),
        try aesDecrypt(user_key, &enc_key, iv[0..16]),
        .{},
    );
    defer crypto.secureZero(u8, @constCast(user_key_base64));
    try addUserKey(id, user_key_base64);
}

fn base64Encode(allocator: mem.Allocator, raw: []const u8) ![]const u8 {
    const encoded = try allocator.alloc(u8, base64.standard.Encoder.calcSize(raw.len));
    return base64.standard.Encoder.encode(encoded, raw);
}

fn base64Decode(allocator: mem.Allocator, encoded: []const u8) ![]const u8 {
    const raw = try allocator.alloc(u8, try base64.standard.Decoder.calcSizeForSlice(encoded));
    try base64.standard.Decoder.decode(raw, encoded);
    return raw;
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

// crypto utilities

const CryptoError = error{
    Encryption,
    Decryption,
    InvalidPadding,
    InvalidKey,
} || mem.Allocator.Error;

fn rsaEncrypt(plaintext: []const u8, public_key: []const u8, ciphertext_buf: []u8) CryptoError![]const u8 {
    var err = c.CRYPT_OK;
    var key: c.rsa_key = undefined;
    err = c.rsa_import(public_key.ptr, public_key.len, &key);
    if (err != c.CRYPT_OK) {
        log.err("rsaEncrypt: {s}", .{c.error_to_string(err)});
        return CryptoError.InvalidKey;
    }

    var ciphertext_len = ciphertext_buf.len;
    err = c.rsa_encrypt_key(
        plaintext.ptr,
        plaintext.len,
        ciphertext_buf.ptr,
        &ciphertext_len,
        null,
        0,
        null,
        c.find_prng("sprng"),
        c.find_hash("sha1"),
        &key,
    );
    if (err != c.CRYPT_OK) {
        log.err("rsaEncrypt: {s}", .{c.error_to_string(err)});
        return CryptoError.Encryption;
    }

    return ciphertext_buf[0..ciphertext_len];
}

fn aesEncrypt(
    allocator: mem.Allocator,
    plaintext: []const u8,
    key: *const [32]u8,
    iv: *const [16]u8,
) CryptoError![]const u8 {
    const ciphertext = try pkcs7Pad(allocator, plaintext);
    var err = c.CRYPT_OK;

    var cbc: c.symmetric_CBC = undefined;
    err = c.cbc_start(c.find_cipher("aes"), iv, key, key.len, 14, &cbc);
    if (err != c.CRYPT_OK) {
        log.err("aesEncrypt: {s}", .{c.error_to_string(err)});
        return CryptoError.Encryption;
    }

    err = c.cbc_encrypt(ciphertext.ptr, @constCast(ciphertext.ptr), ciphertext.len, &cbc);
    if (err != c.CRYPT_OK) {
        log.err("aesEncrypt: {s}", .{c.error_to_string(err)});
        return CryptoError.Encryption;
    }

    err = c.cbc_done(&cbc);
    if (err != c.CRYPT_OK) {
        log.err("aesEncrypt: {s}", .{c.error_to_string(err)});
        return CryptoError.Encryption;
    }

    return ciphertext;
}

fn aesDecrypt(ciphertext: []u8, key: *const [32]u8, iv: *const [16]u8) CryptoError![]const u8 {
    var err = c.CRYPT_OK;
    var cbc: c.symmetric_CBC = undefined;
    err = c.cbc_start(c.find_cipher("aes"), iv, key, key.len, 14, &cbc);
    if (err != c.CRYPT_OK) {
        log.err("aesDecrypt: {s}", .{c.error_to_string(err)});
        return CryptoError.Decryption;
    }

    err = c.cbc_decrypt(ciphertext.ptr, ciphertext.ptr, ciphertext.len, &cbc);
    if (err != c.CRYPT_OK) {
        log.err("aesDecrypt: {s}", .{c.error_to_string(err)});
        return CryptoError.Decryption;
    }

    err = c.cbc_done(&cbc);
    if (err != c.CRYPT_OK) {
        log.err("aesDecrypt: {s}", .{c.error_to_string(err)});
        return CryptoError.Decryption;
    }

    return pkcs7Unpad(ciphertext);
}

fn hmacGenerate(payload: []const []const u8, key: []const u8) [HmacSha256.mac_length]u8 {
    var mac: [HmacSha256.mac_length]u8 = undefined;
    var hmac = HmacSha256.init(key);
    for (payload) |x| {
        hmac.update(x);
    }
    hmac.final(&mac);
    return mac;
}

fn pkcs7Pad(allocator: mem.Allocator, data: []const u8) CryptoError![]const u8 {
    const len = 16 - data.len % 16;
    const padded = try allocator.alloc(u8, data.len + len);
    @memcpy(padded[0..data.len], data);
    @memset(padded[data.len..], @intCast(len));
    return padded;
}

fn pkcs7Unpad(data: []const u8) CryptoError![]const u8 {
    if (data.len == 0) {
        return data;
    }

    const len = data[data.len - 1];
    if (len == 0 or len > data.len) {
        return CryptoError.InvalidPadding;
    }

    const start = data.len - len;
    if (!mem.allEqual(u8, data[start..], len)) {
        return CryptoError.InvalidPadding;
    }
    return data[0..start];
}

fn initCrypto() !void {
    c.ltc_mp = c.tfm_desc;

    if (c.register_prng(&c.sprng_desc) == -1) {
        return error.RegisterPRNG;
    }

    if (c.register_hash(&c.sha1_desc) == -1) {
        return error.RegisterHash;
    }

    if (c.register_cipher(&c.aes_desc) == -1) {
        return error.RegisterCipher;
    }
}
