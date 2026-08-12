const std = @import("std");
const base64 = std.base64;
const crypto = std.crypto;
const debug = std.debug;
const fmt = std.fmt;
const heap = std.heap;
const Io = std.Io;
const json = std.json;
const log = std.log;
const math = std.math;
const mem = std.mem;
const process = std.process;
const Aes256Gcm = crypto.aead.aes_gcm.Aes256Gcm;
const HkdfSha256 = crypto.kdf.hkdf.HkdfSha256;
const HmacSha256 = crypto.auth.hmac.sha2.HmacSha256;
const P256 = crypto.ecc.P256;
const Sha256 = crypto.hash.sha2.Sha256;

const c = @import("c");
const zbor = @import("zbor");

var session = struct { receive: [32]u8, send: [32]u8 }{ .receive = undefined, .send = undefined };
var session_key: [64]u8 = undefined;

pub fn main(init: process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;

    try initCrypto();

    var in_buf: [1024]u8 = undefined;
    var reader = Io.File.stdin().reader(io, &in_buf);
    const in = &reader.interface;
    stdout_writer = Io.File.stdout().writer(io, &stdout_buf);

    while (true) {
        const raw = try in.take(try in.takeInt(u32, .little));
        log.info("receive: {s}", .{raw});

        const ipcMessage = try json.parseFromSlice(IPCMessage, allocator, raw, .{ .ignore_unknown_fields = true });
        defer ipcMessage.deinit();

        const payload = try zbor.parse(
            Payload,
            try zbor.DataItem.new(ipcMessage.value.message.payload),
            .{ .allocator = init.arena.allocator() },
        );
        defer _ = init.arena.reset(.free_all);
        switch (payload) {
            .HandshakeStart => |p| try establish(allocator, io, p),
            .TransportFrame => |p| {
                const ciphertext = p.payload[0 .. p.payload.len - 16];
                const tag = p.payload[p.payload.len - 16 ..][0..16].*;
                const plaintext = try allocator.alloc(u8, ciphertext.len);
                defer allocator.free(plaintext);
                var nonce: [Aes256Gcm.nonce_length]u8 = .{0} ** Aes256Gcm.nonce_length;
                mem.writeInt(u64, nonce[4..], p.nonce, .big);
                try Aes256Gcm.decrypt(plaintext, ciphertext, tag, &.{}, nonce, session.receive);
                log.debug("receive inner: {s}", .{plaintext});

                const message = try json.parseFromSlice(
                    Message,
                    allocator,
                    plaintext,
                    .{ .ignore_unknown_fields = true },
                );
                defer message.deinit();

                if (mem.eql(u8, message.value.request_type, "DiscoverRequest")) {
                    const result = try json.parseFromSlice(json.Value, allocator,
                        \\{ "Ok": { "version": "1.0.0" } }
                    , .{});
                    defer result.deinit();
                    const reply = try json.Stringify.valueAlloc(allocator, Message{
                        .request_type = message.value.request_type,
                        .request_id = message.value.request_id,
                        .result = result.value,
                    }, .{});
                    defer allocator.free(reply);

                    var reply_nonce: [Aes256Gcm.nonce_length]u8 = .{0} ** Aes256Gcm.nonce_length;
                    mem.writeInt(u64, reply_nonce[4..], p.nonce + 1, .big);

                    const cipher_reply = try allocator.alloc(u8, reply.len + Aes256Gcm.tag_length);
                    defer allocator.free(cipher_reply);
                    Aes256Gcm.encrypt(
                        cipher_reply[0..reply.len],
                        cipher_reply[reply.len..][0..16],
                        reply,
                        &.{},
                        reply_nonce,
                        session.send,
                    );

                    try sendIPC(allocator, .{ .TransportFrame = .{ .payload = cipher_reply, .nonce = p.nonce + 1 } });
                } else {
                    log.err("unsupported message type: {s}", .{message.value.request_type});
                }
            },
            else => log.err("invalid payload type: {}", .{payload}),
        }

        // const wrapper = try json.parseFromSlice(ReceiveWrapper, allocator, raw, .{});
        // defer wrapper.deinit();

        // if (wrapper.value.message.object.contains("command")) {
        //     const message = try json.parseFromValue(Receive, allocator, wrapper.value.message, .{});
        //     defer message.deinit();

        //     if (mem.eql(u8, message.value.command, "setupEncryption")) {
        //         try setupEncryption(allocator, io, &message.value, wrapper.value.appId);
        //     }
        // } else {
        //     const enc = try json.parseFromValue(
        //         EncString.Fields,
        //         allocator,
        //         wrapper.value.message,
        //         .{ .ignore_unknown_fields = true },
        //     );
        //     defer enc.deinit();

        //     const message = try decryptMessage(allocator, &enc.value, &session_key);
        //     defer message.deinit();

        //     if (mem.eql(u8, message.value.command, "getBiometricsStatus") or
        //         mem.eql(u8, message.value.command, "getBiometricsStatusForUser"))
        //     {
        //         try sendInner(allocator, io, .{
        //             .command = message.value.command,
        //             .messageId = message.value.messageId,
        //             .response = .{ .integer = 0 },
        //         }, wrapper.value.appId);
        //     } else if (mem.eql(u8, message.value.command, "unlockWithBiometricsForUser")) {
        //         var auth = BiometricAuth{ .io = io };
        //         c.perform_biometric_auth(&BiometricAuth.afterAuth, &auth);
        //         auth.wait();
        //         if (auth.err) |err| {
        //             log.err("unlock: {s}", .{err});
        //             continue;
        //         }

        //         const userKey = try readUserKey(allocator);
        //         defer allocator.free(userKey);

        //         try sendInner(allocator, io, .{
        //             .command = message.value.command,
        //             .messageId = message.value.messageId,
        //             .response = .{ .bool = true },
        //             .userKeyB64 = userKey,
        //         }, wrapper.value.appId);
        //     }
        // }
    }
}

const IPCMessage = struct {
    type: []const u8,
    message: struct { destination: json.Value, payload: []const u8, topic: ?[]const u8 = undefined },
    originalSource: ?[]const u8 = undefined,
};

const Payload = union(enum) {
    HandshakeStart: HandshakeStart,
    HandshakeFinish: [81]u8,
    TransportFrame: struct { payload: []const u8, nonce: u64 },
};

const HandshakeStart = struct { ciphersuite: []const u8, noise_frame: [65]u8 };

const Message = struct { request_type: []const u8, request_id: []const u8, result: ?json.Value = undefined };

fn establish(allocator: mem.Allocator, io: Io, payload: HandshakeStart) !void {
    const local_priv = P256.scalar.random(io, .little);
    const local = try P256.basePoint.mul(local_priv, .little);
    const remote = try P256.fromSec1(&payload.noise_frame);
    const shared = try remote.mul(local_priv, .little);

    var h0: [32]u8 = .{0} ** 32;
    @memcpy(h0[0..27], "Noise_NN_P256_AESGCM_SHA256");

    var hasher = Sha256.init(.{});
    hasher.update(&h0);
    var h = hasher.finalResult();
    hasher = Sha256.init(.{});
    hasher.update(&h);
    hasher.update(&remote.toUncompressedSec1());
    h = hasher.finalResult();
    hasher = Sha256.init(.{});
    hasher.update(&h);
    h = hasher.finalResult();
    hasher = Sha256.init(.{});
    hasher.update(&h);
    hasher.update(&local.toUncompressedSec1());
    h = hasher.finalResult();

    var sub: [64]u8 = undefined;
    HkdfSha256.expand(&sub, "", HkdfSha256.extract(&h0, &shared.affineCoordinates().x.toBytes(.big)));

    var transport: [64]u8 = undefined;
    HkdfSha256.expand(&transport, "", HkdfSha256.extract(sub[0..32], &.{}));
    session.receive = transport[0..32].*;
    session.send = transport[32..].*;

    var tag: [Aes256Gcm.tag_length]u8 = undefined;
    Aes256Gcm.encrypt(&.{}, &tag, &.{}, &h, .{0} ** Aes256Gcm.nonce_length, sub[32..].*);

    try sendIPC(allocator, Payload{ .HandshakeFinish = local.toUncompressedSec1() ++ tag });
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
    log.debug("key: {s}", .{fmt.bytesToHex(secret, .lower)});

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
    var values = [_]?*const anyopaque{ c.kSecClassGenericPassword, c.CFSTR("Bitwarden_biometric"), c.kCFBooleanTrue };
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
            log.err("readSecret: {s}", .{mem.sliceTo(&buf, 0)});
        } else {
            log.err("readSecret: {}", .{status});
        }

        return error.SecretQuery;
    }

    return allocator.dupe(u8, mem.span(c.CFDataGetBytePtr(@ptrCast(@alignCast(item)))));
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

var stdout_buf: [1024]u8 = undefined;
var stdout_writer: Io.File.Writer = undefined;

fn sendIPC(allocator: mem.Allocator, message: Payload) !void {
    var writer = Io.Writer.Allocating.init(allocator);
    defer writer.deinit();
    try zbor.stringify(message, .{}, &writer.writer);

    const destination = try json.parseFromSlice(json.Value, allocator,
        \\{ "BrowserBackground": { "id": { "Id": 1 } } }
    , .{});
    defer destination.deinit();

    const encoded = try json.Stringify.valueAlloc(allocator, IPCMessage{
        .type = "forwarded-bitwarden-ipc-message",
        .message = .{
            .destination = destination.value,
            .payload = writer.written(),
            .topic = if (message == .TransportFrame) "RpcResponseMessage" else null,
        },
        .originalSource = "DesktopRenderer",
    }, .{});
    defer allocator.free(encoded);

    if (encoded.len > math.maxInt(u32)) {
        return error.MaxPayloadSizeExceeded;
    }
    try stdout_writer.interface.writeInt(u32, @intCast(encoded.len), .little);

    log.info("send: {s}", .{encoded});
    try stdout_writer.interface.writeAll(encoded);
    try stdout_writer.interface.flush();
}

fn send(allocator: mem.Allocator, message: Send) !void {
    const encoded = try json.Stringify.valueAlloc(allocator, message, .{});
    defer allocator.free(encoded);

    if (encoded.len > math.maxInt(u32)) {
        return error.MaxPayloadSizeExceeded;
    }
    try stdout_writer.interface.writeInt(u32, @intCast(encoded.len), .little);

    log.info("send: {s}", .{encoded});
    try stdout_writer.interface.writeAll(encoded);
    try stdout_writer.interface.flush();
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

// crypto utilities

const CryptoError = error{ Encryption, Decryption, InvalidPadding, InvalidKey } || mem.Allocator.Error;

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
