"""Tests for the Fake TLS handshake and its DPI-evasion tweaks.

Run with::

    python3 -m unittest discover -s tests -t .
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
import ssl
import struct
import time
import unittest
from unittest.mock import AsyncMock, Mock, patch

from tgwsproxy import fake_tls
from tgwsproxy import handler as handler_module
from tgwsproxy.constants import HANDSHAKE_LEN
from tgwsproxy.fallback import FallbackConfig
from tgwsproxy.handler import ClientHandler, HandlerSettings
from tgwsproxy.stats import Stats
from tgwsproxy.fake_tls import (
    APPDATA_MIN,
    CLIENT_RANDOM_LEN,
    CLIENT_RANDOM_OFFSET,
    EXT_KEY_SHARE,
    EXT_SUPPORTED_VERSIONS,
    FALLBACK_APPDATA_RANGE,
    GROUP_X25519,
    GROUP_X25519MLKEM768,
    MLKEM768_CIPHERTEXT_LEN,
    SESSION_ID_LEN,
    SESSION_ID_OFFSET,
    TLS_APPDATA_MAX,
    TLS_RECORD_APPDATA,
    TLS_RECORD_CCS,
    TLS_RECORD_HANDSHAKE,
    X25519MLKEM768_CLIENT_SHARE_LEN,
    X25519_KEY_LEN,
    build_server_hello,
    first_appdata_record_len,
    parse_client_hello,
    probe_appdata_len,
    set_profiled_appdata_len,
    verify_client_hello,
    wrap_tls_records,
)

SECRET = bytes.fromhex("00112233445566778899aabbccddeeff")

# Telegram's current ClientHello offers these, like Chrome.
TELEGRAM_SUITES = (0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F)
TELEGRAM_SHARES = (
    (GROUP_X25519MLKEM768, X25519MLKEM768_CLIENT_SHARE_LEN),
    (GROUP_X25519, X25519_KEY_LEN),
)


def _sign_client_hello(body: bytearray, secret: bytes, timestamp: int) -> bytes:
    digest = hmac.new(secret, bytes(body), hashlib.sha256).digest()
    client_random = bytearray(digest[:CLIENT_RANDOM_LEN])
    ts_bytes = struct.pack("<I", timestamp)
    for i in range(4):
        client_random[28 + i] = digest[28 + i] ^ ts_bytes[i]
    body[CLIENT_RANDOM_OFFSET : CLIENT_RANDOM_OFFSET + CLIENT_RANDOM_LEN] = (
        client_random
    )
    return bytes(body)


def _client_hello(
    secret: bytes = SECRET,
    timestamp: int = None,
    session_id: bytes = None,
) -> bytes:
    if timestamp is None:
        timestamp = int(time.time())
    if session_id is None:
        session_id = os.urandom(SESSION_ID_LEN)

    body = bytearray(517)
    body[0] = TLS_RECORD_HANDSHAKE
    body[1:3] = b"\x03\x01"
    struct.pack_into(">H", body, 3, len(body) - 5)
    body[5] = 0x01
    body[43] = SESSION_ID_LEN
    body[SESSION_ID_OFFSET : SESSION_ID_OFFSET + SESSION_ID_LEN] = session_id
    return _sign_client_hello(body, secret, timestamp)


def _structured_client_hello(
    suites=TELEGRAM_SUITES, shares=TELEGRAM_SHARES, secret: bytes = SECRET
) -> bytes:
    key_share_list = b"".join(
        struct.pack(">HH", group, length) + os.urandom(length)
        for group, length in shares
    )
    extensions = (
        struct.pack(">HH", 0x0000, 0)
        + struct.pack(
            ">HHH", EXT_KEY_SHARE, 2 + len(key_share_list), len(key_share_list)
        )
        + key_share_list
        + struct.pack(">HHB", EXT_SUPPORTED_VERSIONS, 3, 2)
        + b"\x03\x04"
    )
    hello = (
        b"\x03\x03"
        + b"\x00" * CLIENT_RANDOM_LEN
        + bytes([SESSION_ID_LEN])
        + os.urandom(SESSION_ID_LEN)
        + struct.pack(">H", 2 * len(suites))
        + b"".join(struct.pack(">H", s) for s in suites)
        + b"\x01\x00"
        + struct.pack(">H", len(extensions))
        + extensions
    )
    message = b"\x01" + struct.pack(">I", len(hello))[1:] + hello
    body = bytearray(
        b"\x16\x03\x01" + struct.pack(">H", len(message)) + message
    )
    return _sign_client_hello(body, secret, int(time.time()))


def _split_records(flight: bytes):
    records = []
    offset = 0
    while offset < len(flight):
        rec_type = flight[offset]
        length = struct.unpack_from(">H", flight, offset + 3)[0]
        records.append((rec_type, flight[offset + 5 : offset + 5 + length]))
        offset += 5 + length
    return records


def _server_hello_fields(message: bytes):
    """Return (cipher_suite, [(ext_type, ext_body), ...]) of a ServerHello."""
    pos = 4 + 2 + CLIENT_RANDOM_LEN
    pos += 1 + message[pos]
    cipher = struct.unpack_from(">H", message, pos)[0]
    pos += 2 + 1
    ext_total = struct.unpack_from(">H", message, pos)[0]
    pos += 2
    extensions = []
    end = pos + ext_total
    while pos + 4 <= end:
        ext_type, ext_len = struct.unpack_from(">HH", message, pos)
        extensions.append((ext_type, message[pos + 4 : pos + 4 + ext_len]))
        pos += 4 + ext_len
    return cipher, extensions


def _record(rtype: int, length: int) -> bytes:
    return (
        bytes([rtype])
        + b"\x03\x03"
        + struct.pack(">H", length)
        + b"\x00" * length
    )


class VerifyClientHelloTest(unittest.TestCase):
    def test_accepts_well_formed_hello(self):
        session_id = os.urandom(SESSION_ID_LEN)
        now = int(time.time())
        result = verify_client_hello(
            _client_hello(timestamp=now, session_id=session_id), SECRET
        )
        self.assertIsNotNone(result)
        client_random, got_session_id, ts = result
        self.assertEqual(len(client_random), CLIENT_RANDOM_LEN)
        self.assertEqual(got_session_id, session_id)
        self.assertEqual(ts, now)

    def test_rejects_wrong_secret(self):
        other = bytes.fromhex("ffeeddccbbaa99887766554433221100")
        self.assertIsNone(verify_client_hello(_client_hello(), other))

    def test_rejects_stale_timestamp(self):
        stale = int(time.time()) - 3600
        self.assertIsNone(
            verify_client_hello(_client_hello(timestamp=stale), SECRET)
        )

    def test_rejects_tampered_body(self):
        hello = bytearray(_client_hello())
        hello[300] ^= 0xFF
        self.assertIsNone(verify_client_hello(bytes(hello), SECRET))

    def test_rejects_short_and_non_handshake_records(self):
        self.assertIsNone(verify_client_hello(b"\x16\x03\x01\x00\x10", SECRET))
        hello = bytearray(_client_hello())
        hello[0] = 0x17
        self.assertIsNone(verify_client_hello(bytes(hello), SECRET))
        hello = bytearray(_client_hello())
        hello[5] = 0x02
        self.assertIsNone(verify_client_hello(bytes(hello), SECRET))


class ParseClientHelloTest(unittest.TestCase):
    def test_extracts_suites_and_key_shares(self):
        info = parse_client_hello(_structured_client_hello())
        self.assertEqual(info.cipher_suites, frozenset(TELEGRAM_SUITES))
        self.assertEqual(info.key_shares, dict(TELEGRAM_SHARES))

    def test_structured_hello_still_verifies(self):
        self.assertIsNotNone(
            verify_client_hello(_structured_client_hello(), SECRET)
        )

    def test_malformed_hello_yields_empty_info(self):
        self.assertEqual(
            parse_client_hello(b"\x16\x03\x01\x00"),
            fake_tls._EMPTY_HELLO_INFO,
        )
        truncated = _structured_client_hello()[:60]
        self.assertEqual(
            parse_client_hello(truncated), fake_tls._EMPTY_HELLO_INFO
        )

    def test_unstructured_hello_does_not_raise(self):
        parse_client_hello(_client_hello())


class BuildServerHelloTest(unittest.TestCase):
    def setUp(self):
        set_profiled_appdata_len(None)

    def tearDown(self):
        set_profiled_appdata_len(None)

    def _build(self, hello: bytes, client_random: bytes = None) -> bytes:
        client_random = client_random or os.urandom(CLIENT_RANDOM_LEN)
        return build_server_hello(
            SECRET,
            client_random,
            os.urandom(SESSION_ID_LEN),
            parse_client_hello(hello),
        )

    def test_flight_is_server_hello_ccs_and_one_appdata_record(self):
        records = _split_records(self._build(_structured_client_hello()))
        self.assertEqual(
            [r[0] for r in records],
            [TLS_RECORD_HANDSHAKE, TLS_RECORD_CCS, TLS_RECORD_APPDATA],
        )
        self.assertEqual(records[1][1], b"\x01")

    def test_hmac_covers_whole_flight(self):
        client_random = os.urandom(CLIENT_RANDOM_LEN)
        response = self._build(_structured_client_hello(), client_random)
        zeroed = bytearray(response)
        zeroed[11 : 11 + 32] = b"\x00" * 32
        expected = hmac.new(
            SECRET, client_random + bytes(zeroed), hashlib.sha256
        ).digest()
        self.assertEqual(response[11 : 11 + 32], expected)

    def test_mirrors_post_quantum_group_when_offered(self):
        records = _split_records(self._build(_structured_client_hello()))
        cipher, extensions = _server_hello_fields(records[0][1])
        self.assertEqual(
            [e[0] for e in extensions],
            [EXT_SUPPORTED_VERSIONS, EXT_KEY_SHARE],
        )
        key_share = extensions[1][1]
        group, length = struct.unpack_from(">HH", key_share)
        self.assertEqual(group, GROUP_X25519MLKEM768)
        self.assertEqual(length, MLKEM768_CIPHERTEXT_LEN + X25519_KEY_LEN)
        self.assertEqual(len(key_share), 4 + length)
        self.assertEqual(cipher, 0x1301)

    def test_falls_back_to_x25519(self):
        hello = _structured_client_hello(
            shares=((GROUP_X25519, X25519_KEY_LEN),)
        )
        records = _split_records(self._build(hello))
        _, extensions = _server_hello_fields(records[0][1])
        group, length = struct.unpack_from(">HH", extensions[1][1])
        self.assertEqual((group, length), (GROUP_X25519, X25519_KEY_LEN))
        # real X25519 public keys are below 2^255
        self.assertEqual(extensions[1][1][-1] & 0x80, 0)

    def test_ignores_post_quantum_share_of_wrong_size(self):
        hello = _structured_client_hello(
            shares=(
                (GROUP_X25519MLKEM768, 100),
                (GROUP_X25519, X25519_KEY_LEN),
            )
        )
        records = _split_records(self._build(hello))
        _, extensions = _server_hello_fields(records[0][1])
        self.assertEqual(
            struct.unpack_from(">H", extensions[1][1])[0], GROUP_X25519
        )

    def test_picks_cipher_offered_by_client(self):
        hello = _structured_client_hello(suites=(0x1302, 0x1303))
        cipher, _ = _server_hello_fields(
            _split_records(self._build(hello))[0][1]
        )
        self.assertEqual(cipher, 0x1303)

    def test_telegram_flight_matches_telemt_size(self):
        # telemt answered every Telegram client with exactly 1290 bytes when
        # the masking site's first encrypted record was below the 64-byte floor
        set_profiled_appdata_len(30)
        self.assertEqual(len(self._build(_structured_client_hello())), 1290)

    def test_uses_profiled_appdata_len(self):
        set_profiled_appdata_len(3000)
        records = _split_records(self._build(_structured_client_hello()))
        self.assertEqual(len(records[2][1]), 3000)

    def test_profiled_len_is_clamped(self):
        set_profiled_appdata_len(10)
        self.assertEqual(fake_tls._profiled_appdata_len, APPDATA_MIN)
        set_profiled_appdata_len(10**6)
        self.assertEqual(fake_tls._profiled_appdata_len, TLS_APPDATA_MAX)

    def test_fallback_len_stays_in_range(self):
        for _ in range(20):
            records = _split_records(self._build(_structured_client_hello()))
            self.assertGreaterEqual(
                len(records[2][1]), FALLBACK_APPDATA_RANGE[0]
            )
            self.assertLessEqual(
                len(records[2][1]), FALLBACK_APPDATA_RANGE[1]
            )

    def test_echoes_session_id_and_binds_client_random(self):
        session_id = os.urandom(SESSION_ID_LEN)
        client_random = os.urandom(CLIENT_RANDOM_LEN)
        response = build_server_hello(SECRET, client_random, session_id)

        self.assertEqual(response[0], TLS_RECORD_HANDSHAKE)
        self.assertEqual(
            response[SESSION_ID_OFFSET : SESSION_ID_OFFSET + SESSION_ID_LEN],
            session_id,
        )

        zeroed = bytearray(response)
        zeroed[11 : 11 + 32] = b"\x00" * 32
        expected = hmac.new(
            SECRET, client_random + bytes(zeroed), hashlib.sha256
        ).digest()
        self.assertEqual(response[11 : 11 + 32], expected)

    def test_padding_length_varies_between_calls(self):
        sizes = {
            len(build_server_hello(SECRET, os.urandom(32), os.urandom(32)))
            for _ in range(20)
        }
        self.assertGreater(len(sizes), 1)


class FirstAppdataRecordLenTest(unittest.TestCase):
    def test_finds_record_after_server_hello_and_ccs(self):
        flight = (
            _record(TLS_RECORD_HANDSHAKE, 122)
            + _record(TLS_RECORD_CCS, 1)
            + _record(TLS_RECORD_APPDATA, 27)
            + _record(TLS_RECORD_APPDATA, 3000)
        )
        self.assertEqual(first_appdata_record_len(flight), 27)

    def test_needs_more_data_until_header_arrives(self):
        partial = _record(TLS_RECORD_HANDSHAKE, 122) + _record(TLS_RECORD_CCS, 1)
        self.assertIsNone(first_appdata_record_len(partial))
        self.assertIsNone(first_appdata_record_len(partial + b"\x17\x03"))

    def test_alert_means_no_profile(self):
        self.assertEqual(first_appdata_record_len(_record(0x15, 2)), 0)


@unittest.skipUnless(getattr(ssl, "HAS_TLSv1_3", False), "needs TLS 1.3 in ssl")
class ProbeAppdataLenTest(unittest.TestCase):
    def test_continuous_records_do_not_extend_probe_timeout(self):
        async def scenario():
            async def read(_size):
                await asyncio.sleep(0.01)
                return _record(TLS_RECORD_CCS, 1)

            reader = Mock(read=AsyncMock(side_effect=read))
            writer = Mock(drain=AsyncMock())
            with patch.object(
                fake_tls.asyncio,
                "open_connection",
                AsyncMock(return_value=(reader, writer)),
            ):
                result = await asyncio.wait_for(
                    probe_appdata_len("localhost", timeout=0.1), timeout=2
                )
            self.assertIsNone(result)
            self.assertGreater(reader.read.await_count, 1)
            writer.close.assert_called_once()

        asyncio.run(scenario())

    def test_blocked_drain_obeys_probe_timeout(self):
        async def scenario():
            reader = Mock(read=AsyncMock())
            writer = Mock(drain=AsyncMock(side_effect=asyncio.Event().wait))
            with patch.object(
                fake_tls.asyncio,
                "open_connection",
                AsyncMock(return_value=(reader, writer)),
            ):
                result = await asyncio.wait_for(
                    probe_appdata_len("localhost", timeout=0.1), timeout=2
                )
            self.assertIsNone(result)
            reader.read.assert_not_called()
            hello = writer.write.call_args[0][0]
            self.assertEqual(
                parse_client_hello(hello).key_shares,
                {GROUP_X25519: X25519_KEY_LEN},
            )
            writer.close.assert_called_once()

        asyncio.run(scenario())

    def test_unreachable_site_gives_no_profile(self):
        async def scenario():
            server = await asyncio.start_server(
                lambda r, w: None, "127.0.0.1", 0
            )
            port = server.sockets[0].getsockname()[1]
            server.close()
            await server.wait_closed()
            return await probe_appdata_len("127.0.0.1", port, timeout=1)

        self.assertIsNone(asyncio.run(scenario()))


class BackendReportTest(unittest.TestCase):
    def test_reports_the_generation_backend(self):
        expected = "cryptography" if fake_tls.has_real_x25519() else "random"
        self.assertIn(expected, fake_tls.x25519_backend())

    def test_flags_random_fallback(self):
        saved = fake_tls.X25519PrivateKey
        fake_tls.X25519PrivateKey = None
        try:
            self.assertFalse(fake_tls.has_real_x25519())
            self.assertIn("random", fake_tls.x25519_backend())
        finally:
            fake_tls.X25519PrivateKey = saved


class WrapTlsRecordsTest(unittest.TestCase):
    def test_short_payload_becomes_one_record(self):
        wrapped = wrap_tls_records(b"hello")
        self.assertEqual(wrapped, b"\x17\x03\x03\x00\x05hello")

    def test_long_payload_is_chunked_to_the_record_limit(self):
        payload = os.urandom(TLS_APPDATA_MAX + 100)
        wrapped = wrap_tls_records(payload)

        offset = 0
        chunks = []
        while offset < len(wrapped):
            length = struct.unpack(">H", wrapped[offset + 3 : offset + 5])[0]
            self.assertLessEqual(length, TLS_APPDATA_MAX)
            chunks.append(wrapped[offset + 5 : offset + 5 + length])
            offset += 5 + length
        self.assertEqual(len(chunks), 2)
        self.assertEqual(b"".join(chunks), payload)

    def test_empty_payload_produces_no_records(self):
        self.assertEqual(wrap_tls_records(b""), b"")


class FakeTlsStreamTest(unittest.IsolatedAsyncioTestCase):
    def stream(self, data):
        reader = asyncio.StreamReader()
        reader.feed_data(data)
        reader.feed_eof()
        return fake_tls.FakeTlsStream(reader, Mock())

    async def test_read_at_record_boundary(self):
        stream = self.stream(wrap_tls_records(b"hello"))
        self.assertEqual(await stream.read(2), b"he")
        self.assertEqual(await stream.read(8), b"llo")
        self.assertEqual(await stream.read(8), b"")

    async def test_readexactly_at_record_boundary(self):
        stream = self.stream(wrap_tls_records(b"hello"))
        with self.assertRaises(asyncio.IncompleteReadError) as ctx:
            await stream.readexactly(6)
        self.assertEqual(ctx.exception.partial, b"hello")
        self.assertEqual(ctx.exception.expected, 6)

    async def test_truncated_record(self):
        record = wrap_tls_records(b"hello")
        for data, partial, expected in (
            (record[:2], record[:2], 5),
            (struct.pack(">BHH", TLS_RECORD_CCS, 0x0303, 1), b"", 1),
            (record[:5], b"", 5),
        ):
            with self.subTest(data=data):
                with self.assertRaises(asyncio.IncompleteReadError) as ctx:
                    await self.stream(data).read(8)
                self.assertEqual(ctx.exception.partial, partial)
                self.assertEqual(ctx.exception.expected, expected)

    async def test_partially_delivered_body(self):
        stream = self.stream(wrap_tls_records(b"hello")[:-3])
        self.assertEqual(await stream.read(8), b"he")
        with self.assertRaises(asyncio.IncompleteReadError) as ctx:
            await stream.read(8)
        self.assertEqual(ctx.exception.partial, b"")
        self.assertEqual(ctx.exception.expected, 3)


class ReplayCacheTest(unittest.TestCase):
    def test_second_sighting_within_window_is_a_replay(self):
        cache = fake_tls._ReplayCache(window=10, size=8)
        self.assertTrue(cache.first_seen(b"a"))
        self.assertFalse(cache.first_seen(b"a"))
        self.assertTrue(cache.first_seen(b"b"))

    def test_entries_expire_after_the_window(self):
        cache = fake_tls._ReplayCache(window=10, size=8)
        with patch.object(fake_tls.time, "monotonic", return_value=100.0):
            cache.first_seen(b"a")
        with patch.object(fake_tls.time, "monotonic", return_value=110.0):
            self.assertTrue(cache.first_seen(b"a"))

    def test_size_is_bounded_by_dropping_oldest(self):
        cache = fake_tls._ReplayCache(window=10, size=2)
        for key in (b"a", b"b", b"c"):
            cache.first_seen(key)
        self.assertEqual(len(cache._expiry), 2)
        self.assertTrue(cache.first_seen(b"a"))

    def test_window_covers_the_whole_timestamp_tolerance(self):
        self.assertGreaterEqual(
            fake_tls.REPLAY_WINDOW, 2 * fake_tls.TIMESTAMP_TOLERANCE
        )

    def test_repeat_in_a_full_cache_is_still_a_replay(self):
        cache = fake_tls._ReplayCache(window=10, size=2)
        cache.first_seen(b"a")
        cache.first_seen(b"b")
        self.assertFalse(cache.first_seen(b"a"))
        self.assertFalse(cache.first_seen(b"b"))

    def test_full_cache_evicts_the_oldest_entry_for_a_new_key(self):
        cache = fake_tls._ReplayCache(window=10, size=2)
        for key in (b"a", b"b", b"c"):
            self.assertTrue(cache.first_seen(key))
        self.assertEqual(list(cache._expiry), [b"b", b"c"])
        self.assertFalse(cache.first_seen(b"b"))
        self.assertFalse(cache.first_seen(b"c"))

    def test_entry_is_still_a_replay_just_before_expiry(self):
        cache = fake_tls._ReplayCache(window=10, size=8)
        with patch.object(fake_tls.time, "monotonic", return_value=100.0):
            cache.first_seen(b"a")
        with patch.object(fake_tls.time, "monotonic", return_value=109.999):
            self.assertFalse(cache.first_seen(b"a"))

    def test_key_is_new_again_after_the_window(self):
        cache = fake_tls._ReplayCache(window=10, size=8)
        with patch.object(fake_tls.time, "monotonic", return_value=100.0):
            cache.first_seen(b"a")
        with patch.object(fake_tls.time, "monotonic", return_value=111.0):
            self.assertTrue(cache.first_seen(b"a"))
            self.assertFalse(cache.first_seen(b"a"))


class ReplayedHelloTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        # The proxy keeps one process-wide cache; start and end empty.
        fake_tls.replay_cache._expiry.clear()
        self.addCleanup(fake_tls.replay_cache._expiry.clear)
        self.handler = ClientHandler(
            settings=HandlerSettings(
                secret=SECRET,
                dc_redirects={},
                buffer_size=65536,
                fake_tls_domain="example.com",
                proxy_protocol=False,
                force_test_dc=False,
                fallback=FallbackConfig(False, ""),
            ),
            pool=None,
            stats=Stats(),
        )

    async def _handshake(self, hello):
        reader = asyncio.StreamReader()
        reader.feed_data(
            hello[1:] + wrap_tls_records(os.urandom(HANDSHAKE_LEN))
        )
        reader.feed_eof()
        writer = Mock(drain=AsyncMock())
        with patch.object(
            handler_module, "relay_to_masking_domain", AsyncMock()
        ) as masking, patch.object(
            handler_module, "SERVER_HELLO_DELAY", (0, 0)
        ):
            result = await self.handler._read_init_via_fake_tls(
                reader, writer, hello[:1], "example.com", "test"
            )
        return result, writer, masking

    async def test_replayed_hello_is_masked_instead_of_answered(self):
        hello = _structured_client_hello()
        first, first_writer, first_masking = await self._handshake(hello)
        second, second_writer, second_masking = await self._handshake(hello)

        self.assertIsNotNone(first)
        first_masking.assert_not_awaited()
        self.assertEqual(
            first_writer.write.call_args_list[0].args[0][0],
            TLS_RECORD_HANDSHAKE,
        )

        self.assertIsNone(second)
        second_masking.assert_awaited_once()
        second_writer.write.assert_not_called()

    async def test_distinct_hellos_are_both_answered(self):
        first, first_writer, first_masking = await self._handshake(
            _structured_client_hello()
        )
        second, second_writer, second_masking = await self._handshake(
            _structured_client_hello()
        )
        self.assertIsNotNone(first)
        self.assertIsNotNone(second)
        first_masking.assert_not_awaited()
        second_masking.assert_not_awaited()
        first_writer.write.assert_called()
        second_writer.write.assert_called()


if __name__ == "__main__":
    unittest.main()
