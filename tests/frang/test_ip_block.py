"""Tests for Frang directive `ip_block`."""

import asyncio

from impacket.examples.ntlmrelayx.servers.socksserver import activeConnectionsWatcher

from framework.helpers import analyzer, asserts, remote, util
from tests.frang.frang_test_case import FrangTestCase

__author__ = "Tempesta Technologies, Inc."
__copyright__ = "Copyright (C) 2022-2025 Tempesta Technologies, Inc."
__license__ = "GPL2"


class FrangIpBlockBase(FrangTestCase, asserts.Sniffer, base=True):
    """Base class for tests with 'ip_block' directive."""

    clients = [
        {
            "id": "same-ip1",
            "type": "deproxy",
            "addr": "${tempesta_ip}",
            "port": "80",
        },
        {
            "id": "same-ip2",
            "type": "deproxy",
            "addr": "${tempesta_ip}",
            "port": "80",
        },
        {
            "id": "same-ip3",
            "type": "deproxy",
            "addr": "${tempesta_ip}",
            "port": "80",
        },
        {
            "id": "same-ip4",
            "type": "deproxy",
            "addr": "${tempesta_ip}",
            "port": "80",
        },
        {
            "id": "another-ip",
            "type": "deproxy",
            "addr": "${tempesta_ip}",
            "port": "80",
            "interface": True,
        },
    ]

    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.sniffer = analyzer.Sniffer(remote.client, "Client", timeout=5)

    async def set_frang_config(self, frang_config: str):
        self.get_tempesta().config.defconfig = self.get_tempesta().config.defconfig % {
            "frang_config": frang_config,
        }


class FrangIpBlockMsg(FrangIpBlockBase):
    """
    Test ip_block with message level of Frang.
    """

    tempesta = {
        "config": """
access_log dmesg no_req_log;
frang_limits {
    %(frang_config)s
}
listen 80;
server ${server_ip}:8000;
block_action attack drop;
""",
    }

    GOOD_REQ = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    BAD_REQ = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"

    async def test_on(self):
        self.disable_deproxy_auto_parser()
        await self.set_frang_config(frang_config="http_strict_host_checking true;\nip_block 0;")
        c1 = self.get_client("same-ip1")
        c2 = self.get_client("same-ip2")
        c3 = self.get_client("same-ip3")
        c4 = self.get_client("another-ip")
        c5 = self.get_client("same-ip4")
        four = util.ForEach(c1, c2, c3, c4)

        await self.sniffer.start()
        await self.start_all_services(client=False)
        await four.start()

        # Good request: all is good
        await four.send_request(self.GOOD_REQ, "200")
        self.assertEqual(set(four.conn_is_active), {True})

        # Bad request:
        # reset all current clients with the same IPs
        c2.make_request(self.BAD_REQ)
        await c2.wait_for_connection_close()
        # Last client wasn't blocked due to different IP
        self.assertTrue(c4.conn_is_active)
        await c4.send_request(self.GOOD_REQ, "200")
        # New clients with blocked IP won't be accepted
        await c5.start()
        # don't adjust timeout. At this moment Tempesta doesn't accepts SYN from blocked client
        # and network not heavy loaded, thus doesn't make sense to wait 60 seconds on tcp
        # segmentation, 5 sec must be enough
        c5.make_request(self.GOOD_REQ)
        await c5.wait_for_connection_close(timeout=5, adjust_timeout=False)

        self.sniffer.stop()
        self.assert_reset_socks(self.sniffer.packets, [c1, c2, c3])
        self.assert_unreset_socks(self.sniffer.packets, [c4])
        await self.assertFrangWarning(warning="Warning: block client:", expected=1)
        await self.assertFrangWarning(
            warning="frang: Host header field contains IP address", expected=1
        )

    async def test_blocktime_expired(self):
        self.disable_deproxy_auto_parser()
        await self.set_frang_config(frang_config="http_strict_host_checking true;\nip_block 11;")
        c1 = self.get_client("same-ip1")
        c2 = self.get_client("same-ip2")
        c3 = self.get_client("another-ip")
        three = util.ForEach(c1, c2, c3)

        await self.sniffer.start()
        await self.start_all_services(client=False)
        await three.start()

        # Good request: all is good
        await three.send_request(self.GOOD_REQ, "200")
        self.assertEqual(set(three.conn_is_active), {True})

        # Bad request:
        # reset all current clients with the same IPs
        c1.make_request(self.BAD_REQ)
        await c1.wait_for_connection_close()
        # Last client wasn't blocked due to different IP
        self.assertTrue(c3.conn_is_active)
        await c3.send_request(self.GOOD_REQ, "200", timeout=5)
        # c2 disconnected during ip blocking
        await c2.wait_for_connection_close(timeout=2)
        # New clients with blocked IP won't be accepted
        # wait 3 seconds timeout - client is blocked
        await c2.restart()
        await c2.wait_for_connection_close(timeout=3, adjust_timeout=False)
        self.assertFalse(c2.conn_is_active)
        # Wait 12 seconds to have in most fastest case atleast 12 seconds wait that greater
        # than block duration
        await asyncio.sleep(12)

        await c2.restart()
        # block duration is 2 seconds, thus expect successful connection
        await c2.send_request(self.GOOD_REQ, "200")

        self.sniffer.stop()
        self.assert_reset_socks(self.sniffer.packets, [c1])
        self.assert_unreset_socks(self.sniffer.packets, [c2, c3])
        await self.assertFrangWarning(warning="Warning: block client:", expected=1)
        await self.assertFrangWarning(
            warning="frang: Host header field contains IP address", expected=1
        )

    async def test_off(self):
        self.disable_deproxy_auto_parser()
        await self.set_frang_config(frang_config="http_strict_host_checking true;")
        c1 = self.get_client("same-ip1")
        c2 = self.get_client("same-ip2")

        await self.sniffer.start()
        await self.start_all_services(client=False)
        await c1.start()
        await c2.start()

        # Blocking is off: clients with the same IPs
        # handled separately
        c1.make_request(self.BAD_REQ)
        await c1.wait_for_connection_close()
        await c2.send_request(self.GOOD_REQ, "200")
        self.assertTrue(c2.conn_is_active)

        self.sniffer.stop()
        self.assert_reset_socks(self.sniffer.packets, [c1])
        self.assert_unreset_socks(self.sniffer.packets, [c2])
        await self.assertFrangWarning(warning="Warning: block client:", expected=0)
        await self.assertFrangWarning(
            warning="frang: Host header field contains IP address", expected=1
        )


class FrangIpBlockConn(FrangIpBlockBase):
    """
    Test ip_block with connection level of Frang.
    """

    tempesta = {
        "config": """
access_log dmesg no_req_log;
frang_limits {
    %(frang_config)s
}
listen 80;
server ${server_ip}:8000;
block_action attack drop;
""",
    }

    warning_msg = "frang: connections max num. exceeded"

    REQ = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"

    async def test_on(self):
        self.disable_deproxy_auto_parser()
        await self.set_frang_config(frang_config="concurrent_tcp_connections 2;\nip_block 0;")
        c1 = self.get_client("same-ip1")
        c2 = self.get_client("same-ip2")
        c3 = self.get_client("another-ip")
        c4 = self.get_client("same-ip3")
        c5 = self.get_client("same-ip4")

        await self.sniffer.start()
        await self.start_all_services(client=False)
        for cl in [c1, c2, c3]:
            await cl.start()
            await cl.wait_for_connection_open()

        await c2.send_request(self.REQ, "200")
        # On connection to c4 client - block expected
        await c4.start()
        await c4.wait_for_connection_close(timeout=2)
        self.assertFalse(c4.conn_is_active)

        # Reset all current clients with the same IPs
        # Client with different IP wasn't blocked
        await c3.send_request(self.REQ)
        self.assertEqual(c3.last_response.status, "200")
        self.assertTrue(c3.conn_is_active)

        # New clients with blocked IP won't be accepted
        await c5.start()
        # don't adjust timeout. At this moment Tempesta doesn't accepts SYN from blocked client
        # and network not heavy loaded, thus doesn't make sense to wait 60 seconds on tcp
        # segmentation, 5 sec must be enough
        await c5.wait_for_connection_close(timeout=5, adjust_timeout=False)
        self.assertFalse(c5.conn_is_active)

        self.sniffer.stop()

        self.assert_reset_socks(self.sniffer.packets, [c1, c2, c4])
        self.assert_unreset_socks(self.sniffer.packets, [c3, c5])
        await self.assertFrangWarning(warning="Warning: block client:", expected=1)
        await self.assertFrangWarning(warning=self.warning_msg, expected=1)

    async def test_blocktime_expired(self):
        self.disable_deproxy_auto_parser()
        await self.set_frang_config(frang_config="concurrent_tcp_connections 2;\nip_block 10;")
        c1 = self.get_client("same-ip1")
        c2 = self.get_client("same-ip2")
        c3 = self.get_client("another-ip")
        c4 = self.get_client("same-ip3")
        c5 = self.get_client("same-ip4")

        await self.sniffer.start()
        await self.start_all_services(client=False)
        for cl in [c1, c2, c3]:
            await cl.start()
            await cl.wait_for_connection_open()

        # Reset all current clients with the same IPs
        # New clients with blocked IP won't be accepted
        await c4.start()
        for cl in [c1, c2, c4]:
            await cl.start()
            await cl.wait_for_connection_close()

        # Client with different IP wasn't blocked
        await c3.send_request(self.REQ, "200")
        self.assertEqual(c3.last_response.status, "200")
        self.assertTrue(c3.conn_is_active)

        # "c4" connected when a connection still can be established and after connection of "c4" its
        # ip will be blocked. But we can't be sure that it being blocked or it just disconnected, to
        # be sure that ip is blocked we do this connection attempt. At this moment connection will
        # not be established and SYN from client "c5" will be dropped
        await c5.start()
        await c5.wait_for_connection_close(
            timeout=3, adjust_timeout=False, msg="Client has not been blocked"
        )
        self.assertFalse(c5.conn_is_active, "Client has not been blocked")
        # Wait 11 seconds to have in most fastest case atleast 11 seconds wait that greater
        # than block duration
        await asyncio.sleep(11)

        await c4.restart()
        await c4.send_request(self.REQ, "200")

        self.sniffer.stop()

        self.assert_reset_socks(self.sniffer.packets, [c1, c2])
        self.assert_unreset_socks(self.sniffer.packets, [c3, c4])
        await self.assertFrangWarning(warning="Warning: block client:", expected=1)
        await self.assertFrangWarning(warning=self.warning_msg, expected=1)

    async def test_off(self):
        self.disable_deproxy_auto_parser()
        await self.set_frang_config(frang_config="\nconcurrent_tcp_connections 1;")
        c1 = self.get_client("same-ip1")
        c2 = self.get_client("another-ip")
        c3 = self.get_client("same-ip2")

        await self.sniffer.start()
        await asyncio.sleep(self.timeout)
        await self.start_all_services(client=False)
        for cl in [c1, c2, c3]:
            await cl.start()

        # The last connection triggers block by concurrent_tcp_connections.
        await c1.wait_for_connection_open()
        await c2.wait_for_connection_open()
        await c3.wait_for_connection_close()

        # Blocking is off: clients with the same IPs
        # handled separately
        await c1.send_request(self.REQ, "200")
        # Client with different IP isn't accounted
        await c2.send_request(self.REQ, "200")
        self.assertTrue(c1.conn_is_active)
        self.assertTrue(c2.conn_is_active)
        self.assertFalse(c3.conn_is_active)

        self.sniffer.stop()

        self.assert_reset_socks(self.sniffer.packets, [c3])
        self.assert_unreset_socks(self.sniffer.packets, [c1, c2])
        await self.assertFrangWarning(warning="Warning: block client:", expected=0)
        await self.assertFrangWarning(warning=self.warning_msg, expected=1)
