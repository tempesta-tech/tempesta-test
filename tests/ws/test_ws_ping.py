import http
import ssl

import requests
import websockets

from framework.helpers import dmesg, remote, tf_cfg, util
from framework.helpers.cert_generator_x509 import CertGenerator
from framework.test_suite import marks, tester

__author__ = "Tempesta Technologies, Inc."
__copyright__ = "Copyright (C) 2017-2026 Tempesta Technologies, Inc."
__license__ = "GPL2"

TEMPESTA_IP = tf_cfg.cfg.get("Tempesta", "ip")

TEMPESTA_CONFIG = """
listen 81;
listen 82 proto=https;

srv_group default {
    server ${server_ip}:18099;
}
frang_limits {http_strict_host_checking false;}
tls_certificate ${tempesta_workdir}/tempesta.crt;
tls_certificate_key ${tempesta_workdir}/tempesta.key;
tls_match_any_server_name;
vhost default {
    proxy_pass default;
}

http_chain {
    -> default;
}
"""

TEMPESTA_STRESS_CONFIG = """
listen 81;
listen 82 proto=https;

srv_group default {
    server ${server_ip}:18099;
    server ${server_ip}:18100;
    server ${server_ip}:18101;
    server ${server_ip}:18102;
    server ${server_ip}:18103;
    server ${server_ip}:18104;
    server ${server_ip}:18105;
    server ${server_ip}:18106;
    server ${server_ip}:18107;
    server ${server_ip}:18108;
    server ${server_ip}:18109;
    server ${server_ip}:18110;
    server ${server_ip}:18111;
    server ${server_ip}:18112;
    server ${server_ip}:18113;
    server ${server_ip}:18114;
    server ${server_ip}:18115;
    server ${server_ip}:18116;
    server ${server_ip}:18117;
    server ${server_ip}:18118;
    server ${server_ip}:18119;
    server ${server_ip}:18120;
    server ${server_ip}:18121;
    server ${server_ip}:18122;
    server ${server_ip}:18123;
    server ${server_ip}:18124;
    server ${server_ip}:18125;
    server ${server_ip}:18126;
    server ${server_ip}:18127;
    server ${server_ip}:18128;
    server ${server_ip}:18129;
    server ${server_ip}:18130;
    server ${server_ip}:18131;
    server ${server_ip}:18132;
    server ${server_ip}:18133;
    server ${server_ip}:18134;
    server ${server_ip}:18135;
    server ${server_ip}:18136;
    server ${server_ip}:18137;
    server ${server_ip}:18138;
    server ${server_ip}:18139;
    server ${server_ip}:18140;
    server ${server_ip}:18141;
    server ${server_ip}:18142;
    server ${server_ip}:18143;
    server ${server_ip}:18144;
    server ${server_ip}:18145;
    server ${server_ip}:18146;
    server ${server_ip}:18147;
    server ${server_ip}:18148;
    server ${server_ip}:18149;
}
frang_limits {http_strict_host_checking false;}
tls_certificate ${tempesta_workdir}/tempesta.crt;
tls_certificate_key ${tempesta_workdir}/tempesta.key;
tls_match_any_server_name;
vhost default {
    proxy_pass default;
}

http_chain {
    -> default;
}
"""

TEMPESTA_NGINX_CONFIG = """
listen 81;
listen 82 proto=https;

srv_group default {
    server ${server_ip}:8000;
}
frang_limits {http_strict_host_checking false;}
tls_certificate ${tempesta_workdir}/tempesta.crt;
tls_certificate_key ${tempesta_workdir}/tempesta.key;
tls_match_any_server_name;

vhost default {
    proxy_pass default;
}

http_chain {
    -> default;
}
"""

TEMPESTA_CACHE_CONFIG = """
listen 81;
frang_limits {http_strict_host_checking false;}
srv_group default {
    server ${server_ip}:18099;
}

vhost default {
    proxy_pass default;
}

cache 1;
cache_fulfill * *;

http_chain {
    -> default;
}
"""

NGINX_CONFIG = """
pid ${pid};
worker_processes  auto;

events {
    worker_connections   1024;
    use epoll;
}

http {
    map $$http_upgrade $$connection_upgrade {
        default Upgrade;
        ''      close;
    }

    upstream websocket {
        ip_hash;
        server ${server_ip}:18099;
    }

    upstream wss_websockets {
        ip_hash;
        server ${server_ip}:18099;
    }

    server {
        listen 8000;
        location / {
            proxy_pass http://websocket;
            proxy_http_version 1.1;
            proxy_set_header Upgrade $$http_upgrade;
            proxy_set_header Connection $$connection_upgrade;
            proxy_set_header Host $$host;
        }
    }

    server {
        listen 8001 ssl;
        ssl_protocols TLSv1.2;
        ssl_certificate ${server_workdir}/tempesta.crt;
        ssl_certificate_key ${server_workdir}/tempesta.key;
        location / {
            proxy_pass http://wss_websockets;
            proxy_http_version 1.1;
            proxy_set_header Upgrade $$http_upgrade;
            proxy_set_header Connection $$connection_upgrade;
            proxy_set_header Host $$host;
        }
    }
}
"""


class BaseWsPing(tester.TempestaTest):
    """Ping test for websocket ws scheme"""

    backends = []

    clients = []

    tempesta = {"config": TEMPESTA_CONFIG}

    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.ws_servers: list[websockets.WebSocketServer] = []

    async def wait_for_connections(self, conns_n: int) -> None:
        tempesta = self.get_tempesta()

        def wait():
            tempesta.get_stats()
            return tempesta.stats.__dict__.get("srv_established_connections", 0) != conns_n

        self.assertTrue(
            await util.wait_until(wait),
            "Tempesta FW doesn't create connections to websocket server",
        )

    def fibo(self, n):
        fib = [0, 1]
        for _ in range(n):
            fib.append(fib[-2] + fib[-1])
            if fib[-1] > n:
                break
        return fib

    # Client

    async def ws_ping_test(self, port: int, is_ssl: bool, timeout: float = 10.0) -> None:
        proto = "wss" if is_ssl else "ws"
        ssl_context = None
        if is_ssl:
            ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ssl_context.check_hostname = False
            ssl_context.verify_mode = ssl.CERT_NONE

        async with websockets.connect(
            f"{proto}://{TEMPESTA_IP}:{port}", ssl=ssl_context, open_timeout=timeout
        ) as websocket:
            await websocket.send(b"request")
            response_body = await websocket.recv()
            self.assertEqual(response_body, b"response")

    async def ws_ping_stress(self, port: int, is_ssl: bool) -> bool:
        try:
            await self.ws_ping_test(port, is_ssl, timeout=1)
            return http.HTTPStatus.OK
        except websockets.InvalidStatusCode as e:
            self.assertEqual(
                e.status_code,
                504,
                "Tempesta FW returns an unexpected status code when creating a connection.",
            )
            return http.HTTPStatus.GATEWAY_TIMEOUT
        except TimeoutError:
            return http.HTTPStatus.SERVICE_UNAVAILABLE

    # Backend

    async def handler(self, websocket):
        request_body = await websocket.recv()
        self.assertEqual(request_body, b"request")
        await websocket.send(b"response")

    @staticmethod
    def cleanup_ws_servers(test):
        async def wrapper(self: "BaseWsPing", *args, **kwargs):
            try:
                await test(self, *args, **kwargs)
            finally:
                for server in self.ws_servers:
                    server.close()

        return wrapper

    @cleanup_ws_servers
    async def _test(self, tempesta_port: int, is_ssl: bool, conns_n=32):
        self.ws_servers.append(
            await websockets.serve(self.handler, tf_cfg.cfg.get("Server", "ip"), 18099)
        )
        await self.start_tempesta()
        await self.wait_for_connections(conns_n)
        for _ in range(4):
            await self.ws_ping_test(tempesta_port, is_ssl)


class TestWsPing(BaseWsPing):
    async def test(self):
        await self._test(tempesta_port=81, is_ssl=False)


@marks.parameterize_class(
    [{"name": "HttpsH2", "proto": "https,h2"}, {"name": "H2Https", "proto": "h2,https"}]
)
class TestWssPingMultipleListeners(BaseWsPing):
    """
    The inheritance here is related to legacy code, please do not repeat this
    example in other tests
    """

    tempesta_template = {
        "config": """
listen 81;
listen 82 proto=%s;

srv_group default {
    server ${server_ip}:18099;
}
frang_limits {http_strict_host_checking false;}
tls_certificate ${tempesta_workdir}/tempesta.crt;
tls_certificate_key ${tempesta_workdir}/tempesta.key;
tls_match_any_server_name;
vhost default {
    proxy_pass default;
}

http_chain {
    -> default;
}
""",
    }

    async def asyncSetUp(self):
        self.tempesta["config"] = self.tempesta_template["config"] % self.proto
        await super().asyncSetUp()

    async def test(self):
        await self._test(tempesta_port=82, is_ssl=True)


class TestWssPingProxy(BaseWsPing):
    """
    Ping test for websocket wss scheme with nginx proxying TLS
    Scheme: WSClient (TLS)-> Tempesta-fw -> NGINX (TLS)-> wss
    """

    backends = [
        {
            "id": "nginx",
            "type": "nginx",
            "port": "8000",
            "status_uri": "http://${server_ip}:8000/nginx_status",
            "config": NGINX_CONFIG,
        }
    ]

    tempesta = {"config": TEMPESTA_NGINX_CONFIG}

    async def asyncSetUp(self):
        await super().asyncSetUp()
        cert_generator = CertGenerator(
            cert_path=f"{tf_cfg.cfg.get('Server', 'workdir')}/tempesta.crt",
            key_path=f"{tf_cfg.cfg.get('Server', 'workdir')}/tempesta.key",
            default=True,
        )
        remote.server.copy_file(cert_generator.f_cert, cert_generator.serialize_cert().decode())
        remote.server.copy_file(cert_generator.f_key, cert_generator.serialize_priv_key().decode())

    async def test(self):
        await self.start_all_servers()
        await self._test(tempesta_port=82, is_ssl=True)


class TestWsCache(BaseWsPing):
    """
    Test case - we never cache 101 responses
    First: Send upgrade HTTP connection and - get 101
    Second: Terminate websocket, call HTTP upgrade again - get 502
    """

    tempesta = {"config": TEMPESTA_CACHE_CONFIG}

    def call_upgrade(self, port, expected_status):
        headers_ = {
            "Host": TEMPESTA_IP,
            "Connection": "Upgrade",
            "Pragma": "no-cache",
            "Cache-Control": "no-cache",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/99.0.4844.51 Safari/537.36",
            "Upgrade": "websocket",
            "Origin": "null",
            "Sec-WebSocket-Version": "13",
            "Accept-Encoding": "gzip, deflate",
            "Sec-WebSocket-Key": "V4wPm2Z/oOIUvp+uaX3CFQ==",
            "Sec-WebSocket-Accept": "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
            "Sec-WebSocket-Extensions": "permessage-deflate; client_max_window_bits",
        }

        r = requests.get(f"http://{TEMPESTA_IP}:{port}", auth=("user", "pass"), headers=headers_)
        self.assertIn(r.status_code, expected_status)

    @BaseWsPing.cleanup_ws_servers
    async def test(self):
        server = await websockets.serve(
            self.handler, tf_cfg.cfg.get("Server", "ip"), 18099, open_timeout=3
        )
        self.ws_servers.append(server)
        await self.start_tempesta()
        await self.ws_ping_test(81, False)
        server.close(close_connections=True)
        await server.wait_closed()
        self.call_upgrade(81, [502, 504])


class TestWssStress(BaseWsPing):
    """
    Asynchronously make WSS Connections and restart tempesta
    """

    tempesta = {"config": TEMPESTA_STRESS_CONFIG}

    @marks.change_ulimit(ulimit=10000)
    @BaseWsPing.cleanup_ws_servers
    async def test(self):
        servers_n = 50
        for i in range(servers_n):
            self.ws_servers.append(
                await websockets.serve(self.handler, tf_cfg.cfg.get("Server", "ip"), 18099 + i)
            )
        await self.start_tempesta()
        await self.wait_for_connections(conns_n=servers_n * 32)  # conns_n == 32
        results = {
            http.HTTPStatus.OK: 0,
            http.HTTPStatus.GATEWAY_TIMEOUT: 0,
            http.HTTPStatus.SERVICE_UNAVAILABLE: 0,
        }
        for i in range(1000):
            results[await self.ws_ping_stress(82, True)] += 1
            if i in self.fibo(4000):
                await self.get_tempesta().restart()
        self.assertGreater(
            results[http.HTTPStatus.OK],
            results[http.HTTPStatus.GATEWAY_TIMEOUT] + results[http.HTTPStatus.SERVICE_UNAVAILABLE],
            "Tempesta FW returns 504 responses more than 200.",
        )


class TestWssPipelining(BaseWsPing):
    """
    We sent 3 pipelined requests against websocket.
    Expected - Connection closing
    """

    clients = [{"id": "deproxy", "type": "deproxy", "addr": "${tempesta_ip}", "port": "81"}]

    tempesta = {"config": "access_log dmesg no_req_log;\n" + TEMPESTA_CONFIG}

    request = [
        "GET / HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Connection: Upgrade\r\n"
        "Upgrade: websocket\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "Sec-WebSocket-Key: V4wPm2Z/oOIUvp+uaX3CFQ==\r\n"
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"
        "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n"
        "\r\n",
        "GET / HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Connection: Upgrade\r\n"
        "Upgrade: websocket\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "Sec-WebSocket-Key: V4wPm2Z/oOIUvp+uaX3CFQ==\r\n"
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"
        "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n"
        "\r\n",
        "GET / HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Connection: Upgrade\r\n"
        "Upgrade: websocket\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "Sec-WebSocket-Key: V4wPm2Z/oOIUvp+uaX3CFQ==\r\n"
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"
        "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n"
        "\r\n",
    ]

    @dmesg.unlimited_rate_on_tempesta_node
    @BaseWsPing.cleanup_ws_servers
    async def test(self):
        self.ws_servers.append(
            await websockets.serve(
                self.handler, tf_cfg.cfg.get("Server", "ip"), 18099, open_timeout=3
            )
        )
        await self.start_all_services()
        await self.wait_for_connections(conns_n=32)
        deproxy_cl = self.get_client("deproxy")
        deproxy_cl.make_requests(self.request, pipelined=True)
        await deproxy_cl.wait_for_connection_close(timeout=5)

        self.assertTrue(
            await self.loggers.dmesg.find(
                pattern="Request dropped: Pipelined request received after UPGRADE request",
                cond=dmesg.amount_positive,
            ),
            "Unexpected number of warnings",
        )


class TestWsScheduler(BaseWsPing):
    """
    Create 4 connections against 1 backend ws
    Make 256 async client ws connections
    Expected result - All ping messages recieved
    """

    tempesta = {
        "config": """
            listen 81;

            srv_group default {
                server ${server_ip}:18099 conns_n=16;
                server ${server_ip}:18100 conns_n=16;
                server ${server_ip}:18101 conns_n=16;
                server ${server_ip}:18102 conns_n=16;
            }
            frang_limits {http_strict_host_checking false;}
            vhost default {
                proxy_pass default;
            }

            http_chain {
                -> default;
            }
        """,
    }

    @BaseWsPing.cleanup_ws_servers
    async def test(self):
        for i in range(4):
            self.ws_servers.append(
                await websockets.serve(self.handler, tf_cfg.cfg.get("Server", "ip"), 18099 + i)
            )
        await self.start_tempesta()
        results = {http.HTTPStatus.OK: 0, http.HTTPStatus.GATEWAY_TIMEOUT: 0}
        for i in range(256):
            results[await self.ws_ping_stress(81, False)] += 1
        self.assertGreater(
            results[http.HTTPStatus.OK],
            results[http.HTTPStatus.GATEWAY_TIMEOUT],
            "Tempesta FW returns 504 responses more than 200.",
        )


class TestRestartOnUpgrade(BaseWsPing):
    """
    Asyncly create many Upgrade requests
    against WS during tempesta-fw restart.
    Expected - 101 response code
    """

    tempesta = {"config": TEMPESTA_CONFIG}

    @BaseWsPing.cleanup_ws_servers
    async def test(self):
        self.ws_servers.append(
            await websockets.serve(
                self.handler, tf_cfg.cfg.get("Server", "ip"), 18099, open_timeout=10
            )
        )
        await self.start_tempesta()
        results = {http.HTTPStatus.OK: 0, http.HTTPStatus.GATEWAY_TIMEOUT: 0}
        for i in range(1500):
            results[await self.ws_ping_stress(81, False)] += 1
            if i in self.fibo(1500):
                await self.get_tempesta().restart()
        self.assertGreater(
            results[http.HTTPStatus.OK],
            results[http.HTTPStatus.GATEWAY_TIMEOUT],
            "Tempesta FW returns 504 responses more than 200.",
        )
