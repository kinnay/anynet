
from anynet import tls, http, util, queue
from dataclasses import dataclass
from typing import AsyncGenerator, Awaitable, Callable

import anyio
import anyio.abc
import base64
import contextlib
import hashlib
import secrets
import struct

import logging
logger = logging.getLogger(__name__)


OPCODE_CONTINUE = 0
OPCODE_TEXT = 1
OPCODE_BINARY = 2
OPCODE_DISCONNECT = 8
OPCODE_PING = 9
OPCODE_PONG = 10

STATE_CONNECTED = 0
STATE_DISCONNECTING = 1
STATE_DISCONNECTED = 2


def apply_mask(data: bytes, key: bytes) -> bytes:
    return bytes([data[i] ^ key[i % 4] for i in range(len(data))])

def calculate_key_hash(key: str) -> str:
    string = key.encode("ascii") + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    hash = hashlib.sha1(string).digest()
    return base64.b64encode(hash).decode()

def check_handshake(request: http.HTTPRequest, protocol: str | None) -> int:
    if request.method != "GET": return 405
    
    if request.headers.get("Connection", "").lower() != "upgrade": return 400
    if request.headers.get("Upgrade") != "websocket": return 400
    
    if "Sec-WebSocket-Key" not in request.headers: return 400
    
    if protocol is not None:
        if "Sec-WebSocket-Protocol" not in request.headers:
            return 400
        
        protocols = request.headers["Sec-WebSocket-Protocol"].split(", ")
        if protocol not in protocols:
            return 400
    return 101

def accept_handshake(
    request: http.HTTPRequest, protocol: str | None
) -> http.HTTPResponse:
    status = check_handshake(request, protocol)
    if status != 101:
        logger.info("WS handshake error: %i", status)
        return http.HTTPResponse(status)
        
    accept = calculate_key_hash(request.headers["Sec-WebSocket-Key"])
    
    response = http.HTTPResponse(101)
    response.headers["Connection"] = "upgrade"
    response.headers["Upgrade"] = "WebSocket"
    response.headers["Sec-WebSocket-Accept"] = accept
    if protocol is not None:
        response.headers["Sec-WebSocket-Protocol"] = protocol
    
    logger.debug("WS handshake succeeded")
    return response


class WSError(Exception): pass


@dataclass
class WSPacket:
    opcode: int
    payload: bytes = b""


class WSPacketClient:
    client: http.HTTPClient
    group: anyio.abc.TaskGroup

    packets: queue.Queue

    buffer: bytes
    fragments: bytes
    message_type: int | None

    server_mode: bool

    def __init__(self, client: http.HTTPClient, group: anyio.abc.TaskGroup):
        self.client = client
        self.group = group
    
        self.packets = queue.create()
        
        self.buffer = b""
        self.fragments = b""
        self.message_type = None # For continuation frames
        
        self.server_mode = False
    
    async def start_client(
        self, host: str, path: str, protocols: list[str]
    ) -> None:
        logger.debug("Performing WS handshake")
        
        self.server_mode = False
        
        key = secrets.token_urlsafe()
        
        request = http.HTTPRequest.get(path)
        request.headers["Host"] = host
        request.headers["Upgrade"] = "websocket"
        request.headers["Connection"] = "upgrade"
        request.headers["Sec-WebSocket-Key"] = key
        request.headers["Sec-WebSocket-Version"] = "13"
        if protocols is not None:
            request.headers["Sec-WebSocket-Protocol"] = ", ".join(protocols)
        
        response = await self.client.request(request)
        if response.status_code != 101:
            raise WSError(
                f"WS server replied with status code {response.status_code}"
            )
        
        if "Sec-WebSocket-Accept" not in response.headers:
            raise WSError("Sec-WebSocket-Accept header is missing")
        if response.headers["Sec-WebSocket-Accept"] != calculate_key_hash(key):
            raise WSError("Sec-WebSocket-Accept check failed")
        
        logger.debug("WS handshake succeeded")
        self.group.start_soon(self.process)
        
    async def start_server(self) -> None:
        self.server_mode = True
        
        self.group.start_soon(self.process)
    
    async def process(self) -> None:
        while True:
            await self.process_buffer()
            try:
                self.buffer += await self.client.recv()
            except util.StreamError:
                logger.debug("WS: underlying connection was closed")
                await self.cleanup()
                return
     
    async def process_buffer(self) -> None:
        while self.buffer:
            if len(self.buffer) < 2: return
            
            fin = bool(self.buffer[0] >> 7)
            opcode = self.buffer[0] & 0xF
            mask = self.buffer[1] >> 7
            size = self.buffer[1] & 0x7F
            
            offset = 2
            if size == 126:
                if len(self.buffer) < offset + 2: return
                size = struct.unpack_from(">H", self.buffer, offset)[0]
                offset += 2
            elif size == 127:
                if len(self.buffer) < offset + 8: return
                size = struct.unpack_from(">Q", self.buffer, 2)[0]
                offset += 8

            mask_key = b"\0\0\0\0"
            if mask:
                if len(self.buffer) < offset + 4: return
                mask_key = self.buffer[offset : offset + 4]
                offset += 4
                
            if len(self.buffer) < offset + size: return
            payload = apply_mask(self.buffer[offset : offset + size], mask_key)
            
            self.buffer = self.buffer[offset + size:]
            
            await self.process_packet(opcode, payload, fin)
            
    async def process_packet(
        self, opcode: int, payload: bytes, fin: bool
    ) -> None:
        if opcode in [OPCODE_TEXT, OPCODE_BINARY, OPCODE_CONTINUE]:
            if opcode in [OPCODE_TEXT, OPCODE_BINARY]:
                if self.message_type is not None:
                    raise WSError("Expected continuation frame")
                self.message_type = opcode
                self.fragments = payload
            else:
                if self.message_type is None:
                    raise WSError("Received unexpected continuation frame")
                self.fragments += payload
            
            if fin:
                packet = WSPacket(self.message_type, self.fragments)
                self.message_type = None
                self.fragments = b""
                await self.packets.put(packet)
        else:
            if not fin:
                raise WSError("Control frame must have FIN set")
            packet = WSPacket(opcode, payload)
            await self.packets.put(packet)
    
    async def send(self, opcode: int, payload: bytes = b"") -> None:
        logger.debug(
            "Sending WS packet: <opcode=%i length=%i>", opcode, len(payload)
        )
        
        data = bytes([0x80 | opcode])
        
        mask = 0x80 if not self.server_mode else 0
        
        length = len(payload)
        if length < 126:
            data += bytes([mask | length])
        elif length <= 0xFFFF:
            data += struct.pack(">BH", mask | 0x7E, length)
        else:
            data += struct.pack(">BQ", mask | 0x7F, length)
            
        if not self.server_mode:
            key = secrets.token_bytes(4)
            payload = key + apply_mask(payload, key)
        data += payload

        await self.client.send(data)
        
    async def recv(self) -> WSPacket:
        return await self.packets.get()
    
    async def cleanup(self) -> None:
        await self.packets.eof()
    
    async def close(self) -> None:
        await self.client.close()
        await self.cleanup()
    
    def local_address(self) -> tuple[str, int]:
        return self.client.local_address()
    
    def remote_address(self) -> tuple[str, int]:
        return self.client.remote_address()

    def remote_certificate(self) -> tls.TLSCertificate | None:
        return self.client.remote_certificate()


class WebSocketClient:
    client: WSPacketClient
    group: anyio.abc.TaskGroup

    binary_packets: queue.Queue
    text_packets: queue.Queue

    close_event: anyio.abc.Event

    state: int

    def __init__(self, client: http.HTTPClient, group: anyio.abc.TaskGroup):
        self.client = WSPacketClient(client, group)
        self.group = group
        
        self.binary_packets = queue.create()
        self.text_packets = queue.create()
        
        self.close_event = anyio.Event()
        
        self.state = STATE_CONNECTED
    
    async def __aenter__(self): return self
    async def __aexit__(self, typ, exc, tb):
        await self.cleanup()
    
    async def start_client(
        self, host: str, path: str, protocols: list[str]
    ) -> None:
        await self.client.start_client(host, path, protocols)
        self.group.start_soon(self.process)
    
    async def start_server(self) -> None:
        await self.client.start_server()
        self.group.start_soon(self.process)
        
    async def process(self) -> None:
        while self.state != STATE_DISCONNECTED:
            try:
                packet = await self.client.recv()
            except util.StreamError:
                await self.cleanup()
                return
            await self.process_packet(packet.opcode, packet.payload)
    
    async def process_packet(self, opcode: int, payload: bytes) -> None:
        if opcode == OPCODE_BINARY:
            await self.binary_packets.put(payload)
        elif opcode == OPCODE_TEXT:
            await self.text_packets.put(payload.decode())
        elif opcode == OPCODE_PING:
            await self.client.send(OPCODE_PONG, payload)
        elif opcode == OPCODE_DISCONNECT:
            logger.debug("Received disconnect packet")
            if self.state == STATE_CONNECTED:
                await self.client.send(OPCODE_DISCONNECT)
            await self.close()
        else:
            raise ValueError(f"WS packet has unknown opcode: {opcode}")
    
    async def cleanup(self) -> None:
        self.state = STATE_DISCONNECTED
        self.close_event.set()
        await self.binary_packets.eof()
        await self.text_packets.eof()
    
    async def close(self) -> None:
        await self.cleanup()
        await self.client.close()
    
    async def disconnect(self) -> None:
        if self.state != STATE_CONNECTED: return
        
        try:
            logger.debug("Closing WS connection")
            self.state = STATE_DISCONNECTING
            with util.catch():
                await self.client.send(OPCODE_DISCONNECT)
            await self.close_event.wait()
            logger.debug("WS connection is closed")
        finally:
            await self.close()
    
    async def send(self, data: bytes) -> None:
        if self.state != STATE_CONNECTED:
            raise anyio.ClosedResourceError("WS connection is closed")
        await self.client.send(OPCODE_BINARY, data)
    
    async def send_text(self, text: str) -> None:
        if self.state != STATE_CONNECTED:
            raise anyio.ClosedResourceError("WS connection is closed")
        await self.client.send(OPCODE_TEXT, text.encode())

    async def recv(self) -> bytes:
        return await self.binary_packets.get()
    
    async def recv_text(self) -> str:
        return await self.text_packets.get()
    
    def local_address(self) -> tuple[str, int]:
        return self.client.local_address()

    def remote_address(self) -> tuple[str, int]:
        return self.client.remote_address()

    def remote_certificate(self) -> tls.TLSCertificate | None:
        return self.client.remote_certificate()


@contextlib.asynccontextmanager
async def connect(
    url: str, context: tls.TLSContext | None = None, *,
    protocols: list[str] | None = None, disconnect_timeout: float | None = None
) -> AsyncGenerator[WebSocketClient, None, None]:
    logger.debug("Connecting WS client to %s", url)
    
    scheme, host, port, path = util.parse_url(url)
        
    if scheme == "ws":
        context = None
    elif scheme == "wss":
        if context is None:
            context = tls.TLSContext()
    elif scheme is not None:
        raise ValueError(f"Invalid WS url scheme: {scheme}")
    
    if path is None:
        path = "/"
    
    server = util.make_url(None, host, port, None)
    async with http.connect(server, context) as client:
        async with util.create_task_group() as group:
            async with WebSocketClient(client, group) as client:
                await client.start_client(host, path, protocols)
                yield client
                with anyio.move_on_after(disconnect_timeout):
                    await client.disconnect()
    
    logger.debug("WS client is closed")

@contextlib.asynccontextmanager
async def route(
    handler: Callable[[WebSocketClient], Awaitable[None]],
    router: http.HTTPRouter,
    path: str, *,
    protocol: str | None = None,
    disconnect_timeout: float | None = None
) -> AsyncGenerator[None, None, None]:
    async def process(http_client: http.HTTPClient) -> None:
        async with util.create_task_group() as group:
            async with WebSocketClient(http_client, group) as ws_client:
                await ws_client.start_server()
                await handler(ws_client)
                with anyio.move_on_after(disconnect_timeout):
                    await ws_client.disconnect()
    
    async def handle(
        client: http.HTTPClient, request: http.HTTPRequest
    ) -> http.HTTPResponse:
        host, port = client.remote_address()
        logger.debug("New WS connection: %s:%i", host, port)
        
        response = accept_handshake(request, protocol)
        if response.status_code == 101:
            response.upgrade = lambda: process(client)
        return response
    
    logger.info("Routing WS server at %s", path)
    with router.route(path, handle):
        yield
    logger.info("WS server is closed")

@contextlib.asynccontextmanager
async def serve(
    handler: Callable[[WebSocketClient], Awaitable[None]],
    host: str = "", port: int = 0, context: tls.TLSContext | None = None,
    *,
    path: str = "/",
    protocol: str | None = None,
    disconnect_timeout: float | None = None
):
    async with http.serve_router(host, port, context) as router:
        async with route(
            handler, router, path, protocol=protocol,
            disconnect_timeout=disconnect_timeout
        ):
            yield
