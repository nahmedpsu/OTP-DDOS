"""Laboratory prototype, not part of the service: /otp/request answers with the uniform body a fixed time after the
request arrives, whatever the pipeline has done by then, while the pipeline runs in a background task. It is used only
to measure what response times still reveal (scripts/lab_measurements.py). A challenge or an error would have to reach
the client by another route, such as a status call, which the prototype does not have."""
import asyncio
import json
import os
import time

BODY = None


def app():
    from otp_guard.api import app_from_env
    from otp_guard.pipeline import UNIFORM_BODY
    inner = app_from_env()
    floor = float(os.environ.get("LAB_FLOOR_MS", "400")) / 1000.0
    inner.user_middleware.clear()
    for r in inner.routes:
        pass
    body = json.dumps(UNIFORM_BODY).encode()
    tasks = set()

    async def wrapped(scope, receive, send):
        if scope["type"] != "http" or scope["path"] != "/otp/request":
            return await inner(scope, receive, send)
        t0 = time.perf_counter()
        chunks, more = [], True
        while more:
            m = await receive()
            chunks.append(m.get("body", b"")); more = m.get("more_body", False)
        data, sent = b"".join(chunks), {"n": 0}

        async def replay():
            sent["n"] += 1
            if sent["n"] == 1:
                return {"type": "http.request", "body": data, "more_body": False}
            await asyncio.sleep(3600)

        async def discard(_):
            return None
        t = asyncio.create_task(inner(scope, replay, discard)); tasks.add(t); t.add_done_callback(tasks.discard)
        await asyncio.sleep(max(0.0, floor - (time.perf_counter() - t0)))
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})
    return wrapped
