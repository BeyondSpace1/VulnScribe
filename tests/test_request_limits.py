import asyncio

from vulnscribe.api.middleware import RequestBodyLimitMiddleware


def test_body_timeout_releases_admission_slot():
    async def exercise():
        responses = []

        async def application(scope, receive, send):
            await receive()
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        middleware = RequestBodyLimitMiddleware(application, max_in_flight=1, body_timeout=0.02)
        scope = {"type": "http", "method": "GET", "headers": []}

        async def stalled():
            await asyncio.sleep(5)

        async def send(message):
            responses.append(message)

        await middleware(scope, stalled, send)
        assert responses[0]["status"] == 408
        responses.clear()

        async def ready():
            return {"type": "http.request", "body": b"", "more_body": False}

        await middleware(scope, ready, send)
        assert responses[0]["status"] == 200

    asyncio.run(exercise())


def test_admission_is_bounded_before_reading_body():
    async def exercise():
        entered = asyncio.Event()
        release = asyncio.Event()
        responses = []

        async def application(scope, receive, send):
            await receive()
            entered.set()
            await release.wait()

        middleware = RequestBodyLimitMiddleware(application, max_in_flight=1)
        scope = {"type": "http", "method": "GET", "headers": []}

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def forbidden_receive():
            raise AssertionError("Rejected request must not read its body")

        async def send(message):
            responses.append(message)

        task = asyncio.create_task(middleware(scope, receive, send))
        try:
            await asyncio.wait_for(entered.wait(), timeout=2)
            await middleware(scope, forbidden_receive, send)
            assert responses[0]["status"] == 503
        finally:
            release.set()
            await task

    asyncio.run(exercise())
