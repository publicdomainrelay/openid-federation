from aiohttp.test_utils import AioHTTPTestCase

from federation.telemetry.server import create_app, event_store, websocket_clients


class TestTelemetryServer(AioHTTPTestCase):
    async def get_application(self):
        event_store.clear()
        websocket_clients.clear()
        return create_app(static_dir=None)

    async def test_ingest_single_event(self):
        response = await self.client.post(
            "/events",
            json={
                "event_type": "entity_config_served",
                "source": "https://alice.federation.chadig.com",
                "phase": "phase1",
                "status": "success",
                "data": {"path": "/.well-known/openid-federation"},
            },
        )
        assert response.status == 200
        payload = await response.json()
        assert payload == {"accepted": 1}

    async def test_ingest_batch(self):
        response = await self.client.post(
            "/events",
            json=[
                {"event_type": "e1", "phase": "phase1"},
                {"event_type": "e2", "phase": "phase2"},
                {"event_type": "e3", "phase": "phase3"},
            ],
        )
        assert response.status == 200
        payload = await response.json()
        assert payload == {"accepted": 3}

    async def test_history_returns_all(self):
        for idx in range(5):
            response = await self.client.post(
                "/events",
                json={"event_type": f"event_{idx}", "phase": "phase1"},
            )
            assert response.status == 200

        history = await self.client.get("/events/history")
        assert history.status == 200
        payload = await history.json()
        assert len(payload) == 5

    async def test_history_filter_by_phase(self):
        await self.client.post("/events", json={"event_type": "event_a", "phase": "phase1"})
        await self.client.post("/events", json={"event_type": "event_b", "phase": "phase2"})
        await self.client.post("/events", json={"event_type": "event_c", "phase": "phase2"})

        history = await self.client.get("/events/history?phase=phase2")
        assert history.status == 200
        payload = await history.json()
        assert len(payload) == 2
        assert all(event["phase"] == "phase2" for event in payload)

    async def test_reset_clears_store(self):
        await self.client.post("/events", json={"event_type": "event_a", "phase": "phase1"})
        await self.client.post("/events", json={"event_type": "event_b", "phase": "phase2"})

        reset = await self.client.post("/events/reset")
        assert reset.status == 200

        history = await self.client.get("/events/history")
        assert history.status == 200
        payload = await history.json()
        assert payload == []

    async def test_websocket_receives_events(self):
        ws = await self.client.ws_connect("/events/stream")
        connected = await ws.receive_json(timeout=1.0)
        assert connected["type"] == "connected"

        ingest = await self.client.post(
            "/events",
            json={"event_type": "trust_chain_verified", "phase": "phase3"},
        )
        assert ingest.status == 200

        streamed = await ws.receive_json(timeout=1.0)
        assert streamed["type"] == "event"
        assert streamed["event"]["event_type"] == "trust_chain_verified"

        await ws.close()

    async def test_websocket_replay(self):
        await self.client.post("/events", json={"event_type": "event_a", "phase": "phase1"})
        await self.client.post("/events", json={"event_type": "event_b", "phase": "phase2"})

        ws = await self.client.ws_connect("/events/stream")
        connected = await ws.receive_json(timeout=1.0)
        assert connected["type"] == "connected"
        assert connected["event_count"] == 2

        await ws.send_json({"replay": True})

        replayed = []
        replay_complete = False
        for _ in range(3):
            message = await ws.receive_json(timeout=1.0)
            if message["type"] == "event":
                replayed.append(message["event"])
            elif message["type"] == "replay_complete":
                replay_complete = True

        assert replay_complete is True
        assert len(replayed) == 2
        assert [event["event_type"] for event in replayed] == ["event_a", "event_b"]

        await ws.close()
