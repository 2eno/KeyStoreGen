---
paths:
  - "app/src/test/**/*.kt"
---
# Tests
- JVM unit tests, no emulator; network via `FakeHttpServer`, never real servers.
- Only freshly generated throwaway keys and passwords, never real credentials or keystores.
- Check crypto with round trips (e.g. `SealedBox.seal`/`open`, generate then load).
