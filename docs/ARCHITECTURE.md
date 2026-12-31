# NetPassport architecture

```mermaid
flowchart LR
    Client[Windows CLI] -->|Owned probe checks| Probe[Async probe]
    Probe -->|Masked prefix query| Cymru[Team Cymru DNS]
    Probe -->|ASN and opaque network key| Client
    Client -->|Consent then upload| API[FastAPI]
    Client -->|Offline upload queue and history| Local[(Local SQLite)]
    API -->|Store scan and publication state| DB[(Postgres 16)]
    API -->|Publish scan ID| Stream[(Redis 7 Stream)]
    Stream -->|Read and reclaim jobs| Worker[Worker]
    Worker -->|Store checks, verdicts and crowd counts| DB
    Worker -->|Dead-letter exhausted jobs| DeadLetter[(Redis dead-letter stream)]
    Web[React dashboard] -->|Reports and crowd search| API
```

The CLI runs M1–M5 checks within a 60-second budget. It evaluates application
rules locally, then previews the upload with the optional public label and
allowed measurements. The worker recomputes the verdicts and score using the
same rules. The API serves reports by slug and aggregates by network ID.

The API commits the scan before publishing its ID to Redis. The worker also
publishes outstanding scans, so a temporary queue failure after storage can
recover. It acknowledges a job after processing and uses the scan ID to
avoid double counting reclaimed or duplicate messages. Failed jobs retry
before moving to the dead-letter stream.

Jobs stay in the stream until they are handled. If the stream is empty while
scans published over a minute ago are still unfinished, Redis lost their jobs.
The worker checks for this at startup and every 30 seconds and publishes those
scans again.
