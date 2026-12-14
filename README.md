# Bluestaq Audit Service

A Java 25 and Spring Boot service for the Test Gorilla assessment. It records dataset access and ingestion events and provides tenant-scoped queries.

## Run and test

Use JDK 25, Maven, and Docker Compose. Set `JAVA_HOME` and put its `bin` directory on `PATH`. Check that `java --version` and `mvn --version` report Java 25.

### Generate the signing key and tokens

In PowerShell, paste the whole block, including the closing brace. The last line prints the signing key, and both JWTs stay available in that window.

```powershell
. {
    $env:AUDIT_JWT_KEY = java scripts/DemoToken.java key
    $writeToken = java scripts/DemoToken.java write
    $readToken = java scripts/DemoToken.java read
    $env:AUDIT_JWT_KEY
}
```

For Bash, run the following.

```bash
export AUDIT_JWT_KEY="$(java scripts/DemoToken.java key)"
WRITE_TOKEN="$(java scripts/DemoToken.java write)"
READ_TOKEN="$(java scripts/DemoToken.java read)"
```

Demo JWTs expire after one hour. Reuse the running app's signing key when generating replacements. In PowerShell, type `$writeToken` or `$readToken` to display the JWT.

### Start the service

Choose one of these startup methods.

**Docker Compose.** Run this in the same window where you generated the tokens. Compose passes `AUDIT_JWT_KEY` from that window to Spring Boot.

```bash
docker compose up -d --build audit-service
```

The API listens at `http://localhost:8080`. Use `docker compose logs audit-service` to check for Tomcat's startup message. PostgreSQL listens on `127.0.0.1:5432`. To override the host ports, set `AUDIT_HTTP_PORT` or `AUDIT_DB_PORT` before starting Compose.

**Maven in a second PowerShell window.** Open the repository root in that window. Replace the placeholder below with the signing key printed in the first window, keep the single quotes, and run the edited command.

```powershell
$env:AUDIT_JWT_KEY = '<paste the key from the first window>'
```

In the second window, start PostgreSQL.

```powershell
docker compose up -d --wait postgres
```

Once PostgreSQL is healthy, start Spring Boot in the same window.

```powershell
mvn spring-boot:run
```

Run `mvn verify` with PostgreSQL running to execute the integration tests and build the JAR.

## API examples

Run these curl examples from the Bash setup above.

```bash
BASE=http://localhost:8080/v1/audit

curl -i "$BASE/events" -H "Authorization: Bearer $WRITE_TOKEN" \
  -H 'Content-Type: application/json' \
  --data '{"eventId":"evt-42","kind":"ACCESS","serviceName":"dataset-query","userId":"user-b","datasetId":"dataset-a","occurredAt":"2026-10-22T14:00:00Z","recordCount":25}'

curl -i "$BASE/events" -H "Authorization: Bearer $WRITE_TOKEN" \
  -H 'Content-Type: application/json' \
  --data '{"eventId":"evt-43","kind":"INGEST","serviceName":"dataset-ingest","userId":"user-a","datasetId":"dataset-a","providerId":"provider-a","occurredAt":"2026-10-22T14:30:00Z","recordCount":100}'

curl -H "Authorization: Bearer $READ_TOKEN" \
  "$BASE/access?datasetId=dataset-a&from=2026-10-22T13:00:00Z&to=2026-10-22T15:00:00Z"

curl -H "Authorization: Bearer $READ_TOKEN" \
  "$BASE/ingest-counts?from=2026-10-22T13:00:00Z&to=2026-10-22T15:00:00Z&datasetId=dataset-a&providerId=provider-a"
```

A new event returns `201`, an identical replay returns `204`, and changed data under the same event key returns `409`. With only the two sample events stored, the GETs return the following response bodies.

```json
{"events":[{"userId":"user-b","serviceName":"dataset-query","recordCount":25,"occurredAt":"2026-10-22T14:00:00Z"}],"totalRecordCount":25}
```

```json
[{"datasetId":"dataset-a","providerId":"provider-a","recordCount":100}]
```

**Postman.** Choose **Authorization → Bearer Token** and paste the JWT alone. If you set the header manually, use `Authorization: Bearer <JWT>`. Use the write token for POST and the read token for GET. For POST, choose **Body → raw → JSON** and paste the JSON inside the corresponding `--data` quotes. For GET, set **Body → none** and paste the full URL, with `$BASE` replaced by `http://localhost:8080/v1/audit`, or use the **Params** tab. [Postman bearer token docs](https://learning.postman.com/docs/use/send-requests/authorization/authorization-types/#bearer-token)

ACCESS requires `datasetId`, `from`, and `to`, and supports optional `userId` and `serviceName`. INGEST totals require `from` and `to`, and support optional `datasetId`, `providerId`, `userId`, and `serviceName`. Use ISO 8601 bounds with offsets and `from < to`. Missing or invalid tokens return `401`, insufficient scopes return `403`, and invalid events or queries return `400`.

## Design notes

- **Durability and recovery.** PostgreSQL commits the row before acknowledgement. A unique key on authenticated tenant, reporting subject, and event ID prevents concurrent duplicates. Totals come from the same committed rows. Events survive a Spring Boot restart while PostgreSQL remains running. Local Compose uses default image storage. A replacement database starts empty.
- **Retries and backpressure.** On `503`, timeout, or lost response, retry the same payload and event key for up to 24 hours. Use exponential backoff with jitter and a bounded pending queue. Slow upstream work when the queue fills and surface undelivered events when the retry window expires.
- **Query consistency.** A query started after acknowledgement reads the committed event from the primary. Both reports use UTC occurrence-time windows `[from, to)`. Late arrivals update their original window as soon as they commit.
- **Throughput, query load, and retention.** A synchronous database commit per event keeps acceptance simple and ties throughput to database capacity. Queries share the primary with writes, and wide ACCESS windows can return large responses. This exercise retains all events and has no load benchmark. For greater load, measure before adding pagination, replicas, or rollups. Replicas and rollups can change freshness. Keep deduplication keys through the retry window when archiving or deleting old events.
- **Shared audit contract.** Have reporting teams use a versioned schema, shared fixtures, and producer contract tests in CI. Coordinate changes through a shared review process. Send one event per dataset and keep its ID stable on retries. ACCESS counts records returned per response or page. INGEST counts successfully ingested records and requires `providerId`. The verified JWT subject identifies the reporter, and `userId` identifies the original actor.

## Enterprise AWS outline

| Component | AWS service and reason |
| --- | --- |
| Account and identity | Set up an AWS account and IAM roles for operators and CI. Use EKS access entries for cluster permissions and an enterprise OIDC issuer for application JWTs. [EKS access entries](https://docs.aws.amazon.com/eks/latest/userguide/access-entries.html) |
| Application | Store the image in ECR and run it on EKS. Use Helm to manage the Deployment and pods, Service, and Ingress. [Amazon ECR](https://docs.aws.amazon.com/AmazonECR/latest/userguide/what-is-ecr.html) |
| Ingress and operations | Use the AWS Load Balancer Controller and an ALB for HTTPS routing, ACM for TLS certificates, and CloudWatch for logs and metrics. [AWS Load Balancer Controller](https://docs.aws.amazon.com/eks/latest/userguide/aws-load-balancer-controller.html) |
| Data and secrets | Use private RDS for PostgreSQL with Multi-AZ for failover and automated backups for recovery. Store database credentials in Secrets Manager. During recovery, verify the restored data against the selected recovery point and reconcile any later events with producers. [RDS for PostgreSQL](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/CHAP_PostgreSQL.html) |

## Time, limitations, and verification

About 80 minutes elapsed for implementation, local setup, documentation, and verification, including Docker troubleshooting. OpenAI Codex assisted with design, code, tests, documentation, and debugging. Verification included manual Postman requests, the documented curl examples against the Compose application, and a container restart. JDK 25 integration tests with PostgreSQL 17 cover both event kinds, replays and conflicts, concurrent duplicates, JWT authentication and tenant isolation, time boundaries and late arrivals, application restart, and transient failure with retry. The exercise uses a single database, local HS256 demo tokens, and unpaginated access results. The enterprise AWS components are a deployment outline.
