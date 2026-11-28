# REST API Reference

Base URL: `http://localhost:5004`  
Interactive docs (Swagger UI): `http://localhost:5004/api/docs`

All request bodies use `multipart/form-data`.  All responses are `application/json`.

---

## Endpoints

### `GET /api/v1/health`

Liveness check.

**Response 200:**
```json
{ "status": "ok" }
```

---

### `GET /api/v1/version`

Returns the installed package version and API version.

**Response 200:**
```json
{
  "api_version": "1.0.0",
  "package_version": "1.0.0"
}
```

---

### `POST /api/v1/generate-factsheet`

Generate a security risk factsheet from an uploaded Docker Compose file.

**Request fields (multipart/form-data):**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `compose_file` | file | Yes | `docker-compose.yml` |
| `overrides` | string or file | No | Assumption-state overrides. Accepts an **inline JSON string** (`{"NET":"Satisfied"}`) or an **uploaded `.conf` file** (`-F "overrides=@assumptions.conf"`) with `KEY=Value` lines |
| `dockerfile_0` | file | No | Dockerfile for the first service |
| `dockerfile_1` | file | No | Dockerfile for the second service |
| `dockerfile_N` | file | No | Dockerfile for the Nth service (positional) |

**Response 200:** Per-service factsheet dict (JSON-LD, CSRO ontology)

**Response 400:** `{"error": "<reason>"}` — missing or invalid input

**Response 500:** `{"error": "<reason>"}` — pipeline failure

**Example — inline JSON overrides:**
```bash
curl -X POST http://localhost:5004/api/v1/generate-factsheet \
  -F "compose_file=@example/docker-compose.yml" \
  -F "dockerfile_0=@example/analyzer.dockerfile" \
  -F 'overrides={"NET":"Satisfied","IMG":"Satisfied"}'
```

**Example — `.conf` file overrides (PowerShell and Linux/macOS):**
```bash
curl -X POST http://localhost:5004/api/v1/generate-factsheet \
  -F "compose_file=@example/docker-compose.yml" \
  -F "dockerfile_0=@example/analyzer.dockerfile" \
  -F "overrides=@example/assumptions.conf"
```

---

### `POST /api/v1/extract-traits`

Extract deployment traits from an uploaded Docker Compose file without running the full factsheet pipeline.

**Request fields:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `compose_file` | file | Yes | `docker-compose.yml` |

**Response 200:**
```json
{
  "service_name": [
    {
      "id": "publicly_exposed",
      "name": "Service is publicly exposed",
      "source": "compose"
    }
  ]
}
```

**Example:**
```bash
curl -X POST http://localhost:5004/api/v1/extract-traits \
  -F "compose_file=@docker-compose.yml"
```

---

### `POST /api/v1/generate-treatment-report`

Run the full factsheet pipeline and return a prioritised risk treatment report grouped by risk level.

**Request fields:** Same as `generate-factsheet` (`compose_file`, `overrides`, `dockerfile_0`, …)

**Response 200:**
```json
{
  "service_name": {
    "summary": {
      "Critical": 0,
      "Major": 2,
      "High": 0,
      "Significant": 1,
      "Moderate": 3,
      "Low": 0,
      "Minor": 0,
      "Negligible": 0,
      "Unknown": 0
    },
    "treatments_by_level": {
      "Major": [ { "@id": "csro:T_...", "rdfs:label": "..." } ]
    },
    "all_treatments": [...]
  }
}
```

The report also retains the legacy Critical, High and Low buckets for older factsheets. Action-specific treatment weights are available in the generated factsheet rather than this deduplicated report.

**Example — inline JSON overrides:**
```bash
curl -X POST http://localhost:5004/api/v1/generate-treatment-report \
  -F "compose_file=@example/docker-compose.yml" \
  -F "dockerfile_0=@example/analyzer.dockerfile" \
  -F 'overrides={"NET":"Satisfied","IMG":"Satisfied"}'
```

**Example — `.conf` file overrides:**
```bash
curl -X POST http://localhost:5004/api/v1/generate-treatment-report \
  -F "compose_file=@example/docker-compose.yml" \
  -F "dockerfile_0=@example/analyzer.dockerfile" \
  -F "overrides=@example/assumptions.conf"
```

---

## Error responses

All error responses follow the same schema:

```json
{ "error": "Human-readable description of the problem." }
```

| HTTP status | When |
|-------------|------|
| 400 | Missing required field, empty file, invalid JSON in `overrides` |
| 500 | Internal pipeline failure |

---

## Starting the server

**Docker Compose (recommended):**
```bash
docker compose up
```

**Direct Python:**
```bash
python -m api.api_server
# or
flask --app api.api_server:create_app run --port 5004
```
