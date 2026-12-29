# Third-party notices

This task installs dependencies from pinned public releases at image build time. No dependency source is vendored in this repository. Full license texts are available from each upstream project; SPDX identifiers are listed for machine processing.

| Component | Version | License (SPDX) | Upstream |
| --- | --- | --- | --- |
| FastAPI | 0.115.6 | MIT | https://github.com/fastapi/fastapi |
| Pydantic | 2.10.4 | MIT | https://github.com/pydantic/pydantic |
| Starlette | 0.41.3 | BSD-3-Clause | https://github.com/encode/starlette |
| Uvicorn | 0.32.1 | BSD-3-Clause | https://github.com/encode/uvicorn |
| psycopg (binary) | 3.2.3 | LGPL-3.0-only | https://github.com/psycopg/psycopg |
| redis-py | 5.2.1 | MIT | https://github.com/redis/redis-py |
| cryptography | 44.0.0 | Apache-2.0 OR BSD-3-Clause | https://github.com/pyca/cryptography |
| PyJWT | 2.10.1 | MIT | https://github.com/jpadilla/pyjwt |
| httpx | 0.28.1 | BSD-3-Clause | https://github.com/encode/httpx |
| pytest | 8.3.4 | MIT | https://github.com/pytest-dev/pytest |
| anyio | 4.x | MIT | https://github.com/agronholm/anyio |
| PostgreSQL image | 16 | PostgreSQL License | https://www.postgresql.org/about/licence/ |
| Redis image | 7.2-alpine | BSD-3-Clause | https://github.com/redis/redis |
| Python image | 3.11-slim | PSF-2.0 | https://www.python.org/psf/license/ |

See also:

- `licenses/MIT.txt` (full MIT text; applies to this repository and MIT dependencies)
- `licenses/BSD-3-Clause.txt` (full BSD 3-Clause text; applies to BSD dependencies)
- `licenses/Apache-2.0.txt` (license identifier and upstream notice for cryptography and Apache-licensed dependencies)
- `licenses/LGPL-3.0.txt` (license identifier and upstream notice for psycopg)
- `licenses/PostgreSQL.txt` (full PostgreSQL License text)
- `licenses/PSF-2.0.txt` (license identifier and upstream notice for the Python base image)
