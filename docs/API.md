# REST API (көлік агенті үшін)

Барлық сұраныстар (`/public-key`-тен басқа) HMAC-SHA256 арқылы қол қойылады.

| Тақырып | Мазмұны |
|---|---|
| `X-VIN` | Көліктің VIN нөмірі |
| `X-Timestamp` | Unix уақыты (секунд), сервер уақытынан ±300 с |
| `X-Nonce` | Кездейсоқ 32 hex таңба, бір рет қана қолданылады |
| `X-Signature` | `HMAC_SHA256(secret, VIN \n ts \n nonce \n SHA256(body))` |

## `GET /api/v1/public-key`
Сервердің Ed25519 ашық кілті (`key_id`, `pem`). Нақты көлікте кілт зауытта орнатылады.

## `POST /api/v1/check-update`
```json
{"ecus": [{"hw_id": "CHERY-T7P-IVI-A2", "sw_version": "2.3.0", "language": "zh"}]}
```
Жауап: `{"update": true, "target_id": 1, "manifest": {...}, "signature": "base64"}` немесе `{"update": false}`.

## `POST /api/v1/download/<target_id>`
Жауап: `{"nonce": "...", "ciphertext": "...", "alg": "AES-256-GCM/HKDF-SHA256"}`.
Кілт: `HKDF(secret, salt=sha256, info="locota-transport-v1")`, AAD: `VIN|package_uuid`.

## `POST /api/v1/report`
```json
{"target_id": 1, "status": "installed", "message": "slot B OK",
 "ecu": {"hw_id": "CHERY-T7P-IVI-A2", "sw_version": "2.4.0", "language": "kk"}}
```
`status`: `installed` | `failed` | `rolled_back`.

## Манифест мысалы
```json
{
  "schema": 1, "package_uuid": "…", "file": "CHERY-T7P-IVI-A2_2.4.0-kk.1.lpk",
  "ecu_hw_id": "CHERY-T7P-IVI-A2", "firmware_version": "2.4.0",
  "package_version": "2.4.0-kk.1", "lang": "kk",
  "sha256": "…", "size": 1463, "created_at": "…", "expires_at": "…", "key_id": "…"
}
```
Қолтаңба манифесттің канондық JSON түріне (кілттер сұрыпталған, бос орынсыз) қойылады.
