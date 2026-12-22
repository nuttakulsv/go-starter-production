# go-starter-production

[English](README.md) | ภาษาไทย

Go backend starter ที่ clone มาแล้วรันได้ทันที และเลือก deploy **เป็น monolith เดียวหรือแยกเป็น 2 service จาก binary เดียวกัน** มีเพดานการใช้ทรัพยากรแต่ละอย่าง มี test จับ race ในจุดสำคัญ และติดตามการทำงานได้ตั้งแต่ request แรก

[![CI](https://github.com/nuttakulsv/go-starter-production/actions/workflows/ci.yml/badge.svg)](https://github.com/nuttakulsv/go-starter-production/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-17-4169E1?logo=postgresql&logoColor=white)

```console
$ git clone https://github.com/nuttakulsv/go-starter-production.git
$ cd go-starter-production
$ go run ./cmd/dev
{"level":"INFO","msg":"Listening","target":"all","public":"[::]:8080","management":"127.0.0.1:8081"}
```

ติดตั้งแค่ Go 1.26 ขึ้นไปก็พอ ไม่ต้องใช้ Docker ไม่ต้องรัน `createdb` ไม่ต้องคัดลอก `.env` หรือสร้าง key เอง `cmd/dev` เปิด PostgreSQL 17 จริงจาก binary ที่ระบุเวอร์ชันไว้ ([zonky embedded-postgres](https://github.com/zonkyio/embedded-postgres) ดาวน์โหลดจาก Maven Central ครั้งเดียว) เก็บข้อมูลที่ `./.data/postgres` สร้าง signing key ที่ `./.data/dev-key.pem` แล้วรันแอป ส่วน production binary ที่ build จาก `cmd/starter` ไม่มีส่วนเหล่านี้ ลองรัน `go list -deps ./cmd/starter` จะเห็นว่าไม่มี embedded database อยู่ใน dependency

ถ้าจะใช้เป็นต้นแบบสำหรับ service ของตัวเอง ให้กด **Use this template** บน GitHub หรือ clone แล้วลบ `.git`

starter นี้เป็นเวอร์ชัน Go ของ [rust-starter-production](https://github.com/nuttakulsv/rust-starter-production), [springboot-starter-production](https://github.com/nuttakulsv/springboot-starter-production) และ [nestjs-starter-production](https://github.com/nuttakulsv/nestjs-starter-production) ทั้งหมดใช้ endpoint, request body, response body และ `errorCode` เหมือนกัน จึงใช้ frontend ตัวเดียวกันได้ (ตัวอย่าง log ใน README นี้ตัดให้สั้นลง)

## starter นี้ให้อะไรบ้าง

| | |
|---|---|
| **Auth** | สมัครสมาชิก, login, refresh, logout และเปลี่ยนรหัสผ่าน ระบบเซ็น access token ด้วย Ed25519 (EdDSA) และเผยแพร่ public key ผ่าน JWKS ส่วน refresh token เป็นแบบ opaque เก็บเฉพาะค่า hash SHA-256 และ rotate ทุกครั้งที่ใช้ ถ้าพบว่าใช้ซ้ำ ระบบจะ revoke token ทั้งหมดจากการ login ครั้งนั้น เมื่อเปลี่ยนรหัสผ่าน ทุกอุปกรณ์จะ logout พร้อมกัน |
| **deploy ได้ 2 แบบ** | `-target=all` รันทุกอย่างใน process เดียว ส่วน `-target=api` + `-target=identity` แยกเป็น 2 service โดย identity ดูแลรหัสผ่าน, refresh token และ signing key บน private network ส่วน api ตรวจ token เองด้วย JWKS ที่ cache ไว้และให้บริการ endpoint ที่เหลือ ทั้งสองแบบใช้ binary, test และ API ชุดเดียวกัน |
| **จำกัดการใช้ทรัพยากร** | จำกัดจำนวน request ที่ทำงานพร้อมกัน แยกคิวสำหรับ Argon2id (การ hash แต่ละครั้งใช้ 19 MiB) กำหนดขนาด PostgreSQL pool, rate limit ต่อ IP, ขนาด request body และ timeout ของเซิร์ฟเวอร์ เมื่อเกินขีดจำกัดการรับงาน service ตอบ `503` + `Retry-After` ทันที เพื่อให้ request อื่นทำงานต่อได้โดยไม่ช้าลง |
| **Error** | ทุก error รวมถึง 404/405 จาก router และ panic ใช้รูปแบบ problem ตาม [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) พร้อม `errorCode` ที่คงที่และ request id |
| **Observability** | มี JSON log พร้อม request id และ trace id, OpenTelemetry trace ที่ตาม request จาก api ไปถึง identity, Prometheus metrics และ pprof บน management port ที่แยกไว้ |
| **Test** | มี test ประมาณ 90 เคส รันด้วย `-race` ผ่าน HTTP จริงกับ PostgreSQL จริงทั้ง 2 รูปแบบการ deploy รวมถึง fuzz target 6 ตัวและ micro-benchmark |
| **การ build และส่งมอบ** | ใช้ distroless image ที่รันด้วย non-root user ส่วน CI รัน test ทั้งบน Go เวอร์ชันต่ำสุดที่รองรับและเวอร์ชันล่าสุด พร้อมใช้ golangci-lint, govulncheck และ Dependabot |

ไม่ใช้ framework, ORM, code generation หรือ dependency injection container ส่วน dependency ที่ใช้โดยตรงมี pgx, go-jose, x/crypto, x/text, x/sync, Prometheus client และ OpenTelemetry

## ลอง auth flow จาก terminal

```console
$ curl -s -X POST localhost:8080/v1/auth/register -H 'Content-Type: application/json' \
    -d '{"email":"somchai@example.com","password":"correct-horse-battery","name":"สมชาย ใจดี"}'
{"tokenType":"Bearer","accessToken":"eyJhbGciOiJFZERTQSIsImtp…","expiresIn":900,"refreshToken":"8we4M8M8u27p60hDcVPuhPtr…"}

$ curl -s localhost:8080/v1/users/me -H "Authorization: Bearer $ACCESS"
{"id":"cdf9982d-bb1d-497b-8370-99fbd20c91b8","email":"somchai@example.com","name":"สมชาย ใจดี","role":"user","createdAt":"2026-12-21T19:59:48.999529Z"}

$ curl -s -X POST localhost:8080/v1/auth/refresh -H 'Content-Type: application/json' -d "{\"refreshToken\":\"$REFRESH\"}"
{"tokenType":"Bearer","accessToken":"…","expiresIn":900,"refreshToken":"…"}

# The same refresh token again, as a thief replaying a stolen copy would:
$ curl -s -X POST localhost:8080/v1/auth/refresh -H 'Content-Type: application/json' -d "{\"refreshToken\":\"$REFRESH\"}"
{"type":"about:blank","title":"Unauthorized","status":401,"detail":"Refresh token was already used. All sessions from this sign-in have been revoked.","instance":"/v1/auth/refresh","errorCode":"AUTH_REFRESH_REUSED","requestId":"ac5c5e2661fee233edbcb716386cd426"}

$ curl -s localhost:8081/actuator/prometheus | grep ^auth_
auth_login_failures_total 0
auth_refresh_reuse_total 1
```

พอส่ง refresh token เดิมซ้ำ ระบบจะ revoke token ที่ได้จากการ refresh ครั้งแรกด้วย คนที่ถือ token นั้นจึงถูก logout ไปด้วย ควรตั้ง alert เมื่อ `auth_refresh_reuse_total` เพิ่มขึ้น เพราะอาจมีคนขโมย refresh token หรือมี bug ที่ client

| HTTP method | Path | การยืนยันตัวตน | |
|---|---|---|---|
| `POST` | `/v1/auth/register` | — | `201` ได้ token 1 คู่ |
| `POST` | `/v1/auth/login` | — | `200` ได้ token 1 คู่ |
| `POST` | `/v1/auth/refresh` | — | `200` ได้ token คู่ใหม่ ส่วน refresh token เดิมใช้ไปแล้ว |
| `POST` | `/v1/auth/logout` | — | `204` จบ session จากการ login ครั้งนั้น |
| `GET` | `/v1/users/me` | Bearer | ข้อมูลผู้ใช้ที่ login อยู่ |
| `PATCH` | `/v1/users/me` | Bearer | เปลี่ยน `name` |
| `POST` | `/v1/users/me/password` | Bearer | ได้ token คู่ใหม่ และปิด session อื่นทั้งหมด |
| `GET` | `/v1/users?page=&limit=` | Bearer, admin | รายชื่อผู้ใช้แบบแบ่งหน้า |
| `GET` | `/health/live`, `/health/ready` | — | probe สำหรับตรวจสถานะ |
| `GET` | `/docs`, `/docs/json` | — | Swagger UI และ OpenAPI (ปิดใน `prod` เว้นแต่จะตั้ง `SWAGGER_ENABLED=true`) |
| `GET` | `/.well-known/jwks.json` | — | public key สำหรับตรวจลายเซ็น |

## binary เดียว รันได้ทั้งแบบ monolith และ microservices

```text
                         -target=all (default)
  client ──► :8080  [ rate limit · admission · bearer · users · identity ] ──► PostgreSQL

                         -target=api + -target=identity
  client ──► :8080  api [ rate limit · admission · bearer (cached JWKS) · users ]
                         │  private HTTP: INTERNAL_TOKEN, trace context, request id, no retries on writes
                         ▼
             :8090  identity [ register · login · refresh · logout · password · JWKS ]  (private network)
                         both ──► PostgreSQL (api with a role that cannot read password hashes)
```

ลองรันแบบแยก service บนเครื่องด้วย `go run ./cmd/dev -split` (api ใช้ port 8080 ส่วน identity ใช้ port 8090 ทั้งคู่ใช้ embedded database เดียวกัน)

เมื่อแยก service แล้ว แต่ละส่วนทำงานอย่างไร

- **เพิ่ม replica เฉพาะส่วนที่ใช้ทรัพยากรเยอะได้** ตอน login และสมัครสมาชิก เวลาส่วนใหญ่หมดไปกับ Argon2id ส่วนการอ่าน profile แทบไม่เสียเวลาตรงนี้ จะรัน identity 2 replica กับ api 10 replica หรือสลับกันก็ได้
- **จำกัดวงความเสียหาย** มีแค่ identity ที่ถือ private key และอ่าน hash ของรหัสผ่านได้ `deploy/roles.sql` กำหนด PostgreSQL role ให้ api มีสิทธิ์ `SELECT` บน 6 คอลัมน์ของ `users` และ `UPDATE` ได้ 2 คอลัมน์ ใน end-to-end test ก็รัน api ด้วย role นี้
- **ยังอ่านข้อมูลได้เมื่อ identity หยุดทำงานชั่วคราว** api ตรวจ access token เองด้วย key จาก JWKS ของ identity (cache ไว้ 5 min ใช้ต่อได้สูงสุด 15 min ถ้าหลาย request หา key ใน cache ไม่เจอพร้อมกัน จะดึงเพียงครั้งเดียว) ระหว่างที่ identity กำลัง restart ยังเรียก `/v1/users/me` ได้ ส่วนการ login จะได้ `503` จนกว่า identity จะกลับมา
- **ข้อมูลยังสอดคล้องกันเหมือนเดิม** การสมัครสมาชิกและการสร้าง session แรกยังอยู่ใน transaction เดียวกัน ส่วนการ refresh, จัดการ token ที่ถูกใช้ซ้ำ, logout และเปลี่ยนรหัสผ่าน ยังทำงานทีละรายการด้วย PostgreSQL lock ตัวเดียวกันต่อผู้ใช้ การแยก service จึงไม่มี transaction ไหนต้องข้าม HTTP call
- **identity ตรวจสิทธิ์แม้ request จะมาจากเครือข่ายภายใน** ทุก private call ต้องส่ง `INTERNAL_TOKEN` ซึ่ง identity จะเปรียบเทียบแบบ constant time ก่อนอ่าน body ส่วน route เปลี่ยนรหัสผ่านจะตรวจ access token ของผู้ใช้ด้วย แล้วใช้ user id จาก token นั้น บน production ให้ใช้ mTLS หน้า identity ด้วย

## รักษาความเร็วเมื่อโหลดสูง

ขีดจำกัดแต่ละตัวดูแลทรัพยากรคนละอย่าง ช่วยให้ระบบตอบกลับได้เร็วเมื่อเกินขีดจำกัด และติดตามผลได้จาก metrics

| สิ่งที่จำกัด | ค่าเริ่มต้น | เมื่อเกินขีดจำกัด |
|---|---|---|
| จำนวน request ของแอปที่ทำงานพร้อมกันต่อ process (`MAX_IN_FLIGHT`) | 64 | ตอบ `503 SERVICE_UNAVAILABLE` พร้อม `Retry-After: 1` ส่วน health, metrics และ readiness ยังตอบได้ |
| จำนวนงาน hash ด้วย Argon2id ที่ทำพร้อมกัน (`HASH_CONCURRENCY`) | min(2, CPUs) และคิวขนาด 2 เท่าของค่านี้ | รอสูงสุด 100 ms แล้วตอบ `503` งาน hash ที่เริ่มแล้วจะใช้ slot จนกว่าจะเสร็จ แม้ client จะตัดการเชื่อมต่อไปแล้ว |
| จำนวน PostgreSQL connection ต่อ process (`DATABASE_POOL_MAX`) | 10 | รอได้จนถึง deadline ของ request ระบบ hash รหัสผ่าน **ก่อน** เริ่ม transaction จึงไม่ต้องจอง connection ทิ้งไว้ระหว่างงาน hash ที่ใช้ 19 MiB |
| จำนวน request ต่อ IP ต่อนาที (`RATE_LIMIT_MAX`, `AUTH_RATE_LIMIT_MAX`) | 100 สำหรับ request ทั่วไป และ 10 สำหรับ auth | ตอบ `429` พร้อมจำนวนวินาทีที่เหลือก่อนขึ้นนาทีใหม่ แบ่ง lock เป็น 64 shard และนับ IPv6 ตาม prefix /64 เมื่อเกิน 262,144 client ในนาทีเดียวกัน จะนับ client รายใหม่รวมกันตาม /24 หรือ /48 ทำให้ IP ใหม่ที่หลั่งไหลมาจากเครือข่ายเดียวกันใช้โควตาร่วมกัน ส่วนเครือข่ายอื่นยังมีโควตาของตัวเอง |
| ขนาด request body (`BODY_LIMIT`) | 100 KB | ถ้า `Content-Length` ระบุว่าเกิน จะตอบ `413` ก่อนอ่าน body กรณีอื่นจะตอบเมื่ออ่านแล้วพบว่าเกิน |
| client ที่รับส่งข้อมูลช้า | header 5 s, body 15 s, write 20 s, idle 60 s, ขนาด header 32 KiB | ปิด connection |

เมื่อได้รับ `SIGTERM` process จะให้ readiness probe ตรวจไม่ผ่าน แล้วรอตามค่า `SHUTDOWN_PROPAGATION_DELAY` เพื่อให้ load balancer เห็นสถานะใหม่ จากนั้นรอให้ request ที่กำลังทำงานเสร็จ (สูงสุด 30 s) แล้วจึงปิด pool และส่ง trace ที่ค้างอยู่ มี test ที่เปิด request ค้างไว้ข้ามจังหวะที่ได้รับ `SIGTERM` แล้วตรวจว่าข้อมูลที่เขียนถูก commit แล้ว

## ทดสอบด้วยวิธีโจมตีจริง

test หลักเปิดเซิร์ฟเวอร์จริงบน port จริง เชื่อมต่อ PostgreSQL จริง ส่ง request พร้อมกัน แล้วตรวจผลในฐานข้อมูล โดยรันด้วย `-race` ทั้งกับ monolith **และ**กับ api + identity ที่แยกเป็นคนละเซิร์ฟเวอร์

| เคส race | จำนวนรอบ | เมื่อไม่มี lock ต่อผู้ใช้ | เมื่อมี lock |
|---|---|---|---|
| มีคนนำ refresh token ที่ขโมยมาใช้ซ้ำขณะที่เจ้าของกำลัง refresh | 15 | มี token ที่ยังใช้ได้หลุดจากการ revoke ใน 12 รอบ | 0 |
| เปลี่ยนรหัสผ่านขณะที่ client ส่ง request เพื่อ refresh ติด ๆ กัน | 15 | session ที่สร้างก่อนเปลี่ยนรหัสผ่านยังใช้ได้ใน 11 รอบ | 0 |
| logout พร้อมกับ refresh ด้วย token เดียวกัน | 15 | มี token ที่ยังใช้ได้หลุดจากการ revoke ใน 3 รอบ | 0 |
| refresh ด้วย token เดียวกันพร้อมกัน 12 ครั้ง | 1 | สำเร็จเพียง 1 ครั้ง | สำเร็จเพียง 1 ครั้ง |
| สมัครสมาชิกด้วย email เดียวกันพร้อมกัน 12 ครั้ง | 1 | ได้ `201` 1 ครั้ง และ `409` 11 ครั้ง | ได้ `201` 1 ครั้ง และ `409` 11 ครั้ง |

ตัวเลขในคอลัมน์ “เมื่อไม่มี lock” มาจากการเอา lock ออกแล้วรัน test ทั้งชุด เพราะถ้า race test ยังผ่านทั้งที่มีและไม่มี lock ก็ใช้ยืนยันไม่ได้ว่า lock ช่วยอะไร (2 แถวสุดท้ายตั้งใจให้ผ่านได้แม้ไม่มี lock เพราะมี `UPDATE` แบบมีเงื่อนไขและ unique index ดูแลแต่ละเคสอยู่แล้ว) ระหว่างเขียน starter นี้ วิธีเดียวกันช่วยให้เจอ bug จริง เมื่อ identity 2 replica สร้างบัญชี admin พร้อมกัน หนึ่งในนั้นจะ start ไม่ขึ้น ดูเคสที่ทำให้เกิดปัญหาซ้ำได้ใน `TestConcurrentAdminSeed`

test ยังครอบคลุม token ที่ถูกแก้ไข, ไม่มีลายเซ็น, หมดอายุ หรือเซ็นด้วย key ผิดตัว, การใช้ refresh token แทน access token, access token ที่ออกก่อนเปลี่ยนรหัสผ่าน, การส่ง `role` และ `id` เข้ามาแบบ mass assignment, JSON ที่ซ้อนกันหลายชั้น, การตอบเหมือนกันเมื่อไม่พบ email หรือรหัสผ่านผิด, การส่ง 100 request จาก IP เดียวพร้อมกันเมื่อตั้ง rate limit ไว้ที่ 40 (ผ่าน 40 request พอดี), body ขนาด N-1, N และ N+1 ทั้งแบบมีและไม่มี `Content-Length`, การตาม trace id ข้าม private call, การเปิด pprof เฉพาะบน management port และการใช้ goleak ตรวจว่าไม่มี goroutine ค้างหลัง shutdown

## ผล benchmark

`make bench` build release binary แล้วรันกับ embedded PostgreSQL โดยใช้ `bench/` สร้างโหลด (จำลองผู้ใช้ 64 คน แต่ละคนมีบัญชีของตัวเอง เริ่มจาก warm-up แล้วทดสอบแต่ละเคส 3 รอบ รอบละ 20 s) ตัวเลขด้านล่างมาจากการสั่งรัน workflow **Benchmark** ด้วยตัวเอง 3 ครั้งบน runner ฟรีของ GitHub (เซิร์ฟเวอร์, PostgreSQL และตัวสร้างโหลดใช้ 2 vCPUs ร่วมกัน) ประสิทธิภาพของ runner แต่ละเครื่องต่างกัน สำหรับ route ที่ใช้ทรัพยากรน้อยที่สุด ครั้งที่เร็วที่สุดทำได้ 2.6 เท่าของครั้งที่ช้าที่สุด จึงควรเทียบตัวเลขภายในการรันครั้งเดียวกัน บนเซิร์ฟเวอร์จริงคาดว่าจะรองรับได้มากกว่านี้หลายเท่า

| เคสที่ทดสอบ | ok req/s (ค่ามัธยฐานของ 3 รอบ จากการรันครั้งที่ช้าที่สุดถึงเร็วที่สุด) | latency ที่ p99 | งานที่ทำต่อ request |
|---|---|---|---|
| `GET /health/live` | 16,900 – 43,700 | 5 – 12 ms | ผ่าน middleware ทั้งชุดโดยไม่เรียกฐานข้อมูล |
| `GET /v1/users/me` | 3,200 – 6,800 | 18 – 33 ms | ตรวจ token เช็ก `token_version` และอ่านข้อมูลผู้ใช้ รวมเป็นการค้นด้วย primary key 2 ครั้ง |
| `POST /v1/auth/refresh` | 900 – 1,300 | 76 – 120 ms | เปิด transaction ที่ใช้ lock ต่อผู้ใช้ รัน SQL 7 คำสั่ง และเซ็นด้วย Ed25519 1 ครั้ง |
| `POST /v1/auth/login` | 36 – 44 | 300 – 370 ms | รัน Argon2id พร้อมกันได้ 2 งานบน 2 CPUs ส่วนผู้ใช้จำลองอีก 63 คนได้ `503` กลับทันที |

**เมื่อโหลดเกินกำลัง** ในการรันแต่ละครั้ง ขั้นต่อไปคือส่ง request ไปที่ `/v1/users/me` ด้วยอัตรา 2 เท่าของที่เพิ่งวัดได้ โดยใช้ open model (ส่ง request ใหม่ตามกำหนดโดยไม่รอคำตอบ) ระบบยังให้บริการได้ที่ 62–75% ของอัตราที่รองรับ โดย p99 ต่ำกว่า 100 ms ส่วนที่เหลือได้ `503` โดยมีค่ามัธยฐานของเวลาตอบกลับอยู่ที่หลักหน่วย ms หน่วยความจำของเซิร์ฟเวอร์อยู่ที่ 82–93 MiB ระบบตั้งใจปฏิเสธ request ก่อนเก็บ log, trace และ metrics เมื่อทดสอบบนแล็ปท็อปที่โหลด 2 เท่า ลำดับนี้ทำได้ประมาณ 16,000 ok/s เทียบกับ 9,500–13,500 เมื่อย้ายจุดรับงานเข้าไปหลัง middleware เหล่านี้

ลองรันเองด้วย `make bench` หรือ `sh bench/run.sh -duration 10s -c 32 -overload 2` ถ้าจะใช้ PostgreSQL ของตัวเองให้กำหนด `DATABASE_URL` ส่วน `make pgo` เก็บ CPU profile ขณะรับโหลดนี้สำหรับทำ [profile-guided optimisation (PGO)](https://go.dev/doc/pgo) และ `make pgo-compare` ใช้วัดความต่างของประสิทธิภาพ ใน repo ไม่มี profile ที่ commit ไว้ เพราะ profile ที่เหมาะควรมาจาก traffic ของระบบที่ใช้งานจริง

## การติดตามการทำงานของระบบ (Observability)

- **Log** แต่ละ request มี JSON 1 บรรทัด ระบุ `requestId`, `traceId`, `spanId`, target, route pattern (ไม่ใช้ id จริงใน path), status และระยะเวลาที่ใช้ โดยไม่บันทึก body, token, cookie หรือ query string
- **Trace** ใช้ OpenTelemetry กับ W3C trace context และส่งออกผ่าน OTLP/HTTP เมื่อกำหนด `OTEL_EXPORTER_OTLP_ENDPOINT` แต่ละ request ที่ผ่าน api และ identity อยู่ใน trace เดียวกัน ค่าใน response header `X-Request-Id` คือ trace id จึงใช้ id ที่ผู้ใช้ส่งมาตอนแจ้ง bug เปิดดู trace ได้โดยตรง
- **Metrics** ดูได้บน `MANAGEMENT_PORT` (8081) ที่ `/actuator/prometheus` มี `http_server_requests_seconds` แยกตาม method, route และ status, ตัวนับ `auth_login_failures_total` และ `auth_refresh_reuse_total`, gauge สำหรับ pool, การรับ request, คิวงาน hash และ rate limit รวมถึง metrics ของ Go runtime
- **pprof** อยู่ที่ `/debug/pprof/` บน management port ค่าเริ่มต้นเปิดเฉพาะใน dev (`PPROF_ENABLED`) อย่าเปิด management port ให้เข้าถึงได้จากอินเทอร์เน็ต

## โครงสร้างโปรเจกต์

```text
cmd/starter/        production entry point (all | api | identity)
cmd/dev/            embedded PostgreSQL + dev key, then the app (-split for two services)
internal/app/       config, wiring per target, listeners, readiness, graceful drain
internal/httpx/     problems, request id, JSON + validation, CORS, body limit, rate limit, admission
internal/identity/  register, login, refresh, logout, password, admin seed, Argon2id gate, private HTTP + client
internal/users/     /me, rename, admin list
internal/token/     Ed25519 issuer, verifier, JWKS handler and remote cache
internal/postgres/  pgxpool, embedded checksummed migrations
internal/observe/   slog, OpenTelemetry, Prometheus, management mux
internal/localpg/   embedded PostgreSQL for dev and tests only
test/e2e/           black-box HTTP suite, both deployment shapes
bench/              load driver and bench/run.sh
deploy/             roles.sql for the restricted api role, prometheus.yml, deployment notes
scripts/smoke.sh    end-to-end check of a running deployment
```

แต่ละ feature package ดูแล route และ SQL ของตัวเอง ถ้าจะเพิ่ม feature ให้ใช้ `internal/users` เป็นต้นแบบ ใส่ query ใน `store.go` ถ้ามี logic ให้ใส่ใน `service.go` แล้วลงทะเบียน route ใน `internal/app`

## การตั้งค่า

ทุกค่าตั้งผ่าน environment variable ได้ ถ้ามีไฟล์ `.env` ใน working directory แอปจะอ่านไฟล์นี้ก่อน โดยค่าจาก environment จริงมีผลเหนือกว่า ตอน start แอปจะรายงานปัญหาการตั้งค่าทั้งหมดพร้อมกัน โดยไม่แสดงค่าที่เป็น secret

| ตัวแปร | ค่าเริ่มต้น | |
|---|---|---|
| `APP_ENV` | `dev` | `prod` ปิด Swagger และ pprof และเก็บตัวอย่าง trace 10% |
| `TARGET` (หรือ `-target`) | `all` | `all`, `api` หรือ `identity` |
| `PORT`, `MANAGEMENT_PORT` | `8080`, `8081` | |
| `BIND_ADDRESS`, `MANAGEMENT_BIND_ADDRESS` | ทุก interface ส่วน management ใช้ `127.0.0.1` ใน dev | |
| `DATABASE_URL` | — | `postgres://…` (ใช้ URL แบบ `jdbc:postgresql://…` ได้ด้วย) ใช้ร่วมกับ `DATABASE_USERNAME`, `DATABASE_PASSWORD` |
| `DATABASE_POOL_MAX` | `10` | ต่อ process |
| `JWT_PRIVATE_KEY_FILE` | — | Ed25519 key ในรูปแบบ PKCS#8 PEM ใช้เฉพาะ `all` และ `identity` สร้างด้วย `openssl genpkey -algorithm ed25519 -out jwt.pem` |
| `JWT_PUBLIC_KEYS_FILE` | — | public key เพิ่มเติม (JWK set) เพื่อให้ยังรับ token ที่เซ็นด้วย key เดิมได้ระหว่างเปลี่ยน key |
| `IDENTITY_URL` | — | ใช้เฉพาะ `api` เช่น `http://identity:8090` |
| `INTERNAL_TOKEN` | — | ใช้กับ `api` และ `identity` ต้องยาวอย่างน้อย 32 ตัวอักษรและใช้ค่าเดียวกันทั้งสองฝั่ง |
| `ACCESS_TOKEN_TTL`, `REFRESH_TOKEN_TTL` | `15m`, `30d` | |
| `RATE_LIMIT_MAX`, `AUTH_RATE_LIMIT_MAX` | `100`, `10` | ต่อ IP ต่อนาที |
| `TRUST_PROXY`, `TRUSTED_PROXIES` | `none`, ช่วง IP ของเครือข่าย private | `native` อ่าน `X-Forwarded-For` เฉพาะเมื่อ request ผ่าน proxy ที่ระบุไว้ |
| `BODY_LIMIT` | `100KB` | |
| `MAX_IN_FLIGHT`, `HASH_CONCURRENCY` | `64`, min(2, CPUs) | |
| `CORS_ORIGINS` | — | คั่นด้วย comma ใช้ `https://*.example.com` ได้ |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | — | สร้าง admin ตอน start แอป ถ้ามีผู้ใช้อยู่แล้วจะเพิ่มสิทธิ์ให้เฉพาะเมื่อรหัสผ่านตรงกัน |
| `SWAGGER_ENABLED`, `PPROF_ENABLED` | เปิดใน dev ปิดใน prod | |
| `LOG_LEVEL`, `LOGGING_LEVEL_HTTP` | `INFO` | `LOGGING_LEVEL_HTTP=WARN` ปิด access log |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | — | เช่น `http://jaeger:4318` |
| `MANAGEMENT_TRACING_SAMPLING_PROBABILITY` | `1.0`, เป็น `0.1` ใน prod | |
| `SHUTDOWN_PROPAGATION_DELAY` | `1s` | |

## คำสั่ง

| | |
|---|---|
| `make dev` · `go run ./cmd/dev` | รัน monolith พร้อม embedded database |
| `make dev-split` · `go run ./cmd/dev -split` | รัน identity บน port 8090 และ api บน port 8080 |
| `make test` · `go test -race ./...` | รัน test ทั้งหมด ใช้เวลาประมาณ 90 s |
| `go test -race ./test/e2e -run 'Race\|Parallel'` | รันเฉพาะ test ที่ตรวจการทำงานพร้อมกัน |
| `make fuzz` | รัน fuzz target ทั้ง 6 ตัว ตัวละ 10 s (ถ้าต้องการรันนานขึ้นใช้ `FUZZTIME=5m make fuzz`) |
| `go test -run '^$' -bench . -benchmem ./internal/...` | รัน micro-benchmark สำหรับการ encode error แบบ problem, decode JSON, ตรวจ token และการทำงานของ rate limiter |
| `make ci` | รันชุดเดียวกับ CI ได้แก่ race test, vet, golangci-lint และ govulncheck |
| `make bench` | รัน load test ที่อธิบายไว้กับ release binary |
| `go build -o starter ./cmd/starter` | build production binary แบบ static (ประมาณ 20 MB) |

## รันด้วย Docker

```console
$ make key                                    # .data/jwt.pem, the signing key
$ docker compose --profile monolith up --build
$ make up-split                               # or: api on :8080, identity with no published port
```

image เป็นแบบ distroless (ไม่มี shell หรือ package manager) รันด้วย uid 65532 ภายในมีแทบแค่ static binary เมื่อใช้ profile `split` จะเข้าถึง identity ได้เฉพาะจากเครือข่ายภายใน หลังจาก identity รัน migration แล้ว container `db-roles` จะรัน `deploy/roles.sql` ครั้งเดียว ส่วน api เชื่อมต่อด้วย role `starter_api` ที่จำกัดสิทธิ์ไว้ เพิ่ม `--profile observability` เพื่อเปิด Prometheus ที่ `127.0.0.1:9090` และ Jaeger ที่ `127.0.0.1:16686` โดยตั้ง `OTEL_EXPORTER_OTLP_ENDPOINT=http://jaeger:4318` ใน CI จะรันทั้ง 2 รูปแบบด้วยวิธีนี้แล้วใช้ `scripts/smoke.sh` ตรวจทีละแบบ โดยสมัครสมาชิก เรียก `/me` แล้ว refresh จากนั้นส่ง token เดิมซ้ำ ระบบต้องตอบ `AUTH_REFRESH_REUSED` และ revoke token ที่ออกมาแทนตัวเดิม สุดท้าย Prometheus ต้องรายงาน `auth_refresh_reuse_total` และ Jaeger ต้องแสดงรายชื่อ service

`.env.example` มีรายการตั้งค่าทั้งหมดพร้อมค่าเริ่มต้น

## ข้อจำกัดและคำถามที่พบบ่อย

**ทำไมไม่ใช้ ORM?** ส่วนสำคัญของโค้ดอยู่ที่ SQL ทั้ง `pg_advisory_xact_lock`, `INSERT … ON CONFLICT DO NOTHING` และ `UPDATE … WHERE revoked_at IS NULL` ถ้าใช้ ORM รายละเอียดเหล่านี้จะถูกซ่อนหรือเขียนได้ยากขึ้น แต่ละ feature เก็บ query ไว้ใน `store.go` ไฟล์เดียว อ่านจากบนลงล่างได้เลย ถ้า schema โตจนมีหลายสิบตาราง [sqlc](https://sqlc.dev) ช่วยสร้างโค้ด Go ที่มี type จาก SQL เดิมได้โดยไม่ต้องแก้ส่วนอื่น

**ทำไมเลือก Ed25519 แทนการใช้ HS256 secret ร่วมกัน?** ถ้าใช้ secret ร่วมกัน ทุก service ที่ตรวจ token ได้ก็ปลอม token ได้ด้วย เมื่อใช้ Ed25519 มีเพียง identity ที่ถือ private key ส่วน api และ service ที่เพิ่มทีหลังใช้แค่ public JWKS นอกจากนี้ยังเซ็นและตรวจลายเซ็นได้เร็ว และ token มีขนาดเล็ก

**ใช้แทน starter ของ Spring หรือ NestJS ที่ใช้อยู่ได้ไหม?** hash ของรหัสผ่านและ digest ของ refresh token ใช้รูปแบบเดียวกัน (Argon2id ที่ตั้ง parameter เหมือนกัน และ SHA-256 ของข้อความ token) จึงคัดลอกแถวจาก `users` และ `refresh_tokens` มาได้โดยผู้ใช้ทุกคนยังใช้รหัสผ่านและ session เดิมได้ ตัว migrator เริ่มจาก schema ว่าง ไม่รับช่วงฐานข้อมูลที่ Flyway สร้างไว้โดยตรง ส่วน access token เดิมใช้ต่อไม่ได้เพราะเซ็นด้วย HS256 เมื่อ client ทำการ refresh ครั้งถัดไปจะได้ token คู่ใหม่

**Logout แล้ว access token ยังใช้ได้อยู่** logout ปิด session จากการ login ครั้งนั้น แต่ access token ที่ถืออยู่ยังใช้ได้จนหมดอายุ (ค่าเริ่มต้นคือ 15 min) ส่วนการเปลี่ยนรหัสผ่านมีผลทันที เพราะ token มี `token_version` ของผู้ใช้ และทุก request เช็กค่านี้ด้วยการค้น primary key 1 ครั้ง

**Rate limit คิดแยกกันในแต่ละ process** ตัวนับอยู่ใน memory ถ้ารัน 3 replica ก็จะมีโควตารวม 3 เท่า ปกติใช้ได้เมื่ออยู่หลัง load balancer ที่ทำ rate limit ด้วย ถ้าไม่มีให้เปลี่ยนไปใช้ rate limiter ที่เก็บตัวนับใน Redis

**ถ้าไม่มี token แล้วเรียก route ที่ไม่มีอยู่ จะได้ 401 แทน 404** เซิร์ฟเวอร์ไม่เปิดเผยว่ามี route ไหนอยู่บ้าง ถ้ามี token ที่ใช้ได้แล้วเรียก route ที่ไม่มีอยู่ จะได้ 404

**ทำไมเลือก Argon2id แทน bcrypt?** bcrypt อ่านรหัสผ่านแค่ 72 bytes แรก ซึ่งเท่ากับอักษรไทย 24 ตัว ระบบ normalize รหัสผ่านแบบ NFKC ก่อน เพื่อให้สระอำที่พิมพ์เป็นอักขระเดียวหรือแยกเป็น 2 อักขระยังตรงกัน

**embedded database จะติดไปบน production ไหม?** ไม่ติด เพราะมีแค่ `cmd/dev` และ test ที่ import ส่วนนี้

## ที่มาของไอเดีย

ก่อนลงมือเขียน เราอ่านโค้ดของ Go service ที่นักพัฒนาใช้ศึกษากันจริง แล้วเลือกแนวทางที่โปรเจกต์เหล่านี้ใช้ตรงกัน

- [ardanlabs/service](https://github.com/ardanlabs/service) กำหนด interface ของ auth client ไว้ฝั่งที่เรียกใช้ และส่ง HTTP transport เข้ามาเป็น dependency
- [evrone/go-clean-template](https://github.com/evrone/go-clean-template) ประกอบ dependency ไว้ในจุดเดียวที่อ่านตามได้ง่าย และกำหนดขนาด pgx pool ไว้ชัดเจน
- [ThreeDotsLabs/wild-workouts-go-ddd-example](https://github.com/ThreeDotsLabs/wild-workouts-go-ddd-example) ใช้ interface ตามที่ฝั่งเรียกใช้ต้องการ แล้วเลือกตอนสร้างว่าจะใช้ service ใน process เดียวกันหรือ adapter ที่เรียก service ผ่านเครือข่าย
- [go-kratos/kratos-layout](https://github.com/go-kratos/kratos-layout) ให้ domain ดูแล business error และใช้ DTO ตรงชั้น HTTP
- [Melkeydev/go-blueprint](https://github.com/Melkeydev/go-blueprint) ใช้เซิร์ฟเวอร์ `net/http` ตรง ๆ เริ่ม shutdown เมื่อได้รับ signal และกำหนดเวลารอสูงสุด
- [zeromicro/go-zero](https://github.com/zeromicro/go-zero) ปฏิเสธ request ตั้งแต่จุดรับงานก่อนจะใช้ทรัพยากรเยอะ และนับจำนวน request ที่ปฏิเสธ
- [springboot-starter-production](https://github.com/nuttakulsv/springboot-starter-production) เป็นที่มาของ API, token model, race test และฐานข้อมูลที่รันได้โดยไม่ต้องตั้งค่า

## เครดิต

- การ rotate refresh token พร้อมตรวจจับการใช้ซ้ำอ้างอิงแนวทาง OAuth 2.0 Security Best Current Practice ([RFC 9700](https://www.rfc-editor.org/rfc/rfc9700))
- error response ใช้รูปแบบตาม [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457)
- parameter สำหรับ hash รหัสผ่านอ้างอิงจาก [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [fergusstrange/embedded-postgres](https://github.com/fergusstrange/embedded-postgres) และ [zonky embedded-postgres](https://github.com/zonkyio/embedded-postgres) ช่วยให้รันฐานข้อมูลได้โดยไม่ต้องตั้งค่า

## สัญญาอนุญาต

[MIT](LICENSE)