# MsgMan 비공개 초기 설치

[init.json](init.json)은 통문 초기 설치용 오프라인 목록이다. 설치 승인 전에 목록 전체를 적용하지 않는다. 이 목록의 Job은 실제로 초기 권한을 부여한다. 런타임은 복제본 하나와 ClusterIP의 8443(WSS)과 8080(로컬 현황)을 사용한다. 서버와 SQL Job의 Linux amd64 OCI 이미지 다이제스트를 각각 검증하고 내부 이미지 경로에 준비한다. `registry.invalid`는 외부 배포처가 아니다.

로컬 모드에서만 통문이 `GET /msgman/`을 중계한다. 통문 파드에서 메시지맨으로 나가는 TCP 8080과 역방향 응답을 허용하고 타 파드의 접근은 막는다. 수동 배포에서 `msgman-admins`의 `emails`에 로컬 관리자 설정이 없으면 이 화면은 비활성이다.

## PostgreSQL 기동 대기

`sql-bootstrap` Job은 파드가 뜬 직후 DNS와 네트워크가 준비되기 전 발생하는 연결 실패를 최대 15초 동안 재시도한다. 시도당 최대 2초, 재시도 간격은 1초다. 설정·TLS 인증서 오류와 기동 중이 아닌 서버의 명시적 거절은 즉시 중단한다. 오류에는 접속 정보 없이 원인 분류만 남긴다. 전체 75초 한도 안에서 연결 이후의 설치 트랜잭션은 한 번만 실행한다.

MsgMan 서버는 기존 DB 설정으로 연결을 확인한 후 초기화 SQL을 한 번만 수행하고 WSS를 연다. 연결 확인과 초기화의 전체 시간 한도는 15초다. 연결 시도는 한 번에 최대 2초로 제한하고 실패하면 1초 후 다시 확인한다. PostgreSQL이 기동 중인 경우를 제외하고 서버가 명시적으로 접속을 거절하면 즉시 중단한다. `startupProbe`는 두 배포 명세에서 기존 `wss` 포트를 2초마다 확인하며 연속 15회 실패하면 컨테이너를 재시작한다. 이후에는 기존 준비 검사가 동작한다.

통문 설치 검증은 단일 컨테이너만 허용하므로 별도 대기 컨테이너나 추가 자격 증명은 필요 없다. `startupProbe`만으로는 연결 재시도가 적용되지 않는다. 배포 전 이 변경을 포함한 서버 이미지를 빌드하고 두 명세의 다이제스트를 해당 릴리즈로 맞춘다.

설치 Job은 통문 기기 승인표 `tongmun.device_approvals`도 만든다. 통문 실행 계정은 이 표에 SELECT만 가능하다. MsgMan 실행 계정에는 조회 권한을 주지 않는다.

## 선행 준비

1. PostgreSQL 16 이상에서 `tongmun` DB에 `msgman`, `tongmun`, `trman` 실행 계정과 전용 설치 계정 `msgman_bootstrap`을 분리한다. 관리자, 역할 생성, DB 생성, 복제, RLS 우회 권한을 주지 않는다. 설치 계정이 `tongmun`과 `trman` 스키마를 소유해야 한다. 기존 소유자가 다르면 자동으로 변경하지 않는다.
2. 별도 함수 소유 역할 `msgman_registry_owner`는 NOLOGIN NOINHERIT이며 다른 역할을 상속하지 않는다. 설치 계정만 이 역할의 권한을 상속하고 SET할 수 있어야 한다. 실행 계정에 설치 권한을 주지 않는다.
3. 네임스페이스에 동명 Issuer와 클라이언트 검증용 ConfigMap `msgman-client-ca`의 `ca.crt`를 준비한다. cert-manager가 `msgman.msgman.svc` 서버 인증서를 발급한다. 통문 위임 인증서 DER의 SHA256 소문자 지문은 Secret `msgman-gateway`의 `sha256`, 허용 이메일은 `msgman-admins`의 `emails`에서 읽는다. 위임 인증서를 교체할 때는 지문도 다시 승인한다.
4. DB 주소는 `postgres.postgres.svc:5432`다. Secret `msgman-bootstrap-db`의 `pgpass`는 설치 Job에만 마운트하고 런타임 비밀번호는 별도의 `msgman-db`에서 `password`로 제공한다. 네트워크 정책과 DB 전송 보호는 설치 환경에서 확인한다.

## 승인과 실행 순서

운영자가 다음 세 행을 명시적으로 승인한 후에만 Job을 실행한다. 파일 허용량은 모두 0이다.

| 신원 | URI | 발행 | 구독 | 최초 승인 수명 |
|---|---|---|---|---|
| front | spiffe://tongmun.com/ns/frontman/sa/frontman | 없음 | decision.requested | 90일 |
| auditman | spiffe://tongmun.com/ns/auditman/sa/auditman | audit.incident | audit.observed | 90일 |
| verify-bootstrap | spiffe://tongmun.com/ns/tongmun/sa/verify-bootstrap | audit.observed | audit.incident | 1시간 |

`sql-bootstrap` 이미지는 `msgman bootstrap`만 실행한다. 임의 SQL 입력 경로는 없다. 메시지 원장과 파일 권한 뷰, 통문 로그인 표, [등록 연동 SQL](trman.sql), TRMan 이력 표와 최소 권한을 한 트랜잭션에서 준비한다. 기존 승인과 다르거나 이미 회수·만료된 경우 전체 작업을 취소한다. 재실행으로 만료가 연장되지 않는다. 검증 신원 만료 뒤 재검증에는 별도 승인이 필요하다. 기존 DB는 스키마 및 소유권 호환성을 먼저 확인한다.

Job 성공 후에만 통문·MsgMan·TRMan을 기동한다. 통문의 로그인 스키마가 미완성인 경우 실행 계정의 DDL 권한 부족으로 기동이 실패할 수 있다. 실행 계정에 권한을 추가하지 말고 설치 결과를 확인한다. TCP 준비 상태와 실제 구독 등록은 별개다. 검증용 신원이 AuditMan에 지정 발행한 뒤 회신과 ACK를 확인한다. 신규 대상은 별도로 네트워크 정책을 검토한다.

설치 SQL을 변경할 때는 통문 로그인 스키마 및 두 저장소의 등록 SQL과 [내장본](../yongol/cli/custom/pkg/broker/bootstrap_sql.go)을 함께 대조하고 이미지를 다시 고정한다.

## TRMan 관리 신원

고정 초기 신원 세 개의 승인과 TRMan에서 추가하는 관리 신원을 구분한다. 추가 신원에는 RoleMan이 확정한 정책 버전과 기한이 필요하다. 관리자는 [등록 연동 SQL](trman.sql)에서 승인 표식, 기한 뷰, 파일 읽기 뷰, 등록·회수 함수와 실행 권한을 한 트랜잭션으로 적용한다. 기존 설치판 다이제스트에는 소스 변경이 자동 반영되지 않는다. 운영 적용 전에는 소스와 이미지가 같은 판인지 확인한다.

## TRMan 자체 수신 신원의 별도 승인

기본 설치는 TRMan의 WSS 신원을 등록하지 않는다. 운영자가 대상 인증서 URI와 유효 기한을 따로 승인한 경우에만 관리 계정으로 다음 예시를 적용한다. `approved_until`은 승인 기록의 실제 종료 시각으로 지정하는 psql 변수다. 기존 신원을 덮어쓰지 않으며 승인 전에 실행하지 않는다.

```sql
INSERT INTO tongmun.approvals
  (instance, cert_uri, expires_at, publish, subscribe, file_limit)
SELECT 'trman', 'spiffe://tongmun.com/ns/trman/sa/trman',
       expiry, '{}'::text[], ARRAY['task.requested'], 0
FROM (SELECT :'approved_until'::timestamptz AS expiry) AS approval
WHERE isfinite(expiry) AND expiry > clock_timestamp()
RETURNING instance, expires_at, publish, subscribe, file_limit;
```

반환 행이 정확히 하나인지 확인한다. 발행 권한은 없다. 별도로 허가한 발행자만 `task.requested` 발행 권한을 갖게 하고, TRMan은 업무를 수행하기 전에 발행자와 승인 내용을 다시 확인한다. MsgMan은 해당 주제에서 `kind=command`, `recipient=trman`인 메시지만 TRMan에 전달한다. 전역 명령이나 보고, 통문 위임 연결은 이 수신 경로를 사용할 수 없다. 이 수동 신원은 TRMan이 자신을 자동 등록하거나 갱신하는 데 쓰지 않는다.

등록 대상 이름에서 `roleman`은 예약어다. 기존 대상과 충돌하면 설치 트랜잭션을 중단하므로 운영자가 먼저 해당 등록을 검토한다. 설치 시 `trman.tasks`에 대해 실행 역할 `trman`에는 조회·삽입과 `policy_version`, `state` 열의 갱신만 부여한다.

### 고급3 신규 설치의 CertMan

고급3 설치 계획에서만 tongctl이 SQL Job에 `TONGMUN_INIT_CERTMAN=true`를 설정하고 MsgMan의 8443 수신 정책에 certman 네임스페이스의 CertMan 파드를 추가한다. 기본 명세의 허용 목록은 그대로 유지한다. 설정이 없거나 정확히 `true`가 아니면 기존 세 신원만 검사한다.

추가 신원은 `certman`이며 URI는 `spiffe://tongmun.com/ns/certman/sa/certman`이다. 최초 90일 동안 `certman.status` 발행만 허용하며 구독과 파일 업로드 권한은 없다. 같은 Job 재개 시 기존 기한을 연장하지 않는다. 기존 권한이나 URI가 다르거나 철회·만료된 경우 덮어쓰지 않고 설치 트랜잭션을 중단한다.
