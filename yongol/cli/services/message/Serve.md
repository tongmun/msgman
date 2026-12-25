# MsgMan 메시지 서버

용골이 생성한 WSS 서버에 접속 승인과 배달 처리를 연결한다.

## tangdown:주제

- 이 문서는 `message` 의 `Serve` 이다

## tangdown:참조

- `중개` 는 `consumer/pkg/broker` 에서 참조한다
- `서버` 는 `yongol/serve` 에서 참조한다

## tangdown:업무

- `Serve` 를 한다면
  1. `중개`.`Open` 한다
  2. `서버`.`Run` 한다
  3. `중개`.`Close` 한다
