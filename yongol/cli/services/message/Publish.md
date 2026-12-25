# 연결에서 온 발행

승인 판정과 기록은 `중개`가 https와 같은 정책으로 한다. payload는 받은 글자 그대로 저장한다.

## tangdown:주제

- 이 문서는 `message` 의 `Publish` 이다

## tangdown:참조

- `중개` 는 `consumer/pkg/broker` 에서 참조한다
- `response` 는 `tangstd/response` 에서 참조한다

## tangdown:업무

- `Publish` 를 한다면
  1. {connection: 맥락["client"]["connection"]} 로 `중개`.`Receive` 해서 {instance: 맥락["instance"], publisher: 맥락["publisher"], id: 맥락["id"]} 에 쓴다
  2. {instance: 맥락["instance"], publisher: 맥락["publisher"], id: 맥락["id"]} 로 `response`.`JSON` 한다
