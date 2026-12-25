# 연결의 등록 해제

승인 판정과 기록은 `중개`가 https와 같은 정책으로 한다. `unregistered`를 보낸 뒤에는 배달하지 않는다.

## tangdown:주제

- 이 문서는 `message` 의 `Unregister` 이다

## tangdown:참조

- `중개` 는 `consumer/pkg/broker` 에서 참조한다
- `response` 는 `tangstd/response` 에서 참조한다

## tangdown:업무

- `Unregister` 를 한다면
  1. {connection: 맥락["client"]["connection"]} 로 `중개`.`Receive` 해서 {instance: 맥락["instance"]} 에 쓴다
  2. {instance: 맥락["instance"]} 로 `response`.`JSON` 한다
