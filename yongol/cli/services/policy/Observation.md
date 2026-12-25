# 전달 장애 관찰

한 분 간격으로 확인 지연·연속 전송 실패·발행 집중·짧은 왕복 반복을 관찰한다. 마지막 두 조건은 빈도 신호여서 자동 차단하지 않는다. 메시지 본문을 사용하지 않는다.

## tangdown:주제

- 이 문서는 `policy` 의 `Observation` 이다

## tangdown:참조

- `비교` 는 `tangstd/expression` 에서 참조한다

## tangdown:규칙

- `지연 있음` 은 {value: 맥락["health"]["late"], target: 0} 를 기준으로 하는 `비교`.`IsGreaterThan` 쓰는 규칙이다
- `전송 실패 반복` 은 {value: 맥락["health"]["failed"], target: 1} 를 기준으로 하는 `비교`.`IsGreaterThan` 쓰는 규칙이다
- `발행 집중` 은 {value: 맥락["health"]["peak"], target: 599} 를 기준으로 하는 `비교`.`IsGreaterThan` 쓰는 규칙이다
- `양방향 반복` 은 {value: 맥락["health"]["pairs"], target: 29} 를 기준으로 하는 `비교`.`IsGreaterThan` 쓰는 규칙이다

## tangdown:사안

- `배달 지연` 의 경우에
  1. `지연 있음` 은 일반 규칙이다
- `전송 장애` 의 경우에
  1. `전송 실패 반복` 은 일반 규칙이다
- `발행 급증` 의 경우에
  1. `발행 집중` 은 일반 규칙이다
- `순환 징후` 의 경우에
  1. `양방향 반복` 은 일반 규칙이다
