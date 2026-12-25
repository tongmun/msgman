# 통문을 통한 미확인 배달 조회

## tangdown:주제

- 이 문서는 `message` 의 `Pull` 이다

## tangdown:참조

- `중개` 는 `consumer/pkg/broker` 에서 참조한다
- `response` 는 `tangstd/response` 에서 참조한다

## tangdown:업무

- `Pull` 를 한다면
  1. {connection: 맥락["client"]["connection"]} 로 `중개`.`Pull` 해서 {deliveries: 맥락["deliveries"]} 에 쓴다
  2. {deliveries: 맥락["deliveries"]} 로 `response`.`JSON` 한다
