# 메시지 중개 현황

## tangdown:주제

- 이 문서는 `message` 의 `StatusPage` 이다

## tangdown:참조

- `중개` 는 `consumer/pkg/broker` 에서 참조한다
- `response` 는 `tangstd/response` 에서 참조한다

## tangdown:업무

- `StatusPage` 을 한다면
  1. {request: 맥락["request"]} 로 `중개`.`StatusPage` 해서 {content: 맥락["page"]["content"], policy: 맥락["page"]["policy"]} 에 쓴다
  2. {name: "Content-Security-Policy", value: 맥락["page"]["policy"]} 로 `response`.`Header` 한다
  3. {content: 맥락["page"]["content"], filename: "msgman.html", content-type: "text/html; charset=utf-8", disposition: "inline"} 로 `response`.`File` 한다
