package broker

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/tangine/tangine/go/pkg/tangine"

	"msgman/internal/tangdown/cli/services/policy"
)

// 이 파일의 함수는 메시지가 어느 문으로 들어왔는지 모른다. 직결과 통문 인증 위임이 같은 원장과 판정을 사용한다.

// handle은 요청 한 건을 판정하고 기록한다. 거절은 type이 error인 frame이고, error는 처리하지 못했다는 뜻이다.
func handle(ctx context.Context, db *pgxpool.Pool, instance string, acred credential, registered bool, req frame) (frame, error) {
	var res frame

	err := transact(ctx, db, func(tx pgx.Tx) error {
		acl, err := authenticate(ctx, tx, instance, acred)
		if err != nil {
			return err
		}
		message := facts{
			"text": true, "json": true, "fields": true, "size": 0,
			"type": req.Type, "version": req.Version,
		}
		switch req.Type {
		case "register", "unregister":
			message["own"] = req.Instance == instance
		case "publish":
			message["own"] = req.Publisher == instance
		}
		c := tangine.NewContext()
		c.Set("connection", facts{"authenticated": acl.valid, "idle": true, "registered": registered})
		c.Set("message", message)

		common := []reason{
			{"인증 안 됨", policy.CheckingInjeungAnDoem},
			{"버전 다름", policy.CheckingBeojeonDareum},
			{"모르는 종류", policy.CheckingMoreuneunJongryu},
		}
		if holds(c, policy.CheckingYocheongBateum) {
			switch {
			case holds(c, policy.CheckingDeungrokYocheong):
				res, err = register(ctx, tx, c, acl, instance, registered, req)
				return err
			case holds(c, policy.CheckingHaejeYocheong):
				res, err = unregister(ctx, tx, c, instance)
				return err
			case holds(c, policy.CheckingBalhaengYocheong):
				res, err = publish(ctx, tx, c, acl, instance, req)
				return err
			case holds(c, policy.CheckingHwakinYocheong):
				res, err = acknowledge(ctx, tx, c, instance, req)
				return err
			}
		}
		res, err = reject(c, common...)
		return err
	})
	if err != nil {
		return frame{}, err
	}
	return res, nil
}

// next는 붙어 있는 연결에 보낼 다음 배달이다. 보낼 것이 없으면 빈 frame이다.
func next(ctx context.Context, db *pgxpool.Pool, instance string, acred credential) (frame, error) {
	found, _, err := take(ctx, db, instance, acred, selection{pending: true, limit: 1})
	if err != nil || len(found) == 0 {
		return frame{}, err
	}
	return found[0], nil
}

// backlog은 이 이름 앞으로 쌓인 미확인 배달을 오래된 것부터 준다. 확인 전에는 다시 나온다.
// 승인이 유효하지 않으면 valid가 거짓이다.
func backlog(ctx context.Context, db *pgxpool.Pool, instance string, acred credential, limit int, replyTo string) (found []frame, valid bool, err error) {
	return take(ctx, db, instance, acred, selection{limit: limit, replyTo: replyTo})
}

// pulled 응답의 외곽 JSON을 포함해 1 MiB 안에 넣는다.
// 배달 frame은 https 목록의 한 건보다 크므로 목록의 겉껍질까지 이 안에 든다.
const maxList = maxSize - 64

// selection은 꺼낼 배달을 고른다. pending은 연결에 아직 보내지 않은 것만 고르고 보낸 것으로 적는다.
// 연결 없이 묻는 쪽은 pending을 보지도 바꾸지도 않는다.
type selection struct {
	pending bool
	limit   int
	replyTo string
}

func take(ctx context.Context, db *pgxpool.Pool, instance string, acred credential, want selection) (found []frame, valid bool, err error) {
	err = transact(ctx, db, func(tx pgx.Tx) error {
		acl, err := authenticate(ctx, tx, instance, acred)
		if err != nil {
			return err
		}
		c := tangine.NewContext()
		// 후보 조회가 registrations를 조인하므로 행이 나오면 등록이 있다.
		c.Set("connection", facts{"authenticated": acl.valid, "registered": true})
		if holds(c, policy.CheckingInjeungAnDoem) {
			return nil
		}
		valid = true
		if found, err = candidates(ctx, tx, c, acl, instance, want); err != nil {
			return err
		}
		for _, f := range found {
			if _, err := tx.Exec(ctx, `
				UPDATE tongmun.deliveries
				SET pending = pending AND NOT $4, delivered_at = COALESCE(delivered_at, clock_timestamp())
				WHERE instance = $1 AND publisher = $2 AND id = $3`,
				instance, f.Publisher, f.ID, want.pending); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return found, valid, nil
}

func candidates(ctx context.Context, tx pgx.Tx, c tangine.Context, acl approval, instance string, want selection) ([]frame, error) {
	rows, err := tx.Query(ctx, `
		SELECT m.publisher, m.id, m.topic, m.occurred_at, m.subject, m.payload, m.reply_publisher, m.reply_id, m.kind, m.recipient,
		       m.topic = ANY (CASE WHEN a.owner IS NOT NULL AND a.token_hash IS NOT NULL THEN a.subscribe ELSE r.subscribe END), d.acked_at IS NULL AND NOT `+late("$6")+`
		FROM tongmun.deliveries d
		JOIN tongmun.messages m USING (publisher, id)
		JOIN tongmun.approvals a ON a.instance=d.instance LEFT JOIN tongmun.registrations r ON r.instance = d.instance
		WHERE d.instance = $1 AND d.acked_at IS NULL AND (d.pending OR NOT $3)
		  AND m.topic = ANY (CASE WHEN a.owner IS NOT NULL AND a.token_hash IS NOT NULL THEN a.subscribe ELSE r.subscribe END) AND m.topic = ANY ($2::text[])
		  AND (m.recipient = '' OR m.recipient = $1)
          AND ($1 <> 'trman' OR (m.kind='command' AND m.topic='task.requested' AND m.recipient='trman'))
          AND (m.reply_publisher IS NULL OR m.reply_publisher = $1)
		  AND ($4 = '' OR m.reply_publisher = $1 AND m.reply_id = $4)
		  AND NOT `+late("$6")+`
		ORDER BY m.seq
		LIMIT $5`, instance, acl.subscribe, want.pending, want.replyTo, want.limit, unackedFor)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var found []frame
	total := 0
	for rows.Next() {
		f := frame{Type: "delivery", Version: 1}
		var payload string
		var replyPublisher, replyID *string
		var subscribed, unacked bool
		if err := rows.Scan(&f.Publisher, &f.ID, &f.Topic, &f.OccurredAt, &f.Subject, &payload,
			&replyPublisher, &replyID, &f.Kind, &f.Recipient, &subscribed, &unacked); err != nil {
			return nil, err
		}
		f.Payload, f.ReplyTo = json.RawMessage(payload), reference(replyPublisher, replyID)
		// 한 건은 접수할 때 이미 쟀다. 여러 건이면 합이 목록의 상한을 넘기 전에 끊는다.
		if total += size(f); !want.pending && total > maxList {
			if len(found) == 0 {
				return nil, invalid
			}

			break
		}
		c.Set("delivery", facts{
			"registered":    true,
			"subscribed":    subscribed,
			"topic-allowed": slices.Contains(acl.subscribe, f.Topic),
			"unacked":       unacked,
			"reply":         f.ReplyTo != nil,
			"requester":     f.ReplyTo != nil && f.ReplyTo.Publisher == instance,
		})
		if !holds(c, policy.CheckingBaedalHeoyong) {
			break
		}
		found = append(found, f)
	}
	rows.Close()
	return found, rows.Err()
}

// whoami는 이름에 지금 허락된 주제를 답한다.
func whoami(ctx context.Context, db *pgxpool.Pool, instance string, acred credential) (acl approval, err error) {
	err = transact(ctx, db, func(tx pgx.Tx) error {
		acl, err = authenticate(ctx, tx, instance, acred)
		return err
	})
	return acl, err
}

func register(ctx context.Context, tx pgx.Tx, c tangine.Context, acl approval, instance string, registered bool, req frame) (frame, error) {
	c.Set("registration", facts{
		"publish-allowed":   containsAll(acl.publish, req.Publish),
		"subscribe-allowed": containsAll(acl.subscribe, req.Subscribe),
	})
	if !holds(c, policy.CheckingDeungrokHeoyong) {
		return reject(c,
			reason{"본인 아님", policy.CheckingBoninAnim},
			reason{"발행 주제 권한 없음", policy.CheckingBalhaengJujeGwonhanEopeum},
			reason{"구독 주제 권한 없음", policy.CheckingGudokJujeGwonhanEopeum})
	}
	if acl.personalKey && req.SubscriptionRules != nil {
		return refused(invalidFormat), nil
	}
	rules, err := registrationRules(req)
	if err != nil {
		return refused(invalidFormat), nil
	}
	// 구형 등록이 재접속할 때 이미 적용한 조건을 소리 없이 지우면 안 된다.
	result, err := tx.Exec(ctx, `
  INSERT INTO tongmun.registrations (instance, publish, subscribe, subscription_rules) VALUES ($1,$2,$3,$4)
  ON CONFLICT (instance) DO UPDATE
  SET publish=EXCLUDED.publish, subscribe=EXCLUDED.subscribe, subscription_rules=EXCLUDED.subscription_rules, registered_at=now()
  WHERE $5 OR tongmun.registrations.subscription_rules='{}'::jsonb`,
		instance, req.Publish, req.Subscribe, rules, req.SubscriptionRules != nil)
	if err != nil {
		return frame{}, err
	}
	if result.RowsAffected() != 1 {
		return refused(invalidFormat), nil
	}
	// 같은 연결의 재등록은 이미 보낸 배달을 다시 보내지 않는다.
	if !registered {
		if _, err := tx.Exec(ctx, `
			UPDATE tongmun.deliveries SET pending = true
			WHERE instance = $1 AND acked_at IS NULL AND expired_at IS NULL AND NOT pending`, instance); err != nil {
			return frame{}, err
		}
	}
	if registered {
		if _, err := tx.Exec(ctx, `UPDATE tongmun.deliveries d SET pending=true FROM tongmun.messages m WHERE d.publisher=m.publisher AND d.id=m.id AND d.instance=$1 AND d.acked_at IS NULL AND d.expired_at IS NULL AND NOT d.pending AND NOT(m.topic=ANY($2::text[]))`, instance, req.Subscribe); err != nil {
			return frame{}, err
		}
	}
	return frame{Type: "registered", Version: 1, Instance: instance}, nil
}

func unregister(ctx context.Context, tx pgx.Tx, c tangine.Context, instance string) (frame, error) {
	if !holds(c, policy.CheckingHaejeHeoyong) {
		return reject(c, reason{"본인 아님", policy.CheckingBoninAnim})
	}
	if _, err := tx.Exec(ctx, `DELETE FROM tongmun.registrations WHERE instance = $1`, instance); err != nil {
		return frame{}, err
	}
	return frame{Type: "unregistered", Version: 1, Instance: instance}, nil
}

func publish(ctx context.Context, tx pgx.Tx, c tangine.Context, acl approval, instance string, req frame) (frame, error) {
	var topicRegistered bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM tongmun.approvals a LEFT JOIN tongmun.registrations r USING(instance) WHERE a.instance = $1 AND $2 = ANY (CASE WHEN a.owner IS NOT NULL AND a.token_hash IS NOT NULL THEN a.publish ELSE r.publish END))`,
		instance, req.Topic).Scan(&topicRegistered); err != nil {
		return frame{}, err
	}
	var old frame
	var payload string
	var replyPublisher, replyID, print *string
	var cleared bool
	stored, same := true, false
	err := tx.QueryRow(ctx, `
		SELECT topic, occurred_at, subject, CASE WHEN fingerprint IS NULL THEN payload ELSE '' END, reply_publisher, reply_id, kind, recipient,
		       fingerprint, cleared_at IS NOT NULL
		FROM tongmun.messages
		WHERE publisher = $1 AND id = $2`, req.Publisher, req.ID).
		Scan(&old.Topic, &old.OccurredAt, &old.Subject, &payload, &replyPublisher, &replyID, &old.Kind, &old.Recipient, &print, &cleared)
	if errors.Is(err, pgx.ErrNoRows) {
		stored = false
	} else if err != nil {
		return frame{}, err
	} else if old.Kind == req.Kind && old.Recipient == req.Recipient && old.Topic == req.Topic && old.OccurredAt == req.OccurredAt &&
		sameReference(reference(replyPublisher, replyID), req.ReplyTo) {
		if same, err = sameContent(print, cleared, old.Subject, payload, req); err != nil {
			return frame{}, err
		}
	}
	var handler, handlerAllowed, requestClosed bool
	if req.ReplyTo != nil {
		// deliveries는 messages를 참조하므로 배달 기록이 있으면 요청도 있다. 답을 저장할 때까지 요청의 이력을 붙들어 둔다.
		if err := tx.QueryRow(ctx, `
			SELECT d.delivered_at IS NOT NULL, m.topic = ANY ($4::text[]),
			       (m.fingerprint IS NOT NULL OR m.cleared_at IS NOT NULL) AND m.accepted_at <= clock_timestamp() - $5::interval
			FROM tongmun.deliveries d
			JOIN tongmun.messages m USING (publisher, id)
			WHERE d.instance = $1 AND d.publisher = $2 AND d.id = $3
			FOR KEY SHARE OF m`,
			instance, req.ReplyTo.Publisher, req.ReplyTo.ID, acl.subscribe, historyFor).
			Scan(&handler, &handlerAllowed, &requestClosed); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return frame{}, err
		}
	}
	ready, err := filesReady(ctx, tx, req, acl.fileLimit)
	if err != nil {
		return frame{}, err
	}
	c.Set("publication", facts{
		"files-ready":      ready,
		"topic-registered": topicRegistered,
		"topic-allowed":    slices.Contains(acl.publish, req.Topic),
		"stored":           stored,
		"same":             same,
		"reply":            req.ReplyTo != nil,
		"handler":          handler,
		"handler-allowed":  handlerAllowed,
		"request-closed":   requestClosed,
	})

	accepted := frame{Type: "accepted", Version: 1, Instance: instance, Publisher: req.Publisher, ID: req.ID}
	if holds(c, policy.CheckingBalhaengJaejeonsong) {
		return accepted, nil
	}
	if !holds(c, policy.CheckingSaeBalhaeng) {
		return reject(c,
			reason{"본인 아님", policy.CheckingBoninAnim},
			reason{"등록 전 요청", policy.CheckingDeungrokJeonYocheong},
			reason{"등록 안 된 발행 주제", policy.CheckingDeungrokAnDoenBalhaengJuje},
			reason{"허용 안 된 발행 주제", policy.CheckingHeoyongAnDoenBalhaengJuje},
			reason{"답할 요청 없음", policy.CheckingDaphalYocheongEopeum},
			reason{"발행 내용 충돌", policy.CheckingBalhaengNaeyongChungdol},
			reason{"파일 준비 안 됨", policy.CheckingPailJunbiAnDoem})
	}
	if req.ReplyTo != nil {
		replyPublisher, replyID = &req.ReplyTo.Publisher, &req.ReplyTo.ID
	}
	targets, err := recipients(ctx, tx, req)
	if err != nil {
		return frame{}, err
	}
	if len(targets) == 0 && (req.Recipient != "" || req.Kind == "command" || req.ReplyTo != nil) {
		return refused("전달 불가"), nil
	}
	if size(req) > maxList {
		return refused(invalidFormat), nil
	}
	content, err := newFingerprint(req.Subject, req.Payload)
	if err != nil {
		return frame{}, err
	}
	subject, body := req.Subject, string(req.Payload)
	// 전달 기록은 접수할 때만 생긴다. 받을 이가 없으면 원문을 쓸 곳이 없으므로 처음부터 적지 않는다.
	erased := holds(newcomer(len(targets)), policy.CheckingWonmunBium)
	if erased {
		subject, body = "", ""
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO tongmun.messages (publisher, id, topic, occurred_at, subject, payload, reply_publisher, reply_id, fingerprint, cleared_at, kind, recipient)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, CASE WHEN $10 THEN now() END, $11, $12)`,
		req.Publisher, req.ID, req.Topic, req.OccurredAt, subject, body, replyPublisher, replyID, content, erased, req.Kind, req.Recipient); err != nil {
		return frame{}, err
	}
	if len(targets) > 0 {
		if _, err := tx.Exec(ctx, `
			INSERT INTO tongmun.deliveries (instance, publisher, id)
			SELECT target, $2, $3 FROM unnest($1::text[]) AS target`,
			targets, req.Publisher, req.ID); err != nil {
			return frame{}, err
		}
		if _, err := tx.Exec(ctx, deliverySignal); err != nil {
			return frame{}, err
		}
	}
	return accepted, nil
}

// recipients는 새 발행의 전달 기록을 만들 인스턴스다. 답이면 요청한 인스턴스 하나만 따진다.
func recipients(ctx context.Context, tx pgx.Tx, req frame) ([]string, error) {
	topic, replyTo, recipient := req.Topic, req.ReplyTo, req.Recipient
	requester := recipient
	if replyTo != nil {
		requester = replyTo.Publisher
	}
	rows, err := tx.Query(ctx, `
		SELECT a.instance, $1 = ANY (CASE WHEN a.owner IS NOT NULL AND a.token_hash IS NOT NULL THEN a.subscribe ELSE r.subscribe END), $1 = ANY (a.subscribe),
      CASE WHEN a.owner IS NOT NULL AND a.token_hash IS NOT NULL THEN NULL
           WHEN jsonb_typeof(r.subscription_rules) <> 'object' OR r.subscription_rules IS NULL THEN 'null'::jsonb
           ELSE r.subscription_rules -> $1::text END, `+standingColumns+`
		FROM tongmun.approvals a
		LEFT JOIN tongmun.registrations r USING (instance)
		WHERE ($2 = '' OR a.instance = $2) AND (r.instance IS NOT NULL OR (a.owner IS NOT NULL AND a.token_hash IS NOT NULL))
		  AND (a.instance <> 'trman' OR ($1='task.requested' AND $2='trman' AND $3='command'))
		ORDER BY a.instance`, topic, requester, req.Kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var targets []string
	var payload map[string]json.RawMessage
	for rows.Next() {
		var target string
		var subscribed, allowed bool
		var raw []byte
		var s standing
		if err := rows.Scan(append([]any{&target, &subscribed, &allowed, &raw}, s.fields()...)...); err != nil {
			return nil, err
		}
		c := tangine.NewContext()
		c.Set("delivery", facts{
			"registered": s.live(), "subscribed": subscribed, "topic-allowed": allowed,
			"reply": replyTo != nil, "requester": target == requester,
		})
		if holds(c, policy.CheckingJeondalGirokDaesang) {
			if raw != nil {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				if payload == nil {
					if err := json.Unmarshal(req.Payload, &payload); err != nil || payload == nil {
						return nil, invalid
					}
				}
				ok, err := subscriptionMatches(raw, req, payload)
				if err != nil {
					return nil, err
				}
				if !ok {
					continue
				}
			}
			targets = append(targets, target)
		}
	}
	return targets, rows.Err()
}

func acknowledge(ctx context.Context, tx pgx.Tx, c tangine.Context, instance string, req frame) (frame, error) {
	var delivered, recorded, expired, reply, requester bool
	err := tx.QueryRow(ctx, `
		SELECT d.delivered_at IS NOT NULL, d.acked_at IS NOT NULL, `+late("$4")+`,
		       m.reply_publisher IS NOT NULL, m.reply_publisher IS NOT DISTINCT FROM d.instance
		FROM tongmun.deliveries d
		JOIN tongmun.messages m USING (publisher, id)
		JOIN tongmun.approvals a ON a.instance=d.instance
		WHERE d.instance = $1 AND d.publisher = $2 AND d.id = $3
		  AND (NOT a.roleman_managed OR m.topic=ANY(a.subscribe))
		FOR UPDATE OF d`, instance, req.Publisher, req.ID, unackedFor).
		Scan(&delivered, &recorded, &expired, &reply, &requester)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return frame{}, err
	}
	c.Set("ack", facts{"delivered": delivered, "recorded": recorded, "expired": expired})
	c.Set("delivery", facts{"reply": reply, "requester": requester})

	acked := frame{Type: "acked", Version: 1, Publisher: req.Publisher, ID: req.ID}
	if holds(c, policy.CheckingSusinHwakinBanbok) {
		return acked, nil
	}
	if !holds(c, policy.CheckingCheotSusinHwakin) {
		return reject(c,
			reason{"등록 전 요청", policy.CheckingDeungrokJeonYocheong},
			reason{"확인할 배달 없음", policy.CheckingHwakinhalBaedalEopeum},
			reason{"확인할 배달 없음", policy.CheckingNamuiDap},
			reason{"확인할 배달 없음", policy.CheckingNeuteunHwakin})
	}
	if _, err := tx.Exec(ctx, `
		UPDATE tongmun.deliveries SET acked_at = clock_timestamp(), pending = false
		WHERE instance = $1 AND publisher = $2 AND id = $3`,
		instance, req.Publisher, req.ID); err != nil {
		return frame{}, err
	}
	return acked, eraseAcked(ctx, tx, req.Publisher, req.ID)
}

func reference(publisher, id *string) *ref {
	if publisher == nil || id == nil {
		return nil
	}
	return &ref{*publisher, *id}
}

func sameReference(a, b *ref) bool {
	return a == b || a != nil && b != nil && *a == *b
}
