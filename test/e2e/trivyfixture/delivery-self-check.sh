#!/bin/bash
# Source after trivy.sh, while the harness alert receivers are running.
delivery_name=vulnerabilities:delivery-selfcheck/main
delivery_token=$(cat "$RUN/tg-token") || die "cannot read fixture Telegram token"
for text in \
  "✅ $PROJECT/$ENVN $delivery_name recovered" \
  "✅ ${PROJECT}other/$ENVN $delivery_name recovered" \
  "✅ $PROJECT/${ENVN}other $delivery_name recovered" \
  "✅ $PROJECT/$ENVN ${delivery_name}other recovered" \
  "🔴 $PROJECT/$ENVN $delivery_name: self-check incident"; do
  curl --noproxy '*' --max-time 20 -fsS -X POST \
    --data-urlencode chat_id=1 --data-urlencode "text=$text" \
    "http://$TG_LISTEN/bot$delivery_token/sendMessage" >/dev/null || die "cannot deliver Telegram self-check"
done
unset delivery_token
count=$(trivy_delivery_count webhook "$delivery_name" ok) || die "cannot count webhook self-check"
[ "$count" = 0 ] || die "Telegram-only self-check has a matching webhook"
count=$(trivy_delivery_count telegram "$delivery_name" ok) || die "cannot count Telegram self-check"
[ "$count" = 1 ] || die "Telegram-only recovery count = $count, want 1"
count=$(trivy_delivery_count telegram "$delivery_name" critical) || die "cannot count Telegram incident"
[ "$count" = 1 ] || die "Telegram-only incident count = $count, want 1"
pass "delivery self-check: Telegram-only recovery is counted independently with no matching webhook"
